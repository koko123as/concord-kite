//! b.4: the TC listeners' connections handed to the core (sing-box e04d310
//! `protocol/ebpf/tc_listener.go::tcListenerHandler.NewConnection`, `tc_connection.go::
//! newTCConnection`). The rules are `core_ebpf_tc::tc_conn` (C1-C6) and the accept loop
//! `core_ebpf_tc::tc_listeners` (L11a-L11k); this module starts one accept loop per started TCP
//! listener (`listener.Start` → `go loopTCPIn`, sing-box common/listener/listener.go:104-111)
//! and routes each connection to the engine's [`FlowHandler`] (`router.RouteConnectionEx`).
//!
//! Decisions (推断, docs/next-gaps/06 L11):
//! - `tcBackend()` is read per connection from [`CurrentTcBackend`] (tc_listener.go:19-24), so the
//!   loops may start before the data plane; a connection without a backend is closed (L11k).
//! - `go handleTCPConnection` is `spawn_blocking` on the engine's runtime: the lookup may wait for
//!   a publisher (tc_assignment.go:233), and the stream is registered with the runtime there.
//! - the core's flow carries neither a process owner nor a source MAC (concord @7305c41
//!   `meta.rs::FlowMeta`), so `applyTCPAssignment`'s two fields are computed (C6) and not passed
//!   on; the return route is released when the core drops the stream (C5: the guard of
//!   [`OwnedTcp`]).
//! - the inbound is `InboundKind::TProxy` named after the listener: concord has no eBPF kind, and
//!   TC socket assignment delivers like tproxy (original destination = the socket's local
//!   address). NetProxy routes its eBPF inbound by tag (`inbound: ebpf-in` rules), which the name
//!   keeps.

use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex};

use concord_common::meta::{FlowMeta, InboundInfo, InboundKind};
use concord_common::{Address, FlowHandler, Network, OwnedTcp};
use core_ebpf_tc::backend::TcBackend;
use core_ebpf_tc::tc_conn::{new_tc_connection, AssignmentLookupCounters, OnceRelease, TcConnWarnings};
use core_ebpf_tc::tc_listeners::{spawn_accept_loop, tc_listener_new_connection, AcceptedConn};
use core_ebpf_tc::tc_start::CurrentTcBackend;

use crate::interfaces::InboundWorkers;
use crate::tc_dataplane::TcListeners;

/// What a TC connection needs from the inbound (`*Inbound` in tc_listener.go).
pub struct TcConnDeps {
    pub handler: Arc<dyn FlowHandler>,
    pub inbound: InboundInfo,
    pub backend: CurrentTcBackend,
    /// `requestTCAssignmentMaintenance` through the janitor, when it runs.
    pub workers: Arc<Mutex<InboundWorkers>>,
    pub counters: Arc<AssignmentLookupCounters>,
    pub warnings: Arc<TcConnWarnings>,
    pub runtime: tokio::runtime::Handle,
}

impl TcConnDeps {
    /// The listener's inbound as the core sees it.
    pub fn inbound_info(name: &str) -> InboundInfo {
        let mut info = InboundInfo::new(InboundKind::TProxy);
        info.name = Arc::from(name);
        info
    }

    fn request_maintenance(&self) {
        if let Some(janitor) = &self.workers.lock().unwrap_or_else(|e| e.into_inner()).janitor {
            janitor.request();
        }
    }

    /// tc_connection.go:29-56 on a blocking thread of the runtime.
    fn route(self: &Arc<Self>, backend: Arc<TcBackend>, conn: AcceptedConn) {
        let deps = self.clone();
        self.runtime.spawn_blocking(move || deps.route_blocking(&backend, conn));
    }

    fn route_blocking(&self, backend: &TcBackend, conn: AcceptedConn) {
        let request = || self.request_maintenance();
        let routed = new_tc_connection(
            backend,
            conn.source,
            conn.origin_destination,
            &request,
            &self.counters,
            &self.warnings,
            &mut |line| tracing::error!("{line}"),
        );
        // None: `_ = conn.Close()` — dropping the descriptor closes it
        let Some((meta, handle)) = routed else { return };
        let release: Arc<dyn Send + Sync> = Arc::new(Mutex::new(OnceRelease::handle(handle)));
        let stream = match tcp_stream(conn.fd) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!("register TC eBPF TCP connection: {e}");
                return;
            }
        };
        let flow = FlowMeta {
            network: Network::Tcp,
            inbound: self.inbound.clone(),
            src: meta.source,
            dst: Address::from(meta.destination),
            dscp: 0,
        };
        self.handler.handle_tcp(flow, Box::new(OwnedTcp::new(stream, Some(release))));
    }

    /// L11k: tc_listener.go:19-26 `NewConnection`.
    pub fn new_connection(self: &Arc<Self>, conn: AcceptedConn) {
        tc_listener_new_connection(self.backend.get(), conn, |b, c| self.route(b, c));
    }
}

fn tcp_stream(fd: OwnedFd) -> std::io::Result<tokio::net::TcpStream> {
    let std = std::net::TcpStream::from(fd);
    std.set_nonblocking(true)?;
    tokio::net::TcpStream::from_std(std)
}

/// `listener.Start` for each started TCP listener of the set: its accept loop (L11a) on its own
/// thread, the errors logged as the listener's (listener_tcp.go:118, 124).
pub fn start_tc_accept_loops(listeners: &TcListeners, deps: &Arc<TcConnDeps>) -> Result<(), String> {
    let set = listeners.lock().unwrap_or_else(|e| e.into_inner());
    for listener in [&set.tcp4, &set.tcp6].into_iter().flatten() {
        let Some(acceptor) = listener.acceptor() else { continue };
        let deps = deps.clone();
        spawn_accept_loop(acceptor, |line| tracing::error!("{line}"), move |conn| deps.new_connection(conn))
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// L11k / the inbound the flows carry: TProxy kind, the listener's name.
    #[test]
    fn inbound_info_is_tproxy_named() {
        let info = TcConnDeps::inbound_info("ebpf-in");
        assert!(matches!(info.kind, InboundKind::TProxy));
        assert_eq!(&*info.name, "ebpf-in");
    }

    /// The accepted descriptor becomes a non-blocking runtime stream (newTCPConn in Go keeps it
    /// in the poller).
    #[test]
    fn accepted_fd_becomes_tokio_stream() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_io().build().unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let _client = std::net::TcpStream::connect(addr).unwrap();
        let (server, _) = listener.accept().unwrap();
        let fd = OwnedFd::from(server);
        let _g = rt.enter();
        let s = tcp_stream(fd).unwrap();
        assert_eq!(s.local_addr().unwrap(), addr);
    }
}
