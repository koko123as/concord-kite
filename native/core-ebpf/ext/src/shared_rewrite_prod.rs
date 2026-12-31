//! The shared packet-rewrite listeners' connections in production (B6, ext): what the shared
//! rewrite's TCP listeners do with an accepted connection (`sharedRewrite.NewConnection`), the
//! release of its flow when the connection closes (`releaseFlow`), and the backend they read
//! through the published plane (`sharedBackendInstance`).
//!
//! sing-box reF1nd @e04d310 `protocol/ebpf/shared_rewrite_connection.go:23-68 (NewConnection,
//! logMissingSharedTCPRedirect)`, `:159-170 (releaseFlow)`, `shared_rewrite.go:228-234
//! (sharedBackendInstance)`, `routing_helpers.go:12-18 (routeMetadata)`.
//!
//! Behaviour list (one test each, in `shared_rewrite_prod_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | SC1 | no backend (no plane, or a plane without one): the connection is closed, nothing logged | shared_rewrite_connection.go:24-28 |
//! | SC2 | the flow is looked up as TCP from the client (remote address) to the token destination (the accepted socket's local address); success routes to the original destination | :29-31, :46 |
//! | SC3 | ENOENT closes the connection; `missing shared-network TCP redirect state: client=<c> listener=<l>` is logged only when the listener is the selected port on a redirect address | :32-36, :54-68 |
//! | SC4 | another lookup error closes it with `lookup shared-network TCP original destination: <e>` | :37-45 |
//! | SC5 | both lines go through the inbound's TCP warning limiter (`tcpWarnings.errorContext`) | :33, :38-42; warning_limiter.go:115-124 |
//! | SC6 | the routed connection carries the client as source, the original destination, the token address as the inbound's address | :46; routing_helpers.go:12-18 |
//! | SC7 | the flow is released once, when the connection closes, through the backend current at that moment; none then releases nothing | :48-50, :159-170 |
//! | SC8 | the backend the listeners read is the published plane's (`sharedBackendInstance`): none without a plane | shared_rewrite.go:228-234 |
//!
//! Decisions (推断):
//! - SC6: the source MAC (`metadata.SourceMACAddress = original.SourceMAC`, :47) is read and not
//!   passed on: concord's flow carries no source MAC (as `crate::tc_conn` C6, no concord consumer).
//!   Reference: NetProxy routes the eBPF inbound by tag and source address, never by MAC.
//! - SC7: `releaseFlow`'s warning on a failed release (:167-169) has no counterpart: the Rust
//!   backend's `release_flow` only queues the release (shared_network_flow_release.go:134-150
//!   returns nil on that path too).
//! - SC8: the plane is reached under the interface lock ([`crate::shared_rewrite::SharedPlaneHandle`]),
//!   so a lookup waits while the interface loop reconciles; Go reads `dataPlaneAccess` apart from
//!   the reconcile. The lookup itself runs on a blocking thread, as the cgroup path's.

use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::sync::Arc;

use concord_common::meta::{FlowMeta, InboundInfo};
use concord_common::{Address, FlowHandler, Network, OwnedTcp};
use core_ebpf_config::redirect::RedirectPrefixes;
use core_ebpf_config::warning_limiter::WarningLimiter;
use core_ebpf_tc::cgroup_socket::PROTOCOL_TCP;
use core_ebpf_tc::shared_backend_ops::SharedFlowBackend;
use core_ebpf_tc::shared_network::FlowHandle;
use core_ebpf_tc::shared_rewrite::SharedKernelRuntime;
use core_ebpf_tc::tc_listeners::AcceptedConn;

use crate::cgroup_dataplane::is_cgroup_redirect_address;
use crate::interfaces::SharedInterfaces;
use crate::shared_rewrite::SharedPlaneHandle;

/// SC8: `sharedBackendInstance()`, read each time it is called.
pub type FlowBackendSource = Arc<dyn Fn() -> Option<Arc<dyn SharedFlowBackend>> + Send + Sync>;

/// SC8: shared_rewrite.go:228-234 over the plane published in [`crate::interfaces::Interfaces::shared`].
pub fn plane_flow_backend_source(interfaces: SharedInterfaces) -> FlowBackendSource {
    Arc::new(move || SharedPlaneHandle(interfaces.clone()).flow_backend())
}

/// What SC1–SC4 do with one connection.
#[derive(Debug, PartialEq, Eq)]
pub enum SharedTcpDecision {
    /// route to `original`; `source_mac` is the flow's (not passed on, see the decisions)
    Route { original: SocketAddr, source_mac: Vec<u8>, flow: FlowHandle },
    /// close; `Some` is the line for the TCP warning limiter
    Close(Option<String>),
}

/// SC3: shared_rewrite_connection.go:54-68 `logMissingSharedTCPRedirect`.
pub fn missing_shared_tcp_redirect(
    client: SocketAddr,
    listener: SocketAddr,
    selected_port: u16,
    redirect: &RedirectPrefixes,
) -> Option<String> {
    if listener.port() != selected_port || !is_cgroup_redirect_address(redirect, listener.ip()) {
        return None;
    }
    Some(format!("missing shared-network TCP redirect state: client={client} listener={listener}"))
}

/// SC1–SC4: shared_rewrite_connection.go:23-45.
pub fn shared_tcp_decision(
    backend: Option<&dyn SharedFlowBackend>,
    client: SocketAddr,
    token_destination: SocketAddr,
    selected_port: impl FnOnce() -> u16,
    redirect: &RedirectPrefixes,
) -> SharedTcpDecision {
    let Some(backend) = backend else { return SharedTcpDecision::Close(None) };
    match backend.lookup_flow(PROTOCOL_TCP, client, token_destination) {
        Ok((original, source_mac, flow)) => SharedTcpDecision::Route { original, source_mac, flow },
        Err(e) if e.is_errno(libc::ENOENT) => {
            SharedTcpDecision::Close(missing_shared_tcp_redirect(client, token_destination, selected_port(), redirect))
        }
        Err(e) => SharedTcpDecision::Close(Some(format!("lookup shared-network TCP original destination: {e}"))),
    }
}

/// SC7: the close handler `N.AppendClose(onClose, releaseFlow(flow))` as the stream's guard: the
/// core drops it once, when the connection is done.
pub struct SharedFlowRelease {
    pub source: FlowBackendSource,
    pub flow: FlowHandle,
}

impl Drop for SharedFlowRelease {
    /// SC7: shared_rewrite_connection.go:159-170.
    fn drop(&mut self) {
        if let Some(backend) = (self.source)() {
            backend.release_flow(&self.flow);
        }
    }
}

/// SC6: `routeMetadata(metadata, client, original.Destination)` (routing_helpers.go:12-18).
pub fn shared_flow_meta(
    inbound: &InboundInfo,
    client: SocketAddr,
    local: SocketAddr,
    original: SocketAddr,
) -> FlowMeta {
    let mut inbound = inbound.clone();
    inbound.addr = Some(local);
    inbound.arrived = None;
    FlowMeta { network: Network::Tcp, inbound, src: client, dst: Address::from(original), dscp: 0 }
}

/// What a shared rewrite connection needs from the inbound.
pub struct SharedConnDeps {
    pub handler: Arc<dyn FlowHandler>,
    pub inbound: InboundInfo,
    pub backend: FlowBackendSource,
    pub redirect: RedirectPrefixes,
    /// `s.listeners.selectedPort()`
    pub selected_port: Arc<dyn Fn() -> u16 + Send + Sync>,
    /// `s.tcpWarnings`
    pub warnings: Arc<WarningLimiter>,
    pub runtime: tokio::runtime::Handle,
}

impl SharedConnDeps {
    /// SC1–SC7 for one accepted connection (on a blocking thread: the lookup is a map syscall).
    pub fn new_connection(self: &Arc<Self>, conn: AcceptedConn) {
        let deps = self.clone();
        self.runtime.spawn_blocking(move || deps.route(conn));
    }

    fn route(&self, conn: AcceptedConn) {
        let backend = (self.backend)();
        let decision = shared_tcp_decision(
            backend.as_deref(),
            conn.source,
            conn.origin_destination,
            || (self.selected_port)(),
            &self.redirect,
        );
        let (original, flow) = match decision {
            SharedTcpDecision::Route { original, flow, .. } => (original, flow),
            SharedTcpDecision::Close(line) => {
                // `conn.Close()`: dropping the descriptor closes it
                if let Some(line) = line {
                    self.warnings.error_context(&line, |l| tracing::error!("{l}"));
                }
                return;
            }
        };
        let release: Arc<dyn Send + Sync> = Arc::new(SharedFlowRelease { source: self.backend.clone(), flow });
        let stream = match tcp_stream(conn.fd) {
            Ok(s) => s,
            Err(e) => {
                // the guard drops here and releases the flow, as the close handler would
                tracing::error!("register shared-network TCP connection: {e}");
                return;
            }
        };
        let meta = shared_flow_meta(&self.inbound, conn.source, conn.origin_destination, original);
        self.handler.handle_tcp(meta, Box::new(OwnedTcp::new(stream, Some(release))));
    }
}

fn tcp_stream(fd: OwnedFd) -> std::io::Result<tokio::net::TcpStream> {
    let std = std::net::TcpStream::from(fd);
    std.set_nonblocking(true)?;
    tokio::net::TcpStream::from_std(std)
}

#[cfg(test)]
#[path = "shared_rewrite_prod_tests.rs"]
mod tests;
