//! A3 CU (ext): the cgroup listeners' UDP datagrams and their sessions, sing-box e04d310
//! `inbound_connection.go::{handlePacket (100-111), newCgroupPacket (125-169)}`,
//! `cgroup_packet_writer.go`, `tc_connection.go::prepareTCPacketConnection (171-192)` for the
//! local cgroup scope and `listener.go::writeUDP (339-351)`, over the rules in
//! `core_ebpf_udp_nat::cgroup_packet` (CU1–CU10) and the production cgroup backend.
//!
//! Behaviour list (one test each below where it runs without the kernel):
//! - G1 the backend's UDP calls are the production backend's (`LookupOriginal(UDP, …)`, the two
//!   recoveries, the cleanup / storage modes, `ReserveUDPReplyRedirect`, `DeleteRedirect(UDP, …)`,
//!   `IsClosed`); an error keeps its ENOENT / EBADF / EINVAL / EEXIST / EOPNOTSUPP errno and text.
//! - G2 `handlePacket` on the cgroup listeners (inbound_connection.go:100-111 → :125-169): a
//!   datagram whose packet address is a cgroup redirect address goes to `newCgroupPacket` and,
//!   bound, to the NAT (`NewPacket`); any other datagram has no TC path here and is dropped (the
//!   TCP side's decision, cgroup_dataplane E3).
//! - G3 each started cgroup UDP listener runs its read loop (`listener.Start` → `loopUDPIn`);
//!   LC4/LC5 (R26 ②c, sing-box 8fcc403): the inbound has the batch interface, so the loop is the
//!   batch branch (common/listener/listener_udp.go:131-143) and each batch is
//!   `Inbound.NewOOBPacketBatch` (protocol/ebpf/inbound_connection.go:113-124): mismatched
//!   lengths drop the batch, otherwise each datagram is `handlePacket(…, takeOwnership=true)`,
//!   the bound one handed to the NAT by `NewPacketBuffer` (:163-166), the rest dropped (G2).
//! - G4 a session's writer is `cgroupPacketWriter`; its close deletes the client state, releases
//!   its TC returns (none on this path) and its cgroup redirects (CU10) with the cleanup warning.
//! - G5 the session goes to the core like the TC path's (`crate::tc_udp` D5, F8).
//! - G6 the listener send: `sendmsg` (`core_ebpf_tc::udp_send::send_msg`, shared with the shared
//!   packet-rewrite path; its tests, G6's included, are there) from the cgroup listener of the
//!   source's family to the client with the packet-info control message; no listener of that
//!   family answers none.
//!
//! Decision (round 25, upstream inbound.go:81, :422-424, tc_connection.go:170-192): the cgroup
//! path has no NAT or client table of its own. It shares the inbound's one NAT and table with the
//! TC paths (local and shared socket_assign) through `crate::local_udp_nat::LocalUdpNat`, which
//! routes a `LocalCgroup` session here ([`CgroupUdpPath`]); the release reader, the network reset
//! and `GET /ebpf` reach that NAT and table once (`crate::tc_udp::TcUdpResets`,
//! `crate::tc_udp::TcUdpStats`). [`CgroupUdpDeps::nat`] stays for a cgroup path on its own (tests).

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsRawFd;
use std::sync::Arc;

use concord_common::meta::{next_conn, InboundInfo, UdpFlow};
use concord_common::{Address, FlowHandler, UdpPayload, UdpReply};
use core_ebpf_config::cgroup_network::CgroupRecoverySlot;
use core_ebpf_config::redirect::RedirectPrefixes;
use core_ebpf_config::udp::UdpSessionKey;
use core_ebpf_config::warning_limiter::WarningLimiter;
use core_ebpf_tc::cgroup_socket::PROTOCOL_UDP;
use core_ebpf_tc::tc_udp_loop::spawn_udp_in_loop;
use core_ebpf_tc::udp_oob_batch::OobPacketBatch;
use core_ebpf_tc::udp_send::send_msg;
use core_ebpf_tc::TcError;
use core_ebpf_udp_nat::cgroup_packet::{
    delete_cgroup_udp_redirects, new_cgroup_packet, CgroupListenerSend, CgroupPacketWriter, CgroupQueryError,
    CgroupUdpOriginals, CgroupUdpWarning,
};
use core_ebpf_udp_nat::client_state::OriginalDestination as NatOriginal;
use core_ebpf_udp_nat::service::{
    NewSession, OnClose, Prepared, UdpNatPacketHandler, UdpNatService, WriteDrops, WriteError,
};

use crate::cgroup_dataplane::{is_cgroup_redirect_address, CgroupListeners, CurrentCgroupBackend, ProdCgroupBackend};
use crate::process_owner::FlowOwners;
use crate::tc_udp::{session_owner, NatReply, Table, TcUdpNat};

/// G1: the errnos the cgroup UDP rules read.
const KEPT_ERRNOS: [i32; 5] = [libc::ENOENT, libc::EBADF, libc::EINVAL, libc::EEXIST, libc::EOPNOTSUPP];

/// G1: a backend error for the rules.
pub fn query_error(e: TcError) -> CgroupQueryError {
    let errno = KEPT_ERRNOS.into_iter().find(|n| e.is_errno(*n));
    CgroupQueryError::new(errno, e.to_string())
}

fn nat_original(o: core_ebpf_tc::cgroup_socket::OriginalDestination) -> NatOriginal {
    NatOriginal { destination: o.destination, socket_cookie: o.socket_cookie, connected_udp: o.connected_udp }
}

/// G1: the production backend's UDP calls.
pub struct ProdOriginals(pub Arc<ProdCgroupBackend>);

impl CgroupUdpOriginals for ProdOriginals {
    fn lookup_original(&self, redirect: SocketAddr) -> Result<NatOriginal, CgroupQueryError> {
        self.0.lookup_original(PROTOCOL_UDP, redirect).map(nat_original).map_err(query_error)
    }
    fn recover_udp_original(&self, redirect: SocketAddr) -> Result<NatOriginal, CgroupQueryError> {
        self.0.recover_udp_original(redirect).map(nat_original).map_err(query_error)
    }
    fn recover_connected_udp_original(&self, redirect: SocketAddr) -> Result<NatOriginal, CgroupQueryError> {
        self.0.recover_connected_udp_original(redirect).map(nat_original).map_err(query_error)
    }
    fn udp_cleanup_mode(&self) -> String {
        self.0.udp_cleanup_mode()
    }
    fn udp_storage_mode(&self) -> String {
        self.0.udp_storage_mode()
    }
    fn reserve_udp_reply_redirect(&self, destination: SocketAddr, port: u16) -> Result<IpAddr, CgroupQueryError> {
        self.0.reserve_udp_reply_redirect(destination, port).map_err(query_error)
    }
    fn delete_redirect(&self, redirect: SocketAddr) -> Result<(), CgroupQueryError> {
        self.0.delete_redirect(PROTOCOL_UDP, redirect).map_err(query_error)
    }
    fn is_closed(&self) -> bool {
        self.0.closed()
    }
}

/// G6: the cgroup listeners as the writers' send (`internalListenerSet.writeUDP`, under the set's
/// lock as Go holds its read lock).
pub struct ListenerSend(pub CgroupListeners);

impl CgroupListenerSend for ListenerSend {
    fn send_msg(
        &self,
        payload: &[u8],
        packet_info: &[u8],
        client: SocketAddr,
        source: IpAddr,
    ) -> Option<io::Result<()>> {
        let set = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let listener = if source.is_ipv6() { set.udp6.as_ref() } else { set.udp4.as_ref() }?;
        let fd = listener.socket()?.as_raw_fd();
        Some(send_msg(fd, payload, packet_info, client))
    }

    /// listener.go:372-397 `writeGroup` under the set's lock (the listener's OOB batch writer with
    /// GSO, [`crate::shared_udp::listener_set_send_batch`]).
    fn send_batch(
        &self,
        payloads: &[&[u8]],
        packet_infos: &[&[u8]],
        client: SocketAddr,
        sources: &[IpAddr],
    ) -> (WriteDrops, Option<WriteError>) {
        let set = self.0.lock().unwrap_or_else(|e| e.into_inner());
        crate::shared_udp::listener_set_send_batch(&set, payloads, packet_infos, client, sources)
    }
}

/// What the cgroup UDP path needs from the inbound.
pub struct CgroupUdpDeps {
    pub handler: Arc<dyn FlowHandler>,
    pub inbound: InboundInfo,
    pub backend: CurrentCgroupBackend,
    pub redirect: RedirectPrefixes,
    pub listeners: CgroupListeners,
    /// `i.udpClientTable` of this path
    pub table: Arc<Table>,
    /// `requestCgroupRecoveryExpirySweep`
    pub recovery: Arc<CgroupRecoverySlot>,
    /// `udpWarnings.{packetInfo, originalDestination, cleanup}`: the inbound's limiters
    /// (`TcConnWarnings`), shared with the TC path (warning_limiter.go:126-131)
    pub packet_info_warning: Arc<WarningLimiter>,
    pub original_destination_warning: Arc<WarningLimiter>,
    pub cleanup_warning: Arc<WarningLimiter>,
    pub owners: Arc<FlowOwners>,
    pub runtime: tokio::runtime::Handle,
}

impl CgroupUdpDeps {
    fn originals(&self) -> Option<ProdOriginals> {
        self.backend.get().map(ProdOriginals)
    }

    fn selected_port(&self) -> u16 {
        self.listeners.lock().unwrap_or_else(|e| e.into_inner()).selected_port()
    }

    fn warn(&self, which: CgroupUdpWarning, line: String) {
        let limiter = match which {
            CgroupUdpWarning::PacketInfo => &self.packet_info_warning,
            CgroupUdpWarning::OriginalDestination => &self.original_destination_warning,
            CgroupUdpWarning::Cleanup => &self.cleanup_warning,
        };
        limiter.warn(&line, |l| tracing::warn!("{l}"));
    }

    /// G2: inbound_connection.go:100-111 → :125-169 for one datagram; the bound one goes to `nat`.
    pub fn new_packet(&self, nat: &TcUdpNat, payload: &[u8], oob: &[u8], source: SocketAddr) {
        if let Some((key, destination)) = self.bind_packet(oob, source) {
            nat.new_packet(key, &[payload], source, destination, &());
        }
    }

    /// LC5: inbound_connection.go:113-124 (8fcc403) `NewOOBPacketBatch`: mismatched lengths drop
    /// the batch; each bound datagram is handed to `nat` by `NewPacketBuffer` (takeOwnership,
    /// :163-166), an unbound one dropped (`buffer.Release()`).
    pub fn new_oob_packet_batch(&self, nat: &TcUdpNat, batch: OobPacketBatch) {
        let Some(datagrams) = core_ebpf_tc::tc_conn::oob_batch_datagrams(batch) else { return };
        for d in datagrams {
            if let Some((key, destination)) = self.bind_packet(&d.oob, d.source) {
                nat.new_packet_buffer(key, d.payload, d.source, destination, &());
            }
        }
    }

    /// G2 up to the NAT (inbound_connection.go:100-104, :125-162): the session key and the
    /// original destination, or `None` to drop the datagram.
    pub fn bind_packet(&self, oob: &[u8], source: SocketAddr) -> Option<(UdpSessionKey, SocketAddr)> {
        let Ok(destinations) = core_ebpf_tc::tc_conn::packet_destinations_from_oob(oob) else { return None };
        let address = destinations.packet_address;
        if !is_cgroup_redirect_address(&self.redirect, address) {
            return None;
        }
        let originals = self.originals();
        let redirect = self.redirect;
        new_cgroup_packet(
            &self.table,
            originals.as_ref(),
            |a| is_cgroup_redirect_address(&redirect, a),
            self.selected_port(),
            Ok(address),
            source,
            &mut |w, l| self.warn(w, l),
        )
    }

    /// G4: tc_connection.go:171-192 for the local cgroup scope.
    fn prepare(self: &Arc<Self>, key: &UdpSessionKey) -> Option<Prepared<()>> {
        let state = self.table.claim_nat_state(key);
        let (backend, listeners, recovery) = (self.backend.clone(), self.listeners.clone(), self.recovery.clone());
        let port_listeners = listeners.clone();
        let writer = CgroupPacketWriter::<_, _, ProdOriginals> {
            key: *key,
            client_state: state.clone(),
            table: self.table.clone(),
            backend: Arc::new(move || backend.get().map(|b| Arc::new(ProdOriginals(b)))),
            listener_port: Arc::new(move || port_listeners.lock().unwrap_or_else(|e| e.into_inner()).selected_port()),
            send: Arc::new(ListenerSend(listeners)),
            request_expiry_sweep: Arc::new(move || recovery.request_expiry_sweep()),
        };
        let (deps, key) = (self.clone(), *key);
        let on_close: OnClose = Box::new(move |_cause| {
            let cleanup = deps.table.delete_with_cleanup(&key, &state);
            for handle in cleanup.tc_returns {
                handle.release();
            }
            let originals = deps.originals();
            let recovery = deps.recovery.clone();
            delete_cgroup_udp_redirects(
                originals.as_ref(),
                &cleanup.cgroup_redirects,
                deps.selected_port(),
                &mut |w, l| deps.warn(w, l),
                &|| recovery.request_expiry_sweep(),
            );
        });
        Some(Prepared { context: (), writer: Arc::new(writer), on_close: Some(on_close) })
    }

    /// G5: `NewPacketConnectionEx` → the core, with the session's process owner.
    fn new_session(self: &Arc<Self>, session: NewSession<()>) {
        let reply: Arc<dyn UdpReply> = Arc::new(NatReply { conn: session.conn.clone() });
        let mut inbound = self.inbound.clone();
        inbound.owner = session_owner(&self.table, session.conn.key(), |cookie| self.owners.lookup(cookie));
        let forward = Arc::new(CgroupForward {
            deps: self.clone(),
            inbound,
            conn_id: next_conn(),
            source: session.source,
            reply,
        });
        session.conn.set_handler(forward);
    }

    /// The path's NAT service (`newUDPNATService(inbound, preparePacketConnection, timeout)`).
    pub fn nat(self: &Arc<Self>, timeout: std::time::Duration) -> Arc<TcUdpNat> {
        let (a, b) = (self.clone(), self.clone());
        Arc::new(UdpNatService::new(move |s| a.new_session(s), move |key, _, _, _: &()| b.prepare(key), timeout))
    }
}

/// LN3/LN4 (`crate::local_udp_nat`): the local cgroup path's side of the inbound's one NAT,
/// tc_connection.go:179-180 (`cgroupPacketWriter` for `udpSessionScopeLocalCgroup`) and
/// inbound_connection.go:176-192.
pub struct CgroupUdpPath(pub Arc<CgroupUdpDeps>);

impl crate::local_udp_nat::LocalUdpPath for CgroupUdpPath {
    fn prepare(&self, key: &UdpSessionKey) -> Option<Prepared<()>> {
        self.0.prepare(key)
    }
    fn new_session(&self, session: NewSession<()>) {
        self.0.new_session(session)
    }
}

/// G5: a session's datagrams into the core.
struct CgroupForward {
    deps: Arc<CgroupUdpDeps>,
    inbound: InboundInfo,
    conn_id: u64,
    source: SocketAddr,
    reply: Arc<dyn UdpReply>,
}

impl UdpNatPacketHandler for CgroupForward {
    fn new_packet(&self, data: Vec<u8>, destination: SocketAddr) {
        let _runtime = self.deps.runtime.enter();
        let flow = UdpFlow {
            inbound: &self.inbound,
            src: self.source,
            conn: self.conn_id,
            dst: Address::from(destination),
            dscp: 0,
        };
        self.deps.handler.handle_udp(flow, UdpPayload::Borrowed(&data), &self.reply);
    }
}

/// G3, LC4: `listener.Start` for each started cgroup UDP listener (the batch read loop).
pub fn start_cgroup_udp_loops(
    listeners: &CgroupListeners,
    deps: &Arc<CgroupUdpDeps>,
    nat: &Arc<TcUdpNat>,
) -> Result<(), String> {
    let set = listeners.lock().unwrap_or_else(|e| e.into_inner());
    for listener in [&set.udp4, &set.udp6].into_iter().flatten() {
        let Some(receiver) = listener.udp_receiver() else { continue };
        let (deps, nat) = (deps.clone(), nat.clone());
        let (batch_deps, batch_nat) = (deps.clone(), nat.clone());
        spawn_udp_in_loop(
            receiver,
            |line| tracing::error!("{line}"),
            move |payload, oob, source| deps.new_packet(&nat, payload, oob, source),
            move |batch| batch_deps.new_oob_packet_batch(&batch_nat, batch),
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// The UDP side of the cgroup start: built by the executor, started with the listeners.
#[derive(Clone)]
pub struct CgroupUdpStart {
    pub deps: Arc<CgroupUdpDeps>,
    pub nat: Arc<TcUdpNat>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// G1 — the errnos the rules read survive; the text is the error's.
    #[test]
    fn g1_query_error_keeps_errno() {
        let e = query_error(TcError::kernel("no such file or directory").with_errno(Some(libc::ENOENT)));
        assert!(e.is_enoent());
        assert_eq!(e.message, "no such file or directory");
        let e = query_error(TcError::closed().with_errno(Some(libc::EBADF)));
        assert_eq!(e.errno, Some(libc::EBADF));
        let e = query_error(TcError::kernel("operation not permitted").with_errno(Some(libc::EPERM)));
        assert_eq!(e.errno, None);
    }

    /// G6 — listener.go:339-351 (`current == nil`): no started cgroup listener of the source's
    /// family answers none (the `sendmsg` itself: core_ebpf_tc::udp_send US1-US2).
    #[test]
    fn g6_listener_send_without_listener_is_none() {
        let send = ListenerSend(CgroupListeners::default());
        let client: SocketAddr = "127.0.0.1:9".parse().unwrap();
        assert!(send.send_msg(b"x", &[], client, "198.18.0.1".parse().unwrap()).is_none());
        let client: SocketAddr = "[::1]:9".parse().unwrap();
        assert!(send.send_msg(b"x", &[], client, "fd00::1".parse().unwrap()).is_none());
    }
}
