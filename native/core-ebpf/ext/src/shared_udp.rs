//! UDP over the shared packet-rewrite listeners (B6 shared UDP, part 3): sing-box reF1nd @e04d310
//! `protocol/ebpf/shared_rewrite_connection.go::{NewPacket (70-72), handlePacket (74-116),
//! NewPacketConnectionEx (130-137), preparePacketConnection (139-151)}`, `shared_rewrite.go:65`
//! (`newUDPNATService(shared, shared.preparePacketConnection, inbound.udpTimeout)`), the read loops
//! of the started UDP listeners and `diagnostics_snapshot.go:329-333` (the shared table and NAT in
//! `GET /ebpf`). The rules are `core_ebpf_udp_nat::{shared_udp_state (SU), shared_packet (SH)}`;
//! this module joins them to the backend, the listeners, the NAT service and the core.
//! (Baseline: the cited files — shared_rewrite_udp_state.go, shared_rewrite_connection.go,
//! listener.go, diagnostics_snapshot.go — are byte-identical at reF1nd-testing-next @8fcc403, so
//! the line numbers hold there too; shared_rewrite.go is not: its :65 is @8fcc403:64; review
//! §193.)
//!
//! Behaviour list (one test each below where it runs without the kernel or the core's engine):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | SU-E1 | the backend's flow calls as the UDP path's: LookupFlow as UDP (its error text kept; the flow's interface index is its original key's), ReleaseFlow (never fails here, see `shared_rewrite_prod` SC7), ReserveUDPReplyFlow | shared_rewrite_connection.go:91, :167, :247; sing-ebpf shared_network_abi.go:129-134 |
//! | SU-E2 | a datagram's token address is read from its control message; a failure is warned `read shared-network UDP token address: <e>` (packet-info limiter) and the datagram dropped; without a backend it is dropped quietly; bound, it goes to the NAT (SH1–SH4) | :74-83, :114 |
//! | SU-E3 | the NAT service is `newUDPNATService(shared, preparePacketConnection, udpTimeout)`: a new session claims its generation and writes through the shared writer (SH6) | shared_rewrite.go:64-66; shared_rewrite_connection.go:139-151 |
//! | SU-E4 | a session goes to the core (`router.RoutePacketConnectionEx`) with the inbound's name and kind, the client as source and the original destination, one core flow per NAT session; the core's replies go through the session's writer from the address the application sent to, the core's end closes the session | :130-137; udp_nat.go:258 |
//! | SU-E5 | each started UDP listener of the shared set runs its read loop; each datagram is `NewPacket` | listener.go (loopUDPIn); :70-72 |
//! | SU-E6 | the listeners' send: the listener of the token's family, `sendmsg` (`core_ebpf_tc::udp_send::send_msg`, shared with the cgroup path) to the client with the token's packet info; none for a family without a started listener | listener.go:339-351 |
//! | SU-E8 | R26 ②c LC4/LC6 (sing-box 8fcc403, c1 C-S7/C-S8): the shared rewrite has the batch interface, so each listener's loop is `loopUDPIn`'s batch branch; each batch is `NewOOBPacketBatch`: mismatched lengths drop it, otherwise each datagram is `handlePacket(…, takeOwnership=true)`, the bound one handed to the NAT by `NewPacketBuffer`, the rest dropped (`Release`) | common/listener/listener_udp.go:131-143; shared_rewrite_connection.go:74-128 |
//! | SU-E9 | a reply batch goes out per family through the listener's OOB batch writer (`udp4Batch` / `udp6Batch`, made when the listener starts with `udpgso.Disabled(nil)`): sendmmsg with the UDP_SEGMENT offload; one `sendmsg` per datagram only for a listener without one; no open listener of the family is the batch-family error (shared with the cgroup set, [`listener_set_send_batch`]) | listener.go:161-169, :353-410 |
//! | SU-E7 | `GET /ebpf` adds the shared table's count to `udp.session_count` and the shared NAT's diagnostics to `udp.nat` (`addUDPNATDiagnostics`); a NAT that is gone adds nothing | diagnostics_snapshot.go:329-333; diagnostics_model.go:68-92 |
//!
//! Decisions (推断):
//! - the source MAC the session keeps (`metadata.SourceMACAddress = clientState.sourceMACAddress()`,
//!   :133-135) is not passed on: concord's flow has no source MAC (as for TCP, SC6).
//! - the read loops end with the listeners' close (the socket's shut-down mark), as the TC
//!   loops'; the NAT is closed by the shared rewrite's Close (`close_udp_nat`).
//! - the shared NAT is held weakly by the statistics, so `GET /ebpf` never keeps a closed shared
//!   rewrite's service alive (as `crate::tc_udp::TcUdpStats`).
//!
//! Deviations from Go's concurrency (registered in review §193; behaviour is the same, the
//! blocking is not):
//! - the reply path runs synchronously inside the core's `poll_write_back`: a reply that needs a
//!   new reply alias (`reserveReplyBinding`) or releases flows reads the backend through
//!   [`crate::shared_rewrite_prod::FlowBackendSource`], which takes the interfaces lock, so a
//!   reconcile holding that lock blocks the tokio worker polling the reply (Go's writer takes only
//!   `lifecycleAccess.RLock` and the backend's own locks);
//! - the read loop takes the interfaces lock for every datagram (`sharedBackendInstance()` in
//!   [`SharedUdpDeps::bind_packet`]) and the listener set's lock for the selected port, where Go
//!   reads an atomic pointer and the set under a read lock;
//! - the listener set is a `Mutex` (not Go's `RWMutex`), so a reply's send ([`ListenerSend`])
//!   and the read loop's per-datagram `selected_port` serialize on it.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use concord_common::meta::{next_conn, InboundInfo, UdpFlow};
use concord_common::{Address, FlowHandler, UdpPayload, UdpReply};
use core_ebpf_config::runtime_diagnostics::EbpfUdpNatDiagnostics;
use core_ebpf_config::udp::UdpSessionKey;
use core_ebpf_config::warning_limiter::WarningLimiter;
use core_ebpf_tc::cgroup_socket::PROTOCOL_UDP;
use core_ebpf_tc::shared_network::FlowHandle;
use core_ebpf_tc::tc_listeners::{InternalListenerSet, ProdListener};
use core_ebpf_tc::tc_udp_loop::spawn_udp_in_loop;
use core_ebpf_tc::udp_oob_batch::{OobPacketBatch, OobPacketBatchWriter};
use core_ebpf_tc::udp_send::send_msg;
use core_ebpf_udp_nat::service::{
    collect_write_drops, NewSession, OnClose, Prepared, UdpNatConn, UdpNatPacketHandler, UdpNatService, WriteDrops,
    WriteError,
};
use core_ebpf_udp_nat::shared_packet::{
    close_shared_session, shared_packet_binding, write_group_per_packet, LookedUpFlow, SharedListenerSend,
    SharedPacketWriter, SharedUdpBackend, SharedUdpBackendSource, ERR_BATCH_FAMILY_UNAVAILABLE,
};
use core_ebpf_udp_nat::shared_udp_state::SharedUdpClientTable;

use crate::shared_rewrite_prod::{FlowBackendSource, SharedListeners};
use crate::tc_udp::reply_batch_error;

/// `sharedRewrite.sharedUDPClientTable`
pub type SharedTable = SharedUdpClientTable<FlowHandle>;
/// `sharedRewrite.udpNat`
pub type SharedUdpNat = UdpNatService<(), ()>;

/// SU-E1: the backend's flow calls for the shared UDP path.
pub struct UdpFlows(pub Arc<dyn core_ebpf_tc::shared_backend_ops::SharedFlowBackend>);

impl SharedUdpBackend<FlowHandle> for UdpFlows {
    fn lookup_flow(&self, client: SocketAddr, token: SocketAddr) -> Result<LookedUpFlow<FlowHandle>, String> {
        let (destination, source_mac, flow) =
            self.0.lookup_flow(PROTOCOL_UDP, client, token).map_err(|e| e.to_string())?;
        Ok(LookedUpFlow { destination, source_mac, interface_index: flow.original_key.ifindex, flow })
    }
    fn release_flow(&self, flow: &FlowHandle) -> Result<(), String> {
        self.0.release_flow(flow);
        Ok(())
    }
    fn reserve_udp_reply_flow(
        &self,
        base: Option<&FlowHandle>,
        destination: SocketAddr,
        source_mac: &[u8],
    ) -> Result<(IpAddr, FlowHandle), String> {
        self.0.reserve_udp_reply_flow(base, destination, source_mac).map_err(|e| e.to_string())
    }
}

/// SU-E1: `sharedBackendInstance()` as the UDP path reads it.
pub fn udp_backend_source(source: FlowBackendSource) -> SharedUdpBackendSource<FlowHandle> {
    Arc::new(move || source().map(|b| Arc::new(UdpFlows(b)) as Arc<dyn SharedUdpBackend<FlowHandle>>))
}

/// SU-E6: the shared listeners as the writers' send (`internalListenerSet.writeUDP`, under the
/// set's lock as Go holds its read lock).
pub struct ListenerSend(pub SharedListeners);

impl SharedListenerSend for ListenerSend {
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

    /// SU-E9: listener.go:372-397 `writeGroup` under the set's lock ([`listener_set_send_batch`]).
    fn send_batch(
        &self,
        payloads: &[&[u8]],
        packet_infos: &[&[u8]],
        client: SocketAddr,
        sources: &[IpAddr],
    ) -> (WriteDrops, Option<WriteError>) {
        let set = self.0.lock().unwrap_or_else(|e| e.into_inner());
        listener_set_send_batch(&set, payloads, packet_infos, client, sources)
    }
}

/// A started UDP listener as `writeUDPBatch` reads it: its batch writer (`udp4Batch` /
/// `udp6Batch`, listener.go:161-169) and its socket (`current.UDPConn()`).
pub trait UdpBatchListener {
    fn batch_writer(&self) -> Option<&OobPacketBatchWriter>;
    fn socket_fd(&self) -> Option<i32>;
}

impl UdpBatchListener for ProdListener {
    fn batch_writer(&self) -> Option<&OobPacketBatchWriter> {
        self.udp_batch_writer()
    }
    fn socket_fd(&self) -> Option<i32> {
        self.socket().map(|f| f.as_raw_fd())
    }
}

/// SU-E9: listener.go:372-397 `writeGroup` for one family's group (the shared and the cgroup
/// listener sets): no open listener of the family is :382-384's error; with the listener's batch
/// writer, `WriteOOBPacketBatch(buffers, packetInfos, destinations)` (:386-388: sendmmsg, the
/// UDP_SEGMENT offload grouping same-size datagrams with the same packet info); without one,
/// one `sendmsg` per datagram (:389-396). The group's drops and its fatal error.
pub fn listener_set_send_batch<L: UdpBatchListener>(
    set: &InternalListenerSet<L>,
    payloads: &[&[u8]],
    packet_infos: &[&[u8]],
    client: SocketAddr,
    sources: &[IpAddr],
) -> (WriteDrops, Option<WriteError>) {
    let Some(first) = sources.first() else { return (WriteDrops::default(), None) };
    let listener = if first.is_ipv6() { set.udp6.as_ref() } else { set.udp4.as_ref() };
    let Some((listener, fd)) = listener.and_then(|l| l.socket_fd().map(|fd| (l, fd))) else {
        return (WriteDrops::default(), Some(WriteError::Fatal(io::Error::other(ERR_BATCH_FAMILY_UNAVAILABLE))));
    };
    if let Some(writer) = listener.batch_writer() {
        let destinations = vec![client; payloads.len()];
        let mut drops = WriteDrops::default();
        let fatal = match writer.write_oob_packet_batch(payloads, packet_infos, &destinations) {
            Ok(()) => None,
            Err(e) => collect_write_drops(Some(reply_batch_error(e)), &mut drops).map(WriteError::Fatal),
        };
        return (drops, fatal);
    }
    write_group_per_packet(&mut |p, i, _| Some(send_msg(fd, p, i, client)), payloads, packet_infos, sources)
}

/// What the shared UDP path needs from the shared rewrite (`*sharedRewrite`).
pub struct SharedUdpDeps {
    pub handler: Arc<dyn FlowHandler>,
    pub inbound: InboundInfo,
    pub backend: SharedUdpBackendSource<FlowHandle>,
    pub listeners: SharedListeners,
    pub table: Arc<SharedTable>,
    /// `udpWarnings.{packetInfo, originalDestination, cleanup}`
    pub packet_info_warning: WarningLimiter,
    pub original_destination_warning: WarningLimiter,
    pub cleanup_warning: Arc<WarningLimiter>,
    pub runtime: tokio::runtime::Handle,
}

impl SharedUdpDeps {
    fn selected_port(&self) -> u16 {
        self.listeners.lock().unwrap_or_else(|e| e.into_inner()).selected_port()
    }

    fn cleanup_warn(&self) -> Arc<dyn Fn(String) + Send + Sync> {
        let limiter = self.cleanup_warning.clone();
        Arc::new(move |line: String| limiter.warn(&line, |l| tracing::warn!("{l}")))
    }

    /// SU-E2: shared_rewrite_connection.go:70-116 for one datagram (`takeOwnership = false`).
    pub fn new_packet(&self, nat: &SharedUdpNat, payload: &[u8], oob: &[u8], source: SocketAddr) {
        if let Some((key, destination)) = self.bind_packet(oob, source) {
            nat.new_packet(key, &[payload], source, destination, &());
        }
    }

    /// SU-E8: shared_rewrite_connection.go:118-128 (8fcc403) `NewOOBPacketBatch`: mismatched
    /// lengths drop the batch; each bound datagram goes to `nat` by `NewPacketBuffer`
    /// (takeOwnership, :110-112), an unbound one is dropped (`buffer.Release()`).
    pub fn new_oob_packet_batch(&self, nat: &SharedUdpNat, batch: OobPacketBatch) {
        let Some(datagrams) = core_ebpf_tc::tc_conn::oob_batch_datagrams(batch) else { return };
        for d in datagrams {
            if let Some((key, destination)) = self.bind_packet(&d.oob, d.source) {
                nat.new_packet_buffer(key, d.payload, d.source, destination, &());
            }
        }
    }

    /// SU-E2 up to the NAT: the session key and the original destination, or `None` to drop.
    pub fn bind_packet(&self, oob: &[u8], source: SocketAddr) -> Option<(UdpSessionKey, SocketAddr)> {
        let backend = (self.backend)()?;
        let token = match core_ebpf_tc::tc_conn::packet_destinations_from_oob(oob) {
            Ok(d) => d.packet_address,
            Err(e) => {
                self.packet_info_warning
                    .warn(&format!("read shared-network UDP token address: {e}"), |l| tracing::warn!("{l}"));
                return None;
            }
        };
        let warn_original = |line: String| self.original_destination_warning.warn(&line, |l| tracing::warn!("{l}"));
        let warn_cleanup = self.cleanup_warn();
        shared_packet_binding(
            &*backend,
            &self.backend,
            &self.table,
            source,
            token,
            self.selected_port(),
            &warn_original,
            &*warn_cleanup,
        )
    }

    /// SU-E3: shared_rewrite_connection.go:139-151 `preparePacketConnection`.
    fn prepare(self: &Arc<Self>, key: &UdpSessionKey) -> Option<Prepared<()>> {
        let state = self.table.claim_nat_state(key);
        let writer = SharedPacketWriter {
            key: *key,
            client_state: state.clone(),
            table: self.table.clone(),
            backend: self.backend.clone(),
            send: Arc::new(ListenerSend(self.listeners.clone())),
            warn_cleanup: self.cleanup_warn(),
        };
        let (deps, key) = (self.clone(), *key);
        let on_close: OnClose = Box::new(move |_cause| {
            let warn = deps.cleanup_warn();
            close_shared_session(&deps.table, &key, &state, &deps.backend, &*warn);
        });
        Some(Prepared { context: (), writer: Arc::new(writer), on_close: Some(on_close) })
    }

    /// SU-E4: `NewPacketConnectionEx` → the core.
    fn new_session(self: &Arc<Self>, session: NewSession<()>) {
        let reply: Arc<dyn UdpReply> = Arc::new(SharedReply { conn: session.conn.clone() });
        let forward = Arc::new(SharedForward {
            deps: self.clone(),
            inbound: self.inbound.clone(),
            conn_id: next_conn(),
            source: session.source,
            reply,
        });
        session.conn.set_handler(forward);
    }

    /// SU-E3: `newUDPNATService(shared, shared.preparePacketConnection, inbound.udpTimeout)`.
    pub fn nat(self: &Arc<Self>, timeout: std::time::Duration) -> Arc<SharedUdpNat> {
        let (a, b) = (self.clone(), self.clone());
        Arc::new(UdpNatService::new(move |s| a.new_session(s), move |key, _, _, _: &()| b.prepare(key), timeout))
    }
}

/// SU-E4: the core's reply path of one session.
struct SharedReply {
    conn: Arc<UdpNatConn>,
}

impl UdpReply for SharedReply {
    fn poll_write_back(&self, _cx: &mut Context<'_>, payload: &[u8], from: &Address) -> Poll<io::Result<()>> {
        let Address::Socket(from) = from else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "shared eBPF UDP reply from a domain",
            )));
        };
        Poll::Ready(self.conn.write_packet(payload, *from))
    }
    fn session_ended(&self) {
        self.conn.handle_close(None);
    }
}

/// SU-E4: a session's datagrams into the core.
struct SharedForward {
    deps: Arc<SharedUdpDeps>,
    inbound: InboundInfo,
    conn_id: u64,
    source: SocketAddr,
    reply: Arc<dyn UdpReply>,
}

impl UdpNatPacketHandler for SharedForward {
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

/// The shared UDP path of one start: its deps and NAT service.
pub struct SharedUdpStart {
    pub deps: Arc<SharedUdpDeps>,
    pub nat: Arc<SharedUdpNat>,
}

/// SU-E5, SU-E8: `listener.Start` for each started UDP listener of the shared set (the batch
/// read loop, one datagram at a time when no batch reader can be made).
pub fn start_shared_udp_loops(start: &SharedUdpStart) -> Result<(), String> {
    let set = start.deps.listeners.lock().unwrap_or_else(|e| e.into_inner());
    for listener in [&set.udp4, &set.udp6].into_iter().flatten() {
        let Some(receiver) = listener.udp_receiver() else { continue };
        let (deps, nat) = (start.deps.clone(), start.nat.clone());
        let (batch_deps, batch_nat) = (start.deps.clone(), start.nat.clone());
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

/// SU-E7: what `GET /ebpf` reads of the shared UDP path.
#[derive(Clone, Default)]
pub struct SharedUdpStats(Arc<Mutex<Option<SharedStatTargets>>>);

struct SharedStatTargets {
    nat: std::sync::Weak<SharedUdpNat>,
    table: Arc<SharedTable>,
}

impl SharedUdpStats {
    /// What a started shared UDP path registers.
    pub fn set(&self, nat: &Arc<SharedUdpNat>, table: &Arc<SharedTable>) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(SharedStatTargets { nat: Arc::downgrade(nat), table: table.clone() });
    }

    /// `(sharedUDPClientTable.count(), udpNat.diagnostics())`; nothing before a start.
    pub fn read(&self) -> Option<(i64, Option<EbpfUdpNatDiagnostics>)> {
        let t = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let t = t.as_ref()?;
        Some((t.table.count() as i64, t.nat.upgrade().map(|n| n.diagnostics())))
    }

    /// SU-E7: diagnostics_snapshot.go:329-333 onto the local readings.
    pub fn add_to(&self, session_count: &mut i64, nat: &mut EbpfUdpNatDiagnostics) {
        if let Some((count, diagnostics)) = self.read() {
            *session_count += count;
            if let Some(d) = diagnostics {
                nat.add(&d);
            }
        }
    }
}

#[cfg(test)]
#[path = "shared_udp_tests.rs"]
mod tests;
