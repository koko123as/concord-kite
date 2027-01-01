//! B1d: the TC listeners' UDP datagrams (sing-box e04d310 `protocol/ebpf/tc_listener.go::
//! NewPacket` → `tc_connection.go::{newTCPacket, newTCPacket0, prepareTCPacket,
//! prepareTCPacketConnection, deleteTCAssignments}` → `udp_nat.go::udpNATService` →
//! `inbound_connection.go::NewPacketConnectionEx`). The rules are in the crates:
//! `core_ebpf_tc::{tc_udp_loop (L11u), tc_conn (U2-U7), udp_reply_socket (R1-R4)}` and
//! `core_ebpf_udp_nat::{service, client_state, tc_packet_writer (W1-W7)}`; this module joins
//! them and hands each session's datagrams to the core.
//!
//! Behaviour list (one test each below where it runs without the core's engine):
//! - D1 the client state's TC calls are the TC backend's UDP calls: the assignment lookup (a
//!   stale one is `AssignmentStale`), the return and reply routes, the release of a handle
//!   (udp_client_state.go over tc_assignment.go / tc_return.go).
//! - D2 an assignment's shared path, source MAC (only when valid) and socket cookie are read from
//!   the map value (`commonEBPF.TCAssignment`).
//! - D3 `prepareTCPacket` binds the datagram's assignment on `loadOrCreate(key)` with interface
//!   index 0 over the current backend; without one: `TC eBPF backend is closed`
//!   (tc_connection.go:135-136).
//! - D4 a new session claims its own client state generation and writes through
//!   `tcPacketWriter`; its close deletes the state, releases its retained return routes and
//!   deletes its TC assignments that still match, EBADF quiet, other errors warned
//!   `delete TC eBPF UDP assignment: …` (tc_connection.go:171-219).
//! - D5 the session goes to the core (`router.RoutePacketConnectionEx`): each datagram is one
//!   `handle_udp` with the listener's inbound, the client as source, the original destination,
//!   and the session's own connection id (one NAT session is one core flow); the core's replies
//!   go through the session's writer from the address the application sent to, and the core's
//!   end of the session closes it (`conn.handleClose`) (inbound_connection.go:175-192,
//!   udp_nat.go:258).
//! - D6 each started UDP listener runs its read loop (`listener.Start` → `go loopUDPIn`), each
//!   datagram going to `tcListenerHandler.NewPacket` (`newTCPacket(…, takeOwnership=false)`, the
//!   NAT copies it) when the listener reads one datagram at a time.
//! - LC2-LC4 (R26 ②c, sing-box 8fcc403): `tcListenerHandler` has the batch interface, so the read
//!   loop is `loopUDPIn`'s batch branch (common/listener/listener_udp.go:131-143,
//!   `core_ebpf_tc::tc_udp_loop::spawn_udp_in_loop`): each batch is
//!   `tcListenerHandler.NewOOBPacketBatch` (protocol/ebpf/tc_listener.go:34-80): no backend or
//!   mismatched lengths drop it, otherwise consecutive datagrams of one session key go as one
//!   `udpNat.NewPacketBufferBatch` (ownership to the NAT, each with its own destination).
//!
//! Decisions (推断):
//! - the NAT service is built and started when the loops start, and closes when the last loop
//!   ends (its owner drops it); upstream builds it idle with the inbound and starts it in
//!   `Start` — the same life for a started listener.
//! - `newTCUDPReplySocket`'s self-bypass registration (tc_connection.go:425-445) is not wired
//!   yet: the reply sockets are opened in the TC namespace, whose traffic the self-bypass does
//!   not steer; registered as a gap for review.
//! - the core's flow carries no process owner or source MAC (concord FlowMeta), so D5 passes
//!   neither (as for TCP, review §145).
//! - `takeOwnership = true` (U7's other branch) is reached upstream only from the main listener's
//!   batch read (`Inbound.NewOOBPacketBatch`, inbound_connection.go:112-123); the TC listeners'
//!   batch read (LC2) goes through `NewPacketBufferBatch` instead. [`NatSink`] implements both
//!   U7 branches over the service.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use concord_common::meta::{next_conn, InboundInfo, UdpFlow};
use concord_common::{Address, FlowHandler, ProcessInfo, UdpPayload, UdpReply};
use core_ebpf_config::runtime_diagnostics::{EbpfUdpNatDiagnostics, EbpfUdpReplySocketDiagnostics};
use core_ebpf_config::udp::{UdpSessionKey, UdpSessionScope};
use core_ebpf_config::warning_limiter::WarningLimiter;
use core_ebpf_selfbypass::SelfBypass;
use core_ebpf_tc::assignment_store::{AssignmentError, TcReturnHandle, PROTOCOL_UDP};
use core_ebpf_tc::backend::TcBackend;
use core_ebpf_tc::delivery_prod::TcNamespace;
use core_ebpf_tc::tc_conn::{
    oob_batch_datagrams, tc_listener_new_oob_packet_batch, tc_listener_new_packet, AssignmentLookupCounters,
    TcAssignValue, TcConnWarnings, TcPacketEnv, TcUdpNatSink, PATH_SHARED,
};
use core_ebpf_tc::tc_start::CurrentTcBackend;
use core_ebpf_tc::tc_udp_loop::spawn_udp_in_loop;
use core_ebpf_tc::udp_oob_batch::{BatchWriteError, OobPacketBatch};
use core_ebpf_tc::udp_reply_socket::{new_tc_udp_reply_socket, register_reply_socket, UdpReplyBatchSocket};
use core_ebpf_udp_nat::client_state::{self as cs, ClientStateError, TcAssignmentCleanup, UdpClientTable};
use core_ebpf_udp_nat::reply_socket_pool::{Cleanup, UdpReplySocketPool};
use core_ebpf_udp_nat::service::{
    NewSession, OnClose, Prepared, UdpNatConn, UdpNatPacketHandler, UdpNatService, WriteDrops, WriteError,
};
use core_ebpf_udp_nat::tc_packet_writer::{ReplySend, TcPacketWriter};

use crate::interfaces::InboundWorkers;
use crate::process_owner::FlowOwners;
use crate::tc_dataplane::TcListeners;

/// D2: `commonEBPF.TCAssignment` for the client state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcAssign(pub TcAssignValue);

impl cs::TcAssignment for TcAssign {
    fn last_seen_ns(&self) -> u64 {
        self.0.last_seen_ns
    }
    fn set_last_seen_ns(&mut self, ns: u64) {
        self.0.last_seen_ns = ns;
    }
    fn is_shared_path(&self) -> bool {
        self.0.path == PATH_SHARED
    }
    fn source_mac(&self) -> Option<[u8; 6]> {
        (self.0.source_mac_valid != 0).then_some(self.0.source_mac)
    }
    fn socket_cookie(&self) -> u64 {
        self.0.socket_cookie
    }
}

/// D1: the TC backend's UDP calls for the client state.
#[derive(Clone)]
pub struct TcUdpBackend(pub Arc<TcBackend>);

/// D1: `ErrTCAssignmentStale` stays recognisable; anything else keeps its text.
pub fn assignment_error(e: AssignmentError) -> ClientStateError {
    match e {
        AssignmentError::Stale => ClientStateError::AssignmentStale,
        e => ClientStateError::Backend(e.to_string()),
    }
}

impl cs::TcBackend for TcUdpBackend {
    type Assignment = TcAssign;
    type Return = TcReturnHandle;
    fn lookup_assignment(
        &self,
        client: SocketAddr,
        destination: SocketAddr,
        index: u32,
    ) -> Result<TcAssign, ClientStateError> {
        self.0
            .store()
            .lookup_assignment(PROTOCOL_UDP, client, destination, index, false)
            .map(TcAssign)
            .map_err(assignment_error)
    }
    fn acquire_return_route(
        &self,
        client: SocketAddr,
        destination: SocketAddr,
    ) -> Result<TcReturnHandle, ClientStateError> {
        self.0
            .store()
            .acquire_return_route(PROTOCOL_UDP, client, destination)
            .map_err(|e| ClientStateError::Backend(e.to_string()))
    }
    fn acquire_reply_route(
        &self,
        original: &TcReturnHandle,
        destination: SocketAddr,
    ) -> Result<TcReturnHandle, ClientStateError> {
        self.0.store().acquire_reply_route(original, destination).map_err(|e| ClientStateError::Backend(e.to_string()))
    }
    fn release_return(&self, handle: TcReturnHandle) {
        handle.release();
    }
}

/// tc_connection.go:215 `errors.Is(err, unix.EBADF)`: the closed backend and a kernel EBADF alike
/// (review W-3).
fn is_ebadf(e: &AssignmentError) -> bool {
    e.errno().map(|e| e.0) == Some(libc::EBADF)
}

pub type Table = UdpClientTable<TcAssign, TcReturnHandle>;
/// The listener's UDP NAT service (`i.udpNat`).
pub type TcUdpNat = UdpNatService<(), ()>;

/// What the TC UDP path needs from the inbound (`*Inbound` in tc_connection.go).
pub struct TcUdpDeps {
    pub handler: Arc<dyn FlowHandler>,
    pub inbound: InboundInfo,
    pub backend: CurrentTcBackend,
    pub workers: Arc<Mutex<InboundWorkers>>,
    pub counters: Arc<AssignmentLookupCounters>,
    pub warnings: Arc<TcConnWarnings>,
    pub namespace: Arc<Mutex<Option<Arc<TcNamespace>>>>,
    /// `ebpf.udp_fragment`
    pub udp_fragment: bool,
    /// `dialer.EBPFSelfBypassRegistryFrom(i.networkManager)`
    pub self_bypass: Option<Arc<SelfBypass>>,
    pub runtime: tokio::runtime::Handle,
    /// `i.udpClientTable`, `i.udpReplySockets`
    pub table: Arc<Table>,
    pub sockets: Arc<UdpReplySocketPool<TcReplySocket>>,
    /// `udpWarnings.replySocketCapacity`, `udpWarnings.cleanup`: the listener's ones
    /// (`TcConnWarnings`), shared with the cgroup path and read for `Recovery.LastError`
    /// (diagnostics_snapshot.go:184-185, e04d310)
    pub capacity_warning: Arc<WarningLimiter>,
    pub cleanup_warning: Arc<WarningLimiter>,
    /// `lookupProcessInfo` (FlowMeta F8), the same cache as the TCP path's.
    pub owners: Arc<FlowOwners>,
}

/// A pooled TC reply socket with its batch writer: `udpReplySocketEntry{conn, writer}`
/// (udp_reply_socket_pool.go:28-32, 78-87), the writer being `newUDPReplyBatchWriter(socket,
/// source.Addr().Is6(), udpgso.Disabled(nil))` (:81, 108-116): the OOB sendmmsg sender with the
/// UDP_SEGMENT offload unless `SING_BOX_DISABLE_GSO` is set. A single reply is
/// `entry.conn.WriteToUDPAddrPort` (tc_connection.go:246), a batch group
/// `entry.writer.WritePacketBatch` (:310).
pub struct TcReplySocket(pub UdpReplyBatchSocket);

impl TcReplySocket {
    /// udp_reply_socket_pool.go:81
    pub fn for_source(socket: UdpSocket, source: SocketAddr) -> Self {
        TcReplySocket(UdpReplyBatchSocket::for_source(socket, source))
    }
}

impl ReplySend for TcReplySocket {
    /// tc_connection.go:246-248
    fn send_to(&self, data: &[u8], destination: SocketAddr) -> io::Result<()> {
        self.0.send_to(data, destination)
    }

    /// tc_connection.go:310 over common/udpio/oob_batch_linux.go:526-529
    fn send_batch(&self, data: &[&[u8]], destination: SocketAddr) -> Result<(), WriteError> {
        let destinations = vec![destination; data.len()];
        self.0.write_packet_batch(data, &destinations).map_err(reply_batch_error)
    }
}

/// common/udpio/oob_batch_linux.go:430-436, 477-483: the OOB writer's error as the NAT's
/// [`WriteError`]: `os.ErrInvalid`; else `errors.Join(&DatagramWriteDrops{..}, sendmmsg err)`
/// (the drops first, then the fatal errno).
pub fn reply_batch_error(e: BatchWriteError) -> WriteError {
    if e.invalid {
        return WriteError::Fatal(io::Error::from(io::ErrorKind::InvalidInput));
    }
    let drops = (!e.drops.is_empty())
        .then(|| WriteError::Drops(WriteDrops { busy: e.drops.busy, too_large: e.drops.too_large, rejected: 0 }));
    let fatal = e.errno.map(|n| WriteError::Fatal(io::Error::from_raw_os_error(n)));
    match (drops, fatal) {
        (Some(d), Some(f)) => WriteError::Joined(vec![d, f]),
        (Some(d), None) => d,
        (None, Some(f)) => f,
        (None, None) => WriteError::Drops(WriteDrops::default()),
    }
}

impl TcUdpDeps {
    /// `newTCUDPReplySocket` (R1-R4, self-bypass S1-S4) as the pool's factory.
    /// The entry carries the reply batch writer (udp_reply_socket_pool.go:74-87, [`TcReplySocket`]).
    fn reply_socket(&self, source: SocketAddr) -> io::Result<(TcReplySocket, Option<Cleanup>)> {
        let ns = self.namespace.lock().unwrap_or_else(|e| e.into_inner()).clone();
        new_tc_udp_reply_socket(ns.as_deref(), source, self.udp_fragment)
            .and_then(|s| register_reply_socket(self.self_bypass.as_ref(), s))
            .map(|(socket, cleanup)| (TcReplySocket::for_source(socket, source), cleanup))
            .map_err(|e| io::Error::other(e.message))
    }

    /// D4: tc_connection.go:194-219 `deleteTCAssignments`.
    fn delete_tc_assignments(&self, key: &UdpSessionKey, assignments: Vec<TcAssignmentCleanup<TcAssign>>) {
        if assignments.is_empty() || !matches!(key.scope, UdpSessionScope::LocalTc | UdpSessionScope::SharedTc) {
            return;
        }
        let Some(backend) = self.backend.get() else { return };
        if backend.is_closed() {
            return;
        }
        for c in assignments {
            let r = backend.store().remove_assignment_if_match(
                PROTOCOL_UDP,
                key.source,
                c.destination,
                c.key_interface_index,
                c.assignment.0,
            );
            match r {
                Ok(_) => {}
                Err(e) if is_ebadf(&e) => {}
                Err(e) => {
                    self.cleanup_warning.warn(&format!("delete TC eBPF UDP assignment: {e}"), |l| tracing::warn!("{l}"))
                }
            }
        }
    }

    /// D4: tc_connection.go:171-192 `prepareTCPacketConnection`.
    fn prepare(self: &Arc<Self>, key: &UdpSessionKey) -> Option<Prepared<()>> {
        let state = self.table.claim_nat_state(key);
        let (factory_deps, backend) = (self.clone(), self.backend.clone());
        let writer = TcPacketWriter {
            key: *key,
            client_state: state.clone(),
            table: self.table.clone(),
            sockets: self.sockets.clone(),
            factory: Arc::new(move |source| factory_deps.reply_socket(source)),
            custom_factory: false,
            backend: Arc::new(move || backend.get().map(TcUdpBackend)),
            capacity_warning: self.capacity_warning.clone(),
            warn: Arc::new(|l| tracing::warn!("{l}")),
        };
        let (deps, key) = (self.clone(), *key);
        let on_close: OnClose = Box::new(move |_cause| {
            let cleanup = deps.table.delete_with_cleanup(&key, &state);
            for handle in cleanup.tc_returns {
                handle.release();
            }
            deps.delete_tc_assignments(&key, cleanup.tc_assignments);
        });
        Some(Prepared { context: (), writer: Arc::new(writer), on_close: Some(on_close) })
    }

    /// D5: `NewPacketConnectionEx` → the core, with the session's process owner (F8).
    fn new_session(self: &Arc<Self>, session: NewSession<()>) {
        let reply: Arc<dyn UdpReply> = Arc::new(NatReply { conn: session.conn.clone() });
        let mut inbound = self.inbound.clone();
        inbound.owner = session_owner(&self.table, session.conn.key(), |cookie| self.owners.lookup(cookie));
        let forward =
            Arc::new(CoreForward { deps: self.clone(), inbound, conn_id: next_conn(), source: session.source, reply });
        session.conn.set_handler(forward);
    }

    /// The service over these deps (`newUDPNATService(inbound, preparePacketConnection, timeout)`).
    pub fn nat(self: &Arc<Self>, timeout: std::time::Duration) -> Arc<TcUdpNat> {
        let (a, b) = (self.clone(), self.clone());
        Arc::new(UdpNatService::new(move |s| a.new_session(s), move |key, _, _, _: &()| b.prepare(key), timeout))
    }
}

/// LN3/LN4 (`crate::local_udp_nat`): the TC path's side (local and shared socket_assign scopes)
/// of the inbound's one NAT, tc_connection.go:182 (`tcPacketWriter`) and
/// inbound_connection.go:176-192.
pub struct TcUdpPath(pub Arc<TcUdpDeps>);

impl crate::local_udp_nat::LocalUdpPath for TcUdpPath {
    fn prepare(&self, key: &UdpSessionKey) -> Option<Prepared<()>> {
        self.0.prepare(key)
    }
    fn new_session(&self, session: NewSession<()>) {
        self.0.new_session(session)
    }
}

impl TcPacketEnv for TcUdpDeps {
    fn request_maintenance(&self) {
        if let Some(janitor) = &self.workers.lock().unwrap_or_else(|e| e.into_inner()).janitor {
            janitor.request();
        }
    }
    fn counters(&self) -> &AssignmentLookupCounters {
        &self.counters
    }
    fn warnings(&self) -> &TcConnWarnings {
        &self.warnings
    }
    fn warn(&self, line: String) {
        tracing::warn!("{line}");
    }
    /// D3
    fn bind_tc_assignment(
        &self,
        key: &UdpSessionKey,
        client: SocketAddr,
        destination: SocketAddr,
        assignment: &TcAssignValue,
    ) -> Result<(), String> {
        bind_tc_assignment(&self.table, self.backend.get(), key, client, destination, assignment)
    }
}

/// D3 over a table and the current backend.
pub fn bind_tc_assignment(
    table: &Table,
    backend: Option<Arc<TcBackend>>,
    key: &UdpSessionKey,
    client: SocketAddr,
    destination: SocketAddr,
    assignment: &TcAssignValue,
) -> Result<(), String> {
    let Some(backend) = backend else { return Err("TC eBPF backend is closed".into()) };
    table
        .load_or_create(key)
        .bind_tc_assignment(&TcUdpBackend(backend), client, destination, 0, &TcAssign(*assignment))
        .map_err(|e| e.to_string())
}

/// F8: inbound_connection.go:182-186 — with the session's client state loaded, the routed
/// connection carries `lookupProcessInfo(clientState.processSocketCookie())`
/// (udp_client_state.go:508-512); without one, no owner and no lookup. The source MAC
/// (`sourceMACAddress()`, :502-506) is kept by the client state (F7, udp-nat client_state) and not
/// passed on: concord has no consumer (docs/flowmeta-owner-plan.md design 2). Decision (推断): the
/// lookup runs on the UDP loop's thread, as Go runs it inline in `NewPacketConnectionEx`.
pub fn session_owner(
    table: &Table,
    key: &UdpSessionKey,
    lookup: impl FnOnce(Option<u64>) -> Option<Arc<ProcessInfo>>,
) -> Option<Arc<ProcessInfo>> {
    let state = table.load(key)?;
    let cookie = state.process_socket_cookie();
    lookup((cookie != 0).then_some(cookie))
}

/// D5: the core's reply path of one session (also the cgroup path's, crate::cgroup_udp_packet G5).
pub(crate) struct NatReply {
    pub(crate) conn: Arc<UdpNatConn>,
}

impl UdpReply for NatReply {
    fn poll_write_back(&self, _cx: &mut Context<'_>, payload: &[u8], from: &Address) -> Poll<io::Result<()>> {
        let Address::Socket(from) = from else {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidInput, "TC eBPF UDP reply from a domain")));
        };
        Poll::Ready(self.conn.write_packet(payload, *from))
    }
    fn session_ended(&self) {
        self.conn.handle_close(None);
    }
}

/// D5: a session's datagrams into the core.
struct CoreForward {
    deps: Arc<TcUdpDeps>,
    /// The listener's inbound with this session's owner (F8).
    inbound: InboundInfo,
    conn_id: u64,
    source: SocketAddr,
    reply: Arc<dyn UdpReply>,
}

impl UdpNatPacketHandler for CoreForward {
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

/// K8 (review §153): interface_events.go:57-60 — on a network change the listener's UDP NAT is
/// purged (`i.udpNat.Purge()`, nil-safe, udp_nat.go:457-463) and its reply sockets reset
/// (`udpReplySockets.reset()`, udp_reply_socket_pool.go:135-138 → deadline_pool.go:404-409).
/// Decision (推断): the reset never fails here — closing a pooled entry drops the socket and runs
/// its cleanup, neither of which reports an error (Go joins `UDPConn.Close` errors). The NAT is
/// held weakly, so a listener whose loops ended is not kept alive by the interface loop; the
/// shared packet-rewrite NAT is not purged here (K3).
#[derive(Clone, Default)]
pub struct TcUdpResets(Arc<Mutex<Option<UdpResetTargets>>>, Arc<Mutex<Option<std::sync::Weak<TcUdpNat>>>>);

struct UdpResetTargets {
    nat: std::sync::Weak<TcUdpNat>,
    sockets: Arc<UdpReplySocketPool<TcReplySocket>>,
}

impl TcUdpResets {
    /// What the started UDP path registers (B1d D6).
    pub fn set(&self, nat: &Arc<TcUdpNat>, sockets: &Arc<UdpReplySocketPool<TcReplySocket>>) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(UdpResetTargets { nat: Arc::downgrade(nat), sockets: sockets.clone() });
    }
}

impl TcUdpResets {
    /// A3 CU: the cgroup path's NAT (crate::cgroup_udp_packet), released and purged with the TC
    /// path's; the inbound's one NAT registered by both is reached once (LN1, [`Self::nats`]).
    pub fn set_cgroup(&self, nat: &Arc<TcUdpNat>) {
        *self.1.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::downgrade(nat));
    }

    fn cgroup_nat(&self) -> Option<Arc<TcUdpNat>> {
        self.1.lock().unwrap_or_else(|e| e.into_inner()).as_ref().and_then(|w| w.upgrade())
    }

    /// LN1 (`crate::local_udp_nat`): the registered NATs, each once — the TC and cgroup paths
    /// share the inbound's one `i.udpNat` (inbound.go:422-424), so the same service registered by
    /// both is released and purged once (lifecycle_start.go:480, interface_events.go:57).
    fn nats(&self) -> Vec<Arc<TcUdpNat>> {
        let tc = self.0.lock().unwrap_or_else(|e| e.into_inner()).as_ref().and_then(|t| t.nat.upgrade());
        let mut nats: Vec<Arc<TcUdpNat>> = tc.into_iter().collect();
        if let Some(cg) = self.cgroup_nat() {
            if !nats.iter().any(|n| Arc::ptr_eq(n, &cg)) {
                nats.push(cg);
            }
        }
        nats
    }

    /// R1: lifecycle_start.go:480 `i.udpNat.ReleaseSocket(event.SocketCookie)` for the cgroup
    /// release reader ([`crate::cgroup_udp`]): nothing once the listener's NAT is gone (a nil
    /// service, udp_nat.go:475-477).
    pub fn release_socket(&self, socket_cookie: u64) {
        for nat in self.nats() {
            nat.release_socket(socket_cookie);
        }
    }
}

impl core_ebpf_tc::interfaces::NetworkResetHooks for TcUdpResets {
    fn purge_udp_nat(&mut self) {
        for nat in self.nats() {
            nat.purge();
        }
    }
    fn reset_udp_reply_sockets(&mut self) -> Result<(), String> {
        let sockets = self.0.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|t| t.sockets.clone());
        if let Some(sockets) = sockets {
            sockets.reset();
        }
        Ok(())
    }
}

/// What `GET /ebpf` reads of the started UDP paths (N1–N5, N12–N13, `crate::diagnostics_snapshot`):
/// each path's UDP NAT (held weakly, like [`TcUdpResets`], so the snapshot never keeps a listener
/// whose loops ended alive) and client-state table, and the TC path's reply-socket pool.
///
/// N12–N13 (sing-box e04d310 diagnostics_snapshot.go:325, :328; diagnostics_model.go:68-92): Go
/// has one client table and one NAT per inbound, which the cgroup and the TC paths share, and so
/// does this build (`crate::local_udp_nat`, LN1): the executor registers the same NAT and table
/// for both paths and they are read once. Two different registrations (kept for a path built on
/// its own) are added: `session_count` the sum of the two tables' counts and `nat` the TC NAT's
/// diagnostics with the cgroup NAT's added (`addUDPNATDiagnostics`); either path may be missing (a
/// cgroup-only start has no TC side). The reply sockets stay the TC pool's: the cgroup replies go
/// out from the cgroup listeners (cgroup_packet_writer.go:49-58), not from the pool.
#[derive(Clone, Default)]
pub struct TcUdpStats(Arc<Mutex<Option<UdpStatTargets>>>, Arc<Mutex<Option<CgroupStatTargets>>>);

struct UdpStatTargets {
    nat: std::sync::Weak<TcUdpNat>,
    table: Arc<Table>,
    sockets: Arc<UdpReplySocketPool<TcReplySocket>>,
}

/// The cgroup UDP path's NAT and table (`crate::cgroup_udp_packet`).
struct CgroupStatTargets {
    nat: std::sync::Weak<TcUdpNat>,
    table: Arc<Table>,
}

/// diagnostics_snapshot.go:325-328, :376 for the local paths (TC and cgroup).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UdpStatsView {
    /// `i.udpClientTable.count()`: the TC and cgroup tables (N12)
    pub session_count: i64,
    /// `i.udpNat.diagnostics()` (zero for a nil service, udp_nat.go:505-507): the TC and cgroup
    /// NATs added (N13)
    pub nat: EbpfUdpNatDiagnostics,
    /// `i.udpReplySockets.snapshot()`
    pub reply_sockets: EbpfUdpReplySocketDiagnostics,
    /// LC8: `udp.receive` (diagnostics_snapshot.go:326-327, :331 at 8fcc403), filled by
    /// `crate::diagnostics_snapshot::UdpReceiveListeners`
    pub receive: Vec<core_ebpf_config::runtime_diagnostics::EbpfUdpReceiveDiagnostics>,
}

impl TcUdpStats {
    /// What the started TC UDP path registers (B1d D6).
    pub fn set(&self, nat: &Arc<TcUdpNat>, table: &Arc<Table>, sockets: &Arc<UdpReplySocketPool<TcReplySocket>>) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(UdpStatTargets { nat: Arc::downgrade(nat), table: table.clone(), sockets: sockets.clone() });
    }

    /// N12–N13: what the cgroup UDP path registers when it is built (A3 CU).
    pub fn set_cgroup(&self, nat: &Arc<TcUdpNat>, table: &Arc<Table>) {
        *self.1.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(CgroupStatTargets { nat: Arc::downgrade(nat), table: table.clone() });
    }

    /// The current readings; all zero before a UDP path started (N3).
    pub fn read(&self) -> UdpStatsView {
        let tc = self
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|t| (t.nat.upgrade(), t.table.clone(), t.sockets.clone()));
        let cgroup =
            self.1.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|t| (t.nat.upgrade(), t.table.clone()));
        let mut view = UdpStatsView::default();
        let (mut tc_nat, mut tc_table) = (None, None);
        if let Some((nat, table, sockets)) = tc {
            view.session_count = table.count() as i64;
            view.nat = nat.as_ref().map(|n| n.diagnostics()).unwrap_or_default();
            view.reply_sockets = sockets.snapshot();
            (tc_nat, tc_table) = (nat, Some(table));
        }
        if let Some((nat, table)) = cgroup {
            // LN1: the inbound's one table and NAT, shared by both paths, count once
            if !tc_table.as_ref().is_some_and(|t| Arc::ptr_eq(t, &table)) {
                view.session_count += table.count() as i64;
            }
            if let Some(n) = nat.filter(|n| !tc_nat.as_ref().is_some_and(|t| Arc::ptr_eq(t, n))) {
                view.nat.add(&n.diagnostics());
            }
        }
        view
    }
}

/// `udpNat.NewPacketBuffer` / `udpNat.NewPacket` for `newTCPacket0` (U7).
pub struct NatSink<'a>(pub &'a TcUdpNat);

impl TcUdpNatSink for NatSink<'_> {
    fn new_packet_buffer(&mut self, key: UdpSessionKey, buffer: Vec<u8>, source: SocketAddr, destination: SocketAddr) {
        self.0.new_packet_buffer(key, buffer, source, destination, &());
    }
    fn new_packet(&mut self, key: UdpSessionKey, payload: &[u8], source: SocketAddr, destination: SocketAddr) {
        self.0.new_packet(key, &[payload], source, destination, &());
    }
}

/// LC3: tc_listener.go:46-57 (8fcc403) — one group's `udpNat.NewPacketBufferBatch(groupKey,
/// buffers, groupSource, destinations, nil)`.
pub fn flush_packet_buffer_batch(
    nat: &TcUdpNat,
    key: UdpSessionKey,
    source: SocketAddr,
    packets: Vec<(Vec<u8>, SocketAddr)>,
) {
    let (buffers, destinations): (Vec<Vec<u8>>, Vec<SocketAddr>) = packets.into_iter().unzip();
    nat.new_packet_buffer_batch(key, buffers, source, &destinations, &());
}

/// LC1/LC2: tc_listener.go:34-80 (8fcc403) `tcListenerHandler.NewOOBPacketBatch` over the
/// listener's NAT: no backend or mismatched lengths drop the batch; otherwise U6's grouping with
/// [`flush_packet_buffer_batch`].
pub fn tc_new_oob_packet_batch(deps: &TcUdpDeps, nat: &TcUdpNat, batch: OobPacketBatch) {
    let backend = deps.backend.get();
    if backend.is_none() {
        return;
    }
    let Some(datagrams) = oob_batch_datagrams(batch) else { return };
    tc_listener_new_oob_packet_batch(backend.as_deref(), deps, datagrams, &mut |key, source, packets| {
        flush_packet_buffer_batch(nat, key, source, packets)
    });
}

/// D6, LC4: `listener.Start` for each started UDP listener of the set: its read loop on its own
/// thread (the batch branch, falling back to one datagram at a time when no batch reader can be
/// made), the errors logged as the listener's; each batch is `NewOOBPacketBatch`
/// ([`tc_new_oob_packet_batch`]), each single datagram `tcListenerHandler.NewPacket`.
pub fn start_tc_udp_loops(listeners: &TcListeners, deps: &Arc<TcUdpDeps>, nat: &Arc<TcUdpNat>) -> Result<(), String> {
    let set = listeners.lock().unwrap_or_else(|e| e.into_inner());
    for listener in [&set.udp4, &set.udp6].into_iter().flatten() {
        let Some(receiver) = listener.udp_receiver() else { continue };
        let (deps, nat) = (deps.clone(), nat.clone());
        let (batch_deps, batch_nat) = (deps.clone(), nat.clone());
        spawn_udp_in_loop(
            receiver,
            |line| tracing::error!("{line}"),
            move |payload, oob, source| {
                let backend = deps.backend.get();
                tc_listener_new_packet(backend.as_deref(), &*deps, payload, oob, source, &mut |k, p, s, d| {
                    NatSink(&nat).new_packet(k, p, s, d)
                });
            },
            move |batch| tc_new_oob_packet_batch(&batch_deps, &batch_nat, batch),
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_ebpf_udp_nat::client_state::TcAssignment as _;

    /// common/udpio/oob_batch_linux.go:430-436, 477-483 — the OOB writer's error as the NAT's.
    #[test]
    fn reply_batch_error_joins_drops_then_fatal() {
        use core_ebpf_tc::udp_oob_batch::DatagramWriteDrops;
        let inv = reply_batch_error(BatchWriteError { invalid: true, ..Default::default() });
        assert!(matches!(inv, WriteError::Fatal(e) if e.kind() == io::ErrorKind::InvalidInput));
        let drops = DatagramWriteDrops { busy: 2, too_large: 1 };
        let d = reply_batch_error(BatchWriteError { invalid: false, errno: None, drops });
        assert!(matches!(d, WriteError::Drops(WriteDrops { busy: 2, too_large: 1, rejected: 0 })));
        let f =
            reply_batch_error(BatchWriteError { invalid: false, errno: Some(libc::EPERM), drops: Default::default() });
        assert!(matches!(f, WriteError::Fatal(e) if e.raw_os_error() == Some(libc::EPERM)));
        match reply_batch_error(BatchWriteError { invalid: false, errno: Some(libc::EPERM), drops }) {
            WriteError::Joined(v) => {
                assert!(matches!(v[0], WriteError::Drops(WriteDrops { busy: 2, too_large: 1, rejected: 0 })));
                assert!(matches!(&v[1], WriteError::Fatal(e) if e.raw_os_error() == Some(libc::EPERM)));
            }
            other => panic!("{other:?}"),
        }
    }

    /// udp_reply_socket_pool.go:81, tc_connection.go:246, :310 — the pooled reply socket sends a
    /// single reply and a same-client batch (equal segments then a short tail, the shape the
    /// UDP_SEGMENT grouping merges) that arrives as separate datagrams in order.
    #[test]
    fn tc_reply_socket_sends_single_and_batch() {
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver.set_read_timeout(Some(std::time::Duration::from_secs(1))).unwrap();
        let client = receiver.local_addr().unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let from = socket.local_addr().unwrap();
        let reply = TcReplySocket::for_source(socket, from);
        reply.send_to(b"single", client).unwrap();
        let (a, b, c, tail) = (vec![1u8; 100], vec![2u8; 100], vec![3u8; 100], vec![4u8; 40]);
        reply.send_batch(&[&a, &b, &c, &tail], client).unwrap();
        let mut buf = [0u8; 256];
        let mut got = Vec::new();
        for _ in 0..5 {
            let (n, src) = receiver.recv_from(&mut buf).unwrap();
            assert_eq!(src, from);
            got.push(buf[..n].to_vec());
        }
        assert_eq!(got, vec![b"single".to_vec(), a, b, c, tail]);
    }

    /// D4 (W-3) — tc_connection.go:215: no cleanup warning for any EBADF, warned otherwise.
    #[test]
    fn d4_delete_assignment_ebadf_is_quiet() {
        // the errno type is not re-exported to this crate; take it from the closed error
        let ebadf = AssignmentError::Closed.errno().unwrap();
        let errno = |n| {
            let mut e = ebadf;
            e.0 = n;
            e
        };
        assert!(is_ebadf(&AssignmentError::Closed));
        assert!(is_ebadf(&AssignmentError::Kernel(errno(libc::EBADF))));
        assert!(!is_ebadf(&AssignmentError::Kernel(errno(libc::EPERM))));
        assert!(!is_ebadf(&AssignmentError::NotFound(errno(libc::ENOENT))));
        assert!(!is_ebadf(&AssignmentError::ClaimUnavailable));
    }

    /// D2 — commonEBPF.TCAssignment fields
    #[test]
    fn d2_assignment_fields() {
        let mut v = TcAssignValue { socket_cookie: 9, last_seen_ns: 5, path: PATH_SHARED, ..Default::default() };
        let mut a = TcAssign(v);
        assert!(a.is_shared_path());
        assert_eq!((a.socket_cookie(), a.last_seen_ns(), a.source_mac()), (9, 5, None));
        a.set_last_seen_ns(7);
        assert_eq!(a.0.last_seen_ns, 7);
        v.source_mac = [1, 2, 3, 4, 5, 6];
        v.source_mac_valid = 1;
        v.path = PATH_SHARED.wrapping_add(1);
        let a = TcAssign(v);
        assert_eq!(a.source_mac(), Some([1, 2, 3, 4, 5, 6]));
        assert!(!a.is_shared_path());
    }

    /// D1 — a stale assignment stays recognisable
    #[test]
    fn d1_stale_assignment() {
        assert_eq!(assignment_error(AssignmentError::Stale), ClientStateError::AssignmentStale);
        assert!(matches!(assignment_error(AssignmentError::Closed), ClientStateError::Backend(_)));
    }

    /// K8 — interface_events.go:57-60: nothing registered is a no-op; registered, the pool's
    /// sockets are closed and the NAT purged; a dropped NAT is not purged.
    #[test]
    fn k8_network_reset_hooks() {
        use core_ebpf_tc::interfaces::NetworkResetHooks;
        let mut r = TcUdpResets::default();
        r.purge_udp_nat();
        assert!(r.reset_udp_reply_sockets().is_ok());
        let nat: Arc<TcUdpNat> = Arc::new(UdpNatService::new_idle(
            |_s: NewSession<()>| {},
            |_: &UdpSessionKey, _, _, _: &()| None,
            std::time::Duration::from_secs(60),
        ));
        let sockets: Arc<UdpReplySocketPool<TcReplySocket>> = Arc::new(UdpReplySocketPool::default());
        let lease = sockets
            .get("127.0.0.1:0".parse().unwrap(), |a| {
                Ok((TcReplySocket::for_source(UdpSocket::bind("127.0.0.1:0")?, a), None))
            })
            .unwrap();
        assert!(lease.value().socket().is_some());
        r.set(&nat, &sockets);
        r.purge_udp_nat();
        assert!(r.reset_udp_reply_sockets().is_ok());
        assert!(lease.value().socket().is_none());
        assert!(!nat.is_closed());
        drop(nat);
        r.purge_udp_nat();
    }

    /// R1 — lifecycle_start.go:480, udp_nat.go:475-479: a release reaches the registered NAT
    /// (counted as a release event); nothing registered or a dropped NAT is a no-op.
    #[test]
    fn r1_release_socket_reaches_the_nat() {
        let r = TcUdpResets::default();
        r.release_socket(7);
        let nat: Arc<TcUdpNat> = Arc::new(UdpNatService::new_idle(
            |_s: NewSession<()>| {},
            |_: &UdpSessionKey, _, _, _: &()| None,
            std::time::Duration::from_secs(60),
        ));
        let sockets: Arc<UdpReplySocketPool<TcReplySocket>> = Arc::new(UdpReplySocketPool::default());
        r.set(&nat, &sockets);
        r.release_socket(7);
        assert_eq!(nat.diagnostics().socket_release_events, 1);
        drop(nat);
        r.release_socket(8);
    }

    /// A3 CU G7 — lifecycle_start.go:480, interface_events.go:57-60: the cgroup path's NAT is
    /// released and purged with the TC path's (one `i.udpNat` upstream); a dropped one is skipped.
    #[test]
    fn g7_cgroup_nat_release_and_purge() {
        use core_ebpf_tc::interfaces::NetworkResetHooks;
        let mut r = TcUdpResets::default();
        let nat: Arc<TcUdpNat> = Arc::new(UdpNatService::new_idle(
            |_s: NewSession<()>| {},
            |_: &UdpSessionKey, _, _, _: &()| None,
            std::time::Duration::from_secs(60),
        ));
        r.set_cgroup(&nat);
        r.release_socket(7);
        assert_eq!(nat.diagnostics().socket_release_events, 1);
        r.purge_udp_nat();
        assert!(!nat.is_closed());
        drop(nat);
        r.release_socket(8);
        r.purge_udp_nat();
    }

    /// F8 — inbound_connection.go:182-186, udp_client_state.go:508-512: the owner is looked up by
    /// the loaded client state's socket cookie; cookie 0 is handed on as none (F2 then skips the
    /// tracker); without a client state there is no lookup at all.
    #[test]
    fn f8_session_owner_by_the_client_state_cookie() {
        let table: Table = UdpClientTable::default();
        let key = UdpSessionKey {
            source: "10.0.0.2:5000".parse().unwrap(),
            scope: UdpSessionScope::LocalTc,
            socket_cookie: 0,
            interface_index: 0,
        };
        let owner = Arc::new(ProcessInfo { uid: Some(10001), name: "curl".into(), path: "/system/bin/curl".into() });
        let mut asked = Vec::new();
        assert!(session_owner(&table, &key, |c| {
            asked.push(c);
            Some(owner.clone())
        })
        .is_none());
        assert!(asked.is_empty(), "no client state, no lookup");
        table.set_direct_binding(&key, "1.1.1.1:53".parse().unwrap(), &[], 77);
        let got = session_owner(&table, &key, |c| {
            asked.push(c);
            Some(owner.clone())
        });
        assert!(got.is_some_and(|g| Arc::ptr_eq(&g, &owner)));
        table.set_direct_binding(&key, "1.1.1.1:53".parse().unwrap(), &[], 0);
        assert!(session_owner(&table, &key, |c| {
            asked.push(c);
            None
        })
        .is_none());
        assert_eq!(asked, [Some(77), None]);
    }

    /// N3, N4, N5 — udp_nat.go:505-507, diagnostics_snapshot.go:326, :328, :376: nothing before
    /// the UDP path starts; then the client table's count, the NAT's diagnostics and the pool's
    /// snapshot; a NAT whose loops ended reads as a nil service.
    #[test]
    fn n3_n5_udp_stats_read_the_started_path() {
        let stats = TcUdpStats::default();
        assert_eq!(stats.read(), UdpStatsView::default());
        let nat: Arc<TcUdpNat> = Arc::new(UdpNatService::new_idle(
            |_s: NewSession<()>| {},
            |_: &UdpSessionKey, _, _, _: &()| None,
            std::time::Duration::from_secs(60),
        ));
        let table: Arc<Table> = Arc::default();
        let sockets: Arc<UdpReplySocketPool<TcReplySocket>> = Arc::new(UdpReplySocketPool::default());
        stats.set(&nat, &table, &sockets);
        let v = stats.read();
        assert_eq!((v.session_count, v.reply_sockets.count), (0, 0));
        assert_eq!(v.nat, nat.diagnostics());
        assert!(v.nat.queue_byte_capacity > 0, "the service's byte limit, not a nil service");
        let key = UdpSessionKey {
            source: "10.0.0.2:5000".parse().unwrap(),
            scope: UdpSessionScope::LocalTc,
            socket_cookie: 1,
            interface_index: 0,
        };
        let _state = table.load_or_create(&key);
        let _lease = sockets
            .get("127.0.0.1:0".parse().unwrap(), |a| {
                Ok((TcReplySocket::for_source(UdpSocket::bind("127.0.0.1:0")?, a), None))
            })
            .unwrap();
        let v = stats.read();
        assert_eq!((v.session_count, v.reply_sockets.count, v.reply_sockets.peak), (1, 1, 1));
        drop(nat);
        let v = stats.read();
        assert_eq!(v.nat, EbpfUdpNatDiagnostics::default());
        assert_eq!(v.session_count, 1);
    }

    /// N12, N13 — diagnostics_snapshot.go:325, :328 with diagnostics_model.go:68-92: the cgroup
    /// path's table count and NAT diagnostics are added to the TC path's; a cgroup-only start reads
    /// the cgroup side alone (no reply sockets); a cgroup NAT whose loops ended adds nothing while
    /// its table still counts.
    #[test]
    fn n12_n13_udp_stats_add_the_cgroup_path() {
        let idle = || -> Arc<TcUdpNat> {
            Arc::new(UdpNatService::new_idle(
                |_s: NewSession<()>| {},
                |_: &UdpSessionKey, _, _, _: &()| None,
                std::time::Duration::from_secs(60),
            ))
        };
        let key = |scope, port: u16| UdpSessionKey {
            source: SocketAddr::from(([10, 0, 0, 2], port)),
            scope,
            socket_cookie: 1,
            interface_index: 0,
        };
        // a cgroup-only start
        let stats = TcUdpStats::default();
        let (cg_nat, cg_table): (Arc<TcUdpNat>, Arc<Table>) = (idle(), Arc::default());
        stats.set_cgroup(&cg_nat, &cg_table);
        let _a = cg_table.load_or_create(&key(UdpSessionScope::LocalCgroup, 5000));
        let v = stats.read();
        assert_eq!(v.session_count, 1);
        assert_eq!(v.nat, cg_nat.diagnostics());
        assert_eq!(v.reply_sockets, EbpfUdpReplySocketDiagnostics::default());
        // both paths: counts and NAT counters added
        let (tc_nat, tc_table): (Arc<TcUdpNat>, Arc<Table>) = (idle(), Arc::default());
        let sockets: Arc<UdpReplySocketPool<TcReplySocket>> = Arc::new(UdpReplySocketPool::default());
        stats.set(&tc_nat, &tc_table, &sockets);
        let _b = tc_table.load_or_create(&key(UdpSessionScope::LocalTc, 5001));
        let _c = tc_table.load_or_create(&key(UdpSessionScope::LocalTc, 5002));
        let v = stats.read();
        assert_eq!(v.session_count, 3);
        let mut want = tc_nat.diagnostics();
        want.add(&cg_nat.diagnostics());
        assert_eq!(v.nat, want);
        assert_eq!(v.nat.queue_byte_capacity, 2 * tc_nat.diagnostics().queue_byte_capacity);
        // the cgroup NAT gone: the TC NAT alone, both tables still counted
        drop(cg_nat);
        let v = stats.read();
        assert_eq!((v.session_count, v.nat.clone()), (3, tc_nat.diagnostics()));
    }

    /// LN1 — inbound.go:422-424, lifecycle_start.go:480, interface_events.go:57,
    /// diagnostics_snapshot.go:325-328, udp_nat.go:75: the inbound's one NAT and table registered
    /// by both the TC and the cgroup path are released once (one release event, not two), read
    /// once (one session, one service queue limit) and purged once.
    #[test]
    fn ln1_shared_nat_counted_once() {
        use core_ebpf_tc::interfaces::NetworkResetHooks;
        let local = crate::local_udp_nat::LocalUdpNat::default();
        let (nat, table) = local.acquire(std::time::Duration::from_secs(60));
        let (cg_nat, cg_table) = local.acquire(std::time::Duration::from_secs(60));
        let sockets: Arc<UdpReplySocketPool<TcReplySocket>> = Arc::new(UdpReplySocketPool::default());
        let mut r = TcUdpResets::default();
        r.set(&nat, &sockets);
        r.set_cgroup(&cg_nat);
        assert_eq!(r.nats().len(), 1);
        r.release_socket(7);
        assert_eq!(nat.diagnostics().socket_release_events, 1);
        r.purge_udp_nat();
        assert!(!nat.is_closed());
        let stats = TcUdpStats::default();
        stats.set(&nat, &table, &sockets);
        stats.set_cgroup(&cg_nat, &cg_table);
        let _s = table.load_or_create(&UdpSessionKey {
            source: "10.0.0.2:5000".parse().unwrap(),
            scope: UdpSessionScope::LocalCgroup,
            socket_cookie: 1,
            interface_index: 0,
        });
        let v = stats.read();
        assert_eq!(v.session_count, 1);
        assert_eq!(v.nat, nat.diagnostics());
        assert_eq!(v.nat.socket_release_events, 1);
        assert_eq!(v.nat.queue_byte_capacity, nat.diagnostics().queue_byte_capacity);
    }

    struct NoHandler;

    impl FlowHandler for NoHandler {
        fn handle_tcp(&self, _: concord_common::meta::FlowMeta, _: concord_common::BoxStream) {}
        fn handle_udp(&self, _: UdpFlow<'_>, _: UdpPayload<'_>, _: &Arc<dyn UdpReply>) {}
    }

    /// LN3 — tc_connection.go:176-182: the TC path's side of the inbound's NAT claims the key's
    /// client state in the shared table and prepares a `tcPacketWriter` session with its close.
    #[test]
    fn ln3_tc_udp_path_prepares_on_the_shared_table() {
        use crate::local_udp_nat::LocalUdpPath;
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let table: Arc<Table> = Arc::default();
        let deps = Arc::new(TcUdpDeps {
            handler: Arc::new(NoHandler),
            inbound: crate::tc_conn::TcConnDeps::inbound_info("kite-ebpf"),
            backend: CurrentTcBackend::default(),
            workers: Arc::default(),
            counters: Arc::default(),
            warnings: Arc::default(),
            namespace: Arc::default(),
            udp_fragment: false,
            self_bypass: None,
            runtime: rt.handle().clone(),
            table: table.clone(),
            sockets: Arc::new(UdpReplySocketPool::default()),
            capacity_warning: Arc::default(),
            cleanup_warning: Default::default(),
            owners: Arc::new(FlowOwners::new(Default::default(), false)),
        });
        let key = UdpSessionKey {
            source: "10.0.0.2:5000".parse().unwrap(),
            scope: UdpSessionScope::SharedTc,
            socket_cookie: 0,
            interface_index: 3,
        };
        let prepared = TcUdpPath(deps).prepare(&key).expect("prepared");
        assert!(prepared.on_close.is_some());
        assert_eq!(table.count(), 1, "the key's client state is in the shared table");
    }

    fn lc_deps(rt: &tokio::runtime::Runtime, table: &Arc<Table>) -> Arc<TcUdpDeps> {
        Arc::new(TcUdpDeps {
            handler: Arc::new(NoHandler),
            inbound: crate::tc_conn::TcConnDeps::inbound_info("kite-ebpf"),
            backend: CurrentTcBackend::default(),
            workers: Arc::default(),
            counters: Arc::default(),
            warnings: Arc::default(),
            namespace: Arc::default(),
            udp_fragment: false,
            self_bypass: None,
            runtime: rt.handle().clone(),
            table: table.clone(),
            sockets: Arc::new(UdpReplySocketPool::default()),
            capacity_warning: Arc::default(),
            cleanup_warning: Default::default(),
            owners: Arc::new(FlowOwners::new(Default::default(), false)),
        })
    }

    /// LC2 — sing-box 8fcc403 protocol/ebpf/tc_listener.go:35-38: without a TC backend the batch
    /// is dropped before any lookup (no session, nothing in the table).
    #[test]
    fn lc2_oob_batch_without_backend_is_dropped() {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let table: Arc<Table> = Arc::default();
        let deps = lc_deps(&rt, &table);
        let nat = deps.nat(std::time::Duration::from_secs(60));
        let source: SocketAddr = "10.0.0.2:5000".parse().unwrap();
        let batch = OobPacketBatch { buffers: vec![b"a".to_vec()], oobs: vec![Vec::new()], sources: vec![source] };
        tc_new_oob_packet_batch(&deps, &nat, batch);
        assert_eq!(nat.diagnostics().created_sessions, 0);
        assert_eq!(table.count(), 0);
        nat.close();
    }

    /// LC3 — tc_listener.go:46-57 (8fcc403): one group goes to the NAT as one
    /// `NewPacketBufferBatch`: one session for the key, every datagram with its own destination.
    #[test]
    fn lc3_flush_is_one_packet_buffer_batch() {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let table: Arc<Table> = Arc::default();
        let deps = lc_deps(&rt, &table);
        let nat = deps.nat(std::time::Duration::from_secs(60));
        let key = UdpSessionKey {
            source: "10.0.0.2:5000".parse().unwrap(),
            scope: UdpSessionScope::LocalTc,
            socket_cookie: 7,
            interface_index: 0,
        };
        let packets =
            vec![(b"a".to_vec(), "1.1.1.1:53".parse().unwrap()), (b"b".to_vec(), "8.8.8.8:53".parse().unwrap())];
        flush_packet_buffer_batch(&nat, key, key.source, packets);
        assert_eq!(nat.diagnostics().created_sessions, 1);
        assert_eq!(table.count(), 1, "the key's client state is claimed once");
        flush_packet_buffer_batch(&nat, key, key.source, Vec::new());
        assert_eq!(nat.diagnostics().created_sessions, 1, "an empty group adds nothing");
        nat.close();
    }

    /// D3 — tc_connection.go:135-136 without a backend
    #[test]
    fn d3_bind_without_backend() {
        let table = Table::default();
        let key = UdpSessionKey {
            source: "10.0.0.2:5000".parse().unwrap(),
            scope: UdpSessionScope::LocalTc,
            socket_cookie: 1,
            interface_index: 0,
        };
        let r = bind_tc_assignment(
            &table,
            None,
            &key,
            key.source,
            "1.1.1.1:53".parse().unwrap(),
            &TcAssignValue::default(),
        );
        assert_eq!(r.unwrap_err(), "TC eBPF backend is closed");
        assert_eq!(table.count(), 0);
    }
}
