//! b.4: what `tcListenerHandler` does with an accepted TCP connection and a received UDP datagram
//! (sing-box e04d310 `protocol/ebpf/tc_listener.go`, `tc_connection.go`,
//! `inbound_connection.go::packetDestinationsFromOOB`, `counters.go::recordAssignmentLookupFailure`).
//! The rules are here, over small traits, so they are tested without a kernel; ext
//! (`tc_conn` glue in `ext/src/tc_dataplane.rs`) supplies the backend, the logger and the core's
//! flow handler. One test each in `tc_conn_tests.rs`:
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | C1 | `newTCConnection`: source = the peer address, destination = the local address; `LookupAssignment(TCP, source, destination, 0, remove=true)` | tc_connection.go:36-38 |
//! | C2 | maintenance is requested after the lookup whatever its result | tc_connection.go:39 |
//! | C3 | a failed lookup counts (`recordAssignmentLookupFailure`: failures, and missing / stale by kind), logs `lookup TC eBPF TCP assignment: <err>` through the TCP error limiter and closes the connection | tc_connection.go:40-45; counters.go:30-38 |
//! | C4 | then `AcquireReturnRoute(TCP, source, destination)`; failure logs `retain TC eBPF TCP return route: <err>` (same limiter) and closes | tc_connection.go:46-51 |
//! | C5 | the return handle is released once, when the routed connection closes | tc_connection.go:52 |
//! | C6 | metadata: source / destination as looked up; the process owner comes from the assignment's socket cookie (0 → none); the source MAC only for the shared path with `SourceMACValid != 0` | tc_connection.go:53-65; routing_helpers.go:12-18 |
//! | U1 | `packetDestinationsFromOOB`: IP_PKTINFO / IPV6_PKTINFO give the packet address and ifindex (short → `invalid IPv4/IPv6 packet info length: <n>`), IP(V6)_RECVORIGDSTADDR the original destination (ignored when short); a bad header → `parse IP packet info: invalid argument`; no packet info → `IP packet info is missing` | inbound_connection.go:302-343 |
//! | U2 | `prepareTCPacket`: an OOB error warns `read TC eBPF UDP destination: <err>`, a missing original destination warns `TC eBPF UDP original destination is missing` (packet-info limiter), the datagram is dropped | tc_connection.go:103-111 |
//! | U3 | `LookupAssignment(UDP, client, destination, 0, remove=false)`, maintenance only when asked (not in the batch path), a failure counts and warns `lookup TC eBPF UDP assignment: <err>` (original-destination limiter) | tc_connection.go:112-124 |
//! | U4 | session key: source, scope shared-TC for the shared path else local-TC, the assignment's socket cookie and interface index; the client state is bound (`loadOrCreate` + `bindTCAssignment(index 0)`), failure warns `retain TC eBPF UDP return route: <err>` | tc_connection.go:125-141 |
//! | U5 | `NewPacket`: nothing without a backend; otherwise `newTCPacket` with maintenance | tc_listener.go:28-32; tc_connection.go:67-95 |
//! | U6 | `NewOOBPacketBatch`: no backend → all dropped (mismatched lengths cannot occur: one record per datagram); otherwise each datagram prepared without maintenance, dropped ones left out, consecutive datagrams of one key handed on together (source of the group's first, destinations per datagram), and one maintenance request at the end | tc_listener.go:33-80 |

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// The map value and path a TC packet's assignment is read as (re-exported for ext, B1d).
pub use core_ebpf_abi::tc::{TcAssignValue, PATH_SHARED};
use core_ebpf_config::udp::{UdpSessionKey, UdpSessionScope};
use core_ebpf_config::warning_limiter::WarningLimiter;

use crate::assignment_store::{AssignmentError, PROTOCOL_TCP, PROTOCOL_UDP};
use crate::assignment_store::{ReturnError, TcReturnHandle};

/// The `ebpfCounters` fields `recordAssignmentLookupFailure` writes (counters.go:30-38).
#[derive(Debug, Default)]
pub struct AssignmentLookupCounters {
    pub failures: AtomicU64,
    pub missing: AtomicU64,
    pub stale: AtomicU64,
}

impl AssignmentLookupCounters {
    /// C3: counters.go:30-38
    pub fn record(&self, err: &AssignmentError) {
        self.failures.fetch_add(1, Ordering::Relaxed);
        match err {
            AssignmentError::NotFound(_) => {
                self.missing.fetch_add(1, Ordering::Relaxed);
            }
            AssignmentError::Stale => {
                self.stale.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }

    /// `(failures, missing, stale)`
    pub fn snapshot(&self) -> (u64, u64, u64) {
        (
            self.failures.load(Ordering::Relaxed),
            self.missing.load(Ordering::Relaxed),
            self.stale.load(Ordering::Relaxed),
        )
    }
}

/// `inbound.tcpWarnings` and `inbound.udpWarnings` (warning_limiter.go:126-131; inbound.go:104-105):
/// the listener's one set, shared by its TC and cgroup paths (tc_connection.go, inbound_connection.go)
/// and read for `Recovery.LastError` (diagnostics_snapshot.go:180-185, e04d310). Each limiter is its
/// own `Arc` so the cgroup path holds the same one.
#[derive(Debug, Default)]
pub struct TcConnWarnings {
    pub tcp: Arc<WarningLimiter>,
    pub packet_info: Arc<WarningLimiter>,
    pub original_destination: Arc<WarningLimiter>,
    /// `udpWarnings.cleanup` (tc_connection.go:216, :368)
    pub cleanup: Arc<WarningLimiter>,
    /// `udpWarnings.replySocketCapacity` (tc_connection.go:325)
    pub reply_socket_capacity: Arc<WarningLimiter>,
}

impl TcConnWarnings {
    /// diagnostics_snapshot.go:181-185: `tcpWarnings`, then `udpWarnings.{packetInfo,
    /// originalDestination, cleanup, replySocketCapacity}`, the order `Recovery.LastError` walks.
    pub fn limiters(&self) -> [&WarningLimiter; 5] {
        [&*self.tcp, &*self.packet_info, &*self.original_destination, &*self.cleanup, &*self.reply_socket_capacity]
    }
}

/// The `commonEBPF.TCBackend` calls `newTCConnection` and `prepareTCPacket` make.
pub trait TcConnBackend {
    type Return;
    /// `LookupAssignment(protocol, source, destination, interfaceIndex, remove)`
    fn lookup_assignment(
        &self,
        protocol: u8,
        source: SocketAddr,
        destination: SocketAddr,
        interface_index: u32,
        remove: bool,
    ) -> Result<TcAssignValue, AssignmentError>;
    /// `AcquireReturnRoute(protocol, source, destination)`
    fn acquire_return_route(
        &self,
        protocol: u8,
        source: SocketAddr,
        destination: SocketAddr,
    ) -> Result<Self::Return, ReturnError>;
}

impl TcConnBackend for crate::backend::TcBackend {
    type Return = TcReturnHandle;
    fn lookup_assignment(
        &self,
        protocol: u8,
        source: SocketAddr,
        destination: SocketAddr,
        interface_index: u32,
        remove: bool,
    ) -> Result<TcAssignValue, AssignmentError> {
        self.store().lookup_assignment(protocol, source, destination, interface_index, remove)
    }
    fn acquire_return_route(
        &self,
        protocol: u8,
        source: SocketAddr,
        destination: SocketAddr,
    ) -> Result<TcReturnHandle, ReturnError> {
        self.store().acquire_return_route(protocol, source, destination)
    }
}

/// What the inbound sets on the routed connection's metadata (C6): `routeMetadata`'s source and
/// destination and `applyTCPAssignment`'s process owner key and source MAC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcRouteMeta {
    pub source: SocketAddr,
    pub destination: SocketAddr,
    /// The socket cookie `lookupProcessInfo` resolves; `None` for 0 (tc_connection.go:145-147).
    pub process_socket_cookie: Option<u64>,
    pub source_mac: Option<[u8; 6]>,
}

/// C6: tc_connection.go:58-65 `applyTCPAssignment` with routing_helpers.go:12-18.
pub fn tcp_route_meta(source: SocketAddr, destination: SocketAddr, assignment: &TcAssignValue) -> TcRouteMeta {
    let shared = assignment.path == PATH_SHARED;
    TcRouteMeta {
        source,
        destination,
        process_socket_cookie: (assignment.socket_cookie != 0).then_some(assignment.socket_cookie),
        source_mac: (shared && assignment.source_mac_valid != 0).then_some(assignment.source_mac),
    }
}

/// C1-C6: tc_connection.go:29-56 `newTCConnection` up to `RouteConnectionEx`. `None` means the
/// connection is closed (dropped by the caller); `Some` gives the metadata and the return handle
/// the caller releases once when the routed connection ends (C5).
pub fn new_tc_connection<B: TcConnBackend>(
    backend: &B,
    peer: SocketAddr,
    local: SocketAddr,
    request_maintenance: &dyn Fn(),
    counters: &AssignmentLookupCounters,
    warnings: &TcConnWarnings,
    log_error: &mut dyn FnMut(String),
) -> Option<(TcRouteMeta, B::Return)> {
    let assignment = backend.lookup_assignment(PROTOCOL_TCP, peer, local, 0, true);
    request_maintenance();
    let assignment = match assignment {
        Ok(a) => a,
        Err(err) => {
            counters.record(&err);
            warnings.tcp.error_context(&format!("lookup TC eBPF TCP assignment: {err}"), |l| log_error(l));
            return None;
        }
    };
    let handle = match backend.acquire_return_route(PROTOCOL_TCP, peer, local) {
        Ok(h) => h,
        Err(err) => {
            warnings.tcp.error_context(&format!("retain TC eBPF TCP return route: {err}"), |l| log_error(l));
            return None;
        }
    };
    Some((tcp_route_meta(peer, local, &assignment), handle))
}

/// A once-only release (C5: `N.OnceClose(func(error) { returnHandle.Release() })`): runs on
/// [`OnceRelease::release`] or on drop, whichever comes first.
pub struct OnceRelease(Option<Box<dyn FnOnce() + Send>>);

impl OnceRelease {
    pub fn new(release: impl FnOnce() + Send + 'static) -> Self {
        Self(Some(Box::new(release)))
    }
    /// Over a return handle.
    pub fn handle(handle: TcReturnHandle) -> Self {
        Self::new(move || handle.release())
    }
    pub fn release(&mut self) {
        if let Some(f) = self.0.take() {
            f();
        }
    }
}

impl std::fmt::Debug for OnceRelease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("OnceRelease").field(&self.0.is_some()).finish()
    }
}

impl Drop for OnceRelease {
    fn drop(&mut self) {
        self.release();
    }
}

// ---- U1: packetDestinationsFromOOB ----

/// What [`packet_destinations_from_oob`] reads: the packet's address, the original destination
/// (`None` when the message carried none, Go's invalid `netip.AddrPort`) and the ifindex.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OobDestinations {
    pub packet_address: IpAddr,
    pub original_destination: Option<SocketAddr>,
    pub interface_index: u32,
}

const CMSG_HEADER: usize = std::mem::size_of::<libc::cmsghdr>();
const CMSG_ALIGN: usize = std::mem::size_of::<usize>();
const SIZEOF_INET4_PKTINFO: usize = 12;
const SIZEOF_INET6_PKTINFO: usize = 20;

fn cmsg_align(n: usize) -> usize {
    (n + CMSG_ALIGN - 1) & !(CMSG_ALIGN - 1)
}

/// U1: inbound_connection.go:302-343 over `unix.ParseOneSocketControlMessage`
/// (x/sys sockcmsg_unix.go). A buffer shorter than a header is EINVAL (推断: x/sys reads the
/// header unchecked there).
pub fn packet_destinations_from_oob(mut oob: &[u8]) -> Result<OobDestinations, String> {
    let mut packet_address = None;
    let mut original = None;
    let mut interface_index = 0u32;
    while !oob.is_empty() {
        let invalid = || "parse IP packet info: invalid argument".to_string();
        if oob.len() < CMSG_HEADER {
            return Err(invalid());
        }
        let len = usize::from_ne_bytes(oob[..CMSG_ALIGN].try_into().map_err(|_| invalid())?);
        let level = i32::from_ne_bytes(oob[CMSG_ALIGN..CMSG_ALIGN + 4].try_into().map_err(|_| invalid())?);
        let kind = i32::from_ne_bytes(oob[CMSG_ALIGN + 4..CMSG_ALIGN + 8].try_into().map_err(|_| invalid())?);
        if len < CMSG_HEADER || len > oob.len() {
            return Err(invalid());
        }
        let data = &oob[cmsg_align(CMSG_HEADER)..len];
        if level == libc::IPPROTO_IP && kind == libc::IP_PKTINFO {
            if data.len() < SIZEOF_INET4_PKTINFO {
                return Err(format!("invalid IPv4 packet info length: {}", data.len()));
            }
            interface_index = u32::from_ne_bytes(data[..4].try_into().unwrap_or_default());
            packet_address = Some(IpAddr::V4(Ipv4Addr::new(data[8], data[9], data[10], data[11])));
        } else if level == libc::IPPROTO_IPV6 && kind == libc::IPV6_PKTINFO {
            if data.len() < SIZEOF_INET6_PKTINFO {
                return Err(format!("invalid IPv6 packet info length: {}", data.len()));
            }
            interface_index = u32::from_ne_bytes(data[16..20].try_into().unwrap_or_default());
            let a: [u8; 16] = data[..16].try_into().unwrap_or_default();
            packet_address = Some(IpAddr::V6(Ipv6Addr::from(a)));
        } else if level == libc::SOL_IP && kind == libc::IP_RECVORIGDSTADDR && data.len() >= 8 {
            let port = u16::from_be_bytes([data[2], data[3]]);
            original = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(data[4], data[5], data[6], data[7])), port));
        } else if level == libc::SOL_IPV6 && kind == libc::IPV6_RECVORIGDSTADDR && data.len() >= 24 {
            let port = u16::from_be_bytes([data[2], data[3]]);
            let a: [u8; 16] = data[8..24].try_into().unwrap_or_default();
            original = Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(a)), port));
        }
        let next = cmsg_align(len);
        oob = if next < oob.len() { &oob[next..] } else { &[] };
    }
    match packet_address {
        Some(packet_address) => Ok(OobDestinations { packet_address, original_destination: original, interface_index }),
        None => Err("IP packet info is missing".to_string()),
    }
}

// ---- U2-U6: prepareTCPacket, NewPacket, NewOOBPacketBatch ----

/// The inbound state `prepareTCPacket` uses besides the backend.
pub trait TcPacketEnv {
    /// `i.requestTCAssignmentMaintenance()`
    fn request_maintenance(&self);
    fn counters(&self) -> &AssignmentLookupCounters;
    fn warnings(&self) -> &TcConnWarnings;
    /// `logger.Warn`
    fn warn(&self, line: String);
    /// tc_connection.go:135-136: `udpClientTable.loadOrCreate(key).bindTCAssignment(backend,
    /// client, destination, 0, assignment)`; the error text on failure.
    fn bind_tc_assignment(
        &self,
        key: &UdpSessionKey,
        client: SocketAddr,
        destination: SocketAddr,
        assignment: &TcAssignValue,
    ) -> Result<(), String>;
}

/// U2-U4: tc_connection.go:97-142 `prepareTCPacket`. `None` drops the datagram.
pub fn prepare_tc_packet<B: TcConnBackend>(
    backend: &B,
    env: &dyn TcPacketEnv,
    oob: &[u8],
    source: SocketAddr,
    request_maintenance: bool,
) -> Option<(UdpSessionKey, SocketAddr)> {
    let warnings = env.warnings();
    let destination = match packet_destinations_from_oob(oob) {
        Ok(d) => d.original_destination,
        Err(err) => {
            warnings.packet_info.warn(&format!("read TC eBPF UDP destination: {err}"), |l| env.warn(l));
            return None;
        }
    };
    let Some(destination) = destination else {
        warnings.packet_info.warn("TC eBPF UDP original destination is missing", |l| env.warn(l));
        return None;
    };
    // the receiving ifindex belongs to the isolated namespace (tc_connection.go:113-115)
    let index = 0;
    let assignment = backend.lookup_assignment(PROTOCOL_UDP, source, destination, index, false);
    if request_maintenance {
        env.request_maintenance();
    }
    let assignment = match assignment {
        Ok(a) => a,
        Err(err) => {
            env.counters().record(&err);
            warnings.original_destination.warn(&format!("lookup TC eBPF UDP assignment: {err}"), |l| env.warn(l));
            return None;
        }
    };
    let scope = if assignment.path == PATH_SHARED { UdpSessionScope::SharedTc } else { UdpSessionScope::LocalTc };
    let key =
        UdpSessionKey { source, scope, socket_cookie: assignment.socket_cookie, interface_index: assignment.ifindex };
    if let Err(err) = env.bind_tc_assignment(&key, source, destination, &assignment) {
        warnings.original_destination.warn(&format!("retain TC eBPF UDP return route: {err}"), |l| env.warn(l));
        return None;
    }
    Some((key, destination))
}

/// U5: tc_listener.go:28-32 `NewPacket` → `newTCPacket(…, takeOwnership=false)` →
/// `newTCPacket0(…, requestMaintenance=true)`; `deliver` is `udpNat.NewPacket(key, [payload],
/// source, destination)`.
pub fn tc_listener_new_packet<B: TcConnBackend>(
    backend: Option<&B>,
    env: &dyn TcPacketEnv,
    payload: &[u8],
    oob: &[u8],
    source: SocketAddr,
    deliver: &mut dyn FnMut(UdpSessionKey, &[u8], SocketAddr, SocketAddr),
) {
    let Some(backend) = backend else { return };
    if let Some((key, destination)) = prepare_tc_packet(backend, env, oob, source, true) {
        deliver(key, payload, source, destination);
    }
}

/// The two `udpNat` entry points `newTCPacket0` hands a prepared datagram to
/// (tc_connection.go:89-92).
pub trait TcUdpNatSink {
    /// `udpNat.NewPacketBuffer(key, buffer, source, destination, nil)`: the buffer is the NAT's.
    fn new_packet_buffer(&mut self, key: UdpSessionKey, buffer: Vec<u8>, source: SocketAddr, destination: SocketAddr);
    /// `udpNat.NewPacket(key, [][]byte{buffer.Bytes()}, source, destination, nil)`: the NAT copies.
    fn new_packet(&mut self, key: UdpSessionKey, payload: &[u8], source: SocketAddr, destination: SocketAddr);
}

/// U7: tc_connection.go:67-75 `newTCPacket` (`requestMaintenance = true`).
pub fn new_tc_packet<B: TcConnBackend>(
    backend: &B,
    env: &dyn TcPacketEnv,
    buffer: Vec<u8>,
    oob: &[u8],
    source: SocketAddr,
    take_ownership: bool,
    nat: &mut dyn TcUdpNatSink,
) -> Option<Vec<u8>> {
    new_tc_packet0(backend, env, buffer, oob, source, take_ownership, true, nat)
}

/// U7: tc_connection.go:77-92 `newTCPacket0`. Go's `bool` is whether the NAT took the buffer:
/// `None` here (taken, only with `take_ownership` after a successful prepare); otherwise the
/// buffer comes back for the caller to release (`buffer.Release()`, inbound_connection.go:119-121),
/// also when it was delivered as a copy.
#[allow(clippy::too_many_arguments)]
pub fn new_tc_packet0<B: TcConnBackend>(
    backend: &B,
    env: &dyn TcPacketEnv,
    buffer: Vec<u8>,
    oob: &[u8],
    source: SocketAddr,
    take_ownership: bool,
    request_maintenance: bool,
    nat: &mut dyn TcUdpNatSink,
) -> Option<Vec<u8>> {
    let Some((key, destination)) = prepare_tc_packet(backend, env, oob, source, request_maintenance) else {
        return Some(buffer);
    };
    if take_ownership {
        nat.new_packet_buffer(key, buffer, source, destination);
        return None;
    }
    nat.new_packet(key, &buffer, source, destination);
    Some(buffer)
}

/// One datagram of a batch: payload, its control messages, its source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OobDatagram {
    pub payload: Vec<u8>,
    pub oob: Vec<u8>,
    pub source: SocketAddr,
}

/// R26 ②c LC1: the length check every `NewOOBPacketBatch` starts with (sing-box 8fcc403
/// protocol/ebpf/tc_listener.go:35-38, inbound_connection.go:114-117,
/// shared_rewrite_connection.go:119-122): buffers, control messages and sources of different
/// lengths drop the whole batch (`buf.ReleaseMulti`, here the batch is dropped); otherwise one
/// [`OobDatagram`] per read datagram, in read order.
pub fn oob_batch_datagrams(batch: crate::udp_oob_batch::OobPacketBatch) -> Option<Vec<OobDatagram>> {
    let crate::udp_oob_batch::OobPacketBatch { buffers, oobs, sources } = batch;
    if buffers.len() != oobs.len() || buffers.len() != sources.len() {
        return None;
    }
    Some(
        buffers
            .into_iter()
            .zip(oobs)
            .zip(sources)
            .map(|((payload, oob), source)| OobDatagram { payload, oob, source })
            .collect(),
    )
}

/// U6: tc_listener.go:33-80 `NewOOBPacketBatch`; `flush` is `udpNat.NewPacketBufferBatch(key,
/// payloads, groupSource, destinations)`.
pub fn tc_listener_new_oob_packet_batch<B: TcConnBackend>(
    backend: Option<&B>,
    env: &dyn TcPacketEnv,
    batch: Vec<OobDatagram>,
    flush: &mut dyn FnMut(UdpSessionKey, SocketAddr, Vec<(Vec<u8>, SocketAddr)>),
) {
    let Some(backend) = backend else { return };
    let mut group: Option<(UdpSessionKey, SocketAddr, Vec<(Vec<u8>, SocketAddr)>)> = None;
    for d in batch {
        let Some((key, destination)) = prepare_tc_packet(backend, env, &d.oob, d.source, false) else {
            continue;
        };
        match &mut group {
            Some((k, _, packets)) if *k == key => packets.push((d.payload, destination)),
            _ => {
                if let Some((k, s, packets)) = group.take() {
                    flush(k, s, packets);
                }
                group = Some((key, d.source, vec![(d.payload, destination)]));
            }
        }
    }
    if let Some((k, s, packets)) = group {
        flush(k, s, packets);
    }
    // defer h.inbound.requestTCAssignmentMaintenance() (tc_listener.go:39)
    env.request_maintenance();
}

#[cfg(test)]
#[path = "tc_conn_tests.rs"]
mod tests;
