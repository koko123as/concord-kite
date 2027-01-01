//! A3 S: the cgroup backend's connection-side original destination queries (sing-ebpf 57b271b
//! `internal/core/cgroup_socket.go`, with the key / value helpers of `cgroup_abi.go:229-321` and
//! `redirect_address.go:18-44`).
//!
//! The map operations are behind [`CgroupSocketMaps`] (raw bpf(2) on the runtime's maps in
//! production, [`ProdSocketMaps`]); the backend fields the queries read (`networkGeneration`,
//! `redirectIPv4/6`, the token sequence, the lookup-and-delete modes, the recovery sweep store) are
//! [`CgroupSocketState`].
//!
//! Behaviour list (each has a test in `cgroup_socket_tests.rs`):
//! - S1 `LookupOriginal` / `TakeOriginal` (:16-55): closed → EBADF; the key is made from the
//!   listener address (`invalid redirect address: …`); an unknown protocol is `unsupported eBPF
//!   redirect protocol: N` (:498-507); take consumes with LOOKUP_AND_DELETE when the kernel has it
//!   (else a plain lookup, map.go:69-99); errors are `lookup original destination: …`.
//! - S2 `RecoverUDPOriginal` (:57-107): consume the recovery entry, put it back in the UDP redirect
//!   map with BPF_NOEXIST; EEXIST answers the concurrently restored value; any other failure rolls
//!   the consumed entry back (:166-185, EEXIST on the rollback is fine, else both errors joined);
//!   `created_at_ns` never leaves the recovery map.
//! - S3 `DeleteUDPRecovery` (:113-156): cookie 0 → EINVAL; a stale generation, a missing entry, a
//!   different cookie or release stamp → false; else delete (ENOENT → false).
//! - S4 `RecoverConnectedUDPOriginal` (:187-284): only with the LRU peer map (no release notify, no
//!   SK_STORAGE); token reverse → cookie (0 invalid) → generation check → token verify → peer →
//!   family check → token re-verify → NOEXIST restore, EEXIST accepted only with the same value.
//! - S5 `ReserveUDPReplyRedirect` (:286-343) with `userspaceReplyToken` (redirect_address.go:18-44):
//!   up to 32 valid tokens from the sequence; EEXIST tries the next one.
//! - S6 `DeleteRedirect` (:350-401): for UDP with a flow map, copy the live value into the recovery
//!   map stamped with CLOCK_MONOTONIC and drop its flow cache entry (cookie ≠ 0); then delete the
//!   redirect (ENOENT is fine).
//! - S7 `SweepUDPRecovery` (:415-488): bounded scan of the recovery map, delete entries idle longer
//!   than `max_idle` whose value is unchanged; usage only on a complete scan; capacity is the UDP
//!   redirect capacity capped at 8192.
//! - S8 the helpers: `makeListenerLookupKey`, `encodeAddress` (unmaps), `originalDestinationFromValue`
//!   (unmaps; bad family), `originalDestinationFromUDPPeer`, `makeUDPFlowKey` (cgroup_abi.go).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use core_ebpf_abi::abi::{
    ListenerKey, OriginalDst, UdpFlowKey, UdpPeerValue, UdpTokenReverseValue, ORIGINAL_DST_FLAG_CONNECTED_UDP,
};
use core_ebpf_maps::{CommandSupport, Errno, MapScanResult, MapScanScratch, ScanSource};

use crate::error::join;
use crate::TcError;

/// abi.go `ProtocolTCP`
pub const PROTOCOL_TCP: u8 = 6;
/// abi.go `ProtocolUDP`
pub const PROTOCOL_UDP: u8 = 17;
/// abi.go `addressFamilyIPv4`
pub const FAMILY_IPV4: u8 = 2;
/// abi.go `addressFamilyIPv6`
pub const FAMILY_IPV6: u8 = 10;
/// map.go `bpfNoExist`
pub const BPF_NOEXIST: u64 = 1;
/// cgroup_abi.go:25 `UDPRecoveryMapCapacity`
pub const UDP_RECOVERY_MAP_CAPACITY: u32 = 8192;
/// redirect_address.go:14 `userspaceReplyTokenAttempts`
pub const USERSPACE_REPLY_TOKEN_ATTEMPTS: u32 = 32;

/// `OriginalDestination` (cgroup_abi.go:181-186; `SourceMAC` is the TC backend's only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OriginalDestination {
    pub destination: SocketAddr,
    pub connected_udp: bool,
    pub socket_cookie: u64,
}

/// The maps the queries touch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketMap {
    TcpRedirect,
    UdpRedirect,
    UdpRecovery,
}

/// The map operations of the queries (raw bpf(2) upstream: `lookupMap`, `updateMapWithFlags`,
/// `deleteMap`, `consumeMapElement`).
pub trait CgroupSocketMaps {
    fn lookup(&self, map: SocketMap, key: &ListenerKey) -> Result<OriginalDst, Errno>;
    /// `consumeMapElement`: `(consumed, value)`.
    fn consume(
        &self,
        map: SocketMap,
        key: &ListenerKey,
        support: &CommandSupport,
    ) -> Result<(bool, OriginalDst), Errno>;
    fn update(&self, map: SocketMap, key: &ListenerKey, value: &OriginalDst, flags: u64) -> Result<(), Errno>;
    fn delete(&self, map: SocketMap, key: &ListenerKey) -> Result<(), Errno>;
    /// `udpFlowMapFD >= 0`
    fn has_flow_map(&self) -> bool;
    fn delete_flow(&self, key: &UdpFlowKey) -> Result<(), Errno>;
    /// `udp_peer_map_fd >= 0`
    fn has_peer_map(&self) -> bool;
    fn token_reverse(&self, key: &ListenerKey) -> Result<UdpTokenReverseValue, Errno>;
    fn token(&self, cookie: u64) -> Result<ListenerKey, Errno>;
    fn peer(&self, cookie: u64) -> Result<UdpPeerValue, Errno>;
    /// `maps["cgroup_udp_recovery"]` for the bounded scan; `None` without it.
    fn recovery_source(&self) -> Option<&dyn ScanSource<ListenerKey, OriginalDst>>;
}

/// `udpRecoveryEntry`
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RecoveryEntry {
    key: ListenerKey,
    value: OriginalDst,
}

/// The sweep part of `cgroupRecoveryStore` (cgroup_recovery_store.go:10-14).
#[derive(Default)]
pub struct RecoverySweepStore {
    scratch: MapScanScratch<ListenerKey, OriginalDst>,
    candidates: Vec<RecoveryEntry>,
    removed: u32,
}

impl RecoverySweepStore {
    /// `b.recovery.scratch.lookupSupport` as a mode (cgroup_runtime.go:126 `recovery_batch`).
    pub fn lookup_mode(&self) -> core_ebpf_maps::SupportMode {
        self.scratch.lookup_support.mode()
    }
}

/// `MapUsage`
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MapUsage {
    pub entries: u32,
    pub capacity: u32,
}

/// `UDPRecoverySweepResult` (:403-408)
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UdpRecoverySweepResult {
    pub usage: MapUsage,
    pub scanned: u32,
    pub removed: u32,
    pub complete: bool,
}

/// The backend fields the queries read.
#[derive(Default)]
pub struct CgroupSocketState {
    /// `redirectIPv4` (masked)
    pub redirect_ipv4: Option<(Ipv4Addr, u8)>,
    /// `redirectIPv6` (a /64)
    pub redirect_ipv6: Option<Ipv6Addr>,
    /// `mapCapacity.UDPRedirect`
    pub udp_redirect_capacity: u32,
    /// `runtime.socket_release_supported`
    pub socket_release_supported: bool,
    /// `runtime.sk_storage`
    pub sk_storage: bool,
    pub udp_reply_token_sequence: AtomicU64,
    pub lookup_and_delete: CommandSupport,
    pub udp_recovery_consume: CommandSupport,
    /// `b.recovery` (sweep part); reset with the runtime.
    pub recovery: RecoverySweepStore,
    /// `b.recovery` (reclaim part, A3 RC); reset with the runtime.
    pub reclaim: crate::cgroup_udp_reclaim::ReclaimStore,
}

fn errno(e: Errno) -> TcError {
    TcError::kernel(e.to_string()).with_errno(Some(e.0))
}

fn closed() -> TcError {
    TcError::closed().with_errno(Some(libc::EBADF))
}

fn enoent(msg: &str) -> TcError {
    errno(Errno(libc::ENOENT)).cause(msg)
}

/// S8 cgroup_abi.go:307-321 `encodeAddress`: `(family, bytes)`, an IPv4-mapped address as IPv4.
pub fn encode_address(source: IpAddr) -> (u8, [u8; 16]) {
    let mut out = [0u8; 16];
    match source.to_canonical() {
        IpAddr::V4(a) => {
            out[..4].copy_from_slice(&a.octets());
            (FAMILY_IPV4, out)
        }
        IpAddr::V6(a) => (FAMILY_IPV6, a.octets()),
    }
}

/// S8 cgroup_abi.go:281-289 `makeListenerLookupKey` (a Rust address is always valid, so the
/// `invalid redirect address` branch cannot happen here).
pub fn make_listener_lookup_key(protocol: u8, listener: SocketAddr) -> ListenerKey {
    let (family, token_addr) = encode_address(listener.ip());
    ListenerKey { family, protocol, listener_port: listener.port(), token_addr }
}

/// S8 cgroup_abi.go:239-254 `originalDestinationFromValue`
pub fn original_destination_from_value(v: &OriginalDst) -> Result<OriginalDestination, TcError> {
    let ip = match v.family {
        FAMILY_IPV4 => IpAddr::V4(Ipv4Addr::new(v.addr[0], v.addr[1], v.addr[2], v.addr[3])),
        FAMILY_IPV6 => IpAddr::V6(Ipv6Addr::from(v.addr)).to_canonical(),
        f => return Err(TcError::invalid(format!("invalid original destination family: {f}"))),
    };
    Ok(OriginalDestination {
        destination: SocketAddr::new(ip, v.port),
        connected_udp: v.flags & ORIGINAL_DST_FLAG_CONNECTED_UDP != 0,
        socket_cookie: v.socket_cookie,
    })
}

/// S8 cgroup_abi.go:256-279 `originalDestinationFromUDPPeer`
pub fn original_destination_from_udp_peer(cookie: u64, peer: &UdpPeerValue) -> Result<OriginalDst, TcError> {
    if cookie == 0 {
        return Err(TcError::invalid("invalid connected UDP socket cookie"));
    }
    if peer.protocol != PROTOCOL_UDP {
        return Err(TcError::invalid(format!("invalid connected UDP peer protocol: {}", peer.protocol)));
    }
    let value = OriginalDst {
        family: peer.family,
        protocol: PROTOCOL_UDP,
        port: peer.port,
        addr: peer.addr,
        flags: ORIGINAL_DST_FLAG_CONNECTED_UDP,
        socket_cookie: cookie,
        ..Default::default()
    };
    let original = original_destination_from_value(&value)?;
    if original.destination.port() == 0 || original.destination.ip().is_unspecified() {
        return Err(TcError::invalid(format!("invalid connected UDP peer destination: {}", original.destination)));
    }
    Ok(value)
}

/// S8 cgroup_abi.go:229-237 `makeUDPFlowKey`
pub fn make_udp_flow_key(v: &OriginalDst) -> UdpFlowKey {
    UdpFlowKey {
        cookie: v.socket_cookie,
        family: v.family,
        protocol: PROTOCOL_UDP,
        port: v.port,
        addr: v.addr,
        reserved: [0; 4],
    }
}

/// S5 redirect_address.go:18-44 `userspaceReplyToken`: host bits from the sequence; never the
/// network or broadcast host for IPv4; IPv6 only for a /64.
pub fn userspace_reply_token(prefix: IpAddr, bits: u8, sequence: u64) -> Option<IpAddr> {
    if sequence == 0 {
        return None;
    }
    match prefix {
        IpAddr::V4(a) => {
            if bits > 32 {
                return None;
            }
            let host_bits = 32 - u32::from(bits);
            if host_bits == 0 || host_bits >= 32 {
                return None;
            }
            let host_mask = (1u32 << host_bits) - 1;
            let host = (sequence as u32) & host_mask;
            if host == 0 || host == host_mask {
                return None;
            }
            let net = u32::from(a) & !host_mask;
            Some(IpAddr::V4(Ipv4Addr::from(net | host)))
        }
        IpAddr::V6(a) => {
            if bits != 64 || a.to_ipv4_mapped().is_some() {
                return None;
            }
            let mut o = a.octets();
            o[8..].copy_from_slice(&sequence.to_be_bytes());
            Some(IpAddr::V6(Ipv6Addr::from(o)))
        }
    }
}

/// :498-507 `redirectMap`
pub fn redirect_map(protocol: u8) -> Result<SocketMap, TcError> {
    match protocol {
        PROTOCOL_TCP => Ok(SocketMap::TcpRedirect),
        PROTOCOL_UDP => Ok(SocketMap::UdpRedirect),
        p => Err(TcError::invalid(format!("unsupported eBPF redirect protocol: {p}"))),
    }
}

/// :490-496 `monotonicNowNS` (0 when the clock fails).
pub fn monotonic_now_ns() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: clock_gettime into a local timespec.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } != 0 {
        return 0;
    }
    (ts.tv_sec as u64).wrapping_mul(1_000_000_000).wrapping_add(ts.tv_nsec as u64)
}

/// S1 :24-55 `lookupOriginal`; `maps` is `None` for a closed backend.
pub fn lookup_original<M: CgroupSocketMaps + ?Sized>(
    state: &CgroupSocketState,
    maps: Option<&M>,
    protocol: u8,
    listener: SocketAddr,
    delete_after_lookup: bool,
) -> Result<OriginalDestination, TcError> {
    let maps = maps.ok_or_else(closed)?;
    let key = make_listener_lookup_key(protocol, listener);
    let map = redirect_map(protocol)?;
    let r = if delete_after_lookup {
        maps.consume(map, &key, &state.lookup_and_delete).map(|(_, v)| v)
    } else {
        maps.lookup(map, &key)
    };
    let v = r.map_err(|e| errno(e).cause("lookup original destination"))?;
    original_destination_from_value(&v)
}

/// :166-185 `rollbackConsumedUDPRecovery`
fn rollback_consumed_udp_recovery<M: CgroupSocketMaps + ?Sized>(
    maps: &M,
    key: &ListenerKey,
    original: &OriginalDst,
    consumed: bool,
    recovery_err: TcError,
) -> TcError {
    if !consumed {
        return recovery_err;
    }
    match maps.update(SocketMap::UdpRecovery, key, original, BPF_NOEXIST) {
        Ok(()) => recovery_err,
        Err(e) if e.0 == libc::EEXIST => recovery_err,
        Err(e) => {
            join([Some(recovery_err), Some(errno(e).cause("restore consumed UDP recovery state"))]).expect("present")
        }
    }
}

/// S2 :57-107 `RecoverUDPOriginal` (the caller holds the recovery lock, then the backend lock).
pub fn recover_udp_original<M: CgroupSocketMaps + ?Sized>(
    state: &CgroupSocketState,
    maps: Option<&M>,
    listener: SocketAddr,
) -> Result<OriginalDestination, TcError> {
    let key = make_listener_lookup_key(PROTOCOL_UDP, listener);
    let maps = maps.ok_or_else(closed)?;
    let (consumed, mut original) = maps
        .consume(SocketMap::UdpRecovery, &key, &state.udp_recovery_consume)
        .map_err(|e| errno(e).cause("lookup recoverable UDP original destination"))?;
    let recovery_original = original;
    if let Err(e) = maps.update(SocketMap::UdpRedirect, &key, &original, BPF_NOEXIST) {
        if e.0 != libc::EEXIST {
            return Err(rollback_consumed_udp_recovery(
                maps,
                &key,
                &recovery_original,
                consumed,
                errno(e).cause("restore UDP original destination"),
            ));
        }
        match maps.lookup(SocketMap::UdpRedirect, &key) {
            Ok(existing) => original = existing,
            Err(e) => {
                return Err(rollback_consumed_udp_recovery(
                    maps,
                    &key,
                    &recovery_original,
                    consumed,
                    errno(e).cause("lookup concurrently restored UDP original destination"),
                ))
            }
        }
    }
    // created_at_ns is recovery metadata only
    original.created_at_ns = 0;
    original_destination_from_value(&original)
}

/// S3 :113-156 `DeleteUDPRecovery`; `generation` is `b.networkGeneration`.
pub fn delete_udp_recovery<M: CgroupSocketMaps + ?Sized>(
    maps: Option<&M>,
    generation: u32,
    listener: SocketAddr,
    socket_cookie: u64,
    network_generation: u32,
    released_at_ns: u64,
) -> Result<bool, TcError> {
    if socket_cookie == 0 {
        return Err(errno(Errno(libc::EINVAL)));
    }
    let key = make_listener_lookup_key(PROTOCOL_UDP, listener);
    let maps = maps.ok_or_else(closed)?;
    if network_generation != 0 && network_generation != generation {
        return Ok(false);
    }
    let current = match maps.lookup(SocketMap::UdpRecovery, &key) {
        Ok(v) => v,
        Err(e) if e.0 == libc::ENOENT => return Ok(false),
        Err(e) => return Err(errno(e).cause("lookup UDP recovery entry for expiry")),
    };
    if current.socket_cookie != socket_cookie || (released_at_ns != 0 && current.created_at_ns != released_at_ns) {
        return Ok(false);
    }
    match maps.delete(SocketMap::UdpRecovery, &key) {
        Ok(()) => Ok(true),
        Err(e) if e.0 == libc::ENOENT => Ok(false),
        Err(e) => Err(errno(e).cause("delete expired UDP recovery entry")),
    }
}

/// S4 :187-284 `RecoverConnectedUDPOriginal`
pub fn recover_connected_udp_original<M: CgroupSocketMaps + ?Sized>(
    state: &CgroupSocketState,
    maps: Option<&M>,
    generation: u32,
    listener_addr: SocketAddr,
) -> Result<OriginalDestination, TcError> {
    let listener = make_listener_lookup_key(PROTOCOL_UDP, listener_addr);
    let maps = maps.ok_or_else(closed)?;
    if state.socket_release_supported || state.sk_storage || !maps.has_peer_map() {
        return Err(enoent("connected UDP LRU recovery is disabled"));
    }
    let reverse =
        maps.token_reverse(&listener).map_err(|e| errno(e).cause("lookup connected UDP token reverse index"))?;
    let cookie = reverse.socket_cookie;
    if cookie == 0 {
        return Err(enoent("invalid connected UDP token reverse index"));
    }
    if reverse.network_generation != generation {
        return Err(TcError::kernel("connected UDP token belongs to stale network generation"));
    }
    let verify = |what: &str| -> Result<(), TcError> {
        let token = maps.token(cookie).map_err(|e| errno(e).cause(what))?;
        if token != listener {
            return Err(enoent("connected UDP token changed during recovery"));
        }
        Ok(())
    };
    verify("verify connected UDP token state")?;
    let peer = maps.peer(cookie).map_err(|e| errno(e).cause("lookup connected UDP peer state"))?;
    let original =
        original_destination_from_udp_peer(cookie, &peer).map_err(|e| e.cause("validate connected UDP peer state"))?;
    if original.family != listener.family {
        return Err(TcError::invalid(format!(
            "connected UDP token and peer family mismatch: token={}, peer={}",
            listener.family, original.family
        )));
    }
    verify("revalidate connected UDP token state")?;
    match maps.update(SocketMap::UdpRedirect, &listener, &original, BPF_NOEXIST) {
        Ok(()) => {}
        Err(e) if e.0 == libc::EEXIST => {
            let existing = maps
                .lookup(SocketMap::UdpRedirect, &listener)
                .map_err(|e| errno(e).cause("verify concurrently restored connected UDP redirect"))?;
            if existing != original {
                return Err(TcError::kernel("connected UDP redirect token was concurrently claimed"));
            }
        }
        Err(e) => return Err(errno(e).cause("restore connected UDP redirect state")),
    }
    original_destination_from_value(&original)
}

/// S5 :286-343 `ReserveUDPReplyRedirect`
pub fn reserve_udp_reply_redirect<M: CgroupSocketMaps + ?Sized>(
    state: &CgroupSocketState,
    maps: Option<&M>,
    destination: SocketAddr,
    listener_port: u16,
) -> Result<IpAddr, TcError> {
    if destination.port() == 0 || destination.ip().is_unspecified() {
        return Err(TcError::invalid(format!("invalid UDP reply source: {destination}")));
    }
    if listener_port == 0 {
        return Err(TcError::invalid("invalid UDP redirect listener port"));
    }
    let (family, addr) = encode_address(destination.ip());
    let original = OriginalDst { protocol: PROTOCOL_UDP, port: destination.port(), family, addr, ..Default::default() };
    let maps = maps.ok_or_else(closed)?;
    let prefix = match destination.ip().to_canonical() {
        IpAddr::V4(_) => state.redirect_ipv4.map(|(a, b)| (IpAddr::V4(a), b)),
        IpAddr::V6(_) => state.redirect_ipv6.map(|a| (IpAddr::V6(a), 64)),
    };
    let Some((prefix, bits)) = prefix else {
        return Err(TcError::invalid(format!("UDP reply source address family is not enabled: {destination}")));
    };
    let mut attempt = 0;
    while attempt < USERSPACE_REPLY_TOKEN_ATTEMPTS {
        let sequence = state.udp_reply_token_sequence.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        let Some(token) = userspace_reply_token(prefix, bits, sequence) else { continue };
        attempt += 1;
        let key = make_listener_lookup_key(PROTOCOL_UDP, SocketAddr::new(token, listener_port));
        match maps.update(SocketMap::UdpRedirect, &key, &original, BPF_NOEXIST) {
            Ok(()) => return Ok(token),
            Err(e) if e.0 == libc::EEXIST => {}
            Err(e) => return Err(errno(e).cause("reserve UDP reply redirect")),
        }
    }
    Err(TcError::kernel("reserve UDP reply redirect: token attempts exhausted"))
}

/// S6 :350-401 `DeleteRedirect`
pub fn delete_redirect<M: CgroupSocketMaps + ?Sized>(
    maps: Option<&M>,
    protocol: u8,
    listener: SocketAddr,
    now_ns: impl FnOnce() -> u64,
) -> Result<(), TcError> {
    let key = make_listener_lookup_key(protocol, listener);
    let maps = maps.ok_or_else(closed)?;
    let map = redirect_map(protocol)?;
    if protocol == PROTOCOL_UDP && maps.has_flow_map() {
        let found = maps.lookup(map, &key);
        if let Ok(mut original) = found {
            original.created_at_ns = now_ns();
            maps.update(SocketMap::UdpRecovery, &key, &original, 0)
                .map_err(|e| errno(e).cause("retain recoverable UDP original destination"))?;
            if original.socket_cookie != 0 {
                match maps.delete_flow(&make_udp_flow_key(&original)) {
                    Ok(()) => {}
                    Err(e) if e.0 == libc::ENOENT => {}
                    Err(e) => return Err(errno(e).cause("delete UDP flow cache")),
                }
            }
        } else if let Err(e) = found {
            if e.0 != libc::ENOENT {
                return Err(errno(e).cause("lookup UDP flow cache key"));
            }
        }
    }
    match maps.delete(map, &key) {
        Ok(()) => Ok(()),
        Err(e) if e.0 == libc::ENOENT => Ok(()),
        Err(e) => Err(errno(e).cause("delete redirect mapping")),
    }
}

/// :482-488 `recoveryCapacity`
pub fn recovery_capacity(udp_redirect_capacity: u32) -> u32 {
    udp_redirect_capacity.min(UDP_RECOVERY_MAP_CAPACITY)
}

/// S7 :415-480 `SweepUDPRecovery`
pub fn sweep_udp_recovery<M: CgroupSocketMaps + ?Sized>(
    state: &mut CgroupSocketState,
    maps: Option<&M>,
    max_idle: Duration,
    fallback_budget: u32,
    now_ns: u64,
) -> Result<UdpRecoverySweepResult, TcError> {
    if max_idle.is_zero() || fallback_budget == 0 {
        return Err(errno(Errno(libc::EINVAL)));
    }
    let maps = maps.ok_or_else(closed)?;
    let source = maps.recovery_source().ok_or_else(closed)?;
    let capacity = recovery_capacity(state.udp_redirect_capacity);
    let max_idle_ns = u64::try_from(max_idle.as_nanos()).unwrap_or(u64::MAX);
    if now_ns <= max_idle_ns {
        return Ok(UdpRecoverySweepResult {
            usage: MapUsage { capacity, entries: 0 },
            complete: true,
            ..Default::default()
        });
    }
    let stale_before = now_ns - max_idle_ns;
    let store = &mut state.recovery;
    store.candidates.clear();
    let candidates = &mut store.candidates;
    let scan = store.scratch.scan_source(Some(source), capacity, fallback_budget, |key, value: OriginalDst| {
        if value.created_at_ns != 0 && value.created_at_ns <= stale_before {
            candidates.push(RecoveryEntry { key, value });
        }
    });
    let restarted = match &scan {
        Ok(r) => r.restarted,
        Err((r, _)) => r.restarted,
    };
    if restarted {
        store.removed = 0;
    }
    let scan: MapScanResult = scan.map_err(|(_, e)| errno(e))?;
    let mut result = UdpRecoverySweepResult {
        scanned: scan.scanned,
        complete: scan.complete,
        usage: MapUsage { capacity, entries: 0 },
        removed: 0,
    };
    for entry in &store.candidates {
        let current = match maps.lookup(SocketMap::UdpRecovery, &entry.key) {
            Ok(v) => v,
            Err(e) if e.0 == libc::ENOENT => continue,
            Err(e) => return Err(errno(e)),
        };
        if current != entry.value {
            continue;
        }
        match maps.delete(SocketMap::UdpRecovery, &entry.key) {
            Ok(()) => {}
            Err(e) if e.0 == libc::ENOENT => {}
            Err(e) => return Err(errno(e)),
        }
        result.removed += 1;
        store.removed += 1;
    }
    if result.complete {
        result.usage.entries = scan.entries - scan.entries.min(store.removed);
        store.removed = 0;
    }
    Ok(result)
}

// ---------------------------------------------------------------------------------------------
// production maps
// ---------------------------------------------------------------------------------------------

/// A plain-layout wrapper so the ABI structs go through the raw map calls (they have no padding:
/// see the size asserts in `core_ebpf_abi::abi`).
#[repr(transparent)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub(crate) struct Raw<T>(pub(crate) T);

// SAFETY: repr(transparent) over #[repr(C)] structs of integers and byte arrays without padding.
unsafe impl core_ebpf_maps::Plain for Raw<ListenerKey> {}
// SAFETY: as above (40 bytes, no padding).
unsafe impl core_ebpf_maps::Plain for Raw<OriginalDst> {}
// SAFETY: as above.
unsafe impl core_ebpf_maps::Plain for Raw<UdpFlowKey> {}
// SAFETY: as above.
unsafe impl core_ebpf_maps::Plain for Raw<UdpTokenReverseValue> {}
// SAFETY: as above.
unsafe impl core_ebpf_maps::Plain for Raw<UdpPeerValue> {}

use core_ebpf_maps::MapFd;

/// The recovery map as a [`ScanSource`] of the ABI types.
pub struct RecoveryScan(pub MapFd);

impl ScanSource<ListenerKey, OriginalDst> for RecoveryScan {
    fn batch_lookup(
        &self,
        cursor: &mut core_ebpf_maps::BatchCursor,
        keys: &mut [ListenerKey],
        values: &mut [OriginalDst],
    ) -> (u32, Result<(), Errno>) {
        // SAFETY: Raw<T> is repr(transparent) over T.
        let keys = unsafe { std::slice::from_raw_parts_mut(keys.as_mut_ptr().cast::<Raw<ListenerKey>>(), keys.len()) };
        // SAFETY: as above.
        let values =
            unsafe { std::slice::from_raw_parts_mut(values.as_mut_ptr().cast::<Raw<OriginalDst>>(), values.len()) };
        core_ebpf_maps::sys::batch_lookup(&self.0, cursor, keys, values)
    }
    fn next_key(&self, current: Option<&ListenerKey>, next: &mut ListenerKey) -> Result<(), Errno> {
        let cur = current.map(|c| Raw(*c));
        let mut n = Raw(*next);
        self.0.next_key(cur.as_ref(), &mut n)?;
        *next = n.0;
        Ok(())
    }
    fn lookup(&self, key: &ListenerKey, value: &mut OriginalDst) -> Result<(), Errno> {
        let mut v = Raw(*value);
        self.0.lookup(&Raw(*key), &mut v)?;
        *value = v.0;
        Ok(())
    }
}

/// A borrowed map of ABI keys and values as a [`ScanSource`] (A3 RC: the reclaim scans of the
/// UDP redirect and token maps, cgroup_udp_reclaim.go:111-131).
pub struct AbiScan<'a>(pub &'a MapFd);

impl ScanSource<ListenerKey, OriginalDst> for AbiScan<'_> {
    fn batch_lookup(
        &self,
        cursor: &mut core_ebpf_maps::BatchCursor,
        keys: &mut [ListenerKey],
        values: &mut [OriginalDst],
    ) -> (u32, Result<(), Errno>) {
        // SAFETY: Raw<T> is repr(transparent) over T.
        let keys = unsafe { std::slice::from_raw_parts_mut(keys.as_mut_ptr().cast::<Raw<ListenerKey>>(), keys.len()) };
        // SAFETY: as above.
        let values =
            unsafe { std::slice::from_raw_parts_mut(values.as_mut_ptr().cast::<Raw<OriginalDst>>(), values.len()) };
        core_ebpf_maps::sys::batch_lookup(self.0, cursor, keys, values)
    }
    fn next_key(&self, current: Option<&ListenerKey>, next: &mut ListenerKey) -> Result<(), Errno> {
        let cur = current.map(|c| Raw(*c));
        let mut n = Raw(*next);
        self.0.next_key(cur.as_ref(), &mut n)?;
        *next = n.0;
        Ok(())
    }
    fn lookup(&self, key: &ListenerKey, value: &mut OriginalDst) -> Result<(), Errno> {
        let mut v = Raw(*value);
        self.0.lookup(&Raw(*key), &mut v)?;
        *value = v.0;
        Ok(())
    }
}

impl ScanSource<u64, ListenerKey> for AbiScan<'_> {
    fn batch_lookup(
        &self,
        cursor: &mut core_ebpf_maps::BatchCursor,
        keys: &mut [u64],
        values: &mut [ListenerKey],
    ) -> (u32, Result<(), Errno>) {
        // SAFETY: Raw<T> is repr(transparent) over T.
        let values =
            unsafe { std::slice::from_raw_parts_mut(values.as_mut_ptr().cast::<Raw<ListenerKey>>(), values.len()) };
        core_ebpf_maps::sys::batch_lookup(self.0, cursor, keys, values)
    }
    fn next_key(&self, current: Option<&u64>, next: &mut u64) -> Result<(), Errno> {
        self.0.next_key(current, next)
    }
    fn lookup(&self, key: &u64, value: &mut ListenerKey) -> Result<(), Errno> {
        let mut v = Raw(*value);
        self.0.lookup(key, &mut v)?;
        *value = v.0;
        Ok(())
    }
}

/// [`CgroupSocketMaps`] over the runtime's maps (descriptors taken once when the runtime is made).
pub struct ProdSocketMaps {
    pub tcp_redirect: MapFd,
    pub udp_redirect: MapFd,
    pub udp_recovery: RecoveryScan,
    pub udp_flow: Option<MapFd>,
    pub udp_token: MapFd,
    pub udp_token_reverse: MapFd,
    pub udp_peer: Option<MapFd>,
}

impl ProdSocketMaps {
    fn fd(&self, map: SocketMap) -> &MapFd {
        match map {
            SocketMap::TcpRedirect => &self.tcp_redirect,
            SocketMap::UdpRedirect => &self.udp_redirect,
            SocketMap::UdpRecovery => &self.udp_recovery.0,
        }
    }
}

fn missing() -> Errno {
    Errno(libc::EBADF)
}

impl CgroupSocketMaps for ProdSocketMaps {
    fn lookup(&self, map: SocketMap, key: &ListenerKey) -> Result<OriginalDst, Errno> {
        let mut v = Raw::<OriginalDst>::default();
        self.fd(map).lookup(&Raw(*key), &mut v)?;
        Ok(v.0)
    }
    fn consume(
        &self,
        map: SocketMap,
        key: &ListenerKey,
        support: &CommandSupport,
    ) -> Result<(bool, OriginalDst), Errno> {
        let mut v = Raw::<OriginalDst>::default();
        let consumed = core_ebpf_maps::consume_map_element(support, self.fd(map), &Raw(*key), &mut v)?;
        Ok((consumed, v.0))
    }
    fn update(&self, map: SocketMap, key: &ListenerKey, value: &OriginalDst, flags: u64) -> Result<(), Errno> {
        self.fd(map).update(&Raw(*key), &Raw(*value), flags)
    }
    fn delete(&self, map: SocketMap, key: &ListenerKey) -> Result<(), Errno> {
        self.fd(map).delete(&Raw(*key))
    }
    fn has_flow_map(&self) -> bool {
        self.udp_flow.is_some()
    }
    fn delete_flow(&self, key: &UdpFlowKey) -> Result<(), Errno> {
        self.udp_flow.as_ref().ok_or_else(missing)?.delete(&Raw(*key))
    }
    fn has_peer_map(&self) -> bool {
        self.udp_peer.is_some()
    }
    fn token_reverse(&self, key: &ListenerKey) -> Result<UdpTokenReverseValue, Errno> {
        let mut v = Raw::<UdpTokenReverseValue>::default();
        self.udp_token_reverse.lookup(&Raw(*key), &mut v)?;
        Ok(v.0)
    }
    fn token(&self, cookie: u64) -> Result<ListenerKey, Errno> {
        let mut v = Raw::<ListenerKey>::default();
        self.udp_token.lookup(&cookie, &mut v)?;
        Ok(v.0)
    }
    fn peer(&self, cookie: u64) -> Result<UdpPeerValue, Errno> {
        let mut v = Raw::<UdpPeerValue>::default();
        self.udp_peer.as_ref().ok_or_else(missing)?.lookup(&cookie, &mut v)?;
        Ok(v.0)
    }
    fn recovery_source(&self) -> Option<&dyn ScanSource<ListenerKey, OriginalDst>> {
        Some(&self.udp_recovery)
    }
}

/// The runtime's maps for the queries (cgroup_maps.go:183-191): a missing map is
/// `missing eBPF map <name>`.
pub fn prod_socket_maps(mut fd: impl FnMut(&str) -> Option<Result<MapFd, TcError>>) -> Result<ProdSocketMaps, TcError> {
    let mut need = |name: &str| fd(name).unwrap_or_else(|| Err(TcError::kernel(format!("missing eBPF map {name}"))));
    let tcp_redirect = need("cgroup_tcp_redirect")?;
    let udp_redirect = need("cgroup_udp_redirect")?;
    let udp_recovery = RecoveryScan(need("cgroup_udp_recovery")?);
    let udp_flow = Some(need("cgroup_udp_flow")?);
    let udp_token = need("cgroup_udp_token")?;
    let udp_token_reverse = need("cgroup_udp_token_reverse")?;
    let udp_peer = fd("cgroup_udp_peer").transpose()?;
    Ok(ProdSocketMaps { tcp_redirect, udp_redirect, udp_recovery, udp_flow, udp_token, udp_token_reverse, udp_peer })
}

// ---------------------------------------------------------------------------------------------
// the backend handle (`*CgroupBackend` methods)
// ---------------------------------------------------------------------------------------------

use crate::cgroup_lifecycle::{CgroupBackend, CgroupBackendState};
use crate::cgroup_runtime_prod::ProdCgroupRuntime;

/// The runtime's state and maps, or EBADF for a closed backend; a runtime whose object lacks one
/// of the maps answers that error.
fn runtime_parts(s: &mut CgroupBackendState<ProdCgroupRuntime>) -> Result<(u32, &mut ProdCgroupRuntime), TcError> {
    let generation = s.network.network_generation;
    let rt = s.network.runtime.as_mut().ok_or_else(closed)?;
    rt.socket_maps()?;
    Ok((generation, rt))
}

impl CgroupBackend<ProdCgroupRuntime> {
    /// S1 :16-18 `LookupOriginal`
    pub fn lookup_original(&self, protocol: u8, listener: SocketAddr) -> Result<OriginalDestination, TcError> {
        self.with_state(|s| {
            let (_, rt) = runtime_parts(s)?;
            lookup_original(&rt.socket, Some(rt.socket_maps()?), protocol, listener, false)
        })
    }

    /// S1 :20-22 `TakeOriginal`
    pub fn take_original(&self, protocol: u8, listener: SocketAddr) -> Result<OriginalDestination, TcError> {
        self.with_state(|s| {
            let (_, rt) = runtime_parts(s)?;
            lookup_original(&rt.socket, Some(rt.socket_maps()?), protocol, listener, true)
        })
    }

    /// S2 :57-107 `RecoverUDPOriginal`
    pub fn recover_udp_original(&self, listener: SocketAddr) -> Result<OriginalDestination, TcError> {
        self.with_recovery_and_state(|s| {
            let (_, rt) = runtime_parts(s)?;
            recover_udp_original(&rt.socket, Some(rt.socket_maps()?), listener)
        })
    }

    /// S3 :113-156 `DeleteUDPRecovery`
    pub fn delete_udp_recovery(
        &self,
        listener: SocketAddr,
        socket_cookie: u64,
        network_generation: u32,
        released_at_ns: u64,
    ) -> Result<bool, TcError> {
        if socket_cookie == 0 {
            return Err(errno(Errno(libc::EINVAL)));
        }
        self.with_recovery_and_state(|s| {
            let (generation, rt) = runtime_parts(s)?;
            delete_udp_recovery(
                Some(rt.socket_maps()?),
                generation,
                listener,
                socket_cookie,
                network_generation,
                released_at_ns,
            )
        })
    }

    /// S4 :187-284 `RecoverConnectedUDPOriginal`
    pub fn recover_connected_udp_original(&self, listener: SocketAddr) -> Result<OriginalDestination, TcError> {
        self.with_recovery_and_state(|s| {
            let (generation, rt) = runtime_parts(s)?;
            recover_connected_udp_original(&rt.socket, Some(rt.socket_maps()?), generation, listener)
        })
    }

    /// S5 :286-343 `ReserveUDPReplyRedirect`
    pub fn reserve_udp_reply_redirect(&self, destination: SocketAddr, listener_port: u16) -> Result<IpAddr, TcError> {
        self.with_state(|s| {
            let (_, rt) = runtime_parts(s)?;
            reserve_udp_reply_redirect(&rt.socket, Some(rt.socket_maps()?), destination, listener_port)
        })
    }

    /// S6 :350-401 `DeleteRedirect`
    pub fn delete_redirect(&self, protocol: u8, listener: SocketAddr) -> Result<(), TcError> {
        self.with_state(|s| {
            let (_, rt) = runtime_parts(s)?;
            delete_redirect(Some(rt.socket_maps()?), protocol, listener, monotonic_now_ns)
        })
    }

    /// S7 :415-480 `SweepUDPRecovery`
    pub fn sweep_udp_recovery(
        &self,
        max_idle: Duration,
        fallback_budget: u32,
    ) -> Result<UdpRecoverySweepResult, TcError> {
        if max_idle.is_zero() || fallback_budget == 0 {
            return Err(errno(Errno(libc::EINVAL)));
        }
        self.with_recovery_and_state(|s| {
            let (_, rt) = runtime_parts(s)?;
            let (socket, maps) = rt.socket_parts()?;
            sweep_udp_recovery(socket, Some(maps), max_idle, fallback_budget, monotonic_now_ns())
        })
    }
}

#[cfg(test)]
#[path = "cgroup_socket_tests.rs"]
mod tests;
