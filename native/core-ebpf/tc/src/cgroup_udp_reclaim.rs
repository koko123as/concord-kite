//! A3 RC: the cgroup backend's UDP cleanup modes and the reclaim of released UDP sockets, sing-ebpf
//! 57b271b `internal/core/cgroup_udp_reclaim.go` (`ReclaimDestroyedUDPSocket` 40-66,
//! `ReclaimReleasedUDPSockets` 68-75, `reclaimReleasedUDPSockets` 77-177,
//! `reclaimReleasedUDPSocketLocked` 179-226), `cgroup_recovery_store.go` (the reclaim part:
//! `beginReclaimCandidates` 50-58, `addReclaimCandidate` 60-70, `finishReclaimTraversal` 72-85),
//! `cgroup_runtime.go` (`UDPCleanupMode` 283-290, `UDPStorageMode` 307-320,
//! `cgroupUDPCleanupModeLocked` 470-482) and `socket_diag.go` (`collectLiveUDPSocketCookiesMeasured`
//! 41-67, `udpSocketDiagUnavailable` 69-71, `inspectNetworkNamespaces` 78-101,
//! `dumpLiveUDPSocketCookies` 103-128, `dumpSocketDiag` 130-164, `encodeInetDiagDumpRequest`
//! 166-177, `parseInetDiagMessages` 179-230).
//!
//! The reclaim runs only in the `lru_fallback` cleanup mode (no socket-release program): a UDP
//! socket that closed leaves its token, token owner and redirect behind, which the periodic
//! recovery maintenance (`core_ebpf_config::udp_recovery` UR4 / UR16) hands back here.
//!
//! Behaviour list (one test each, in `cgroup_udp_reclaim_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | RC1 | cleanup mode: no runtime / no UDP `disabled`; no socket release support `lru_fallback`; no socket-release program `invalid`; else `socket_release` | cgroup_runtime.go:470-482 |
//! | RC2 | storage mode: no runtime / no UDP `disabled`; SK_STORAGE `socket_storage`; else `lru` | cgroup_runtime.go:307-320 |
//! | RC3 | `ReclaimDestroyedUDPSocket`: cookie 0 or all ones EINVAL; closed EBADF; not `lru_fallback` EOPNOTSUPP; no token false; a token lookup error `lookup destroyed UDP socket token: …`; else RC6 | cgroup_udp_reclaim.go:40-66 |
//! | RC4 | `reclaimReleasedUDPSockets`: closed EBADF; budget 0 EINVAL; not `lru_fallback` a complete `not_required` result; missing maps EBADF; the redirect scan (until done) then the token scan with the budget left (until done) collect deduplicated candidates (cookie 0 skipped); a restarted scan zeroes its reclaimed count; the result counts both scans and the duplicates, complete when both are done (which re-arms both); no candidate ends there; else live sockets are collected (`collect live UDP sockets: …`), a skip reason ends it complete; each candidate whose cookie is not live is reclaimed (RC6), a failure ends it; the usage comes from the traversal finish | cgroup_udp_reclaim.go:77-177 |
//! | RC5 | candidates and usage: duplicates counted per traversal; the redirect usage is kept from a complete redirect scan (minus reclaimed) until the token scan completes, which answers the larger of both and resets; an incomplete token scan answers zero usage | cgroup_recovery_store.go:50-85 |
//! | RC6 | `reclaimReleasedUDPSocketLocked`: the token of the cookie is deleted when it still names the key; the token owner of the key when it still names the cookie; the redirect of the key, when it still carries the cookie, is copied into the recovery map stamped now, its flow cache entry dropped and the redirect deleted; ENOENT on deletes is fine; each failure has its cause text | cgroup_udp_reclaim.go:179-226 |
//! | RC7 | live sockets: a foreign network namespace in /proc answers `foreign_network_namespace`; the sock_diag dump of UDP and UDP-Lite for IPv4 and IPv6 collects the cookies (UDP-Lite ENOENT skipped); ENOENT / EPROTONOSUPPORT answer `socket_diag_unavailable` | socket_diag.go:41-128 |
//! | RC8 | the dump request (SOCK_DIAG_BY_FAMILY, REQUEST\|DUMP, all states) and the reply parse: bad lengths EBADMSG, OVERRUN ENOBUFS, other sequences skipped, DUMP_INTR EINTR, DONE / ERROR with a negative status that errno, a short ERROR EBADMSG, a short socket record EBADMSG, the cookie at offset 44 | socket_diag.go:130-230 |

use std::collections::HashSet;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use std::time::{Duration, Instant};

use core_ebpf_abi::abi::{ListenerKey, OriginalDst, UdpFlowKey, UdpTokenReverseValue};
use core_ebpf_config::maintenance::MapUsage;
use core_ebpf_config::udp_recovery::{
    UdpSocketLivenessWork, UdpSocketReclaimResult, UDP_SOCKET_RECLAIM_DIAG_UNAVAILABLE,
    UDP_SOCKET_RECLAIM_FOREIGN_NAMESPACE, UDP_SOCKET_RECLAIM_NOT_REQUIRED,
};
use core_ebpf_maps::{Errno, MapScanResult, MapScanScratch, ScanSource};

use crate::cgroup_program::CgroupLoadState;
use crate::cgroup_socket::{make_udp_flow_key, monotonic_now_ns};
use crate::TcError;

/// cgroup_backend.go:38-41
pub const CGROUP_UDP_CLEANUP_DISABLED: &str = "disabled";
pub const CGROUP_UDP_CLEANUP_SOCKET_RELEASE: &str = "socket_release";
pub const CGROUP_UDP_CLEANUP_LRU_FALLBACK: &str = "lru_fallback";
pub const CGROUP_UDP_CLEANUP_INVALID: &str = "invalid";

/// RC1: cgroup_runtime.go:470-482 `cgroupUDPCleanupModeLocked`; `socket_release_program` is
/// `programs[cgroupProgramSocketRelease] != nil`.
pub fn cgroup_udp_cleanup_mode(load: Option<&CgroupLoadState>, socket_release_program: bool) -> &'static str {
    match load {
        Some(l) if l.enable_udp => {
            if !l.socket_release_supported {
                CGROUP_UDP_CLEANUP_LRU_FALLBACK
            } else if !socket_release_program {
                CGROUP_UDP_CLEANUP_INVALID
            } else {
                CGROUP_UDP_CLEANUP_SOCKET_RELEASE
            }
        }
        _ => CGROUP_UDP_CLEANUP_DISABLED,
    }
}

/// RC2: cgroup_runtime.go:307-320 `UDPStorageMode`.
pub fn cgroup_udp_storage_mode(load: Option<&CgroupLoadState>) -> &'static str {
    match load {
        Some(l) if l.enable_udp => {
            if l.sk_storage {
                "socket_storage"
            } else {
                "lru"
            }
        }
        _ => "disabled",
    }
}

fn errno(e: Errno) -> TcError {
    TcError::kernel(e.to_string()).with_errno(Some(e.0))
}

fn errno_cause(e: Errno, message: &str) -> TcError {
    errno(e).cause(message)
}

fn closed() -> TcError {
    TcError::closed().with_errno(Some(libc::EBADF))
}

/// The maps the reclaim touches (the backend's `udp_token_map_fd`, `udp_token_reverse_map_fd`,
/// `udpRedirectMapFD`, `udpRecoveryMapFD`, `udpFlowMapFD` and the two maps it scans).
pub trait ReclaimMaps {
    fn token(&self, cookie: u64) -> Result<ListenerKey, Errno>;
    fn delete_token(&self, cookie: u64) -> Result<(), Errno>;
    fn token_reverse(&self, key: &ListenerKey) -> Result<UdpTokenReverseValue, Errno>;
    fn delete_token_reverse(&self, key: &ListenerKey) -> Result<(), Errno>;
    fn redirect(&self, key: &ListenerKey) -> Result<OriginalDst, Errno>;
    fn delete_redirect(&self, key: &ListenerKey) -> Result<(), Errno>;
    /// `updateMap(udpRecoveryMapFD, key, value)` (BPF_ANY)
    fn put_recovery(&self, key: &ListenerKey, value: &OriginalDst) -> Result<(), Errno>;
    /// `udpFlowMapFD >= 0`
    fn has_flow_map(&self) -> bool;
    fn delete_flow(&self, key: &UdpFlowKey) -> Result<(), Errno>;
    /// `maps["cgroup_udp_redirect"] != nil && maps["cgroup_udp_token"] != nil`
    fn has_scan_maps(&self) -> bool;
    /// `redirectScratch.scan(redirectMap, …)`
    fn scan_redirects(
        &self,
        scratch: &mut MapScanScratch<ListenerKey, OriginalDst>,
        capacity: u32,
        budget: u32,
        visit: &mut dyn FnMut(ListenerKey, OriginalDst),
    ) -> Result<MapScanResult, (MapScanResult, Errno)>;
    /// `tokenScratch.scan(tokenMap, …)`
    fn scan_tokens(
        &self,
        scratch: &mut MapScanScratch<u64, ListenerKey>,
        capacity: u32,
        budget: u32,
        visit: &mut dyn FnMut(u64, ListenerKey),
    ) -> Result<MapScanResult, (MapScanResult, Errno)>;
}

/// `udpReclaimCandidate`
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ReclaimCandidate {
    pub key: ListenerKey,
    pub cookie: u64,
}

/// The reclaim part of `cgroupRecoveryStore` (cgroup_recovery_store.go:16-26), reset with the
/// runtime.
#[derive(Default)]
pub struct ReclaimStore {
    redirect_scratch: MapScanScratch<ListenerKey, OriginalDst>,
    token_scratch: MapScanScratch<u64, ListenerKey>,
    pub candidates: Vec<ReclaimCandidate>,
    candidate_set: HashSet<ReclaimCandidate>,
    live_sockets: HashSet<u64>,
    pub redirect_reclaimed: u32,
    pub token_reclaimed: u32,
    pub duplicates: u32,
    pub redirect_scan_done: bool,
    pub token_scan_done: bool,
    redirect_scan_usage: MapUsage,
}

impl ReclaimStore {
    /// RC5: cgroup_recovery_store.go:50-58 `beginReclaimCandidates`.
    pub fn begin_candidates(&mut self) {
        self.candidates.clear();
        self.candidate_set.clear();
        self.duplicates = 0;
    }

    /// RC5: cgroup_recovery_store.go:60-70 `addReclaimCandidate`.
    pub fn add_candidate(&mut self, candidate: ReclaimCandidate) {
        if candidate.cookie == 0 {
            return;
        }
        if !self.candidate_set.insert(candidate) {
            self.duplicates += 1;
            return;
        }
        self.candidates.push(candidate);
    }

    /// RC5: cgroup_recovery_store.go:72-85 `finishReclaimTraversal`.
    pub fn finish_traversal(&mut self, redirect: &MapScanResult, token: &MapScanResult, capacity: u32) -> MapUsage {
        if redirect.complete {
            self.redirect_scan_usage =
                MapUsage { entries: redirect.entries - redirect.entries.min(self.redirect_reclaimed), capacity };
            self.redirect_reclaimed = 0;
        }
        if token.complete {
            let entries = token.entries - token.entries.min(self.token_reclaimed);
            let usage = MapUsage { entries: self.redirect_scan_usage.entries.max(entries), capacity };
            self.token_reclaimed = 0;
            self.redirect_scan_usage = MapUsage::default();
            return usage;
        }
        MapUsage::default()
    }
}

/// RC6: cgroup_udp_reclaim.go:179-226 `reclaimReleasedUDPSocketLocked`.
pub fn reclaim_released_udp_socket<M: ReclaimMaps + ?Sized>(
    maps: &M,
    store: &mut ReclaimStore,
    key: &ListenerKey,
    cookie: u64,
    now_ns: impl FnOnce() -> u64,
) -> Result<bool, TcError> {
    let enoent = |e: &Errno| e.0 == libc::ENOENT;
    let mut reclaimed = false;
    match maps.token(cookie) {
        Ok(token) if token == *key => {
            if let Err(e) = maps.delete_token(cookie) {
                if !enoent(&e) {
                    return Err(errno_cause(e, "delete released UDP token"));
                }
            }
            store.token_reclaimed += 1;
            reclaimed = true;
        }
        Ok(_) => {}
        Err(e) if enoent(&e) => {}
        Err(e) => return Err(errno_cause(e, "lookup released UDP token")),
    }
    match maps.token_reverse(key) {
        Ok(reverse) if reverse.socket_cookie == cookie => {
            if let Err(e) = maps.delete_token_reverse(key) {
                if !enoent(&e) {
                    return Err(errno_cause(e, "delete released UDP token owner"));
                }
            }
            reclaimed = true;
        }
        Ok(_) => {}
        Err(e) if enoent(&e) => {}
        Err(e) => return Err(errno_cause(e, "lookup released UDP token owner")),
    }
    let original = match maps.redirect(key) {
        Err(e) if enoent(&e) => return Ok(reclaimed),
        Ok(o) if o.socket_cookie != cookie => return Ok(reclaimed),
        Err(e) => return Err(errno_cause(e, "lookup released UDP redirect")),
        Ok(o) => o,
    };
    let mut recovery = original;
    recovery.created_at_ns = now_ns();
    maps.put_recovery(key, &recovery).map_err(|e| errno_cause(e, "retain recoverable UDP original destination"))?;
    if maps.has_flow_map() {
        if let Err(e) = maps.delete_flow(&make_udp_flow_key(&original)) {
            if !enoent(&e) {
                return Err(errno_cause(e, "delete released UDP flow cache"));
            }
        }
    }
    if let Err(e) = maps.delete_redirect(key) {
        if !enoent(&e) {
            return Err(errno_cause(e, "delete released UDP redirect"));
        }
    }
    store.redirect_reclaimed += 1;
    Ok(true)
}

/// RC3: cgroup_udp_reclaim.go:40-66 `ReclaimDestroyedUDPSocket` past the closed check; `mode` is
/// the cleanup mode (RC1).
pub fn reclaim_destroyed_udp_socket<M: ReclaimMaps + ?Sized>(
    maps: Option<&M>,
    store: &mut ReclaimStore,
    mode: &str,
    cookie: u64,
) -> Result<bool, TcError> {
    if cookie == 0 || cookie == u64::MAX {
        return Err(TcError::invalid("invalid argument").with_errno(Some(libc::EINVAL)));
    }
    let maps = maps.ok_or_else(closed)?;
    if mode != CGROUP_UDP_CLEANUP_LRU_FALLBACK {
        return Err(TcError::kernel("operation not supported").with_errno(Some(libc::EOPNOTSUPP)));
    }
    let key = match maps.token(cookie) {
        Ok(k) => k,
        Err(e) if e.0 == libc::ENOENT => return Ok(false),
        Err(e) => return Err(errno_cause(e, "lookup destroyed UDP socket token")),
    };
    reclaim_released_udp_socket(maps, store, &key, cookie, monotonic_now_ns)
}

/// RC7's answer: a skip reason (empty for none) or the error.
pub type CollectLive<'a> = dyn FnMut(&mut HashSet<u64>) -> Result<String, String> + 'a;

/// RC4: cgroup_udp_reclaim.go:77-177 `reclaimReleasedUDPSockets` past the closed check.
/// `capacity` is `mapCapacity.UDPRedirect`. The result is kept with the error (Go's named result).
pub fn reclaim_released_udp_sockets<M: ReclaimMaps + ?Sized>(
    maps: Option<&M>,
    store: &mut ReclaimStore,
    mode: &str,
    capacity: u32,
    budget: u32,
    collect: &mut CollectLive<'_>,
    now_ns: &dyn Fn() -> u64,
) -> (UdpSocketReclaimResult, Result<(), TcError>) {
    let fail = |e: TcError| (UdpSocketReclaimResult::default(), Err(e));
    if budget == 0 {
        // Go checks the budget before the lock; a nil backend is EBADF first (both errors)
        return fail(TcError::invalid("invalid argument").with_errno(Some(libc::EINVAL)));
    }
    let Some(maps) = maps else { return fail(closed()) };
    if mode != CGROUP_UDP_CLEANUP_LRU_FALLBACK {
        return (
            UdpSocketReclaimResult {
                complete: true,
                skipped: UDP_SOCKET_RECLAIM_NOT_REQUIRED.into(),
                ..Default::default()
            },
            Ok(()),
        );
    }
    if !maps.has_scan_maps() {
        return fail(closed());
    }
    store.begin_candidates();
    let mut redirect_scan = MapScanResult::default();
    if !store.redirect_scan_done {
        let mut found = Vec::new();
        match maps.scan_redirects(&mut store.redirect_scratch, capacity, budget, &mut |k, v| {
            found.push(ReclaimCandidate { key: k, cookie: v.socket_cookie })
        }) {
            Ok(r) => redirect_scan = r,
            Err((_, e)) => return fail(errno_cause(e, "scan UDP redirect state")),
        }
        for c in found {
            store.add_candidate(c);
        }
        store.redirect_scan_done = redirect_scan.complete;
    }
    let mut token_scan = MapScanResult::default();
    let remaining = budget - budget.min(redirect_scan.scanned);
    if remaining > 0 && !store.token_scan_done {
        let mut found = Vec::new();
        match maps.scan_tokens(&mut store.token_scratch, capacity, remaining, &mut |cookie, key| {
            found.push(ReclaimCandidate { key, cookie })
        }) {
            Ok(r) => token_scan = r,
            Err((_, e)) => return fail(errno_cause(e, "scan UDP token state")),
        }
        for c in found {
            store.add_candidate(c);
        }
        store.token_scan_done = token_scan.complete;
    }
    if redirect_scan.restarted {
        store.redirect_reclaimed = 0;
    }
    if token_scan.restarted {
        store.token_reclaimed = 0;
    }
    let mut result = UdpSocketReclaimResult {
        scanned: redirect_scan.scanned + token_scan.scanned,
        duplicates: store.duplicates,
        complete: store.redirect_scan_done && store.token_scan_done,
        ..Default::default()
    };
    if result.complete {
        store.redirect_scan_done = false;
        store.token_scan_done = false;
    }
    let outcome = (|| {
        if store.candidates.is_empty() {
            return Ok(());
        }
        let mut live = std::mem::take(&mut store.live_sockets);
        let skipped = collect(&mut live);
        store.live_sockets = live;
        let skipped = skipped.map_err(|e| TcError::kernel(e).cause("collect live UDP sockets"))?;
        if !skipped.is_empty() {
            result.skipped = skipped;
            result.complete = true;
            return Ok(());
        }
        let candidates = store.candidates.clone();
        for candidate in candidates {
            if store.live_sockets.contains(&candidate.cookie) {
                continue;
            }
            if reclaim_released_udp_socket(maps, store, &candidate.key, candidate.cookie, now_ns)? {
                result.reclaimed += 1;
            }
        }
        Ok(())
    })();
    // the deferred usage (cgroup_udp_reclaim.go:142-144)
    result.usage = store.finish_traversal(&redirect_scan, &token_scan, capacity);
    (result, outcome)
}

// ---------------------------------------------------------------------------------------------
// RC7 / RC8: socket_diag.go
// ---------------------------------------------------------------------------------------------

const NLMSG_HDRLEN: usize = 16;
const NLMSG_ALIGNTO: usize = 4;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLMSG_OVERRUN: u16 = 4;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_DUMP: u16 = 0x300;
const NLM_F_DUMP_INTR: u16 = 0x10;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const INET_DIAG_REQUEST_SIZE: usize = 56;
const INET_DIAG_MESSAGE_MINIMUM_SIZE: usize = 72;
const INET_DIAG_MESSAGE_COOKIE_OFFSET: usize = 44;
const INET_DIAG_ALL_STATES: u32 = 0xffff_ffff;
const SOCKET_DIAG_RECEIVE_BUFFER_SIZE: usize = 64 << 10;
const SOCKET_DIAG_DUMP_TIMEOUT: Duration = Duration::from_secs(2);

/// RC8: socket_diag.go:166-177 `encodeInetDiagDumpRequest`.
pub fn encode_inet_diag_dump_request(sequence: u32, family: u8, protocol: u8) -> Vec<u8> {
    let mut m = vec![0u8; NLMSG_HDRLEN + INET_DIAG_REQUEST_SIZE];
    let len = m.len() as u32;
    m[0..4].copy_from_slice(&len.to_ne_bytes());
    m[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    m[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    m[8..12].copy_from_slice(&sequence.to_ne_bytes());
    let r = &mut m[NLMSG_HDRLEN..];
    r[0] = family;
    r[1] = protocol;
    r[4..8].copy_from_slice(&INET_DIAG_ALL_STATES.to_ne_bytes());
    m
}

fn u16_at(d: &[u8], at: usize) -> u16 {
    u16::from_ne_bytes([d[at], d[at + 1]])
}
fn u32_at(d: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes([d[at], d[at + 1], d[at + 2], d[at + 3]])
}

/// RC8: socket_diag.go:179-230 `parseInetDiagMessages`: `(done, errno)`.
pub fn parse_inet_diag_messages(mut data: &[u8], sequence: u32, live: &mut HashSet<u64>) -> (bool, Option<i32>) {
    while data.len() >= NLMSG_HDRLEN {
        let length = u32_at(data, 0) as usize;
        if length < NLMSG_HDRLEN || length > data.len() {
            return (false, Some(libc::EBADMSG));
        }
        let message_type = u16_at(data, 4);
        let message_flags = u16_at(data, 6);
        let message_sequence = u32_at(data, 8);
        let payload = &data[NLMSG_HDRLEN..length];
        let aligned = ((length + NLMSG_ALIGNTO - 1) & !(NLMSG_ALIGNTO - 1)).min(data.len());
        let rest = &data[aligned..];
        if message_type == NLMSG_OVERRUN {
            return (false, Some(libc::ENOBUFS));
        }
        if message_sequence != sequence {
            data = rest;
            continue;
        }
        if message_flags & NLM_F_DUMP_INTR != 0 {
            return (false, Some(libc::EINTR));
        }
        match message_type {
            NLMSG_DONE => {
                if payload.len() >= 4 {
                    let status = u32_at(payload, 0) as i32;
                    if status < 0 {
                        return (true, Some(-status));
                    }
                }
                return (true, None);
            }
            NLMSG_ERROR => {
                if payload.len() < 4 {
                    return (true, Some(libc::EBADMSG));
                }
                let status = u32_at(payload, 0) as i32;
                if status < 0 {
                    return (true, Some(-status));
                }
            }
            SOCK_DIAG_BY_FAMILY => {
                if payload.len() < INET_DIAG_MESSAGE_MINIMUM_SIZE {
                    return (false, Some(libc::EBADMSG));
                }
                let cookie = u64::from(u32_at(payload, INET_DIAG_MESSAGE_COOKIE_OFFSET))
                    | (u64::from(u32_at(payload, INET_DIAG_MESSAGE_COOKIE_OFFSET + 4)) << 32);
                live.insert(cookie);
            }
            _ => {}
        }
        data = rest;
    }
    if !data.is_empty() {
        return (false, Some(libc::EBADMSG));
    }
    (false, None)
}

fn os_errno(e: std::io::Error) -> i32 {
    e.raw_os_error().unwrap_or(libc::EIO)
}

/// RC7: socket_diag.go:130-164 `dumpSocketDiag`.
fn dump_socket_diag(
    fd: &OwnedFd,
    buffer: &mut [u8],
    sequence: u32,
    family: u8,
    protocol: u8,
    live: &mut HashSet<u64>,
    deadline: Instant,
) -> Result<(), i32> {
    let request = encode_inet_diag_dump_request(sequence, family, protocol);
    // SAFETY: a zeroed sockaddr_nl is the kernel's address.
    let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    kernel.nl_family = libc::AF_NETLINK as u16;
    // SAFETY: the request and the address outlive the call.
    let n = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            request.as_ptr().cast(),
            request.len(),
            0,
            (&kernel as *const libc::sockaddr_nl).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as u32,
        )
    };
    if n < 0 {
        return Err(os_errno(std::io::Error::last_os_error()));
    }
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(libc::ETIMEDOUT);
        }
        let tv = libc::timeval {
            tv_sec: remaining.as_secs() as libc::time_t,
            tv_usec: remaining.subsec_micros() as libc::suseconds_t,
        };
        // SAFETY: tv lives across the call.
        let r = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&tv as *const libc::timeval).cast(),
                std::mem::size_of::<libc::timeval>() as u32,
            )
        };
        if r != 0 {
            return Err(os_errno(std::io::Error::last_os_error()));
        }
        // SAFETY: zeroed C structs filled by recvmsg.
        let mut sender: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        let mut iov = libc::iovec { iov_base: buffer.as_mut_ptr().cast(), iov_len: buffer.len() };
        // SAFETY: as above.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = (&mut sender as *mut libc::sockaddr_nl).cast();
        msg.msg_namelen = std::mem::size_of::<libc::sockaddr_nl>() as u32;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        // SAFETY: msg points at live buffers.
        let n = unsafe { libc::recvmsg(fd.as_raw_fd(), &mut msg, 0) };
        if n < 0 {
            let e = os_errno(std::io::Error::last_os_error());
            if e == libc::EINTR {
                continue;
            }
            // SO_RCVTIMEO answers EAGAIN (x/sys returns it as is)
            return Err(e);
        }
        if sender.nl_family != libc::AF_NETLINK as u16 || sender.nl_pid != 0 {
            return Err(libc::EBADMSG);
        }
        if msg.msg_flags & libc::MSG_TRUNC != 0 {
            return Err(libc::EMSGSIZE);
        }
        if n == 0 {
            return Err(libc::EIO);
        }
        let (done, err) = parse_inet_diag_messages(&buffer[..n as usize], sequence, live);
        if let Some(e) = err {
            return Err(e);
        }
        if done {
            return Ok(());
        }
    }
}

/// RC7: socket_diag.go:103-128 `dumpLiveUDPSocketCookies`; the error keeps its errno.
pub fn dump_live_udp_socket_cookies(live: &mut HashSet<u64>) -> Result<(), (Option<i32>, String)> {
    let errno_text = |e: i32| std::io::Error::from_raw_os_error(e).to_string();
    // SAFETY: plain socket(2).
    let raw = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, libc::NETLINK_SOCK_DIAG) };
    if raw < 0 {
        let e = os_errno(std::io::Error::last_os_error());
        return Err((Some(e), format!("open socket diagnostics: {}", errno_text(e))));
    }
    // SAFETY: a fresh descriptor this function owns.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: a zeroed sockaddr_nl binds to an auto-assigned port.
    let mut local: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    local.nl_family = libc::AF_NETLINK as u16;
    // SAFETY: the address outlives the call.
    if unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&local as *const libc::sockaddr_nl).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as u32,
        )
    } != 0
    {
        let e = os_errno(std::io::Error::last_os_error());
        return Err((Some(e), format!("bind socket diagnostics: {}", errno_text(e))));
    }
    let mut buffer = vec![0u8; SOCKET_DIAG_RECEIVE_BUFFER_SIZE];
    let deadline = Instant::now() + SOCKET_DIAG_DUMP_TIMEOUT;
    let mut sequence = 0u32;
    for family in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
        for protocol in [libc::IPPROTO_UDP as u8, libc::IPPROTO_UDPLITE as u8] {
            sequence += 1;
            match dump_socket_diag(&fd, &mut buffer, sequence, family, protocol, live, deadline) {
                Ok(()) => {}
                Err(e) if protocol == libc::IPPROTO_UDPLITE as u8 && e == libc::ENOENT => {}
                Err(e) => return Err((Some(e), format!("dump UDP sockets: {}", errno_text(e)))),
            }
        }
    }
    Ok(())
}

/// RC7: socket_diag.go:69-71 `udpSocketDiagUnavailable`.
pub fn udp_socket_diag_unavailable(errno: Option<i32>) -> bool {
    matches!(errno, Some(libc::ENOENT) | Some(libc::EPROTONOSUPPORT))
}

/// RC7: socket_diag.go:78-101 `inspectNetworkNamespaces` over `proc_root`; `reference` is the
/// (dev, ino) of this thread's namespace.
pub fn inspect_network_namespaces(
    proc_root: &std::path::Path,
    reference: (u64, u64),
    checks: &mut u32,
) -> Result<bool, String> {
    use std::os::unix::fs::MetadataExt;
    let entries = std::fs::read_dir(proc_root).map_err(|e| format!("enumerate processes: {e}"))?;
    for entry in entries {
        let Ok(entry) = entry else { continue };
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.parse::<u32>().is_err() {
            continue;
        }
        *checks += 1;
        match std::fs::metadata(proc_root.join(name).join("ns").join("net")) {
            Ok(m) => {
                if (m.dev(), m.ino()) != reference {
                    return Ok(true);
                }
            }
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT) | Some(libc::ESRCH)) => continue,
            Err(e) => return Err(format!("inspect network namespace of process {name}: {e}")),
        }
    }
    Ok(false)
}

/// RC7: socket_diag.go:41-67 `collectLiveUDPSocketCookiesMeasured` (the calling thread is a std
/// thread, so `LockOSThread` needs nothing).
pub fn collect_live_udp_socket_cookies_measured(
    live: &mut HashSet<u64>,
    work: &mut UdpSocketLivenessWork,
) -> Result<String, String> {
    use std::os::unix::fs::MetadataExt;
    let started = Instant::now();
    // SAFETY: gettid has no preconditions.
    let tid = unsafe { libc::syscall(libc::SYS_gettid) };
    let reference = std::fs::metadata(format!("/proc/self/task/{tid}/ns/net"))
        .map_err(|e| format!("inspect current network namespace: {e}"))?;
    let foreign = inspect_network_namespaces(
        std::path::Path::new("/proc"),
        (reference.dev(), reference.ino()),
        &mut work.namespace_checks,
    );
    work.namespace_time = started.elapsed();
    if foreign? {
        return Ok(UDP_SOCKET_RECLAIM_FOREIGN_NAMESPACE.into());
    }
    live.clear();
    let started = Instant::now();
    work.dumps += 1;
    let r = dump_live_udp_socket_cookies(live);
    work.dump_time = started.elapsed();
    work.cookies = live.len() as u32;
    match r {
        Ok(()) => Ok(String::new()),
        Err((errno, _)) if udp_socket_diag_unavailable(errno) => Ok(UDP_SOCKET_RECLAIM_DIAG_UNAVAILABLE.into()),
        Err((_, text)) => Err(text),
    }
}

// ---------------------------------------------------------------------------------------------
// the production backend
// ---------------------------------------------------------------------------------------------

use crate::cgroup_lifecycle::CgroupBackend;
use crate::cgroup_runtime_prod::ProdCgroupRuntime;

impl crate::cgroup_runtime_prod::ProdCgroupRuntime {
    /// RC1 on this runtime.
    pub fn udp_cleanup_mode(&self) -> &'static str {
        let release = crate::cgroup_program::slot_index(core_ebpf_loader::plan::CgroupSlot::SocketRelease);
        cgroup_udp_cleanup_mode(Some(&self.load), self.programs.get(release).is_some_and(Option::is_some))
    }
}

impl CgroupBackend<ProdCgroupRuntime> {
    /// RC1: cgroup_runtime.go:283-290 `UDPCleanupMode`.
    pub fn udp_cleanup_mode(&self) -> String {
        self.with_state(|s| s.network.runtime.as_ref().map_or(CGROUP_UDP_CLEANUP_DISABLED, |rt| rt.udp_cleanup_mode()))
            .into()
    }

    /// RC2: cgroup_runtime.go:307-320 `UDPStorageMode`.
    pub fn udp_storage_mode(&self) -> String {
        self.with_state(|s| cgroup_udp_storage_mode(s.network.runtime.as_ref().map(|rt| &rt.load))).into()
    }

    /// RC3: cgroup_udp_reclaim.go:40-66 `ReclaimDestroyedUDPSocket`.
    pub fn reclaim_destroyed_udp_socket(&self, cookie: u64) -> Result<bool, TcError> {
        self.with_state(|s| {
            let Some(rt) = s.network.runtime.as_mut() else {
                if cookie == 0 || cookie == u64::MAX {
                    return Err(TcError::invalid("invalid argument").with_errno(Some(libc::EINVAL)));
                }
                return Err(closed());
            };
            let mode = rt.udp_cleanup_mode();
            let maps = rt.socket_maps_and_store();
            match maps {
                Ok((maps, store)) => reclaim_destroyed_udp_socket(Some(maps), store, mode, cookie),
                Err(e) => Err(e),
            }
        })
    }

    /// RC4: cgroup_udp_reclaim.go:68-75 `ReclaimReleasedUDPSockets` with the sock_diag liveness.
    pub fn reclaim_released_udp_sockets(&self, budget: u32) -> (UdpSocketReclaimResult, Result<(), TcError>) {
        let mut work = UdpSocketLivenessWork::default();
        let (mut result, outcome) = self.with_state(|s| {
            let Some(rt) = s.network.runtime.as_mut() else {
                return (UdpSocketReclaimResult::default(), Err(closed()));
            };
            let mode = rt.udp_cleanup_mode();
            let capacity = rt.socket.udp_redirect_capacity;
            match rt.socket_maps_and_store() {
                Ok((maps, store)) => reclaim_released_udp_sockets(
                    Some(maps),
                    store,
                    mode,
                    capacity,
                    budget,
                    &mut |live| collect_live_udp_socket_cookies_measured(live, &mut work),
                    &monotonic_now_ns,
                ),
                Err(e) => (UdpSocketReclaimResult::default(), Err(e)),
            }
        });
        result.liveness = work;
        (result, outcome)
    }
}

/// The production maps' reclaim side.
impl ReclaimMaps for crate::cgroup_socket::ProdSocketMaps {
    fn token(&self, cookie: u64) -> Result<ListenerKey, Errno> {
        crate::cgroup_socket::CgroupSocketMaps::token(self, cookie)
    }
    fn delete_token(&self, cookie: u64) -> Result<(), Errno> {
        self.udp_token.delete(&cookie)
    }
    fn token_reverse(&self, key: &ListenerKey) -> Result<UdpTokenReverseValue, Errno> {
        crate::cgroup_socket::CgroupSocketMaps::token_reverse(self, key)
    }
    fn delete_token_reverse(&self, key: &ListenerKey) -> Result<(), Errno> {
        self.udp_token_reverse.delete(&crate::cgroup_socket::Raw(*key))
    }
    fn redirect(&self, key: &ListenerKey) -> Result<OriginalDst, Errno> {
        crate::cgroup_socket::CgroupSocketMaps::lookup(self, crate::cgroup_socket::SocketMap::UdpRedirect, key)
    }
    fn delete_redirect(&self, key: &ListenerKey) -> Result<(), Errno> {
        crate::cgroup_socket::CgroupSocketMaps::delete(self, crate::cgroup_socket::SocketMap::UdpRedirect, key)
    }
    fn put_recovery(&self, key: &ListenerKey, value: &OriginalDst) -> Result<(), Errno> {
        crate::cgroup_socket::CgroupSocketMaps::update(
            self,
            crate::cgroup_socket::SocketMap::UdpRecovery,
            key,
            value,
            0,
        )
    }
    fn has_flow_map(&self) -> bool {
        crate::cgroup_socket::CgroupSocketMaps::has_flow_map(self)
    }
    fn delete_flow(&self, key: &UdpFlowKey) -> Result<(), Errno> {
        crate::cgroup_socket::CgroupSocketMaps::delete_flow(self, key)
    }
    fn has_scan_maps(&self) -> bool {
        true
    }
    fn scan_redirects(
        &self,
        scratch: &mut MapScanScratch<ListenerKey, OriginalDst>,
        capacity: u32,
        budget: u32,
        visit: &mut dyn FnMut(ListenerKey, OriginalDst),
    ) -> Result<MapScanResult, (MapScanResult, Errno)> {
        let source = crate::cgroup_socket::AbiScan(&self.udp_redirect);
        scratch.scan_source(Some(&source as &dyn ScanSource<ListenerKey, OriginalDst>), capacity, budget, visit)
    }
    fn scan_tokens(
        &self,
        scratch: &mut MapScanScratch<u64, ListenerKey>,
        capacity: u32,
        budget: u32,
        visit: &mut dyn FnMut(u64, ListenerKey),
    ) -> Result<MapScanResult, (MapScanResult, Errno)> {
        let source = crate::cgroup_socket::AbiScan(&self.udp_token);
        scratch.scan_source(Some(&source as &dyn ScanSource<u64, ListenerKey>), capacity, budget, visit)
    }
}

#[cfg(test)]
#[path = "cgroup_udp_reclaim_tests.rs"]
mod tests;
