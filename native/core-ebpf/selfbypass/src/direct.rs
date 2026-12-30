//! Direct-TGID owner resolution, capacity validation and full-map reclaim.
//!
//! Ported from sing-ebpf `internal/core/self_bypass.go`:
//! `resolveSelfBypassOwnerTGID`, `NewSelfBypassWithCapacity` (capacity check),
//! `fallbackDirectCgroup` (direct-TGID cleanup) and `reclaimClosedSockets`.
//! Syscalls and maps sit behind [`KernelTgid`], [`SocketMetadataMap`] and [`OpenSockets`].

use std::collections::HashSet;
use std::io;

/// sing-ebpf `selfBypassSocketCapacity`.
pub const SOCKET_CAPACITY: u32 = 16384;
/// sing-ebpf `CompactSelfBypassSocketCapacity`.
pub const COMPACT_SOCKET_CAPACITY: u32 = 8192;
/// sing-ebpf `MaxConfigurableMapCapacity`.
pub const MAX_CONFIGURABLE_MAP_CAPACITY: u32 = 1 << 20;
/// sing-ebpf `SocketMetadataSelfBypass` (the value the programs are built with).
pub const SOCKET_METADATA_SELF_BYPASS: u32 = core_ebpf_asm::self_bypass::SOCKET_METADATA_SELF_BYPASS as u32;

/// Capacity check of `NewSelfBypassWithCapacity`.
pub fn validate_capacity(capacity: u32) -> io::Result<u32> {
    if capacity == 0 || capacity > MAX_CONFIGURABLE_MAP_CAPACITY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid eBPF self-bypass socket map capacity: {capacity}"),
        ));
    }
    Ok(capacity)
}

/// Kernel-side TGID lookup used inside nested PID namespaces.
pub trait KernelTgid {
    fn kernel_tgid(&self) -> io::Result<u32>;
}

impl<F: Fn() -> io::Result<u32>> KernelTgid for F {
    fn kernel_tgid(&self) -> io::Result<u32> {
        self()
    }
}

/// sing-ebpf `resolveSelfBypassOwnerTGID`.
pub fn resolve_owner_tgid(pid: i64, status: &str, nested: bool, kernel: &dyn KernelTgid) -> io::Result<u32> {
    let ns_pids: Vec<&str> = status
        .lines()
        .find_map(|l| l.strip_prefix("NSpid:"))
        .map(|v| v.split_whitespace().collect())
        .unwrap_or_default();
    if nested {
        match kernel.kernel_tgid() {
            Ok(tgid) => return Ok(tgid),
            Err(err) if ns_pids.len() < 2 => {
                return Err(io::Error::new(
                    err.kind(),
                    format!("resolve kernel TGID from a nested PID namespace: {err}"),
                ))
            }
            Err(_) => {}
        }
    }
    let mut pid = pid;
    if let Some(first) = ns_pids.first() {
        pid = first
            .parse::<i64>()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("parse process kernel TGID: {e}")))?;
    }
    if pid <= 0 || pid > i32::MAX as i64 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("process id out of range: {pid}")));
    }
    Ok(pid as u32)
}

/// Direct-TGID state of `SelfBypass` (`directTGID` + `fallbackDirectCgroup`).
#[derive(Debug, Default)]
pub struct DirectTgid {
    tgid: u32,
}

impl DirectTgid {
    pub fn set(&mut self, tgid: u32) {
        self.tgid = tgid;
    }
    /// sing-ebpf `DirectCgroupTGID`.
    pub fn tgid(&self) -> u32 {
        self.tgid
    }
    /// Cleanup half of `fallbackDirectCgroup`: errors when not in direct mode, else clears it.
    pub fn fallback(&mut self) -> io::Result<()> {
        if self.tgid == 0 {
            return Err(io::Error::other("self-bypass direct cgroup TGID is not active"));
        }
        self.tgid = 0;
        Ok(())
    }
}

/// The shared socket metadata map (cookie -> metadata bits).
pub trait SocketMetadataMap {
    fn entries(&self) -> io::Result<Vec<(u64, u32)>>;
    /// Must return `Ok(false)` for ENOENT, `Ok(true)` when deleted.
    fn delete(&self, cookie: u64) -> io::Result<bool>;
}

/// sing-ebpf `openSocketCookies` (scan of /proc/self/fd).
pub trait OpenSockets {
    fn open_cookies(&self) -> io::Result<HashSet<u64>>;
}

/// sing-ebpf `reclaimClosedSockets`: drop self-bypass entries whose socket is no longer open.
/// Returns the first error; see [`reclaim_closed_sockets_counted`] for the upstream pair.
pub fn reclaim_closed_sockets(map: &dyn SocketMetadataMap, open: &dyn OpenSockets) -> io::Result<usize> {
    match reclaim_closed_sockets_counted(map, open) {
        (_, Some(e)) => Err(e),
        (n, None) => Ok(n),
    }
}

/// sing-ebpf `reclaimClosedSockets` as upstream returns it: `(reclaimed, err)`. Iteration or
/// descriptor-scan failure reclaims nothing; delete failures are joined while the rest
/// continue. Process-tracker policy entries (no self-bypass bit) are left alone.
pub fn reclaim_closed_sockets_counted(
    map: &dyn SocketMetadataMap,
    open: &dyn OpenSockets,
) -> (usize, Option<io::Error>) {
    let candidates: Vec<u64> = match map.entries() {
        Ok(e) => e.into_iter().filter(|(_, m)| m & SOCKET_METADATA_SELF_BYPASS != 0).map(|(c, _)| c).collect(),
        Err(e) => return (0, Some(e)),
    };
    if candidates.is_empty() {
        return (0, None);
    }
    let open = match open.open_cookies() {
        Ok(o) => o,
        Err(e) => return (0, Some(e)),
    };
    let mut reclaimed = 0;
    let mut errs = Vec::new();
    for c in candidates {
        if open.contains(&c) {
            continue;
        }
        match map.delete(c) {
            Ok(true) => reclaimed += 1,
            Ok(false) => {}
            Err(e) => errs.push(Some(e)),
        }
    }
    (reclaimed, crate::error::join(errs))
}

/// True for the error a full BPF hash map returns on insert. Upstream `registerSocket` checks
/// `errors.Is(err, unix.E2BIG)` only.
pub fn is_map_full(err: &io::Error) -> bool {
    crate::error::is_errno(err, crate::error::E2BIG)
}

/// Insert with the RegisterSocket full-map path: on a full map reclaim closed sockets once and
/// retry when anything was reclaimed (even if some deletes failed); otherwise the original error.
pub fn insert_reclaiming(
    insert: &dyn Fn() -> io::Result<()>,
    map: &dyn SocketMetadataMap,
    open: &dyn OpenSockets,
) -> io::Result<()> {
    match insert() {
        Err(e) if is_map_full(&e) => match reclaim_closed_sockets_counted(map, open) {
            (n, _) if n > 0 => insert(),
            _ => Err(e),
        },
        r => r,
    }
}
