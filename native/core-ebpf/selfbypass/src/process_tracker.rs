//! sing-ebpf `ProcessTracker`: records the process doing connect / UDP sendmsg per socket
//! cookie, and optionally writes application UID policy bits into the shared self-bypass
//! socket metadata map.
//!
//! Ported from sing-ebpf `internal/core/process_tracker.go` (c897f17c110c):
//! `processSocketOwnerMapCapacity`, `AttachProcessTracker`, `compileUIDDecisions`,
//! `rollbackProcessTracker`, `attachReleaseCleanup`, `ReleaseCleanup`, `processTrackerHooks`,
//! `processTrackerPolicyMetadata`, `policyUIDFD`, `metadataFD`, `LookupOwner`, `Stats`, `Close`,
//! `IsClosed`. The program bodies (`processTrackerInstructions`, `…ReleaseInstructions`) are
//! asm built by the loader; here they are [`ProgramSpec::ProcessTracker`] /
//! [`ProgramSpec::ProcessRelease`].
//!
//! The UID model (`Decision`, `UidDecision`, `UidRange`, `UidLpmKey`, normalize / compile) is a
//! local copy of `core-ebpf-config::policy` so this crate keeps no workspace dependency; the
//! two merge at integration (same as `MarkMatch`).

use std::collections::HashSet;
use std::io;
use std::sync::{RwLock, RwLockWriteGuard};

use crate::error::{cause, join, new};
use crate::kernel::{
    link_close_complete, open_links, program_name as n, AttachPolicy, AttachType, CgroupHook, CgroupLink,
    LoadedProgram, OwnerMap, PerCpuStats, ProcessTrackerKernel, ProgramSpec, UidPolicyMap,
};

/// sing-ebpf `processSocketOwnerCapacity`.
pub const PROCESS_SOCKET_OWNER_CAPACITY: u32 = 16384;
/// sing-ebpf `compactProcessSocketOwnerCapacity`.
pub const COMPACT_PROCESS_SOCKET_OWNER_CAPACITY: u32 = 8192;
/// sing-ebpf `processTrackerStat*` and `abi.go::SocketMetadataPolicy*`: the values the
/// programs are built with.
pub use core_ebpf_asm::process_tracker::{
    SOCKET_METADATA_POLICY_BYPASS, SOCKET_METADATA_POLICY_INTERCEPT, STAT_METADATA_UPDATE_FAILURE,
    STAT_OWNER_UPDATE_FAILURE,
};
pub const STAT_COUNT: u32 = 2;
/// sing-ebpf `policy.go::maxUIDPolicyEntries` (also `core-ebpf-config` consts).
pub const MAX_UID_POLICY_ENTRIES: usize = 4096;

/// process_tracker.go::processSocketOwnerMapCapacity (`runtime.GOOS`).
pub fn process_socket_owner_map_capacity(platform: &str) -> u32 {
    if platform == "android" {
        COMPACT_PROCESS_SOCKET_OWNER_CAPACITY
    } else {
        PROCESS_SOCKET_OWNER_CAPACITY
    }
}

/// sing-ebpf `policy.Decision` (copy of `core-ebpf-config::policy::Decision`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct Decision(pub u8);
impl Decision {
    pub const PASS: Decision = Decision(0);
    pub const INTERCEPT: Decision = Decision(1);
    pub fn valid(self) -> bool {
        self == Self::PASS || self == Self::INTERCEPT
    }
}

/// sing-ebpf `policy.UIDDecision`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct UidDecision {
    pub start: u32,
    pub end: u32,
    pub action: Decision,
}

/// sing-ebpf `policy.UIDRange`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct UidRange {
    pub start: u32,
    pub end: u32,
}

/// sing-ebpf `uidLPMKey`: prefix length + big-endian uid.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[repr(C)]
pub struct UidLpmKey {
    pub prefix_length: u32,
    pub uid: [u8; 4],
}

/// policy.go::normalizeUIDRanges
pub fn normalize_uid_ranges(ranges: &[UidRange]) -> Vec<UidRange> {
    let mut v = ranges.to_vec();
    v.sort();
    let mut merged: Vec<UidRange> = Vec::with_capacity(v.len());
    for cur in v {
        if let Some(last) = merged.last_mut() {
            if cur.start <= last.end || (last.end != u32::MAX && cur.start == last.end + 1) {
                last.end = last.end.max(cur.end);
                continue;
            }
        }
        merged.push(cur);
    }
    merged
}

/// policy.go::compileUIDRanges
pub fn compile_uid_ranges(uid_ranges: &[UidRange]) -> Vec<UidLpmKey> {
    let mut entries: HashSet<(u32, u32)> = HashSet::new();
    for r in uid_ranges {
        let mut start = r.start as u64;
        let end = r.end as u64;
        while start <= end {
            let mut block: u64 = if start == 0 { 1u64 << 32 } else { 1u64 << start.trailing_zeros() };
            let remaining = end - start + 1;
            while block > remaining {
                block >>= 1;
            }
            entries.insert((32 - block.trailing_zeros(), start as u32));
            start += block;
        }
    }
    let mut v: Vec<(u32, u32)> = entries.into_iter().collect();
    v.sort();
    v.into_iter().map(|(len, uid)| UidLpmKey { prefix_length: len, uid: uid.to_be_bytes() }).collect()
}

/// process_tracker.go::compileUIDDecisions: only actions different from `default` are stored;
/// returns (entries, default is pass).
pub fn compile_uid_decisions(decisions: &[UidDecision], default: Decision) -> io::Result<(Vec<UidLpmKey>, bool)> {
    if !default.valid() {
        return Err(new("invalid eBPF process tracker default action"));
    }
    let mut ranges = Vec::new();
    for d in decisions {
        if d.start > d.end || !d.action.valid() {
            return Err(new("invalid eBPF process tracker UID decision"));
        }
        if d.action != default {
            ranges.push(UidRange { start: d.start, end: d.end });
        }
    }
    let entries = compile_uid_ranges(&normalize_uid_ranges(&ranges));
    if entries.len() > MAX_UID_POLICY_ENTRIES {
        return Err(new(format!(
            "UID policy compiles to too many eBPF map entries: {} > {}",
            entries.len(),
            MAX_UID_POLICY_ENTRIES
        )));
    }
    Ok((entries, default == Decision::PASS))
}

/// process_tracker.go::processTrackerPolicyMetadata
pub fn process_tracker_policy_metadata(default_bypass: bool, matched: bool) -> i32 {
    core_ebpf_asm::process_tracker::policy_metadata(default_bypass, matched)
}

/// process_tracker.go::ProcessTrackerConfig (`MetadataMap` is the self-bypass map's FD).
#[derive(Clone, Debug, Default)]
pub struct ProcessTrackerConfig {
    pub enable_tcp: bool,
    pub enable_udp: bool,
    pub enable_ipv6: bool,
    pub uid_decisions: Vec<UidDecision>,
    pub default: Decision,
    pub metadata_map_fd: Option<i32>,
}

/// process_tracker.go::ProcessSocketOwner (8 bytes, map value ABI).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct ProcessSocketOwner {
    pub process_id: u32,
    pub user_id: u32,
}

/// process_tracker.go::ProcessTrackerStats (summed across CPUs).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProcessTrackerStats {
    pub owner_update_failures: u64,
    pub metadata_update_failures: u64,
}

/// process_tracker.go::processTrackerHooks
pub fn process_tracker_hooks(enable_tcp: bool, enable_udp: bool, enable_ipv6: bool) -> Vec<CgroupHook> {
    let mut hooks = Vec::new();
    if enable_tcp {
        hooks.push(CgroupHook {
            hook_name: "connect4",
            kernel_program_name: n::PROCESS_CONNECT4,
            attach_type: AttachType::Inet4Connect,
        });
        if enable_ipv6 {
            hooks.push(CgroupHook {
                hook_name: "connect6",
                kernel_program_name: n::PROCESS_CONNECT6,
                attach_type: AttachType::Inet6Connect,
            });
        }
    }
    if enable_udp {
        hooks.push(CgroupHook {
            hook_name: "sendmsg4",
            kernel_program_name: n::PROCESS_SENDMSG4,
            attach_type: AttachType::Udp4Sendmsg,
        });
        if enable_ipv6 {
            hooks.push(CgroupHook {
                hook_name: "sendmsg6",
                kernel_program_name: n::PROCESS_SENDMSG6,
                attach_type: AttachType::Udp6Sendmsg,
            });
        }
    }
    hooks
}

#[derive(Default)]
struct TrackerState {
    owners: Option<Box<dyn OwnerMap>>,
    stats: Option<Box<dyn PerCpuStats>>,
    policy_uid: Option<Box<dyn UidPolicyMap>>,
    metadata_fd: Option<i32>,
    /// The metadata map's kernel id read at attach (`None` when it could not be read): the fd
    /// number is the SelfBypass's, not the tracker's, so a scan after the SelfBypass closed it
    /// must not take whatever reuses the number for it (R29 c3b-M1, §217 fix (a)).
    metadata_id: Option<u32>,
    policy_default_bypass: bool,
    /// Loaded programs whose attach has not happened (sing-ebpf `programs` before `links`).
    programs: Vec<Option<Box<dyn LoadedProgram>>>,
    links: Vec<Option<Box<dyn CgroupLink>>>,
    release_cleanup: bool,
}

/// The descriptors [`ProcessTracker::with_kernel_objects`] hands out: program fds, and map fds by
/// the names runtime_resources.go:152 gives them (`owners`, `stats`, `policy`, `metadata`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrackerKernelObjects {
    pub programs: Vec<i32>,
    pub maps: Vec<(&'static str, i32)>,
    /// The kernel id the `metadata` map had at attach (present with the `metadata` entry; `None`
    /// also when the id could not be read then). `metadata` is a descriptor number the tracker
    /// does not own: a reader checks the id before taking what is behind the number for it.
    pub metadata_map_id: Option<u32>,
}

/// sing-ebpf `ProcessTracker`.
#[derive(Default)]
pub struct ProcessTracker {
    state: RwLock<TrackerState>,
}

impl ProcessTracker {
    fn write(&self) -> RwLockWriteGuard<'_, TrackerState> {
        self.state.write().unwrap_or_else(|e| e.into_inner())
    }

    /// process_tracker.go::AttachProcessTracker. `Err((Some(tracker), e))` means a legacy
    /// attachment could not be detached during rollback: the caller owns the tracker and must
    /// keep it until [`Self::close`] succeeds (rollbackProcessTracker).
    pub fn attach(
        kernel: &dyn ProcessTrackerKernel,
        config: &ProcessTrackerConfig,
        platform: &str,
    ) -> Result<ProcessTracker, (Option<ProcessTracker>, io::Error)> {
        if !config.enable_tcp && !config.enable_udp {
            return Err((None, new("process tracker has no enabled protocol")));
        }
        let cgroup_path = kernel.cgroup2_root().map_err(|e| (None, cause(e, "detect cgroup v2 root")))?;
        let owners = kernel
            .create_owner_map(process_socket_owner_map_capacity(platform))
            .map_err(|e| (None, cause(e, "create eBPF process owner map")))?;
        let stats = match kernel.create_stats_map(STAT_COUNT) {
            Ok(s) => s,
            Err(e) => {
                let _ = owners.close();
                return Err((None, cause(e, "create eBPF process tracker stats map")));
            }
        };
        let close_maps = |stats: &dyn PerCpuStats, owners: &dyn OwnerMap| {
            let _ = stats.close();
            let _ = owners.close();
        };
        let (uid_entries, default_bypass) = match compile_uid_decisions(&config.uid_decisions, config.default) {
            Ok(v) => v,
            Err(e) => {
                close_maps(stats.as_ref(), owners.as_ref());
                return Err((None, e));
            }
        };
        let mut st = TrackerState::default();
        if !uid_entries.is_empty() || default_bypass {
            if let Err(e) = kernel.check_lpm_policy("eBPF process UID policy", uid_entries.len()) {
                close_maps(stats.as_ref(), owners.as_ref());
                return Err((None, e));
            }
            let uid_policy = match kernel.create_uid_policy_map(uid_entries.len().max(1) as u32) {
                Ok(m) => m,
                Err(e) => {
                    close_maps(stats.as_ref(), owners.as_ref());
                    return Err((None, cause(e, "create eBPF process UID policy map")));
                }
            };
            if let Err(e) = uid_policy.populate(&uid_entries) {
                let _ = uid_policy.close();
                close_maps(stats.as_ref(), owners.as_ref());
                return Err((None, cause(e, "populate eBPF process UID policy map")));
            }
            let Some(metadata_fd) = config.metadata_map_fd else {
                let _ = uid_policy.close();
                close_maps(stats.as_ref(), owners.as_ref());
                return Err((None, new("eBPF socket metadata map is unavailable")));
            };
            st.metadata_fd = Some(metadata_fd);
            // R29 c3b-M1: Go holds the SelfBypass's `*Map` (process_tracker.go:152), whose `Info()`
            // fails once the SelfBypass closed it; here only the fd number is copied, so record
            // the map's identity to tell it apart from a later reuse of the number.
            st.metadata_id = kernel.map_id(metadata_fd).ok().filter(|id| *id != 0);
            st.policy_uid = Some(uid_policy);
            st.policy_default_bypass = default_bypass;
        }
        st.owners = Some(owners);
        st.stats = Some(stats);
        let tracker = ProcessTracker { state: RwLock::new(st) };
        // Cleanup first: it stays attached until every writer detaches.
        tracker.attach_release_cleanup(kernel, &cgroup_path);
        let (owner_fd, stats_fd, policy_fd, metadata_fd, default_bypass) = {
            let s = tracker.write();
            (
                s.owners.as_ref().map_or(-1, |m| m.fd()),
                s.stats.as_ref().map_or(-1, |m| m.fd()),
                s.policy_uid.as_ref().map_or(-1, |m| m.fd()),
                s.metadata_fd.unwrap_or(-1),
                s.policy_default_bypass,
            )
        };
        for hook in process_tracker_hooks(config.enable_tcp, config.enable_udp, config.enable_ipv6) {
            let spec = ProgramSpec::ProcessTracker {
                hook,
                owner_map_fd: owner_fd,
                stats_map_fd: stats_fd,
                policy_uid_map_fd: policy_fd,
                metadata_map_fd: metadata_fd,
                default_bypass,
            };
            let program = match kernel.load(&spec) {
                Ok(p) => p,
                Err(e) => return Err(rollback(tracker, e)),
            };
            // Always the cgroup v2 root, shared: never leave it in single-program mode.
            match kernel.attach(&cgroup_path, program, hook.attach_type, AttachPolicy::Shared) {
                Ok(l) => tracker.write().links.push(Some(l)),
                Err(e) => {
                    let e = cause(e, format!("attach eBPF process tracker {} hook", hook.hook_name));
                    return Err(rollback(tracker, e));
                }
            }
        }
        Ok(tracker)
    }

    /// process_tracker.go::attachReleaseCleanup (best effort).
    fn attach_release_cleanup(&self, kernel: &dyn ProcessTrackerKernel, cgroup_path: &str) {
        let (owner_fd, metadata_fd) = {
            let s = self.write();
            (s.owners.as_ref().map_or(-1, |m| m.fd()), s.metadata_fd.unwrap_or(-1))
        };
        let Ok(program) =
            kernel.load(&ProgramSpec::ProcessRelease { owner_map_fd: owner_fd, metadata_map_fd: metadata_fd })
        else {
            return;
        };
        let Ok(link) = kernel.attach(cgroup_path, program, AttachType::InetSockRelease, AttachPolicy::Shared) else {
            return;
        };
        let mut s = self.write();
        s.links.push(Some(link));
        s.release_cleanup = true;
    }

    /// process_tracker.go::ReleaseCleanup
    pub fn release_cleanup(&self) -> bool {
        self.state.read().map(|s| s.release_cleanup).unwrap_or(false)
    }

    /// process_tracker.go::policyUIDFD
    pub fn policy_uid_fd(&self) -> i32 {
        self.state.read().ok().and_then(|s| s.policy_uid.as_ref().map(|m| m.fd())).unwrap_or(-1)
    }

    /// process_tracker.go::metadataFD
    pub fn metadata_fd(&self) -> i32 {
        self.state.read().ok().and_then(|s| s.metadata_fd).unwrap_or(-1)
    }

    /// runtime_resources.go:146-162 `ProcessTracker.RuntimeResources` under `t.access.RLock()`:
    /// `f` sees the descriptors of what the tracker holds while its lock is held (so none of the
    /// tracker's own, the programs and `owners` / `stats` / `policy`, can be closed and reused
    /// under it). `metadata` is the exception: its number is the SelfBypass's and stays named
    /// after the SelfBypass closed it, so it comes with the id it had at attach
    /// ([`TrackerKernelObjects::metadata_map_id`]) for the reader to check. Go's `t.programs` are the programs its links keep attached
    /// (release cleanup first, then the hooks, process_tracker.go:161-171, :229; a program that
    /// failed to attach is closed during rollback here, so none is held unattached); its maps are `owners`, `stats`, `policy` (`policyUID`) and `metadata`, a
    /// nil one (or, here, one with no descriptor) absent. `Close` never clears `metadata`
    /// (process_tracker.go:457-494: the map is the SelfBypass's), so a closed tracker with a UID
    /// policy still names it.
    pub fn with_kernel_objects<R>(&self, f: impl FnOnce(&TrackerKernelObjects) -> R) -> R {
        let s = self.state.read().unwrap_or_else(|e| e.into_inner());
        let programs: Vec<i32> = s.links.iter().flatten().filter_map(|l| l.program_fd()).collect();
        let maps = [
            ("owners", s.owners.as_ref().map(|m| m.fd())),
            ("stats", s.stats.as_ref().map(|m| m.fd())),
            ("policy", s.policy_uid.as_ref().map(|m| m.fd())),
            ("metadata", s.metadata_fd),
        ]
        .into_iter()
        .filter_map(|(name, fd)| fd.filter(|fd| *fd >= 0).map(|fd| (name, fd)))
        .collect::<Vec<_>>();
        let metadata_map_id = if maps.iter().any(|(n, _)| *n == "metadata") { s.metadata_id } else { None };
        f(&TrackerKernelObjects { programs, maps, metadata_map_id })
    }

    /// process_tracker.go::LookupOwner
    pub fn lookup_owner(&self, socket_cookie: u64) -> io::Result<ProcessSocketOwner> {
        let invalid = || new("invalid eBPF process owner lookup");
        if socket_cookie == 0 {
            return Err(invalid());
        }
        let s = self.state.read().map_err(|_| invalid())?;
        let owners = s.owners.as_ref().ok_or_else(invalid)?;
        owners.lookup(socket_cookie)?.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "key does not exist"))
    }

    /// process_tracker.go::Stats: read on demand, summed across CPUs.
    pub fn stats(&self) -> io::Result<ProcessTrackerStats> {
        let closed = || new("eBPF backend is closed");
        let s = self.state.read().map_err(|_| closed())?;
        let stats = s.stats.as_ref().ok_or_else(closed)?;
        let read = |i: u32| -> io::Result<u64> { Ok(stats.lookup(i)?.iter().sum()) };
        Ok(ProcessTrackerStats {
            owner_update_failures: read(STAT_OWNER_UPDATE_FAILURE)?,
            metadata_update_failures: read(STAT_METADATA_UPDATE_FAILURE)?,
        })
    }

    /// process_tracker.go::Close: links newest first; a failed legacy detach keeps everything
    /// for a retry.
    pub fn close(&self) -> io::Result<()> {
        let mut s = self.write();
        let mut errs: Vec<Option<io::Error>> = Vec::new();
        let mut links_closed = true;
        for slot in s.links.iter_mut().rev() {
            if let Some(l) = slot {
                let r = l.close();
                let complete = link_close_complete(l.as_ref(), &r);
                errs.push(r.err());
                if complete {
                    *slot = None;
                } else {
                    links_closed = false;
                }
            }
        }
        if !links_closed {
            return join(errs).map_or(Ok(()), Err);
        }
        for slot in s.programs.iter_mut().rev() {
            if let Some(p) = slot.take() {
                errs.push(p.close().err());
            }
        }
        if let Some(m) = s.owners.take() {
            errs.push(m.close().err());
        }
        if let Some(m) = s.stats.take() {
            errs.push(m.close().err());
        }
        if let Some(m) = s.policy_uid.take() {
            errs.push(m.close().err());
        }
        join(errs).map_or(Ok(()), Err)
    }

    /// process_tracker.go::IsClosed
    pub fn is_closed(&self) -> bool {
        let s = self.state.read().unwrap_or_else(|e| e.into_inner());
        s.owners.is_none() && s.stats.is_none() && s.policy_uid.is_none() && open_links(&s.links) == 0
    }

    #[cfg(test)]
    pub(crate) fn with_links(links: Vec<Box<dyn CgroupLink>>, release_cleanup: bool) -> Self {
        let st = TrackerState { links: links.into_iter().map(Some).collect(), release_cleanup, ..Default::default() };
        ProcessTracker { state: RwLock::new(st) }
    }
}

/// process_tracker.go::rollbackProcessTracker
fn rollback(tracker: ProcessTracker, startup: io::Error) -> (Option<ProcessTracker>, io::Error) {
    let close = tracker.close().err();
    if close.is_some() && !tracker.is_closed() {
        let close = close.map(|e| cause(e, "rollback eBPF process tracker"));
        return (Some(tracker), join([Some(startup), close]).expect("non-empty"));
    }
    (None, join([Some(startup), close]).expect("non-empty"))
}

#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
#[path = "process_tracker_integration_tests.rs"]
mod integration_tests;
