//! The process tracker's `RuntimeResources` (R28 c3b): what a `ProcessTracker` holds, handed to
//! the kernel-runtime inspection ([`crate::runtime_resources`]), in the pattern of
//! [`crate::owner_resources`] (TC / cgroup / shared / self-bypass owners).
//!
//! sing-ebpf @57b271b `internal/core/runtime_resources.go::{add (32-60), ProcessTracker.RuntimeResources
//! (146-162)}`, `map_occupancy.go:123-127` (`selfBypassMapMetadata`), `process_tracker.go:69-79,
//! 161-171, 229, 457-494`; sing-box e04d310 `protocol/ebpf/diagnostics_api.go:87-89`
//! (`i.processTracker.(kernelRuntimeOwner)`), `kernel_runtime_adapter.go:14-25`.
//!
//! Behaviour list (one test each, in `tracker_resources_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | PT1 | the tracker's maps carry :152-160's metadata: `owners` runtime + LRU safe cache, `stats` runtime, `policy` configured policy, `metadata` the self-bypass map's (`selfBypassMapMetadata`, so the map shared with the SelfBypass owner is no metadata conflict, :183-188) | runtime_resources.go:152-160; map_occupancy.go:123-127 |
//! | PT2 | the held objects are read as Go's `add(b.programs, maps, metadata)`: programs (release cleanup first, then the hooks), then each present map under its name; info errors joined, an object without an id skipped | runtime_resources.go:32-60, 151-152; process_tracker.go:161-171, 229 |
//! | PT3 | a nil tracker reports nothing; a tracker holding no kernel object (the in-memory fakes) nothing either | runtime_resources.go:147-149, 48-50 |
//! | PT4 | the tracker is a kernel-runtime owner (`i.processTracker.(kernelRuntimeOwner)`) | diagnostics_api.go:87-89; kernel_runtime_adapter.go:14-25 |
//! | PT5 | over the kernel: an attached tracker with a UID policy reports its programs and its four maps by id with their metadata; closed, only the `metadata` map it still names (Go's `Close` never clears it) | runtime_resources.go:146-162; process_tracker.go:457-494 |
//!
//! Decisions (决定 + 参考 + 理由):
//! - Programs: Go keeps each program in `t.programs` beside its link; here a link owns the program
//!   it attached (`CgroupLink::program_fd`, as for the self-bypass owner), so the programs are the
//!   held links' (release cleanup first, as Go appends it first). 参考 process_tracker.go:161-171,
//!   :229, :466-489. 理由: the port has no separate program slot; the one difference is a link
//!   whose close completed during a `Close` that failed on another (legacy) link: Go still reports
//!   that program until the retry, this port does not (推断: only while a failed teardown is
//!   being retried).
//! - Read under the tracker's own read lock (`ProcessTracker::with_kernel_objects`), as Go reads
//!   under `b.access.RLock()` (:150-151). 理由: the descriptors cannot be closed and reused under
//!   the lock.
//! - The ext layer takes the tracker (`Arc`) under its slot lock and the scan reads it later (参考
//!   diagnostics_api.go:87-89, 94, the cgroup / self-bypass owners' decision; 理由: the tracker has
//!   its own lock like Go's `access`).

use std::collections::BTreeMap;

use core_ebpf_loader::plan::MapMetadata;
use core_ebpf_selfbypass::process_tracker::{ProcessTracker, TrackerKernelObjects};

use crate::owner_resources::{add_owner_infos, MapInfo, OwnerInfos, ProgramInfo};
use crate::runtime_resources::RuntimeResources;

/// PT1: runtime_resources.go:152-160, the process tracker's metadata by map name.
pub fn process_tracker_map_metadata() -> BTreeMap<String, MapMetadata> {
    BTreeMap::from([
        ("owners".to_owned(), MapMetadata::RUNTIME_CACHE),
        ("stats".to_owned(), MapMetadata::RUNTIME),
        ("policy".to_owned(), MapMetadata::CONFIGURED_POLICY),
        // "MetadataMap is the non-evicting, admission-critical SelfBypass map." (:156-158)
        ("metadata".to_owned(), MapMetadata::SELF_BYPASS),
    ])
}

/// PT2: the tracker's held objects (program fds, map fds by name) read through `program_info` /
/// `map_info` (`Program.Info()` / `Map.Info()`).
pub fn process_tracker_infos(
    objects: &TrackerKernelObjects,
    program_info: impl Fn(i32) -> ProgramInfo,
    map_info: impl Fn(i32) -> MapInfo,
) -> OwnerInfos {
    OwnerInfos {
        programs: objects.programs.iter().map(|fd| program_info(*fd)).collect(),
        maps: objects.maps.iter().map(|(name, fd)| ((*name).to_owned(), map_info(*fd))).collect(),
    }
}

/// PT2/PT3: runtime_resources.go:146-162 `ProcessTracker.RuntimeResources`: nothing for a nil
/// tracker; otherwise, under the tracker's lock, `add(b.programs, maps, metadata)` over the
/// kernel (`BPF_OBJ_GET_INFO_BY_FD`).
pub fn process_tracker_resources(tracker: Option<&ProcessTracker>) -> RuntimeResources {
    let mut r = RuntimeResources::default();
    let Some(tracker) = tracker else { return r };
    let infos = tracker.with_kernel_objects(|objects| {
        use crate::runtime_resources_prod::{map_info_by_fd, program_info_by_fd};
        use std::os::fd::BorrowedFd;
        // SAFETY: the descriptors are the tracker's own, open while its lock is held (this closure).
        let borrow = |fd: i32| unsafe { BorrowedFd::borrow_raw(fd) };
        process_tracker_infos(objects, |fd| program_info_by_fd(borrow(fd)), |fd| map_info_by_fd(borrow(fd)))
    });
    add_owner_infos(&mut r, infos, &process_tracker_map_metadata());
    r
}

/// PT4: diagnostics_api.go:87-89 `i.processTracker.(kernelRuntimeOwner)`.
impl crate::runtime_resources::KernelRuntimeOwner for ProcessTracker {
    fn runtime_resources(&self) -> RuntimeResources {
        process_tracker_resources(Some(self))
    }
}

#[cfg(test)]
#[path = "tracker_resources_tests.rs"]
mod tests;
