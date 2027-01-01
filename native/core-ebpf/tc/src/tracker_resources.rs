//! The process tracker's `RuntimeResources` (R28 c3b): what a `ProcessTracker` holds, handed to
//! the kernel-runtime inspection ([`crate::runtime_resources`]), in the pattern of
//! [`crate::owner_resources`] (TC / cgroup / shared / self-bypass owners).
//!
//! sing-ebpf @57b271b `internal/core/runtime_resources.go::{add (32-60), ProcessTracker.RuntimeResources
//! (146-162)}`, `map_occupancy.go:123-127` (`selfBypassMapMetadata`), `process_tracker.go:69-79,
//! 161-171, 229, 457-494`; sing-box e04d310 `protocol/ebpf/diagnostics_api.go:87-89`
//! (`i.processTracker.(kernelRuntimeOwner)`), `kernel_runtime_adapter.go:14-25`.
//!
//! Behaviour list (one test each, in `tracker_resources_tests.rs`; PT6 added R29 c3b-M1):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | PT1 | the tracker's maps carry :152-160's metadata: `owners` runtime + LRU safe cache, `stats` runtime, `policy` configured policy, `metadata` the self-bypass map's (`selfBypassMapMetadata`, so the map shared with the SelfBypass owner is no metadata conflict, :183-188) | runtime_resources.go:152-160; map_occupancy.go:123-127 |
//! | PT2 | the held objects are read as Go's `add(b.programs, maps, metadata)`: programs (release cleanup first, then the hooks), then each present map under its name; info errors joined, an object without an id skipped | runtime_resources.go:32-60, 151-152; process_tracker.go:161-171, 229 |
//! | PT3 | a nil tracker reports nothing; a tracker holding no kernel object (the in-memory fakes) nothing either | runtime_resources.go:147-149, 48-50 |
//! | PT4 | the tracker is a kernel-runtime owner (`i.processTracker.(kernelRuntimeOwner)`) | diagnostics_api.go:87-89; kernel_runtime_adapter.go:14-25 |
//! | PT5 | over the kernel: an attached tracker with a UID policy reports its programs and its four maps by id with their metadata; closed, only the `metadata` map it still names (Go's `Close` never clears it); once the SelfBypass closed that map too, it is reported closed (an info error), never as whatever reuses the fd number | runtime_resources.go:146-162; process_tracker.go:457-494 |
//! | PT6 | the `metadata` map is taken only when it still has the id recorded at attach: another id (the fd number reused), no recorded id, or an info error is "map closed", joined as Go's `Info()` on the SelfBypass's closed `*Map` (`get map info: bad file descriptor`) | runtime_resources.go:52-56; process_tracker.go:152 |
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
//!   under `b.access.RLock()` (:150-151). 理由: the tracker's own descriptors (programs,
//!   `owners`, `stats`, `policy`) cannot be closed and reused under the lock.
//! - `metadata` (R29 c3b-M1, §217 修法 (a)): the tracker holds only the SelfBypass's fd number
//!   (process_tracker.rs attach), not a reference, and keeps naming it after `Close`; the
//!   SelfBypass may close the map first and the number be reused. So the tracker records the
//!   map's kernel id at attach and the scan reads the number raw (no `BorrowedFd`,
//!   `map_info_by_raw_fd`) and takes the answer only when the id matches; otherwise (another id,
//!   no recorded id, or an info error) it joins the "map closed" error. 参考 57b271b
//!   process_tracker.go:152 (`tracker.metadata = config.MetadataMap`, the SelfBypass's shared
//!   `*Map`), runtime_resources.go:52-56 (`m.Info()` error joined); cilium `Map.Info()` on a
//!   closed map fails with `EBADF` (推断: a closed `sys.FD` hands the kernel an invalid number).
//!   理由: Go can never read another object through the closed `*Map`; the id check keeps that,
//!   without dup'ing a descriptor of our own (which would keep the kernel map alive past the
//!   SelfBypass's close, unlike Go).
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

/// PT6: what Go's `Map.Info()` answers on the SelfBypass's closed metadata `*Map` (推断:
/// `EBADF`, in the text [`crate::runtime_resources_prod::map_info_by_fd`] gives errors).
pub fn metadata_map_closed_error() -> String {
    format!("get map info: {}", core_ebpf_maps::Errno(libc::EBADF))
}

/// PT6: the `metadata` map's info is taken only when it still carries the id recorded at attach.
pub fn check_metadata_map(info: MapInfo, recorded_id: Option<u32>) -> MapInfo {
    match (info?, recorded_id) {
        (Some((id, info)), Some(recorded)) if id == recorded => Ok(Some((id, info))),
        _ => Err(metadata_map_closed_error()),
    }
}

/// PT2: the tracker's held objects (program fds, map fds by name) read through `program_info` /
/// `map_info(name, fd)` (`Program.Info()` / `Map.Info()`); PT6: `metadata` checked against the
/// id recorded at attach.
pub fn process_tracker_infos(
    objects: &TrackerKernelObjects,
    program_info: impl Fn(i32) -> ProgramInfo,
    map_info: impl Fn(&str, i32) -> MapInfo,
) -> OwnerInfos {
    OwnerInfos {
        programs: objects.programs.iter().map(|fd| program_info(*fd)).collect(),
        maps: objects
            .maps
            .iter()
            .map(|(name, fd)| {
                let info = map_info(name, *fd);
                let info = if *name == "metadata" { check_metadata_map(info, objects.metadata_map_id) } else { info };
                ((*name).to_owned(), info)
            })
            .collect(),
    }
}

/// PT2/PT3: runtime_resources.go:146-162 `ProcessTracker.RuntimeResources`: nothing for a nil
/// tracker; otherwise, under the tracker's lock, `add(b.programs, maps, metadata)` over the
/// kernel (`BPF_OBJ_GET_INFO_BY_FD`).
pub fn process_tracker_resources(tracker: Option<&ProcessTracker>) -> RuntimeResources {
    let mut r = RuntimeResources::default();
    let Some(tracker) = tracker else { return r };
    let infos = tracker.with_kernel_objects(|objects| {
        use crate::runtime_resources_prod::{map_info_by_fd, map_info_by_raw_fd, program_info_by_fd};
        use std::os::fd::BorrowedFd;
        // SAFETY: only for the tracker's own descriptors (its links' programs, `owners`, `stats`,
        // `policy`), open while its lock is held (this closure). Never for `metadata`: that
        // number is the SelfBypass's and may be closed or reused by now, so it is read raw and
        // checked against the id recorded at attach (PT6).
        let borrow = |fd: i32| unsafe { BorrowedFd::borrow_raw(fd) };
        process_tracker_infos(
            objects,
            |fd| program_info_by_fd(borrow(fd)),
            |name, fd| if name == "metadata" { map_info_by_raw_fd(fd) } else { map_info_by_fd(borrow(fd)) },
        )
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
