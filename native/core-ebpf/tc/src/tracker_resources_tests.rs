//! PT1–PT5 of [`crate::tracker_resources`] (sing-ebpf @57b271b `internal/core/runtime_resources.go:146-162`),
//! one test each.

use std::collections::BTreeMap;

use super::*;
use crate::runtime_resources::{RuntimeMapInfo, RuntimeProgram};

fn prog(id: u32) -> RuntimeProgram {
    RuntimeProgram { id, name: format!("sb_p{id}"), program_type: 3, map_ids: vec![] }
}

fn map(id: u32) -> MapInfo {
    Ok(Some((
        id,
        RuntimeMapInfo { name: format!("sb_m{id}"), map_type: 1, key_size: 4, value_size: 4, max_entries: 8, flags: 0 },
    )))
}

// ---- process tracker (c3, R28): runtime_resources.go:146-162 ----

fn tracker_objects() -> core_ebpf_selfbypass::process_tracker::TrackerKernelObjects {
    core_ebpf_selfbypass::process_tracker::TrackerKernelObjects {
        programs: vec![5, 6],
        maps: vec![("owners", 20), ("stats", 21), ("policy", 22), ("metadata", 23)],
        metadata_map_id: Some(23),
    }
}

/// PT1 — runtime_resources.go:152-160 (`owners` {Runtime, LRUSafeCache}, `stats` {Runtime},
/// `policy` {ConfiguredPolicy}, `metadata` selfBypassMapMetadata, map_occupancy.go:123-127).
#[test]
fn pt1_process_tracker_map_metadata() {
    let m = process_tracker_map_metadata();
    assert_eq!(m.len(), 4);
    assert_eq!(m["owners"], MapMetadata::RUNTIME_CACHE);
    assert_eq!(m["stats"], MapMetadata::RUNTIME);
    assert_eq!(m["policy"], MapMetadata::CONFIGURED_POLICY);
    assert_eq!(m["metadata"], MapMetadata::SELF_BYPASS);
    // the same semantics as the SelfBypass's own metadata map: no conflict on the shared id
    // (runtime_resources.go:156-158, :183-188)
    assert!(m["metadata"].admission_critical && m["metadata"].socket_metadata);
}

/// PT2 — runtime_resources.go:32-60, 151-152: programs then maps by name, each map with its
/// metadata; an info error joined and skipped, an object without an id skipped silently.
#[test]
fn pt2_process_tracker_objects_read_like_add() {
    let infos = process_tracker_infos(
        &tracker_objects(),
        |fd| match fd {
            5 => Ok(Some(prog(1))),
            _ => Err("get program info: bad file descriptor".into()),
        },
        |_, fd| match fd {
            21 => Ok(None),
            fd => map(fd as u32),
        },
    );
    assert_eq!(
        infos.maps.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
        ["owners", "stats", "policy", "metadata"]
    );
    let mut r = RuntimeResources::default();
    add_owner_infos(&mut r, infos, &process_tracker_map_metadata());
    assert_eq!(r.programs.iter().map(|p| p.id).collect::<Vec<_>>(), [1]);
    assert_eq!(
        r.maps.iter().map(|m| (m.id, m.metadata())).collect::<Vec<_>>(),
        [(20, MapMetadata::RUNTIME_CACHE), (22, MapMetadata::CONFIGURED_POLICY), (23, MapMetadata::SELF_BYPASS),]
    );
    assert_eq!(r.errors, ["get program info: bad file descriptor"]);
}

/// PT3 — runtime_resources.go:147-149 (nil tracker: nothing); an in-memory tracker's objects have
/// no descriptors (fd -1 maps are absent, fake links none), so it reports nothing either.
#[test]
fn pt3_nil_and_descriptorless_trackers_report_nothing() {
    use core_ebpf_selfbypass::process_tracker::ProcessTracker;
    assert_eq!(process_tracker_resources(None), RuntimeResources::default());
    assert_eq!(process_tracker_resources(Some(&ProcessTracker::default())), RuntimeResources::default());
}

/// PT4 — diagnostics_api.go:87-89; kernel_runtime_adapter.go:14-25: the tracker is an owner.
#[test]
fn pt4_process_tracker_is_a_kernel_runtime_owner() {
    use crate::runtime_resources::KernelRuntimeOwner;
    let t: std::sync::Arc<dyn KernelRuntimeOwner> =
        std::sync::Arc::new(core_ebpf_selfbypass::process_tracker::ProcessTracker::default());
    assert_eq!(t.runtime_resources(), RuntimeResources::default());
}

/// PT6 — R29 c3b-M1 (§217 修法 (a)); process_tracker.go:152, runtime_resources.go:52-56: the
/// `metadata` number is the SelfBypass's; its answer is taken only under the id recorded at
/// attach, otherwise it is Go's `Info()` error on the closed `*Map`, joined.
#[test]
fn pt6_metadata_map_is_taken_only_under_its_recorded_id() {
    let closed = metadata_map_closed_error();
    assert_eq!(closed, "get map info: bad file descriptor");
    // the id it had at attach: taken
    assert_eq!(check_metadata_map(map(23), Some(23)), map(23));
    // the number now names another map (SelfBypass closed it, the number was reused): closed
    assert_eq!(check_metadata_map(map(99), Some(23)), Err(closed.clone()));
    // no id recorded at attach: never trusted
    assert_eq!(check_metadata_map(map(23), None), Err(closed.clone()));
    // reused by something that is no map / no id: closed as well
    assert_eq!(check_metadata_map(Ok(None), Some(23)), Err(closed.clone()));
    // an info error (the number is closed) stays that error
    assert_eq!(
        check_metadata_map(Err("get map info: invalid argument".into()), Some(23)),
        Err("get map info: invalid argument".into())
    );

    // through the scan: only `metadata` is checked, and the reader is told which map it reads
    let mut objects = tracker_objects();
    objects.metadata_map_id = Some(7);
    let seen = std::cell::RefCell::new(Vec::new());
    let infos = process_tracker_infos(
        &objects,
        |_| Ok(None),
        |name, fd| {
            seen.borrow_mut().push((name.to_owned(), fd));
            map(fd as u32)
        },
    );
    assert_eq!(
        seen.into_inner(),
        [("owners".into(), 20), ("stats".into(), 21), ("policy".into(), 22), ("metadata".into(), 23)]
    );
    let mut r = RuntimeResources::default();
    add_owner_infos(&mut r, infos, &process_tracker_map_metadata());
    assert_eq!(r.maps.iter().map(|m| m.id).collect::<Vec<_>>(), [20, 21, 22]);
    assert_eq!(r.errors, [closed]);
}

/// PT5 — runtime_resources.go:146-162: an attached tracker (UID policy, so
/// the policy and metadata maps are held) reports its release + connect4 programs and its four
/// maps with their metadata; closed, only the metadata map it still names (process_tracker.go
/// :457-494). Then the SelfBypass closes the metadata map first and the scan runs after (R29
/// c3b-M1): with its fd number reused by another map, the scan reports the metadata map closed
/// (PT6) and never the other map. Attaches on the cgroup v2 root (shared), as the tracker always
/// does.
#[test]
#[ignore = "root, CAP_BPF, cgroup v2; KITE_EBPF_PRIV=1 --test-threads=1"]
fn pt_priv_process_tracker_resources_over_the_kernel() {
    use core_ebpf_selfbypass::process_tracker::{Decision, ProcessTracker, ProcessTrackerConfig, UidDecision};
    use core_ebpf_selfbypass::sys::{map_type, MapFd, MapSpec, BPF_F_NO_PREALLOC};
    if std::env::var("KITE_EBPF_PRIV").as_deref() != Ok("1") {
        eprintln!("skipped: set KITE_EBPF_PRIV=1 (needs CAP_BPF / root)");
        return;
    }
    let _ = core_ebpf_selfbypass::bpf_permission::raise_memlock_limit();
    let metadata = MapFd::create(&MapSpec {
        name: "",
        map_type: map_type::HASH,
        key_size: 8,
        value_size: 4,
        max_entries: 16,
        flags: BPF_F_NO_PREALLOC,
        btf: None,
    })
    .expect("create metadata map");
    let config = ProcessTrackerConfig {
        enable_tcp: true,
        uid_decisions: vec![UidDecision { start: 10000, end: 10999, action: Decision::INTERCEPT }],
        default: Decision::PASS,
        metadata_map_fd: Some(metadata.fd()),
        ..Default::default()
    };
    let tracker = match ProcessTracker::attach(&core_ebpf_selfbypass::real::SysKernel::default(), &config, "linux") {
        Ok(t) => t,
        Err((_, e)) => panic!("attach process tracker: {e}"),
    };
    let release = tracker.release_cleanup();
    let id_of = |fd: i32| {
        // SAFETY: fds of the tracker / the test, open for the call
        crate::runtime_resources_prod::map_info_by_fd(unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) })
            .unwrap()
            .unwrap()
            .0
    };
    let want: BTreeMap<u32, MapMetadata> = tracker.with_kernel_objects(|o| {
        o.maps.iter().map(|(n, fd)| (id_of(*fd), process_tracker_map_metadata()[*n])).collect()
    });
    let meta_id = id_of(metadata.fd());
    assert_eq!(want.len(), 4);
    assert_eq!(want[&meta_id], MapMetadata::SELF_BYPASS);
    let r = process_tracker_resources(Some(&tracker));
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert_eq!(r.programs.len(), if release { 2 } else { 1 }, "{:?}", r.programs);
    assert!(r.programs.iter().all(|p| p.id != 0 && p.name.starts_with("sb_proc")), "{:?}", r.programs);
    let got: BTreeMap<u32, MapMetadata> = r.maps.iter().map(|m| (m.id, m.metadata())).collect();
    assert_eq!(got, want);
    tracker.close().unwrap();
    let r = process_tracker_resources(Some(&tracker));
    assert!(r.programs.is_empty() && r.errors.is_empty(), "{r:?}");
    assert_eq!(r.maps.iter().map(|m| m.id).collect::<Vec<_>>(), [meta_id]);

    // the SelfBypass closes the metadata map first; its number is reused by another map
    let meta_fd = metadata.fd();
    drop(metadata);
    let reuse = MapFd::create(&MapSpec {
        name: "",
        map_type: map_type::HASH,
        key_size: 8,
        value_size: 4,
        max_entries: 16,
        flags: BPF_F_NO_PREALLOC,
        btf: None,
    })
    .expect("create the map that reuses the number");
    let reuse_id = id_of(reuse.fd());
    assert_ne!(reuse_id, meta_id);
    if reuse.fd() != meta_fd {
        eprintln!("note: fd {meta_fd} was not reused (got {}); the scan sees a closed number", reuse.fd());
    }
    let r = process_tracker_resources(Some(&tracker));
    assert!(r.programs.is_empty() && r.maps.is_empty(), "{r:?}");
    assert!(r.maps.iter().all(|m| m.id != reuse_id));
    assert_eq!(r.errors, [metadata_map_closed_error()]);
    drop(reuse);
}
