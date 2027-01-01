//! sing-ebpf `internal/core/process_tracker_test.go` (logic parts; the instruction tests move
//! with the asm builders).
use super::error;
use super::kernel::{AttachPolicy, AttachType, ProgramSpec};
use super::memory::{MemoryKernel, MemoryKernelConfig, MemoryLink, MemoryTrackerKernel};
use super::process_tracker::*;

/// TestProcessSocketOwnerABI
#[test]
fn process_socket_owner_abi() {
    assert_eq!(std::mem::size_of::<ProcessSocketOwner>(), 8);
    assert_eq!(process_socket_owner_map_capacity("android"), 8192);
    assert_eq!(process_socket_owner_map_capacity("linux"), 16384);
}

/// TestProcessTrackerCloseRetainsFailedLegacyAttachment
#[test]
fn close_retains_failed_legacy_attachment() {
    let tracker = ProcessTracker::with_links(vec![Box::new(MemoryLink::retryable(1))], false);
    let e = tracker.close().unwrap_err();
    assert!(error::is_errno(&e, error::EBUSY), "{e}");
    assert!(!tracker.is_closed(), "process tracker discarded a failed legacy attachment");
    tracker.close().unwrap();
    assert!(tracker.is_closed());
}

/// TestProcessTrackerHooks
#[test]
fn process_tracker_hooks_order_and_names() {
    assert!(process_tracker_hooks(false, false, false).is_empty());
    let base = process_tracker_hooks(true, false, false);
    assert_eq!(base.len(), 1);
    assert_eq!(base[0].attach_type, AttachType::Inet4Connect);
    let all = process_tracker_hooks(true, true, true);
    let types: Vec<_> = all.iter().map(|h| h.attach_type).collect();
    assert_eq!(
        types,
        [AttachType::Inet4Connect, AttachType::Inet6Connect, AttachType::Udp4Sendmsg, AttachType::Udp6Sendmsg]
    );
    let names: Vec<_> = all.iter().map(|h| h.kernel_program_name).collect();
    assert_eq!(names, ["sb_proc_conn4", "sb_proc_conn6", "sb_proc_send4", "sb_proc_send6"]);
}

/// TestProcessTrackerReleaseCleanupMode
#[test]
fn release_cleanup_mode() {
    assert!(!ProcessTracker::default().release_cleanup());
    assert!(ProcessTracker::with_links(vec![], true).release_cleanup());
}

/// TestProcessTrackerPolicyMetadata
#[test]
fn policy_metadata() {
    for (default_bypass, matched, want) in [
        (true, true, SOCKET_METADATA_POLICY_INTERCEPT),
        (true, false, SOCKET_METADATA_POLICY_BYPASS),
        (false, true, SOCKET_METADATA_POLICY_BYPASS),
        (false, false, SOCKET_METADATA_POLICY_INTERCEPT),
    ] {
        assert_eq!(process_tracker_policy_metadata(default_bypass, matched), want);
    }
}

/// TestCompileUIDDecisions
#[test]
fn compile_uid_decisions_include_exclude() {
    let (e, bypass) =
        compile_uid_decisions(&[UidDecision { start: 1000, end: 1999, action: Decision::INTERCEPT }], Decision::PASS)
            .unwrap();
    assert!(bypass && !e.is_empty());
    let (e, bypass) =
        compile_uid_decisions(&[UidDecision { start: 1000, end: 1999, action: Decision::PASS }], Decision::INTERCEPT)
            .unwrap();
    assert!(!bypass && !e.is_empty());
    assert!(compile_uid_decisions(&[UidDecision { start: 2, end: 1, action: Decision::PASS }], Decision::INTERCEPT)
        .is_err());
    assert!(compile_uid_decisions(&[], Decision(7)).is_err());
}

fn kernel() -> MemoryTrackerKernel {
    MemoryTrackerKernel { programs: MemoryKernel::new(MemoryKernelConfig::default()), ..Default::default() }
}

/// AttachProcessTracker: release cleanup first, writers shared on the cgroup v2 root; UID
/// policy requires the metadata map.
#[test]
fn attach_order_shared_root_and_metadata_requirement() {
    let k = kernel();
    let cfg = ProcessTrackerConfig {
        enable_tcp: true,
        enable_udp: true,
        enable_ipv6: false,
        default: Decision::INTERCEPT,
        ..Default::default()
    };
    let t = ProcessTracker::attach(&k, &cfg, "android").map_err(|(_, e)| e).unwrap();
    let attached = k.programs.attached();
    assert!(matches!(attached[0].spec, ProgramSpec::ProcessRelease { .. }));
    assert_eq!(
        attached.iter().map(|a| a.attach).collect::<Vec<_>>(),
        [AttachType::InetSockRelease, AttachType::Inet4Connect, AttachType::Udp4Sendmsg]
    );
    assert!(attached.iter().all(|a| a.policy == AttachPolicy::Shared && a.path == "/sys/fs/cgroup"));
    assert!(t.release_cleanup());
    assert_eq!(t.policy_uid_fd(), -1);
    t.close().unwrap();
    assert!(t.is_closed());
    assert!(k.programs.attached().is_empty());

    let cfg = ProcessTrackerConfig {
        enable_tcp: true,
        uid_decisions: vec![UidDecision { start: 10000, end: 10999, action: Decision::INTERCEPT }],
        default: Decision::PASS,
        ..Default::default()
    };
    let (_, e) = ProcessTracker::attach(&k, &cfg, "android").err().unwrap();
    assert_eq!(e.to_string(), "eBPF socket metadata map is unavailable");
    let cfg = ProcessTrackerConfig { metadata_map_fd: Some(100), ..cfg };
    let t = ProcessTracker::attach(&k, &cfg, "android").map_err(|(_, e)| e).unwrap();
    assert!(!k.uid_policy.0.lock().unwrap().is_empty());
    assert_eq!(t.metadata_fd(), 100);
    let writer = k.programs.attached().into_iter().find(|a| a.attach == AttachType::Inet4Connect).unwrap();
    assert!(matches!(
        writer.spec,
        ProgramSpec::ProcessTracker { default_bypass: true, metadata_map_fd: 100, policy_uid_map_fd: 112, .. }
    ));
    assert!(ProcessTracker::attach(&k, &ProcessTrackerConfig::default(), "android").is_err());
    // Go zero value: Default = DecisionPass, i.e. default-bypass, which needs the metadata map.
    let (_, e) =
        ProcessTracker::attach(&k, &ProcessTrackerConfig { enable_tcp: true, ..Default::default() }, "android")
            .err()
            .unwrap();
    assert_eq!(e.to_string(), "eBPF socket metadata map is unavailable");
}

/// A failed writer attach rolls back everything already attached.
#[test]
fn attach_failure_rolls_back() {
    let k = kernel();
    k.programs.config.lock().unwrap().reject_attach.insert(AttachType::Udp4Sendmsg);
    let cfg =
        ProcessTrackerConfig { enable_tcp: true, enable_udp: true, default: Decision::INTERCEPT, ..Default::default() };
    let (left, e) = ProcessTracker::attach(&k, &cfg, "linux").err().unwrap();
    assert!(left.is_none());
    assert!(e.to_string().starts_with("attach eBPF process tracker sendmsg4 hook"), "{e}");
    assert!(k.programs.attached().is_empty());
}

/// LookupOwner / Stats read on demand.
#[test]
fn lookup_owner_and_stats() {
    let k = kernel();
    let t = ProcessTracker::attach(
        &k,
        &ProcessTrackerConfig { enable_tcp: true, default: Decision::INTERCEPT, ..Default::default() },
        "linux",
    )
    .map_err(|(_, e)| e)
    .unwrap();
    k.owners.0.lock().unwrap().insert(7, ProcessSocketOwner { process_id: 42, user_id: 10123 });
    assert_eq!(t.lookup_owner(7).unwrap(), ProcessSocketOwner { process_id: 42, user_id: 10123 });
    assert!(t.lookup_owner(0).is_err());
    assert_eq!(t.lookup_owner(8).unwrap_err().kind(), std::io::ErrorKind::NotFound);
    k.stats.0.lock().unwrap().insert(STAT_METADATA_UPDATE_FAILURE, vec![2, 3]);
    assert_eq!(t.stats().unwrap(), ProcessTrackerStats { owner_update_failures: 0, metadata_update_failures: 5 });
    t.close().unwrap();
    assert!(t.stats().is_err());
}

/// PT-O1 — sing-ebpf @57b271b runtime_resources.go:146-162 (`ProcessTracker.RuntimeResources`
/// reads `b.programs` and the `owners` / `stats` / `policy` / `metadata` maps under
/// `b.access.RLock()`); process_tracker.go:161-171, :229 (release cleanup's program first, then
/// each hook's); :457-494 (`Close` nils programs, owners, stats and policyUID, never `metadata`).
#[test]
fn pt_o1_kernel_objects_for_runtime_resources() {
    let k = kernel();
    // no UID policy: no policy map and no metadata map (process_tracker.go:120-151)
    let cfg =
        ProcessTrackerConfig { enable_tcp: true, enable_udp: true, default: Decision::INTERCEPT, ..Default::default() };
    let t = ProcessTracker::attach(&k, &cfg, "linux").map_err(|(_, e)| e).unwrap();
    let ids: Vec<i32> = k.programs.attached().iter().map(|a| 1000 + a.id as i32).collect();
    assert_eq!(ids.len(), 3);
    let o = t.with_kernel_objects(|o| o.clone());
    assert_eq!(o.programs, ids, "release cleanup first, then the hooks in attach order");
    assert_eq!(o.maps, [("owners", 110), ("stats", 111)]);
    t.close().unwrap();
    assert_eq!(t.with_kernel_objects(|o| o.clone()), TrackerKernelObjects::default());

    // with a UID policy the policy map and the shared metadata map are held too
    let cfg = ProcessTrackerConfig {
        enable_tcp: true,
        uid_decisions: vec![UidDecision { start: 10000, end: 10999, action: Decision::INTERCEPT }],
        default: Decision::PASS,
        metadata_map_fd: Some(100),
        ..Default::default()
    };
    let t = ProcessTracker::attach(&k, &cfg, "linux").map_err(|(_, e)| e).unwrap();
    let o = t.with_kernel_objects(|o| o.clone());
    assert_eq!(o.programs.len(), 2);
    assert_eq!(o.maps, [("owners", 110), ("stats", 111), ("policy", 112), ("metadata", 100)]);
    // R29 c3b-M1: the metadata map's kernel id is recorded at attach (the fake names it by fd)
    assert_eq!(o.metadata_map_id, Some(100));
    t.close().unwrap();
    // Close keeps `metadata` (the SelfBypass owns it)
    assert_eq!(
        t.with_kernel_objects(|o| o.clone()),
        TrackerKernelObjects { programs: vec![], maps: vec![("metadata", 100)], metadata_map_id: Some(100) }
    );

    // a legacy attachment whose detach failed keeps its program (Go keeps `programs` then)
    let t = ProcessTracker::with_links(vec![Box::new(MemoryLink::retryable(1))], false);
    assert!(t.close().is_err());
    assert_eq!(t.with_kernel_objects(|o| o.programs.clone()), [1000]);
    t.close().unwrap();
    assert!(t.with_kernel_objects(|o| o.programs.is_empty()));
}
