//! Privileged process-tracker tests on the real kernel, from sing-ebpf c897f17c110c
//! `internal/core/process_tracker_integration_test.go`. They move the test process into a
//! dedicated cgroup v2 child; see [`crate::priv_test_support`] for how to run them.

use super::*;
use crate::kernel::{CgroupPrograms, OwnerMap, ProcessTrackerKernel};
use crate::priv_test_support::{
    connect_or_send_loopback, cookie, enter_dedicated_cgroup, require_ebpf_integration, socket,
};
use crate::real::SysKernel;
use crate::sys::{map_type, MapFd, MapSpec, BPF_ANY, BPF_F_NO_PREALLOC};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn new_map(map_type: u32, key_size: u32, value_size: u32, max_entries: u32, flags: u32) -> Arc<MapFd> {
    let _ = crate::bpf_permission::raise_memlock_limit();
    Arc::new(
        MapFd::create(&MapSpec { name: "", map_type, key_size, value_size, max_entries, flags, btf: None })
            .expect("create test map"),
    )
}

fn lookup_u32(map: &MapFd, cookie: u64) -> Option<u32> {
    let mut value = [0u8; 4];
    map.lookup(&cookie.to_ne_bytes(), &mut value).unwrap().then(|| u32::from_ne_bytes(value))
}

/// The tracker's owner map, also kept by the test to look up and delete entries
/// (upstream reaches into `tracker.owners`).
struct TestOwners(Arc<MapFd>);

impl OwnerMap for TestOwners {
    fn lookup(&self, cookie: u64) -> io::Result<Option<ProcessSocketOwner>> {
        let mut value = [0u8; 8];
        Ok(self.0.lookup(&cookie.to_ne_bytes(), &mut value)?.then(|| ProcessSocketOwner {
            process_id: u32::from_ne_bytes(value[..4].try_into().unwrap()),
            user_id: u32::from_ne_bytes(value[4..].try_into().unwrap()),
        }))
    }
    fn fd(&self) -> i32 {
        self.0.fd()
    }
}

// process_tracker_integration_test.go::TestProcessTrackerMetadataAdmissionFailureIntegration
#[test]
#[ignore = "root, CAP_BPF, cgroup v2; KITE_EBPF_PRIV=1 --test-threads=1"]
fn process_tracker_metadata_admission_failure() {
    if !require_ebpf_integration("count process tracker metadata admission failures") {
        return;
    }
    let Some(_cgroup) = enter_dedicated_cgroup(171) else { return };
    let metadata = new_map(map_type::HASH, 8, 4, 1, BPF_F_NO_PREALLOC);
    metadata.update(&1u64.to_ne_bytes(), &crate::direct::SOCKET_METADATA_SELF_BYPASS.to_ne_bytes(), BPF_ANY).unwrap();
    let config = ProcessTrackerConfig {
        enable_tcp: true,
        default: Decision::PASS,
        metadata_map_fd: Some(metadata.fd()),
        ..Default::default()
    };
    let tracker = match ProcessTracker::attach(&SysKernel::default(), &config, "linux") {
        Ok(t) => t,
        Err((_, e)) => panic!("attach process tracker: {e}"),
    };
    let fd = socket(libc::AF_INET, libc::SOCK_STREAM).unwrap();
    connect_or_send_loopback(&fd, false, true, 1).unwrap();
    let stats = tracker.stats().unwrap();
    assert!(
        stats.metadata_update_failures == 1 && stats.owner_update_failures == 0,
        "unexpected process tracker failure counters: {stats:?}"
    );
    drop(fd);
    tracker.close().unwrap();
}

// process_tracker_integration_test.go::TestProcessTrackerPolicySocketReleaseIntegration
//
// No self-bypass or cgroup interception release hook is present: application socket metadata
// must be reclaimed by the process tracker itself.
#[test]
#[ignore = "root, CAP_BPF, cgroup v2; KITE_EBPF_PRIV=1 --test-threads=1"]
fn process_tracker_policy_socket_release() {
    if !require_ebpf_integration("test process tracker metadata cleanup") {
        return;
    }
    let Some(cgroup) = enter_dedicated_cgroup(170) else { return };
    let kernel = SysKernel::default();
    for policy in [false, true] {
        let name = if policy { "uid_policy" } else { "owner_only" };
        let owners = new_map(map_type::LRU_HASH, 8, 8, 8, 0);
        let metadata = new_map(map_type::LRU_HASH, 8, 4, 8, 0);
        let mut st = TrackerState {
            owners: Some(Box::new(TestOwners(owners.clone()))),
            stats: Some(kernel.create_stats_map(STAT_COUNT).unwrap()),
            ..Default::default()
        };
        if policy {
            let uid_policy = kernel.create_uid_policy_map(1).unwrap();
            let uid = unsafe { libc::getuid() };
            uid_policy.populate(&compile_uid_ranges(&[UidRange { start: uid, end: uid }])).unwrap();
            st.policy_uid = Some(uid_policy);
            st.metadata_fd = Some(metadata.fd());
        }
        let tracker = ProcessTracker { state: RwLock::new(st) };
        tracker.attach_release_cleanup(&kernel, &cgroup.path);
        assert!(tracker.release_cleanup(), "{name}: process tracker socket-release hook did not attach");
        let (owner_fd, stats_fd) = {
            let s = tracker.write();
            (s.owners.as_ref().unwrap().fd(), s.stats.as_ref().unwrap().fd())
        };
        for hook in process_tracker_hooks(true, true, true) {
            let spec = ProgramSpec::ProcessTracker {
                hook,
                owner_map_fd: owner_fd,
                stats_map_fd: stats_fd,
                policy_uid_map_fd: tracker.policy_uid_fd(),
                metadata_map_fd: tracker.metadata_fd(),
                default_bypass: false,
            };
            let program = kernel.load(&spec).unwrap_or_else(|e| panic!("{name}: {e}"));
            let link = kernel
                .attach(&cgroup.path, program, hook.attach_type, AttachPolicy::AllowExclusive)
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            tracker.write().links.push(Some(link));
        }
        for ipv6 in [false, true] {
            for stream in [true, false] {
                // Churn beyond capacity; cleanup must not depend on eviction.
                for iteration in 0..24 {
                    assert_process_tracker_socket_released(
                        &tracker,
                        &owners,
                        &metadata,
                        policy,
                        ipv6,
                        stream,
                        iteration % 2 == 0,
                    );
                }
            }
        }
        let stats = tracker.stats();
        assert!(
            matches!(stats, Ok(s) if s == ProcessTrackerStats::default()),
            "{name}: successful publication changed failure counters: {stats:?}"
        );
        tracker.close().unwrap();
    }
}

/// process_tracker_integration_test.go::assertProcessTrackerSocketReleased
fn assert_process_tracker_socket_released(
    tracker: &ProcessTracker,
    owners: &MapFd,
    metadata: &MapFd,
    policy: bool,
    ipv6: bool,
    stream: bool,
    remove_owner: bool,
) {
    let family = if ipv6 { libc::AF_INET6 } else { libc::AF_INET };
    let kind = if stream { libc::SOCK_STREAM } else { libc::SOCK_DGRAM };
    let fd = socket(family, kind).unwrap();
    let cookie = cookie(&fd).unwrap();
    connect_or_send_loopback(&fd, ipv6, stream, 1).unwrap();
    if let Err(e) = tracker.lookup_owner(cookie) {
        panic!("socket was not tracked (family={family} kind={kind}): {e}");
    }
    if policy {
        let value = lookup_u32(metadata, cookie);
        assert_eq!(value, Some(SOCKET_METADATA_POLICY_BYPASS as u32), "policy metadata = {value:?}, want bypass");
    }
    if remove_owner {
        // Owner LRU eviction must not prevent metadata cleanup.
        owners.delete(&cookie.to_ne_bytes()).unwrap();
    }
    drop(fd);
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        let owner = tracker.lookup_owner(cookie);
        let value = lookup_u32(metadata, cookie);
        if owner.as_ref().is_err_and(|e| e.kind() == io::ErrorKind::NotFound) && value.is_none() {
            return;
        }
        assert!(
            Instant::now() <= deadline,
            "closed socket retained (family={family} kind={kind}): owner={owner:?} metadata={value:?}"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}
