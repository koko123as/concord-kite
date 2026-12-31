use super::*;
use crate::ruleset::PrefixMapError;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Default)]
struct FakeMap {
    set: BTreeSet<Prefix>,
    writes: usize,
    inserts: usize,
    /// the inserts (1-based, counted from the last [`FakeMap::fail_on`]) the map refuses
    fail_on: Vec<usize>,
}

impl FakeMap {
    fn fail_on(&mut self, inserts: &[usize]) {
        self.inserts = 0;
        self.fail_on = inserts.to_vec();
    }
}

impl PrefixSetMap for FakeMap {
    fn capacity(&self) -> u32 {
        0
    }
    fn insert(&mut self, prefix: &Prefix, no_exist: bool) -> Result<(), PrefixMapError> {
        self.writes += 1;
        self.inserts += 1;
        if self.fail_on.contains(&self.inserts) {
            return Err(PrefixMapError::Other("ENOSPC".into()));
        }
        if no_exist && self.set.contains(prefix) {
            return Err(PrefixMapError::Exist);
        }
        self.set.insert(*prefix);
        Ok(())
    }
    fn delete(&mut self, prefix: &Prefix) -> Result<(), PrefixMapError> {
        self.writes += 1;
        if self.set.remove(prefix) {
            Ok(())
        } else {
            Err(PrefixMapError::NotExist)
        }
    }
}

#[derive(Default)]
struct FakeRuntime {
    v4: FakeMap,
    v6: FakeMap,
    controls: Vec<CgroupControlUpdate>,
    fail_control: bool,
}

impl CgroupNetworkRuntime for FakeRuntime {
    fn host_maps(&mut self) -> (&mut dyn PrefixSetMap, &mut dyn PrefixSetMap) {
        (&mut self.v4, &mut self.v6)
    }
    fn update_control(&mut self, update: CgroupControlUpdate) -> Result<(), String> {
        self.controls.push(update);
        if self.fail_control {
            Err("control refused".into())
        } else {
            Ok(())
        }
    }
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn state() -> CgroupNetworkState<FakeRuntime> {
    CgroupNetworkState::new(FakeRuntime::default(), 1)
}

fn rt(s: &mut CgroupNetworkState<FakeRuntime>) -> &mut FakeRuntime {
    s.runtime.as_mut().unwrap()
}

fn set(m: &FakeMap) -> Vec<String> {
    m.set.iter().map(|p| p.to_string()).collect()
}

/// C1 — network_generation.go:9-21
#[test]
fn c1_network_generation_skips_zero_and_the_high_bit() {
    assert_eq!(next_network_generation(1), 2);
    assert_eq!(next_network_generation(0x7fff_fffe), 0x7fff_ffff);
    assert_eq!(next_network_generation(0x7fff_ffff), 1);
    assert_eq!(next_network_generation(u32::MAX), 1);
    assert_eq!(normalize_network_generation(0x8000_0005), 5);
}

/// C2 — cgroup_policy_runtime.go:114-117, policy.go:19
#[test]
fn c2_too_many_host_addresses_are_refused_first() {
    let many: Vec<IpAddr> = (0..=MAX_HOST_ADDRESS_POLICY_ENTRIES as u32)
        .map(|n| IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + n)))
        .collect();
    // refused even on a closed backend: the capacity check comes before requireUsable
    let mut s = state();
    s.runtime = None;
    assert_eq!(s.update_host_addresses(&many).unwrap_err(), "eBPF cgroup host address policy exceeds map capacity");
    let mut s = state();
    assert!(s.update_host_addresses(&many[..MAX_HOST_ADDRESS_POLICY_ENTRIES]).is_ok());
}

/// C3 — map.go:417, :430-435
#[test]
fn c3_closed_and_rebuild_required() {
    let mut s = state();
    s.runtime = None;
    assert_eq!(s.update_host_addresses(&[ip("10.0.0.1")]).unwrap_err(), "bad file descriptor");
    assert_eq!(s.reset_network_state().unwrap_err(), "bad file descriptor");
    let mut s = state();
    s.rebuild_required = Some("cgroup backend requires rebuild after failed x rollback".into());
    assert_eq!(s.update_host_addresses(&[]).unwrap_err(), "cgroup backend requires rebuild after failed x rollback");
    assert_eq!(s.reset_network_state().unwrap_err(), "cgroup backend requires rebuild after failed x rollback");
    assert_eq!(s.network_generation, 1);
}

/// C4 — host_policy.go compileHostAddresses, cgroup_policy_runtime.go:118-125, policy_runtime.go:166-169
#[test]
fn c4_prefixes_and_unchanged_set() {
    let mut s = state();
    s.listener_port = 7890;
    let addrs = [ip("::ffff:10.0.0.2"), ip("10.0.0.1"), ip("10.0.0.2"), ip("2001:db8::1")];
    s.update_host_addresses(&addrs).unwrap();
    assert_eq!(set(&rt(&mut s).v4), ["10.0.0.1/32", "10.0.0.2/32"]);
    assert_eq!(set(&rt(&mut s).v6), ["2001:db8::1/128"]);
    let (w4, w6, controls) = (rt(&mut s).v4.writes, rt(&mut s).v6.writes, rt(&mut s).controls.len());
    s.update_host_addresses(&[ip("10.0.0.2"), ip("2001:db8::1"), ip("10.0.0.1")]).unwrap();
    assert_eq!((rt(&mut s).v4.writes, rt(&mut s).v6.writes, rt(&mut s).controls.len()), (w4, w6, controls));
}

/// C5 — cgroup_policy_runtime.go:131-148
#[test]
fn c5_changed_set_is_recorded_and_the_control_follows_the_listener_port() {
    let mut s = state();
    s.update_host_addresses(&[ip("10.0.0.1")]).unwrap();
    assert_eq!(s.host.ipv4.len(), 1);
    assert!(rt(&mut s).controls.is_empty(), "no control before the programs are loaded");
    s.listener_port = 7890;
    s.update_host_addresses(&[ip("2001:db8::1")]).unwrap();
    assert_eq!(
        rt(&mut s).controls,
        [CgroupControlUpdate { network_generation: 1, listener_port: 7890, host_ipv4: false, host_ipv6: true }]
    );
    assert!(s.host.ipv4.is_empty());
    assert_eq!(set(&rt(&mut s).v6), ["2001:db8::1/128"]);
}

/// C6 — cgroup_policy_runtime.go:138-143
#[test]
fn c6_failed_update_keeps_the_previous_set() {
    let mut s = state();
    s.update_host_addresses(&[ip("10.0.0.1")]).unwrap();
    rt(&mut s).v4.fail_on(&[1]);
    let e = s.update_host_addresses(&[ip("10.0.0.9")]).unwrap_err();
    assert_eq!(e, "update eBPF cgroup IPv4 host address map: ENOSPC");
    assert_eq!(s.host.ipv4[0].to_string(), "10.0.0.1/32");
    assert_eq!(set(&rt(&mut s).v4), ["10.0.0.1/32"]);
    assert!(s.rebuild_required.is_none());
}

/// C7 — cgroup_policy_runtime.go:139-141, map.go:437-440
#[test]
fn c7_failed_rollback_invalidates() {
    let mut s = state();
    s.update_host_addresses(&[ip("2001:db8::1")]).unwrap();
    // IPv6 is emptied, the IPv4 insert fails, and putting the IPv6 entry back fails too
    rt(&mut s).v4.fail_on(&[1]);
    rt(&mut s).v6.fail_on(&[1]);
    let e = s.update_host_addresses(&[ip("10.0.0.1")]).unwrap_err();
    assert_eq!(
        e,
        "update eBPF cgroup IPv4 host address map: ENOSPC | rollback eBPF cgroup IPv6 host address map: ENOSPC | \
         cgroup backend requires rebuild after failed host address policy rollback"
    );
    assert_eq!(s.host.ipv6.len(), 1, "the recorded set is not replaced");
    assert_eq!(
        s.reset_network_state().unwrap_err(),
        "cgroup backend requires rebuild after failed host address policy rollback"
    );
}

/// C8 — cgroup_policy_runtime.go:149-162
#[test]
fn c8_failed_control_rolls_the_maps_back() {
    let mut s = state();
    s.listener_port = 7890;
    s.update_host_addresses(&[ip("10.0.0.1")]).unwrap();
    rt(&mut s).fail_control = true;
    let e = s.update_host_addresses(&[ip("10.0.0.2")]).unwrap_err();
    assert_eq!(e, "update cgroup host address control: control refused");
    assert_eq!(set(&rt(&mut s).v4), ["10.0.0.1/32"]);
    assert_eq!(s.host.ipv4[0].to_string(), "10.0.0.1/32");
    // the control saw the new set before it failed
    assert!(rt(&mut s).controls.last().unwrap().host_ipv4);
    assert!(s.rebuild_required.is_none());
    // the update's insert succeeds, the control fails, the rollback's insert fails
    rt(&mut s).v4.fail_on(&[2]);
    let e = s.update_host_addresses(&[ip("10.0.0.3")]).unwrap_err();
    assert_eq!(
        e,
        "control refused | update eBPF cgroup IPv4 host address rollback map: ENOSPC | \
         cgroup backend requires rebuild after failed host address control rollback"
    );
    assert_eq!(s.host.ipv4[0].to_string(), "10.0.0.1/32", "the previous set is restored");
    assert_eq!(
        s.rebuild_required.as_deref(),
        Some("cgroup backend requires rebuild after failed host address control rollback")
    );
}

/// C9 — cgroup_network_state.go:22-38
#[test]
fn c9_reset_network_state_advances_the_generation() {
    let mut s = state();
    s.listener_port = 7890;
    s.update_host_addresses(&[ip("10.0.0.1")]).unwrap();
    let writes = (rt(&mut s).v4.writes, rt(&mut s).v6.writes);
    s.reset_network_state().unwrap();
    assert_eq!(s.network_generation, 2);
    assert_eq!(
        rt(&mut s).controls.last().copied(),
        Some(CgroupControlUpdate { network_generation: 2, listener_port: 7890, host_ipv4: true, host_ipv6: false })
    );
    assert_eq!((rt(&mut s).v4.writes, rt(&mut s).v6.writes), writes, "no map is touched");
    rt(&mut s).fail_control = true;
    assert_eq!(s.reset_network_state().unwrap_err(), "advance cgroup eBPF network generation: control refused");
    assert_eq!(s.network_generation, 2);
    assert_eq!(rt(&mut s).controls.last().unwrap().network_generation, 3);
}

#[derive(Default)]
struct Sweeper(AtomicUsize);

impl ExpirySweeper for Sweeper {
    fn request_expiry_sweep(&self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// C10 — cgroup_recovery.go:33-58, :72-82
#[test]
fn c10_expiry_sweep_waits_for_the_scheduler() {
    let slot = CgroupRecoverySlot::default();
    slot.request_expiry_sweep();
    assert!(slot.expiry_pending());
    let sweeper = Arc::new(Sweeper::default());
    let started = AtomicUsize::new(0);
    let before_start = Arc::clone(&sweeper);
    assert!(slot.start(sweeper.clone(), || {
        // the pending sweep is requested before Start
        assert_eq!(before_start.0.load(Ordering::SeqCst), 1);
        started.fetch_add(1, Ordering::SeqCst);
    }));
    assert!(!slot.expiry_pending());
    assert_eq!((sweeper.0.load(Ordering::SeqCst), started.load(Ordering::SeqCst)), (1, 1));
    // a second scheduler while one runs is dropped, not started
    let other = Arc::new(Sweeper::default());
    assert!(!slot.start(other.clone(), || {
        started.fetch_add(1, Ordering::SeqCst);
    }));
    assert_eq!(started.load(Ordering::SeqCst), 1);
    // with a scheduler the request goes straight to it
    slot.request_expiry_sweep();
    assert_eq!(sweeper.0.load(Ordering::SeqCst), 2);
    assert!(slot.stop().is_some());
    // stop clears a pending request
    slot.request_expiry_sweep();
    assert!(slot.expiry_pending());
    assert!(slot.stop().is_none());
    assert!(!slot.expiry_pending());
    let fresh = Arc::new(Sweeper::default());
    assert!(slot.start(fresh.clone(), || {}));
    assert_eq!(fresh.0.load(Ordering::SeqCst), 0);
}

/// C11 — lifecycle_start.go:283-285; K6/K7 through the locked backend
#[test]
fn c11_initialize_and_the_locked_backend() {
    let b = LockedCgroupNetwork(Mutex::new(state()));
    initialize_cgroup_host_addresses(&b, &[ip("10.0.0.1")]).unwrap();
    b.reset_network_state().unwrap();
    assert_eq!(b.0.lock().unwrap().network_generation, 2);
    b.0.lock().unwrap().runtime = None;
    assert_eq!(
        initialize_cgroup_host_addresses(&b, &[ip("10.0.0.1")]).unwrap_err(),
        "initialize cgroup eBPF host address policy: bad file descriptor"
    );
}
