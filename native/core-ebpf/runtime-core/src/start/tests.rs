//! Intents of sing-box protocol/ebpf/lifecycle_retry_test.go and inbound_lifecycle_test.go
//! (pure-logic cases), plus startInbound ordering and checkKernelCapabilities selection.

use super::*;
use crate::kernel::{ProbeLevel, ProbeReport, ProbeStatus};
use crate::lifecycle::test_cells::{SCell, SRef};
use crate::lifecycle::{Resource, Resources, RetryRegistry};
use std::sync::Arc;

struct Fake {
    name: String,
    fails_left: Arc<SCell<u32>>,
    closed: Arc<SCell<bool>>,
    log: Arc<SRef<Vec<String>>>,
}

impl Resource for Fake {
    fn name(&self) -> &str {
        &self.name
    }
    fn close(&mut self) -> Result<(), String> {
        self.log.borrow_mut().push(format!("close {}", self.name));
        if self.fails_left.get() > 0 {
            self.fails_left.set(self.fails_left.get() - 1);
            return Err("injected".into());
        }
        self.closed.set(true);
        Ok(())
    }
}

fn fake(name: &str, fails: u32, log: &Arc<SRef<Vec<String>>>) -> (Box<dyn Resource>, Arc<SCell<bool>>) {
    let closed = Arc::new(SCell::new(false));
    let f =
        Fake { name: name.into(), fails_left: Arc::new(SCell::new(fails)), closed: closed.clone(), log: log.clone() };
    (Box::new(f), closed)
}

/// Executor that records stages, models what startCgroupDataPlane / startTCDataPlane /
/// startSharedRewriteDataPlane produce, and can fail at one stage.
struct Exec {
    ran: Vec<StartStage>,
    rt: RuntimeState,
    fail_at: Option<StartStage>,
    log: Arc<SRef<Vec<String>>>,
}

impl Exec {
    fn new(fail_at: Option<StartStage>) -> Self {
        Exec { ran: vec![], rt: RuntimeState::default(), fail_at, log: Arc::default() }
    }
}

impl StartExecutor for Exec {
    fn run(&mut self, stage: StartStage, cfg: &StartConfig, res: &mut Resources) -> Result<(), String> {
        self.ran.push(stage);
        if self.fail_at == Some(stage) {
            return Err("boom".into());
        }
        match stage {
            StartStage::StartCgroupDataPlane if cfg.local_cgroup() => {
                self.rt.cgroup_backend = true;
                res.hooks.push(fake("cgroup", 0, &self.log).0);
            }
            StartStage::SetupLocalRoutes => res.dependencies.push(fake("routes", 0, &self.log).0),
            StartStage::StartTcDataPlane if cfg.local_socket_assign() || cfg.shared_socket_assign() => {
                self.rt.tc_backend = true;
                self.rt.tc_data_plane = true;
                res.hooks.push(fake("tc", 0, &self.log).0);
            }
            StartStage::StartSharedRewriteDataPlane => {
                self.rt.shared_rewrite = true;
                res.hooks.push(fake("shared", 0, &self.log).0);
            }
            _ => {}
        }
        Ok(())
    }
    fn runtime(&self) -> RuntimeState {
        self.rt
    }
}

fn cfg(local: LocalDataPlane, shared: SharedDataPlane) -> StartConfig {
    StartConfig { local, shared, enable_tcp: true, ..Default::default() }
}

fn is_subsequence(stages: &[StartStage]) -> bool {
    let pos: Vec<usize> = stages.iter().map(|s| StartStage::ORDER.iter().position(|o| o == s).unwrap()).collect();
    pos.windows(2).all(|w| w[0] < w[1])
}

#[test]
fn start_stages_follow_upstream_order_for_every_plane_combination() {
    use LocalDataPlane as L;
    use SharedDataPlane as S;
    for local in [L::Off, L::SocketAssign, L::Cgroup] {
        for shared in [S::Off, S::SocketAssign, S::PacketRewrite] {
            let mut c = cfg(local, shared);
            c.enable_udp = true;
            c.android_uid_options = true;
            let mut e = Exec::new(None);
            let mut res = Resources::default();
            start_inbound(&c, &mut e, &mut res).unwrap();
            assert!(is_subsequence(&e.ran), "{local:?}/{shared:?}: {:?}", e.ran);
            assert_eq!(e.ran.first(), Some(&StartStage::ResetDefaultInterfaceWarnings));
            assert_eq!(e.ran.last(), Some(&StartStage::LogStartupSummary));
            // The action policy is compiled before the kernel probe, which precedes every attach;
            // the bypass rule sets start after the TC data plane and before the shared rewrite
            // (e04d310 lifecycle_start.go:82-86, :118-129), whatever the planes.
            let at = |s| e.ran.iter().position(|x| *x == s);
            assert!(at(StartStage::CompileActionPolicy) < at(StartStage::CheckKernelCapabilities));
            assert!(at(StartStage::StartTcDataPlane) < at(StartStage::StartBypassRuleSets));
            assert!(at(StartStage::StartBypassRuleSets).is_some());
            if shared == S::PacketRewrite {
                assert!(at(StartStage::StartBypassRuleSets) < at(StartStage::StartSharedRewriteDataPlane));
            }
            assert!(at(StartStage::CheckKernelCapabilities) < at(StartStage::StartCgroupDataPlane));
            assert_eq!(at(StartStage::ResolveAndroidUidPolicy).is_some(), local != L::Off);
            assert_eq!(at(StartStage::SetupLocalRoutes).is_some(), local == L::Cgroup || shared == S::PacketRewrite);
            assert_eq!(at(StartStage::StartSharedRewriteDataPlane).is_some(), shared == S::PacketRewrite);
            assert_eq!(at(StartStage::AttachCgroupBackend).is_some(), local == L::Cgroup);
            let tc = local == L::SocketAssign || shared == S::SocketAssign;
            assert_eq!(at(StartStage::StartTcListeners).is_some(), tc);
            assert_eq!(at(StartStage::EnableTcBackend).is_some(), tc);
            assert_eq!(at(StartStage::StartTcAssignmentJanitor).is_some(), tc && shared != S::PacketRewrite);
            assert_eq!(
                at(StartStage::StartTcInterfaceMonitor).is_some(),
                tc || local == L::Cgroup || shared == S::PacketRewrite
            );
            assert_eq!(at(StartStage::LogTcRuntime).is_some(), tc || shared == S::PacketRewrite);
            assert_eq!(at(StartStage::StartUdpReplySweeper).is_some(), tc);
        }
    }
}

// e04d310 lifecycle_start.go:70-160: exactly the pinned stages, in order (no 8fcc403 policy
// updater stages; docs/port-baseline-diff.md B3).
#[test]
fn start_order_is_the_pinned_start_inbound() {
    use StartStage::*;
    assert_eq!(
        StartStage::ORDER,
        [
            ResetDefaultInterfaceWarnings,
            ReclaimPreviousTcDataPlane,
            ResolveAndroidUidPolicy,
            CompileActionPolicy,
            CheckKernelCapabilities,
            StartProcessTracker,
            StartTcListeners,
            StartCgroupDataPlane,
            SetupLocalRoutes,
            StartTcDataPlane,
            StartBypassRuleSets,
            StartSharedRewriteDataPlane,
            AttachCgroupBackend,
            StartCgroupRecoveryScheduler,
            StartCgroupUdpReleaseReader,
            EnableTcBackend,
            StartTcAssignmentJanitor,
            StartTcInterfaceMonitor,
            LogCgroupRuntime,
            LogTcRuntime,
            StartUdpReplySweeper,
            LogStartupSummary,
        ]
    );
}

#[test]
fn cgroup_only_start_returns_before_tc_runtime_log() {
    let mut e = Exec::new(None);
    start_inbound(&cfg(LocalDataPlane::Cgroup, SharedDataPlane::Off), &mut e, &mut Resources::default()).unwrap();
    assert!(e.ran.contains(&StartStage::LogCgroupRuntime));
    assert!(!e.ran.contains(&StartStage::LogTcRuntime));
    assert!(!e.ran.contains(&StartStage::StartUdpReplySweeper));
}

#[test]
fn failed_stage_stops_start_rolls_back_and_wraps_cause() {
    let mut e = Exec::new(Some(StartStage::StartTcDataPlane));
    let mut res = Resources::default();
    let c = cfg(LocalDataPlane::Cgroup, SharedDataPlane::SocketAssign);
    let err = start_inbound(&c, &mut e, &mut res).unwrap_err();
    assert_eq!(err, "boom");
    assert_eq!(e.ran.last(), Some(&StartStage::StartTcDataPlane));
    assert!(!res.retains());
    // Hooks (cgroup) detach before dependencies (routes).
    assert_eq!(*e.log.borrow(), vec!["close cgroup".to_string(), "close routes".to_string()]);

    let mut e = Exec::new(Some(StartStage::SetupLocalRoutes));
    let err = start_inbound(&c, &mut e, &mut Resources::default()).unwrap_err();
    assert_eq!(err, "configure eBPF redirect routes: boom");
    let mut e = Exec::new(Some(StartStage::CompileActionPolicy));
    assert_eq!(start_inbound(&c, &mut e, &mut Resources::default()).unwrap_err(), "compile eBPF policy: boom");
    // lifecycle_start.go:122-124; the TC hook started before it is rolled back
    let mut e = Exec::new(Some(StartStage::StartBypassRuleSets));
    let mut res = Resources::default();
    assert_eq!(start_inbound(&c, &mut e, &mut res).unwrap_err(), "initialize TC eBPF bypass-rule-set: boom");
    assert!(!res.retains());
    let mut e = Exec::new(Some(StartStage::ReclaimPreviousTcDataPlane));
    assert_eq!(
        start_inbound(&c, &mut e, &mut Resources::default()).unwrap_err(),
        "reclaim previous TC data plane: boom"
    );
}

#[test]
fn kernel_probe_mode_and_planes_follow_selection() {
    use KernelProbeDataPlane as P;
    use KernelProbeMode as M;
    let cases = [
        (LocalDataPlane::Off, SharedDataPlane::Off, M::Shared, None, None),
        (LocalDataPlane::SocketAssign, SharedDataPlane::Off, M::Local, Some(P::SocketAssign), None),
        (LocalDataPlane::Cgroup, SharedDataPlane::Off, M::Local, Some(P::Cgroup), None),
        (LocalDataPlane::Off, SharedDataPlane::SocketAssign, M::Shared, None, Some(P::SocketAssign)),
        (LocalDataPlane::Off, SharedDataPlane::PacketRewrite, M::Shared, None, Some(P::PacketRewrite)),
        (LocalDataPlane::Cgroup, SharedDataPlane::PacketRewrite, M::All, Some(P::Cgroup), Some(P::PacketRewrite)),
    ];
    for (l, s, mode, lp, sp) in cases {
        let o = kernel_probe_options(&cfg(l, s), "wlan0");
        assert_eq!((o.mode, o.local_data_plane, o.shared_data_plane), (mode, lp, sp), "{l:?}/{s:?}");
        assert_eq!(o.local_interface, "wlan0");
    }
}

#[test]
fn kernel_probe_network_ipv6_and_process_tracking() {
    let mut c = cfg(LocalDataPlane::Off, SharedDataPlane::PacketRewrite);
    c.enable_tcp = false;
    c.enable_udp = true;
    c.local_ipv6 = true;
    c.router_needs_find_process = true;
    let o = kernel_probe_options(&c, "");
    assert_eq!(o.network, vec!["udp"]);
    // Local IPv6 and process tracking only count when a local plane is selected.
    assert!(!o.enable_ipv6);
    assert!(!o.need_process_tracking);
    c.shared_ipv6 = true;
    assert!(kernel_probe_options(&c, "").enable_ipv6);
    c.local = LocalDataPlane::Cgroup;
    c.enable_tcp = true;
    let o = kernel_probe_options(&c, "");
    assert_eq!(o.network, vec!["tcp", "udp"]);
    assert!(o.need_process_tracking);
    c.use_platform_process_finder = true;
    assert!(!kernel_probe_options(&c, "").need_process_tracking);
    c.policy.fake_ip_icmp_reply = true;
    assert!(kernel_probe_options(&c, "").icmp_echo_reply);
}

#[test]
fn kernel_check_fails_on_required_issue_only() {
    let c = cfg(LocalDataPlane::Cgroup, SharedDataPlane::Off);
    let ok = check_kernel_capabilities(&c, "", |_| {
        let mut r = ProbeReport::default();
        r.add(ProbeStatus::Fail, "local", ProbeLevel::Performance, "x", "");
        Ok(r)
    });
    assert!(ok.is_ok());
    let err = check_kernel_capabilities(&c, "", |_| {
        let mut r = ProbeReport::default();
        r.add(ProbeStatus::Unknown, "local", ProbeLevel::Required, "x", "");
        Ok(r)
    })
    .unwrap_err();
    assert!(err.starts_with("probe eBPF kernel capabilities"));
    let err = check_kernel_capabilities(&c, "", |_| Err("no bpf".into())).unwrap_err();
    assert_eq!(err, "probe eBPF kernel capabilities: no bpf");
}

// fix/audit-probe-text: sing-ebpf 57b271b kernel_probe_plan.go:195-203 RequiredError (the first
// required FAIL / UNKNOWN finding in report order, `eBPF capability %s: %s (%s)`) under sing-box
// e04d310 lifecycle_start.go checkKernelCapabilities' E.Cause
#[test]
fn kernel_check_error_names_the_first_required_finding() {
    let c = cfg(LocalDataPlane::Cgroup, SharedDataPlane::Off);
    let err = check_kernel_capabilities(&c, "", |_| {
        let mut r = ProbeReport::default();
        r.add(ProbeStatus::Pass, "common", ProbeLevel::Required, "hash map", "available");
        r.add(ProbeStatus::Fail, "local", ProbeLevel::Performance, "perf", "slow");
        r.add(ProbeStatus::Fail, "local", ProbeLevel::Required, "cgroup path", "/sys/fs/cgroup/x: no such file");
        r.add(ProbeStatus::Unknown, "local", ProbeLevel::Required, "TC hook", "permission required");
        Ok(r)
    })
    .unwrap_err();
    assert_eq!(
        err,
        "probe eBPF kernel capabilities: eBPF capability FAIL: cgroup path (/sys/fs/cgroup/x: no such file)"
    );
    let err = check_kernel_capabilities(&c, "", |_| {
        let mut r = ProbeReport::default();
        r.add(ProbeStatus::Warn, "common", ProbeLevel::Required, "memlock", "raised");
        r.add(ProbeStatus::Unknown, "local", ProbeLevel::Required, "TC hook", "permission required");
        Ok(r)
    })
    .unwrap_err();
    assert_eq!(err, "probe eBPF kernel capabilities: eBPF capability UNKNOWN: TC hook (permission required)");
}

// inbound_lifecycle_test.go::TestNeedsLPMPolicyUsesCompiledEntries
#[test]
fn needs_lpm_policy_uses_compiled_entries() {
    let mut c = cfg(LocalDataPlane::Cgroup, SharedDataPlane::Off);
    c.policy.local_include_uid_configured = true;
    assert!(!needs_lpm_policy(&c), "an explicitly empty UID include policy does not update an LPM trie");
    c.policy.local_include_uid = 1;
    assert!(needs_lpm_policy(&c), "a compiled UID entry requires an LPM trie update");
    let mut c = cfg(LocalDataPlane::Off, SharedDataPlane::PacketRewrite);
    c.policy.shared_include_source_cidr = 1;
    assert!(needs_lpm_policy(&c), "a shared source CIDR requires an LPM trie update");
}

// inbound_lifecycle_test.go::TestNeedsLPMPolicySkipsRedundantFakeIPForceIntercept
#[test]
fn needs_lpm_policy_skips_redundant_fake_ip_force_intercept() {
    let mut c = cfg(LocalDataPlane::Cgroup, SharedDataPlane::PacketRewrite);
    c.policy.fake_ip_ipv4 = true;
    c.policy.fake_ip_ipv6 = true;
    assert!(!needs_lpm_policy(&c), "default intercept policy must not require a FakeIP LPM update");
    assert!(!fake_ip_force_intercept_required(&c, false));
    assert!(!fake_ip_force_intercept_required(&c, true));
    c.policy.local_exclude_uid = 1;
    assert!(needs_lpm_policy(&c) && fake_ip_force_intercept_required(&c, false));
}

#[test]
fn needs_lpm_policy_reserves_for_rule_sets_and_scopes_by_plane() {
    let mut c = cfg(LocalDataPlane::Off, SharedDataPlane::PacketRewrite);
    c.policy.local_bypass_private = true;
    assert!(!needs_lpm_policy(&c), "local bypass-private is ignored without a local plane");
    c.policy.shared_bypass_rule_sets = true;
    assert!(needs_lpm_policy(&c), "an empty rule-set snapshot still reserves LPM");
}

// lifecycle_retry_test.go::TestRetainedInboundRetriedBeforeNextStart
#[test]
fn retained_inbound_retried_before_next_start() {
    let log = Arc::default();
    let (r, closed) = fake("tc", 1, &log);
    let mut reg = RetryRegistry::default();
    let res = Resources { hooks: vec![r], dependencies: vec![] };
    assert!(reg.close_instance(1, res).is_err(), "injected failure was not propagated");
    assert_eq!(reg.len(), 1, "inbound with retained resources was not recorded for retry");
    initialize_after_retry(&mut reg).unwrap();
    assert!(closed.get() && reg.is_empty(), "retained resources were not released before the next start");
}

// lifecycle_retry_test.go::TestStartFailsWhileRetainedResourcesRemain
#[test]
fn start_fails_while_retained_resources_remain() {
    let log = Arc::default();
    let (r, _) = fake("tc", 2, &log);
    let mut reg = RetryRegistry::default();
    assert!(reg.close_instance(1, Resources { hooks: vec![r], dependencies: vec![] }).is_err());
    assert!(initialize_after_retry(&mut reg).is_err(), "started while stale eBPF resources were still attached");
    assert_eq!(reg.len(), 1, "inbound was dropped from the retry list while resources remain");
    initialize_after_retry(&mut reg).unwrap();
}

// inbound_lifecycle_test.go::TestSharedCloseRetainsRetryOwner /
// TestCloseProcessTrackerOwnerRetainsFailedCleanup / TestInboundRetainsTCRuntimeAfterFailedClose
#[test]
fn failed_close_keeps_owner_until_retry_succeeds() {
    let log = Arc::default();
    let (r, closed) = fake("shared", 1, &log);
    let mut res = Resources { hooks: vec![r], dependencies: vec![] };
    assert!(res.close().is_err());
    assert!(res.retains(), "lost retry owner");
    res.close().unwrap();
    assert!(closed.get() && !res.retains());
    assert_eq!(log.borrow().len(), 2);
}

// lifecycle_retry_test.go::TestIdleUDPNATServiceStartsOnce
#[test]
fn idle_udp_nat_service_starts_once() {
    let mut s = StartOnce::default();
    assert!(!s.started());
    assert!(s.start());
    assert!(!s.start());
    assert!(s.started());
    s.close();
    let mut closed = StartOnce::default();
    closed.close();
    assert!(!closed.start() && !closed.started(), "closed service started");
}
