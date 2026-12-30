//! Behaviour list of [`super`] (B1b b.8), one test per item; Go references are reF1nd/sing-box
//! @8fcc403 `protocol/ebpf/*` and reF1nd/sing-ebpf @c897f17 unless noted.
//!
//! | # | behaviour | Go source | test |
//! |---|---|---|---|
//! | 1 | generation: 31-bit mask, 0→1 | interface_events.go:73-79 | `generation_masks_and_normalises` |
//! | 2 | advance from unset starts at 2; skips mask-0 values at the 31-bit wrap | interface_events.go:91-109; interface_monitor_test.go:157 | `advance_wraps_31_bit_boundary` |
//! | 3 | apply: no/closed plane clears pending, failure keeps it pending + reconcile warn | interface_events.go:111-138 | `transient_generation_error_is_retried_by_reconcile` |
//! | 4 | coordinated update: purge/reset/advance; raw default-interface events never do; cancelled is a no-op | interface_events.go:31-71; interface_monitor_test.go:93 | `coordinated_update_is_the_only_reset` |
//! | 5 | a newer handover supersedes a queued failed generation | interface_events.go:111-138; interface_monitor_test.go:376 | `handover_supersedes_failed_generation` |
//! | 6 | concurrent updates: generation never regresses, one write per update | interface_monitor_test.go:231 | `concurrent_updates_keep_generation_monotonic` |
//! | 7 | monitor: start records host default, delivery iface keeps previous uplink, stop clears | interface_events.go:147-265; interface_monitor_test.go:41 | `monitor_lifecycle_tracks_default_interface` |
//! | 8 | notifications coalesce in a one-slot channel; no-op while stopped | interface_events.go:302-319; interface_monitor_test.go:82 | `notifications_coalesce` |
//! | 9 | active shared interfaces exclude the default upstream unless allowed; input unchanged | interface_topology.go:34-41; interface_monitor_test.go:22 | `active_shared_interfaces_cases` |
//! | 10 | host addresses: unmap, drop unspecified/loopback, sort v4<v6, dedupe | interface_topology.go:82-101 | `host_addresses_are_normalised` |
//! | 11 | local interface: "" when disabled/unnamed/missing, other errors wrapped | sing-ebpf runtime/api.go:24-36 | `local_interface_lookup` |
//! | 12 | drift interval only with a TC or shared data plane | interface_retry.go:165-173; interface_monitor_test.go:274 | `drift_interval_tracks_tc_state` |
//! | 13 | update order: sweep request, rule set, pending generation, UpdateInterfaces | interface_reconcile.go:94-105 | `update_runs_steps_in_upstream_order` |
//! | 14 | local lookup error: general Recoverable, return before shared step (shared Unknown) | interface_reconcile.go:108-113 | `local_lookup_error_returns_early` |
//! | 15 | waiting/restored events only on transitions | interface_reconcile.go:114-133 | `default_interface_events_on_transition_only` |
//! | 16 | shared reconcile failure: Unrecoverable when closed/rebuild, else Recoverable; counter | interface_reconcile.go:144-166 | `shared_reconcile_outcomes` |
//! | 17 | unchanged attachments: host addresses refreshed, restored event when repair changed+healthy | interface_reconcile.go:167-197 | `unchanged_attachments_refresh_host_addresses` |
//! | 18 | changed attachments: reconcile, fakeip warn, attachments_changed event; failure Recoverable | interface_reconcile.go:198-220 | `changed_attachments_reconcile` |
//! | 19 | shared rewrite on: TC gets no shared interfaces | interface_reconcile.go:135-138 | `shared_rewrite_hides_shared_interfaces_from_tc` |
//! | 20 | health check: read-only, cancelled is healthy, any failure falls through | interface_reconcile.go:18-60 | `health_check_cases` |
//! | 22 | the warning limiters are shared outside the state lock: a holder of the lock never blocks a warning from another thread (M2) | warning_limiter.go:132 (own mutex per limiter) | `warnings_shared_outside_state_lock` |
//! | 21 | loop channel: timer only while armed, drift ticks drop missed ticks, cancel ends wait | interface_retry.go (select), Go time.Ticker | `loop_channel_wakes` |

use super::*;
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Default)]
struct Plane {
    closed: bool,
    generations: Vec<u32>,
    fail_generation: Option<Box<dyn FnMut(u32) -> bool + Send>>,
    healthy: bool,
    changed: bool,
    repair: Option<Result<bool, TcError>>,
    reconcile_err: bool,
    host_err: bool,
    reconciled: Vec<(String, Vec<String>)>,
    host_updates: usize,
    diag: Vec<EbpfAttachmentDiagnostics>,
    log: Vec<&'static str>,
}

impl TcDataPlaneOps for Plane {
    fn is_closed(&self) -> bool {
        self.closed
    }
    fn health_check(&mut self, _: &str, _: &[String], _: &[IpAddr]) -> Result<bool, TcError> {
        Ok(self.healthy)
    }
    fn repair_infrastructure(&mut self) -> Result<bool, TcError> {
        self.log.push("repair");
        self.repair.clone().unwrap_or(Ok(false))
    }
    fn attachment_state_changed(&mut self, _: &str, _: &[String]) -> Result<bool, TcError> {
        Ok(self.changed)
    }
    fn attachment_diagnostics(&self) -> Option<Vec<EbpfAttachmentDiagnostics>> {
        Some(self.diag.clone())
    }
    fn reconcile(&mut self, local: &str, shared: &[String], _: &[IpAddr]) -> Result<(), TcError> {
        self.reconciled.push((local.to_string(), shared.to_vec()));
        if self.reconcile_err {
            return Err(TcError::kernel("boom"));
        }
        self.diag = vec![EbpfAttachmentDiagnostics { interface_name: local.into(), ..Default::default() }];
        Ok(())
    }
    fn update_host_addresses(&mut self, _: &[IpAddr]) -> Result<(), TcError> {
        self.host_updates += 1;
        if self.host_err {
            return Err(TcError::kernel("host"));
        }
        Ok(())
    }
    fn set_network_generation(&mut self, g: u32) -> Result<(), TcError> {
        self.log.push("generation");
        self.generations.push(g);
        if let Some(f) = self.fail_generation.as_mut() {
            if f(g) {
                return Err(TcError::kernel("transient control map update failure"));
            }
        }
        Ok(())
    }
}

#[derive(Default)]
struct Env {
    links: Vec<&'static str>,
    link_err: bool,
    update_err: bool,
    addrs: Vec<IpAddr>,
    order: Vec<&'static str>,
    lines: Vec<(EventLevel, String)>,
    fakeip_warned: Vec<String>,
    shared_failures: u32,
    cgroup_err: bool,
}

impl InterfaceEnv for Env {
    fn update_interfaces(&mut self) -> Result<(), String> {
        self.order.push("update_interfaces");
        if self.update_err {
            return Err("inventory".into());
        }
        Ok(())
    }
    fn link_exists(&mut self, name: &str) -> Result<bool, String> {
        if self.link_err {
            return Err("EPERM".into());
        }
        Ok(self.links.contains(&name))
    }
    fn interface_addresses(&mut self) -> Vec<IpAddr> {
        self.addrs.clone()
    }
    fn request_assignment_maintenance(&mut self) {
        self.order.push("sweep");
    }
    fn update_cgroup_host_addresses(&mut self, _: &[IpAddr]) -> Result<(), String> {
        if self.cgroup_err {
            return Err("cg".into());
        }
        Ok(())
    }
    fn warn_if_local_fakeip_icmp_ipv6_unroutable(&mut self, local: &str) {
        self.fakeip_warned.push(local.into());
    }
    fn shared_reconcile_failed(&mut self) {
        self.shared_failures += 1;
    }
    fn log(&mut self, level: EventLevel, line: String) {
        self.lines.push((level, line));
    }
}

#[derive(Default)]
struct Resets {
    purged: u32,
}
impl NetworkResetHooks for Resets {
    fn purge_udp_nat(&mut self) {
        self.purged += 1;
    }
}

fn state() -> TcInterfaceState {
    TcInterfaceState::new(true, vec![], false, false)
}

fn active_monitor(default: &str) -> (InterfaceMonitor, Arc<LoopChannel>) {
    let m = InterfaceMonitor::default();
    let ch = LoopChannel::new(Duration::ZERO);
    assert!(m.activate(ch.clone(), Some(default)));
    (m, ch)
}

fn settled() -> ComponentOutcome {
    ComponentOutcome::Settled
}

fn update(
    st: &mut TcInterfaceState,
    m: &InterfaceMonitor,
    plane: Option<&mut dyn TcDataPlaneOps>,
    env: &mut Env,
) -> TcUpdateOutcome {
    update_tc_interfaces(st, m, plane, None, env, &mut settled, false)
}

#[test]
fn generation_masks_and_normalises() {
    assert_eq!(tc_network_generation(0), 1);
    assert_eq!(tc_network_generation(1), 1);
    assert_eq!(tc_network_generation(2), 2);
    assert_eq!(tc_network_generation(1 << 31), 1);
    assert_eq!(tc_network_generation((1 << 31) + 5), 5);
    assert_eq!(tc_network_generation(u64::from(TC_NETWORK_GENERATION_MASK)), TC_NETWORK_GENERATION_MASK);
    assert_eq!(tc_network_generation(1 << 32 | 7), 7);
    let g = NetworkGeneration::default();
    assert_eq!(g.current(), 0);
    assert_eq!(g.ensure(), 1);
    assert_eq!(g.ensure(), 1);
}

#[test]
fn advance_wraps_31_bit_boundary() {
    // interface_monitor_test.go:157
    let g = NetworkGeneration::with_value(u64::from(TC_NETWORK_GENERATION_MASK - 1));
    let got: Vec<u32> = (0..3).map(|_| tc_network_generation(g.advance())).collect();
    assert_eq!(got, vec![TC_NETWORK_GENERATION_MASK, 1, 2]);
    // from unset: 0 -> 1 -> 2 (the first handover revokes startup gates)
    assert_eq!(NetworkGeneration::default().advance(), 2);
}

#[test]
fn coordinated_update_is_the_only_reset() {
    // interface_monitor_test.go:93
    let (m, _ch) = active_monitor("wlan0");
    let mut st = state();
    let mut plane = Plane::default();
    let mut env = Env::default();
    let mut resets = Resets::default();
    assert_eq!(tc_network_generation(st.generation.ensure()), 1);
    // raw monitor observation: no purge, no generation
    m.default_interface_updated(Some("rmnet_data0"));
    assert_eq!(resets.purged, 0);
    assert!(plane.generations.is_empty());
    // cancelled
    interface_updated(&mut st, &m, Some(&mut plane), Some(Some("rmnet_data0")), &mut resets, &mut env, true);
    assert!(plane.generations.is_empty());
    assert_eq!(st.generation.current(), 1);
    interface_updated(&mut st, &m, Some(&mut plane), Some(Some("rmnet_data0")), &mut resets, &mut env, false);
    assert_eq!(resets.purged, 1);
    assert_eq!(m.monitored_default_interface_name(), "rmnet_data0");
    assert_eq!(plane.generations, vec![2]);
    interface_updated(&mut st, &m, Some(&mut plane), Some(Some("rmnet_data0")), &mut resets, &mut env, false);
    assert_eq!(plane.generations, vec![2, 3]);
    // no default interface monitor: the name is cleared
    interface_updated(&mut st, &m, Some(&mut plane), None, &mut resets, &mut env, false);
    assert_eq!(m.monitored_default_interface_name(), "");
}

#[test]
fn transient_generation_error_is_retried_by_reconcile() {
    // interface_monitor_test.go:172
    let (m, ch) = active_monitor("wlan0");
    ch.take_update();
    let mut st = state();
    let mut attempts = 0;
    let mut plane = Plane {
        fail_generation: Some(Box::new(move |_| {
            attempts += 1;
            attempts <= 2
        })),
        ..Default::default()
    };
    let mut env = Env { links: vec!["wlan0"], ..Default::default() };
    let mut resets = Resets::default();
    interface_updated(&mut st, &m, Some(&mut plane), Some(Some("wlan0")), &mut resets, &mut env, false);
    assert_eq!(ch.pending_updates(), 1, "failed generation update did not wake reconcile");
    assert_eq!(st.pending_tc_network_generation, 2);
    assert!(env.lines.iter().any(|(l, s)| *l == EventLevel::Warn
        && s == "advance TC eBPF network generation after network change: transient control map update failure"));
    assert_eq!(update(&mut st, &m, Some(&mut plane), &mut env).general, ComponentOutcome::Recoverable);
    assert_eq!(st.pending_tc_network_generation, 2);
    assert_eq!(update(&mut st, &m, Some(&mut plane), &mut env).general, ComponentOutcome::Settled);
    assert_eq!(st.pending_tc_network_generation, 0);
    assert_eq!(plane.generations, vec![2, 2, 2]);
    assert_eq!(update(&mut st, &m, Some(&mut plane), &mut env).general, ComponentOutcome::Settled);
    assert_eq!(plane.generations.len(), 3, "settled reconcile re-sent the generation");
    // a closed plane clears pending without a write
    st.pending_tc_network_generation = 9;
    plane.closed = true;
    assert!(st.apply_tc_network_generation(Some(&mut plane), 9, &mut env));
    assert_eq!(st.pending_tc_network_generation, 0);
    assert_eq!(plane.generations.len(), 3);
    st.pending_tc_network_generation = 9;
    assert!(st.apply_tc_network_generation(None, 9, &mut env));
    assert_eq!(st.pending_tc_network_generation, 0);
}

#[test]
fn handover_supersedes_failed_generation() {
    // interface_monitor_test.go:376
    let (m, ch) = active_monitor("wlan0");
    ch.take_update();
    let mut st = state();
    let mut plane = Plane { fail_generation: Some(Box::new(|g| g == 2)), ..Default::default() };
    let mut env = Env { links: vec!["wlan0"], ..Default::default() };
    let mut resets = Resets::default();
    interface_updated(&mut st, &m, Some(&mut plane), Some(Some("wlan0")), &mut resets, &mut env, false);
    assert_eq!(st.pending_tc_network_generation, 2);
    m.default_interface_updated(None);
    m.default_interface_updated(Some("wlan0"));
    ch.take_update();
    interface_updated(&mut st, &m, Some(&mut plane), Some(Some("wlan0")), &mut resets, &mut env, false);
    assert_eq!(st.pending_tc_network_generation, 0);
    assert_eq!(ch.pending_updates(), 1);
    ch.take_update();
    update(&mut st, &m, Some(&mut plane), &mut env);
    assert_eq!(plane.generations, vec![2, 3], "replayed stale generation");
}

#[test]
fn concurrent_updates_keep_generation_monotonic() {
    // interface_monitor_test.go:231: the lifecycle lock serialises InterfaceUpdated; readers of
    // the generation never see it go back.
    let lifecycle = Arc::new(Mutex::new((state(), Plane::default())));
    let monitor = Arc::new(InterfaceMonitor::default());
    lifecycle.lock().unwrap().0.generation.ensure();
    const N: usize = 64;
    let writer = {
        let (l, m) = (lifecycle.clone(), monitor.clone());
        std::thread::spawn(move || {
            for _ in 0..N {
                let mut g = l.lock().unwrap();
                let (st, plane) = &mut *g;
                interface_updated(
                    st,
                    &m,
                    Some(plane),
                    Some(Some("wlan0")),
                    &mut Resets::default(),
                    &mut Env::default(),
                    false,
                );
            }
        })
    };
    let mut observed = vec![];
    for _ in 0..N {
        observed.push(lifecycle.lock().unwrap().0.generation.current());
    }
    writer.join().unwrap();
    assert!(observed.windows(2).all(|w| w[0] <= w[1]), "{observed:?}");
    let g = lifecycle.lock().unwrap();
    assert_eq!(g.0.generation.current(), N as u64 + 1);
    assert_eq!(g.1.generations.len(), N);
    assert_eq!((g.1.generations[0], *g.1.generations.last().unwrap()), (2, N as u32 + 1));
}

#[test]
fn monitor_lifecycle_tracks_default_interface() {
    // interface_monitor_test.go:41
    let m = InterfaceMonitor::default();
    let ch = LoopChannel::new(Duration::ZERO);
    assert!(m.activate(ch.clone(), Some("wlan0")));
    assert!(!m.activate(LoopChannel::new(Duration::ZERO), Some("eth0")), "second start must be a no-op");
    assert_eq!(m.monitored_default_interface_name(), "wlan0");
    m.default_interface_updated(None);
    assert_eq!(m.monitored_default_interface_name(), "");
    m.default_interface_updated(Some("rmnet_data1"));
    m.default_interface_updated(Some("rmnet_data2"));
    assert_eq!(m.monitored_default_interface_name(), "rmnet_data2");
    m.default_interface_updated(Some("sbt12ab0001"));
    assert_eq!(m.monitored_default_interface_name(), "rmnet_data2");
    assert!(ch.take_update(), "a delivery-interface route still schedules a reconcile");
    assert!(m.deactivate());
    assert!(ch.is_cancelled());
    assert!(!m.is_active());
    assert_eq!(m.monitored_default_interface_name(), "");
    assert!(!m.deactivate());
    // start through a delivery interface records no default
    let m2 = InterfaceMonitor::default();
    m2.activate(LoopChannel::new(Duration::ZERO), Some("sbt12ab0001"));
    assert_eq!(m2.monitored_default_interface_name(), "");
}

#[test]
fn notifications_coalesce() {
    // interface_monitor_test.go:82
    let (m, ch) = active_monitor("wlan0");
    m.notify_update();
    m.notify_update();
    assert_eq!(ch.pending_updates(), 1);
    ch.take_update();
    m.deactivate();
    m.notify_update();
    assert_eq!(ch.pending_updates(), 0);
    // set_default_interface_name records even when stopped, without notifying
    m.set_default_interface_name("eth0");
    assert_eq!(m.monitored_default_interface_name(), "eth0");
    assert_eq!(ch.pending_updates(), 0);
}

#[test]
fn active_shared_interfaces_cases() {
    // interface_monitor_test.go:22
    let configured = vec!["wlan0".to_string(), "rndis0".to_string()];
    assert_eq!(active_shared_interfaces(&configured, "wlan0", false), vec!["rndis0"]);
    assert_eq!(active_shared_interfaces(&configured, "rmnet_data2", false), configured);
    assert_eq!(active_shared_interfaces(&configured, "wlan0", true), configured);
    assert_eq!(active_shared_interfaces(&configured, "rmnet_data2", true), configured);
    assert_eq!(configured, vec!["wlan0", "rndis0"]);
    assert!(active_shared_interfaces(&[], "", false).is_empty());
}

#[test]
fn host_addresses_are_normalised() {
    let v6 = |s: &str| IpAddr::V6(s.parse::<Ipv6Addr>().unwrap());
    let v4 = |s: &str| IpAddr::V4(s.parse::<Ipv4Addr>().unwrap());
    let got = collect_host_addresses([
        v6("2001:db8::2"),
        v4("192.168.1.5"),
        v6("::ffff:10.0.0.1"),
        v4("10.0.0.1"),
        v4("127.0.0.1"),
        v6("::1"),
        v4("0.0.0.0"),
        v6("::"),
        v6("2001:db8::1"),
        v6("fe80::1"),
    ]);
    assert_eq!(got, vec![v4("10.0.0.1"), v4("192.168.1.5"), v6("2001:db8::1"), v6("2001:db8::2"), v6("fe80::1")]);
    assert!(collect_host_addresses([]).is_empty());
}

#[test]
fn local_interface_lookup() {
    let never = |_: &str| -> Result<bool, String> { panic!("looked up") };
    assert_eq!(available_local_tc_interface(false, "wlan0", never).unwrap(), "");
    assert_eq!(available_local_tc_interface(true, "", never).unwrap(), "");
    assert_eq!(available_local_tc_interface(true, "wlan0", |_| Ok(false)).unwrap(), "");
    assert_eq!(available_local_tc_interface(true, "wlan0", |_| Ok(true)).unwrap(), "wlan0");
    assert_eq!(
        available_local_tc_interface(true, "wlan0", |_| Err("EPERM".into())).unwrap_err(),
        "find local TC eBPF interface wlan0: EPERM"
    );
}

#[test]
fn drift_interval_tracks_tc_state() {
    assert_eq!(interface_drift_check_interval(false, false), Duration::ZERO);
    assert_eq!(interface_drift_check_interval(true, false), TC_DRIFT_CHECK_INTERVAL);
    assert_eq!(interface_drift_check_interval(false, true), TC_DRIFT_CHECK_INTERVAL);
    assert_eq!(TC_DRIFT_CHECK_INTERVAL, Duration::from_secs(600));
}

#[test]
fn update_runs_steps_in_upstream_order() {
    let (m, _) = active_monitor("wlan0");
    let mut st = state();
    st.pending_tc_network_generation = 4;
    let env = std::cell::RefCell::new(Env { links: vec!["wlan0"], ..Default::default() });
    let mut plane = Plane::default();
    let mut rule_set_ran_after_sweep = false;
    let out = {
        let mut e = Env { links: vec!["wlan0"], ..Default::default() };
        let mut rs = || {
            rule_set_ran_after_sweep = true;
            ComponentOutcome::Recoverable
        };
        let o = update_tc_interfaces(&mut st, &m, Some(&mut plane), None, &mut e, &mut rs, false);
        *env.borrow_mut() = e;
        o
    };
    let e = env.into_inner();
    assert!(rule_set_ran_after_sweep);
    assert_eq!(e.order, vec!["sweep", "update_interfaces"]);
    assert_eq!(plane.log, vec!["generation", "repair"]);
    assert_eq!(out.bypass_rule_set, ComponentOutcome::Recoverable);
    assert_eq!(out.general, ComponentOutcome::Settled);
    assert_eq!(out.shared_rewrite, ComponentOutcome::Settled);
    // cancelled: nothing runs, every component Unknown
    let mut e = Env::default();
    let out = update_tc_interfaces(&mut st, &m, Some(&mut plane), None, &mut e, &mut settled, true);
    assert_eq!(out, TcUpdateOutcome::all(ComponentOutcome::Unknown));
    assert!(e.order.is_empty());
    // UpdateInterfaces failure: Recoverable but the pass continues
    let mut e = Env { links: vec!["wlan0"], update_err: true, ..Default::default() };
    let out = update(&mut st, &m, Some(&mut plane), &mut e);
    assert_eq!(out.general, ComponentOutcome::Recoverable);
    assert_eq!(out.shared_rewrite, ComponentOutcome::Settled);
    assert!(e.lines.iter().any(|(_, s)| s == "update interfaces for TC eBPF: inventory"));
}

#[test]
fn local_lookup_error_returns_early() {
    let (m, _) = active_monitor("wlan0");
    let mut st = state();
    let mut plane = Plane::default();
    let mut e = Env { link_err: true, ..Default::default() };
    let out = update(&mut st, &m, Some(&mut plane), &mut e);
    assert_eq!(out.general, ComponentOutcome::Recoverable);
    assert_eq!(out.shared_rewrite, ComponentOutcome::Unknown);
    assert!(plane.log.is_empty(), "repair must not run");
    assert_eq!(
        e.lines,
        vec![(EventLevel::Warn, "inspect TC eBPF local interface: find local TC eBPF interface wlan0: EPERM".into())]
    );
}

#[test]
fn default_interface_events_on_transition_only() {
    let (m, _) = active_monitor("");
    let mut st = state();
    let mut e = Env { links: vec!["wlan0"], ..Default::default() };
    update(&mut st, &m, None, &mut e);
    update(&mut st, &m, None, &mut e);
    let waiting: Vec<_> = e.lines.iter().filter(|(_, s)| s.contains("tc_local_waiting")).collect();
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0].0, EventLevel::Warn);
    assert!(waiting[0].1.starts_with("eBPF "));
    m.set_default_interface_name("wlan0");
    update(&mut st, &m, None, &mut e);
    update(&mut st, &m, None, &mut e);
    let restored: Vec<_> = e.lines.iter().filter(|(_, s)| s.contains("tc_local_restored")).collect();
    assert_eq!(restored.len(), 1);
    assert_eq!(restored[0].0, EventLevel::Info);
    // socket assign off: silent
    let mut st = TcInterfaceState::new(false, vec![], false, false);
    let mut e = Env::default();
    update(&mut st, &m, None, &mut e);
    assert!(e.lines.is_empty());
}

struct Shared {
    fail: bool,
    state: (bool, bool),
    seen: Vec<Vec<String>>,
    healthy: bool,
}
impl SharedDataPlaneOps for Shared {
    fn health_check(&mut self, _: &[String], _: &[IpAddr]) -> Result<bool, TcError> {
        Ok(self.healthy)
    }
    fn reconcile(&mut self, shared: &[String], _: &[IpAddr]) -> Result<(), TcError> {
        self.seen.push(shared.to_vec());
        if self.fail {
            return Err(TcError::kernel("rw"));
        }
        Ok(())
    }
    fn attachment_diagnostics(&self) -> Option<Vec<EbpfAttachmentDiagnostics>> {
        None
    }
    fn state(&self) -> (bool, bool) {
        self.state
    }
}

#[test]
fn shared_reconcile_outcomes() {
    let (m, _) = active_monitor("wlan0");
    let mut st = TcInterfaceState::new(false, vec!["wlan0".into(), "rndis0".into()], false, true);
    for (state, want) in [
        ((false, false), ComponentOutcome::Recoverable),
        ((true, false), ComponentOutcome::Unrecoverable),
        ((false, true), ComponentOutcome::Unrecoverable),
    ] {
        let mut sh = Shared { fail: true, state, seen: vec![], healthy: true };
        let mut e = Env::default();
        let out = update_tc_interfaces(&mut st, &m, None, Some(&mut sh), &mut e, &mut settled, false);
        assert_eq!(out.shared_rewrite, want);
        assert_eq!(out.general, ComponentOutcome::Settled);
        assert_eq!(e.shared_failures, 1);
        assert_eq!(sh.seen, vec![vec!["rndis0".to_string()]]);
    }
    let mut sh = Shared { fail: false, state: (false, false), seen: vec![], healthy: true };
    let mut e = Env::default();
    let out = update_tc_interfaces(&mut st, &m, None, Some(&mut sh), &mut e, &mut settled, false);
    assert_eq!(out.shared_rewrite, ComponentOutcome::Settled);
}

#[test]
fn unchanged_attachments_refresh_host_addresses() {
    let (m, _) = active_monitor("wlan0");
    let mut st = state();
    st.generation.ensure();
    let mut plane = Plane { repair: Some(Ok(true)), ..Default::default() };
    let mut e = Env { links: vec!["wlan0"], ..Default::default() };
    let out = update(&mut st, &m, Some(&mut plane), &mut e);
    assert_eq!(out.general, ComponentOutcome::Settled);
    assert_eq!(plane.host_updates, 1);
    assert!(plane.reconciled.is_empty());
    assert!(e.lines.iter().any(|(l, s)| *l == EventLevel::Info && s.contains("tc_network_restored")));
    // repair failure: Recoverable, no restored event, host addresses still refreshed
    let mut plane = Plane { repair: Some(Err(TcError::kernel("route"))), host_err: true, ..Default::default() };
    let mut e = Env { links: vec!["wlan0"], cgroup_err: true, ..Default::default() };
    let out = update(&mut st, &m, Some(&mut plane), &mut e);
    assert_eq!(out.general, ComponentOutcome::Recoverable);
    assert!(!e.lines.iter().any(|(_, s)| s.contains("tc_network_restored")));
    let warns: Vec<&str> = e.lines.iter().map(|(_, s)| s.as_str()).collect();
    assert_eq!(
        warns,
        vec![
            "repair TC eBPF network state: route",
            "refresh TC eBPF host addresses: host",
            // same `hostPolicy` limiter: the cgroup warning within the interval is suppressed
        ]
    );
}

#[test]
fn changed_attachments_reconcile() {
    let (m, _) = active_monitor("wlan0");
    let mut st = TcInterfaceState::new(true, vec!["rndis0".into()], false, false);
    let mut plane = Plane { changed: true, ..Default::default() };
    let mut e = Env { links: vec!["wlan0"], ..Default::default() };
    let out = update(&mut st, &m, Some(&mut plane), &mut e);
    assert_eq!(out.general, ComponentOutcome::Settled);
    assert_eq!(plane.reconciled, vec![("wlan0".to_string(), vec!["rndis0".to_string()])]);
    assert_eq!(e.fakeip_warned, vec!["wlan0"]);
    assert_eq!(plane.host_updates, 0, "the reconcile carries the host addresses");
    assert!(e.lines.iter().any(|(l, s)| *l == EventLevel::Info && s.contains("tc_attachments_changed")));
    let mut plane = Plane { changed: true, reconcile_err: true, ..Default::default() };
    let mut e = Env { links: vec!["wlan0"], ..Default::default() };
    let out = update(&mut st, &m, Some(&mut plane), &mut e);
    assert_eq!(out.general, ComponentOutcome::Recoverable);
    assert!(e.fakeip_warned.is_empty());
    assert_eq!(e.lines, vec![(EventLevel::Warn, "refresh TC eBPF interfaces: boom".into())]);
}

#[test]
fn shared_rewrite_hides_shared_interfaces_from_tc() {
    let (m, _) = active_monitor("wlan0");
    let mut st = TcInterfaceState::new(true, vec!["rndis0".into()], false, true);
    let mut plane = Plane { changed: true, ..Default::default() };
    let mut e = Env { links: vec!["wlan0"], ..Default::default() };
    update(&mut st, &m, Some(&mut plane), &mut e);
    assert_eq!(plane.reconciled, vec![("wlan0".to_string(), vec![])]);
}

#[test]
fn health_check_cases() {
    let (m, _) = active_monitor("wlan0");
    let st = state();
    let mut e = Env { links: vec!["wlan0"], ..Default::default() };
    assert!(tc_interface_health_check(&st, &m, None, None, &mut e, false));
    let mut plane = Plane { healthy: true, ..Default::default() };
    assert!(tc_interface_health_check(&st, &m, Some(&mut plane), None, &mut e, false));
    plane.healthy = false;
    assert!(!tc_interface_health_check(&st, &m, Some(&mut plane), None, &mut e, false));
    assert!(tc_interface_health_check(&st, &m, Some(&mut plane), None, &mut e, true), "cancelled is healthy");
    let mut sh = Shared { fail: false, state: (false, false), seen: vec![], healthy: false };
    assert!(!tc_interface_health_check(&st, &m, None, Some(&mut sh), &mut e, false));
    let mut e = Env { link_err: true, ..Default::default() };
    assert!(!tc_interface_health_check(&st, &m, None, None, &mut e, false));
    assert!(plane.log.is_empty() && plane.generations.is_empty(), "health check must not mutate");
}

#[test]
fn loop_channel_wakes() {
    let ch = LoopChannel::new(Duration::ZERO);
    let mut src = ChannelSource(ch.clone());
    ch.notify_update();
    ch.notify_update();
    assert_eq!(src.wait(false), Some(Wake::Update));
    // one slot (interface_events.go:314): the second notification was absorbed by the first
    assert_eq!(ch.pending_updates(), 0);
    // the timer fires only while armed
    let mut timer = src.clone();
    timer.arm(Duration::from_millis(20));
    let t0 = Instant::now();
    assert_eq!(src.wait(true), Some(Wake::Timer));
    assert!(t0.elapsed() >= Duration::from_millis(15));
    timer.arm(Duration::from_millis(1));
    timer.disarm();
    let c = ch.clone();
    let h = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(30));
        c.cancel();
    });
    assert_eq!(src.wait(true), None, "a disarmed timer must not fire");
    h.join().unwrap();
    assert!(src.cancelled());
    // drift ticker
    let ch = LoopChannel::new(Duration::from_millis(10));
    let mut src = ChannelSource(ch.clone());
    std::thread::sleep(Duration::from_millis(35));
    assert_eq!(src.wait(false), Some(Wake::DriftCheck));
    // the missed ticks were dropped: the next one is in the future
    ch.notify_update();
    assert_eq!(src.wait(false), Some(Wake::Update));
}

#[test]
fn warnings_shared_outside_state_lock() {
    let state = std::sync::Mutex::new(TcInterfaceState::new(true, vec![], false, false));
    let warnings = Arc::clone(&state.lock().unwrap().warnings);
    let held = state.lock().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let t = std::thread::spawn(move || {
        warnings.reconcile.warn("sweep TC eBPF assignments: EBADF", |l| tx.send(l).unwrap())
    });
    let line = rx.recv_timeout(Duration::from_secs(5)).expect("warned while the state lock is held");
    assert!(line.contains("sweep TC eBPF assignments: EBADF"), "{line}");
    t.join().unwrap();
    drop(held);
}

/// I2: sing-box lifecycle_resources.go:166-180 `setTCDataPlane` / `takeTCDataPlane` (reF1nd
/// e04d310) drop the pending network generation with the data plane they replace or take, so the
/// next round's reconcile (interface_reconcile.go:97) does not apply it to another data plane.
#[test]
fn replacing_the_data_plane_drops_the_pending_generation() {
    let mut st = state();
    let mut slot: Option<Plane> = None;
    st.pending_tc_network_generation = 7;
    assert!(st.replace_tc_data_plane(&mut slot, Some(Plane::default())).is_none());
    assert_eq!(st.pending_tc_network_generation, 0);
    assert!(slot.is_some());
    st.pending_tc_network_generation = 8;
    let old = st.replace_tc_data_plane(&mut slot, Some(Plane { closed: true, ..Default::default() }));
    assert!(old.is_some_and(|p| !p.closed), "the previous data plane is handed back");
    assert_eq!(st.pending_tc_network_generation, 0);
    st.pending_tc_network_generation = 9;
    let taken = st.replace_tc_data_plane(&mut slot, None);
    assert!(taken.is_some_and(|p| p.closed) && slot.is_none());
    assert_eq!(st.pending_tc_network_generation, 0);
}
