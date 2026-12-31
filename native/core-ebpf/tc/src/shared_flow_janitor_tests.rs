//! J1–J10 of [`super`] (sing-box reF1nd @e04d310 `protocol/ebpf/shared_rewrite_maintenance.go`).
//! JB1–JB4 are in `shared_backend_ops_tests.rs`, over that module's in-memory backend.

use std::collections::VecDeque;
use std::net::SocketAddr;

use super::*;
use crate::shared_network::FlowHandle;

/// A backend scripted per call.
#[derive(Default)]
struct Fake {
    usage: Mutex<MapUsage>,
    flushes: Mutex<Vec<u32>>,
    flush_err: Mutex<Option<TcError>>,
    failures: Mutex<Option<Result<u64, TcError>>>,
    sweeps: Mutex<VecDeque<(SweepResult, Option<TcError>)>>,
    swept: Mutex<Vec<(Duration, u32)>>,
}

impl SharedFlowBackend for Fake {
    fn lookup_flow(&self, _: u8, _: SocketAddr, _: SocketAddr) -> Result<(SocketAddr, Vec<u8>, FlowHandle), TcError> {
        Err(TcError::kernel("unused"))
    }
    fn release_flow(&self, _: &FlowHandle) {}
    fn known_flow_usage(&self) -> MapUsage {
        *self.usage.lock().unwrap()
    }
    fn flush_released_flows(&self, budget: u32) -> (u32, Option<TcError>) {
        self.flushes.lock().unwrap().push(budget);
        (0, self.flush_err.lock().unwrap().take())
    }
    fn token_reservation_failures(&self) -> Result<u64, TcError> {
        self.failures.lock().unwrap().clone().unwrap_or(Ok(0))
    }
    fn sweep_orphaned_flows(&self, max_idle: Duration, budget: u32) -> (SweepResult, Option<TcError>) {
        self.swept.lock().unwrap().push((max_idle, budget));
        self.sweeps.lock().unwrap().pop_front().unwrap_or((complete(1, 100), None))
    }
}

fn complete(entries: u32, capacity: u32) -> SweepResult {
    SweepResult { usage: MapUsage { entries, capacity }, complete: true, usage_known: true, ..Default::default() }
}

#[derive(Default)]
struct Lines {
    warns: Vec<String>,
    events: Vec<(EventLevel, String)>,
}

impl JanitorLog for Lines {
    fn warn(&mut self, line: String) {
        self.warns.push(line);
    }
    fn event(&mut self, level: EventLevel, line: String) {
        self.events.push((level, line));
    }
}

/// a moment past every deadline a round just armed
fn later() -> Instant {
    Instant::now() + Duration::from_secs(120)
}

/// J1 — shared_rewrite_maintenance.go:101-111, 205-219
#[test]
fn j1_flow_wake_without_pressure_does_nothing() {
    let b = Fake::default();
    *b.usage.lock().unwrap() = MapUsage { entries: 10, capacity: 100 };
    let mut j = SharedFlowJanitor::default();
    let mut log = Lines::default();
    j.round(JanitorWake::Flow, Some(&b), || true, later(), &mut log);
    assert!(b.flushes.lock().unwrap().is_empty() && b.swept.lock().unwrap().is_empty());
    // 70 % known usage is pressure: the round sweeps
    *b.usage.lock().unwrap() = MapUsage { entries: 70, capacity: 100 };
    j.round(JanitorWake::Flow, Some(&b), || true, later(), &mut log);
    assert!(j.known_pressure);
    assert_eq!(b.swept.lock().unwrap().len(), 1);
}

/// J2 — shared_rewrite_maintenance.go:122, 138-145; shared_rewrite.go:25
#[test]
fn j2_release_timer_flushes() {
    let b = Fake::default();
    *b.flush_err.lock().unwrap() = Some(TcError::kernel("boom"));
    let mut j = SharedFlowJanitor::default();
    let mut log = Lines::default();
    j.round(JanitorWake::ReleaseTimer, Some(&b), || panic!("not read"), later(), &mut log);
    assert_eq!(*b.flushes.lock().unwrap(), [SHARED_FLOW_RELEASE_FLUSH_BUDGET]);
    assert_eq!(log.warns, ["flush released shared-network flows: boom"]);
    // no backend: nothing
    j.round(JanitorWake::ReleaseTimer, None, || panic!("not read"), later(), &mut log);
    assert_eq!(b.flushes.lock().unwrap().len(), 1);
}

/// J3 — shared_rewrite_maintenance.go:135-137
#[test]
fn j3_a_sweep_waits_for_the_job_deadline() {
    let b = Fake::default();
    let mut j = SharedFlowJanitor::default();
    j.flow_job.finish(Instant::now(), false, false, false);
    let mut log = Lines::default();
    j.round(JanitorWake::FlowJob, Some(&b), || true, Instant::now(), &mut log);
    assert!(b.swept.lock().unwrap().is_empty());
    assert_eq!(b.flushes.lock().unwrap().len(), 1);
}

/// J4 — shared_rewrite_maintenance.go:146-153
#[test]
fn j4_a_disabled_plane_resets_the_pressure() {
    let b = Fake::default();
    let mut j = SharedFlowJanitor {
        pressure: true,
        known_pressure: true,
        below_exit_rounds: 2,
        scan_in_progress: true,
        ..Default::default()
    };
    j.round(JanitorWake::FlowJob, Some(&b), || false, later(), &mut Lines::default());
    assert!(!j.pressure && !j.known_pressure && !j.scan_in_progress && j.below_exit_rounds == 0);
    assert!(b.swept.lock().unwrap().is_empty());
}

/// J5 — shared_rewrite_maintenance.go:154-166; shared_rewrite.go:19-24
#[test]
fn j5_reservation_pressure_shortens_max_idle() {
    let b = Fake::default();
    let mut j = SharedFlowJanitor::default();
    let mut log = Lines::default();
    j.round(JanitorWake::FlowJob, Some(&b), || true, later(), &mut log);
    *b.failures.lock().unwrap() = Some(Ok(5));
    j.round(JanitorWake::FlowJob, Some(&b), || true, later(), &mut log);
    *b.failures.lock().unwrap() = Some(Err(TcError::kernel("no stats")));
    j.round(JanitorWake::FlowJob, Some(&b), || true, later(), &mut log);
    let swept = b.swept.lock().unwrap().clone();
    assert_eq!(swept[0], (Duration::from_secs(300), SHARED_FLOW_FALLBACK_SCAN_BUDGET));
    assert_eq!(swept[1].0, Duration::from_secs(15));
    assert_eq!(j.last_reservation_failures, 5);
    assert_eq!(log.warns, ["read shared-network token reservation failures: no stats"]);
}

/// J6 — shared_rewrite_maintenance.go:173-177
#[test]
fn j6_an_incomplete_sweep_continues() {
    let b = Fake::default();
    b.sweeps.lock().unwrap().push_back((SweepResult::default(), None));
    let mut j = SharedFlowJanitor::default();
    j.round(JanitorWake::FlowJob, Some(&b), || true, later(), &mut Lines::default());
    assert!(j.scan_in_progress);
    assert_eq!(j.flow_job.armed(), Some(DATA_PLANE_MAINTENANCE_SCHEDULE.continuation));
}

/// J7 — shared_rewrite_maintenance.go:178-199, 221-230
#[test]
fn j7_pressure_hysteresis_and_events() {
    let b = Fake::default();
    let mut j = SharedFlowJanitor::default();
    let mut log = Lines::default();
    b.sweeps.lock().unwrap().push_back((complete(70, 100), None));
    j.round(JanitorWake::FlowJob, Some(&b), || true, later(), &mut log);
    assert!(j.pressure);
    assert_eq!(log.events.len(), 1);
    assert_eq!(log.events[0].0, EventLevel::Warn);
    assert!(log.events[0].1.starts_with("eBPF {") && log.events[0].1.contains("\"event\":\"shared_map_pressure\""));
    for _ in 0..3 {
        b.sweeps.lock().unwrap().push_back((complete(10, 100), None));
        j.round(JanitorWake::FlowJob, Some(&b), || true, later(), &mut log);
    }
    assert!(!j.pressure);
    assert_eq!(log.events.len(), 2);
    assert_eq!(log.events[1].0, EventLevel::Info);
    assert!(log.events[1].1.contains("\"event\":\"shared_map_pressure_cleared\""));
    // under pressure the sweeps used the short max idle
    assert_eq!(b.swept.lock().unwrap()[1].0, Duration::from_secs(15));
}

/// J8 — shared_rewrite_maintenance.go:166-172, 201
#[test]
fn j8_a_sweep_error_is_warned_and_retried() {
    let b = Fake::default();
    let mut j = SharedFlowJanitor { last_reservation_failures: 1, ..Default::default() };
    *b.failures.lock().unwrap() = Some(Ok(2));
    b.sweeps.lock().unwrap().push_back((SweepResult::default(), Some(TcError::kernel("scan failed"))));
    let mut log = Lines::default();
    j.round(JanitorWake::FlowJob, Some(&b), || true, later(), &mut log);
    assert!(j.pressure);
    assert_eq!(log.warns, ["sweep orphaned shared-network flows: scan failed"]);
    assert_eq!(j.flow_job.armed(), Some(DATA_PLANE_MAINTENANCE_SCHEDULE.cooldown));
}

/// J9 — shared_rewrite_maintenance.go:43, 114-118
#[test]
fn j9_the_watchdog_sweeps_only_when_the_job_is_idle() {
    let b = Fake::default();
    let mut j = SharedFlowJanitor::default();
    j.round(JanitorWake::Watchdog, Some(&b), || true, later(), &mut Lines::default());
    assert_eq!(b.swept.lock().unwrap().len(), 1);
    j.flow_job.finish(Instant::now(), false, false, false);
    j.round(JanitorWake::Watchdog, Some(&b), || true, later(), &mut Lines::default());
    assert_eq!(b.swept.lock().unwrap().len(), 1, "an armed job owns the next sweep");
    assert_eq!(b.flushes.lock().unwrap().len(), 1);
}

/// J10 — shared_rewrite_maintenance.go:13-39
#[test]
fn j10_one_janitor_started_and_stopped() {
    let slot = SharedJanitorSlot::default();
    let spawns = std::sync::atomic::AtomicUsize::new(0);
    let spawn = || {
        spawns.fetch_add(1, Ordering::SeqCst);
        spawn_shared_flow_janitor(
            Arc::new(|| -> Option<Arc<dyn SharedFlowBackend>> { None }),
            Arc::new(|| false),
            Box::new(Lines::default()),
        )
    };
    slot.start(spawn).expect("start");
    slot.start(|| -> std::io::Result<SharedJanitorHandle> { panic!("already running") }).expect("again");
    assert!(slot.running());
    assert_eq!(spawns.load(Ordering::SeqCst), 1);
    let begun = Instant::now();
    slot.stop();
    assert!(!slot.running());
    assert!(begun.elapsed() < Duration::from_secs(5), "stop waits only for the current slice");
    slot.stop();
}
