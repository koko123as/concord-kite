//! The TC assignment janitor: bounded sweeps of the assignment / return maps with pressure
//! hysteresis and release-driven rescheduling.
//!
//! sing-box `protocol/ebpf/tc_maintenance.go::{maintainTCAssignments, scheduleTCReturnRelease,
//! runTCAssignmentJanitor, sweepTCAssignmentMaintenance, tcReturnReleaseInterval,
//! requestTCAssignmentMaintenance}`. The schedule, hysteresis and event text are
//! `core-ebpf-config::maintenance`; the sweep itself (`TCBackend.SweepFlows`) is behind
//! [`TcFlowSweeper`] until the backend's map scan lands (b.1). [`JanitorHandle`] is the goroutine:
//! a thread woken by activity, by its armed deadline or by the watchdog tick.

use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use core_ebpf_config::events::EventLevel;
use core_ebpf_config::maintenance::{
    pressure_transition_event, tc_assignment_maintenance_schedule, tc_map_pressure_cleared_event,
    tc_map_pressure_event, tc_pressure_usage, update_tc_assignment_pressure, MaintenanceJob, MapUsage,
    DATA_PLANE_MAINTENANCE_SCHEDULE, TC_ASSIGNMENT_MAINTENANCE_BUDGET, TC_ASSIGNMENT_NORMAL_MAX_IDLE,
    TC_ASSIGNMENT_PRESSURE_MAX_IDLE, TC_RETURN_RELEASE_BUSY_DENOMINATOR, TC_RETURN_RELEASE_BUSY_INTERVAL,
    TC_RETURN_RELEASE_MIN_INTERVAL,
};

use crate::sweep_result::TcFlowSweepResult;
use crate::TcError;

/// sing-ebpf `TCFlowSweepResult`, the fields the janitor and `recordTCAssignmentSweep` read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TcFlowSweep {
    pub complete: bool,
    pub usage_known: bool,
    pub usage: MapUsage,
    pub return_usage_known: bool,
    pub return_usage: MapUsage,
    pub released_pending: u32,
    pub released_due: Duration,
    pub return_scanned: u32,
    pub return_removed: u32,
    pub scanned: u32,
    pub removed: u32,
    pub missing: u32,
    pub superseded: u32,
    pub in_flight: u32,
    pub failure: &'static str,
    pub failure_map: &'static str,
}

impl From<TcFlowSweepResult> for TcFlowSweep {
    fn from(r: TcFlowSweepResult) -> Self {
        Self {
            complete: r.complete,
            usage_known: r.usage_known,
            usage: r.usage,
            return_usage_known: r.return_usage_known,
            return_usage: r.return_usage,
            released_pending: r.released_pending,
            released_due: r.released_due,
            return_scanned: r.return_scanned,
            return_removed: r.return_removed,
            scanned: r.scanned,
            removed: r.removed,
            missing: r.missing,
            superseded: r.superseded,
            in_flight: r.in_flight,
            failure: r.failure,
            failure_map: r.failure_map,
        }
    }
}

/// The backend side of a sweep.
pub trait TcFlowSweeper {
    /// `backend == nil || backend.IsClosed()`
    fn closed(&self) -> bool;
    /// `TCBackend.SweepFlows(maxIdle, budget)`: Go's `(result, err)` pair. On an error the result
    /// is the partial pass (scanned, failure map, released queue…), and the janitor records it
    /// before it reports the error, as tc_maintenance.go:139-144 does.
    fn sweep_flows(&mut self, max_idle: Duration, budget: u32) -> (TcFlowSweep, Result<(), TcError>);
}

/// What a sweep reports to the inbound (log lines and counters, ext's `events`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JanitorEvent {
    /// `tc_map_pressure` (Warn) / `tc_map_pressure_cleared` (Info)
    Pressure(EventLevel, String),
    /// `interfaceWarnings.reconcile.warn("sweep TC eBPF assignments: ", err)`
    SweepFailed(String),
    /// recordTCAssignmentSweep
    Swept(TcFlowSweep),
    /// `tcAssignmentSweepPressure.Store(active)` (tc_maintenance.go:163), after each complete,
    /// successful pass's hysteresis step
    PressureState(bool),
}

/// tcReturnReleaseInterval
pub fn tc_return_release_interval(pending: u32, capacity: u32) -> Duration {
    if capacity != 0 && pending >= capacity / TC_RETURN_RELEASE_BUSY_DENOMINATOR {
        TC_RETURN_RELEASE_BUSY_INTERVAL
    } else {
        TC_RETURN_RELEASE_MIN_INTERVAL
    }
}

/// The janitor's state: the maintenance job and the pressure hysteresis the inbound keeps.
#[derive(Debug, Clone)]
pub struct TcAssignmentJanitor {
    job: MaintenanceJob,
    pressure: bool,
    pressure_rounds: u32,
}

impl Default for TcAssignmentJanitor {
    fn default() -> Self {
        Self::new()
    }
}

impl TcAssignmentJanitor {
    pub fn new() -> Self {
        Self { job: MaintenanceJob::new(tc_assignment_maintenance_schedule()), pressure: false, pressure_rounds: 0 }
    }

    pub fn pressure(&self) -> bool {
        self.pressure
    }

    pub fn job(&self) -> &MaintenanceJob {
        &self.job
    }

    pub fn acknowledge(&mut self) {
        self.job.acknowledge();
    }

    pub fn stop(&mut self) {
        self.job.stop();
    }

    /// sweepTCAssignmentMaintenance: `(complete, release_due, failed)`.
    pub fn sweep(
        &mut self,
        sweeper: &mut dyn TcFlowSweeper,
        events: &mut dyn FnMut(JanitorEvent),
    ) -> (bool, Duration, bool) {
        if sweeper.closed() {
            return (true, Duration::ZERO, false);
        }
        let max_idle = if self.pressure { TC_ASSIGNMENT_PRESSURE_MAX_IDLE } else { TC_ASSIGNMENT_NORMAL_MAX_IDLE };
        let (result, outcome) = sweeper.sweep_flows(max_idle, TC_ASSIGNMENT_MAINTENANCE_BUDGET);
        // tc_maintenance.go:139-144: recordTCAssignmentSweep(result) runs before the error check,
        // with whatever (possibly partial, non-zero) result SweepFlows returned alongside err.
        events(JanitorEvent::Swept(result));
        if let Err(e) = outcome {
            events(JanitorEvent::SweepFailed(format!("sweep TC eBPF assignments: {e}")));
            return (true, Duration::ZERO, true);
        }
        let mut release_due = Duration::ZERO;
        if result.released_pending != 0 {
            release_due =
                result.released_due.max(tc_return_release_interval(result.released_pending, result.usage.capacity));
        }
        if !result.complete || !result.usage_known || !result.return_usage_known {
            return (false, release_due, false);
        }
        let usage = tc_pressure_usage(result.usage, Some(result.return_usage));
        let step = update_tc_assignment_pressure(self.pressure, self.pressure_rounds, usage);
        self.pressure = step.active;
        self.pressure_rounds = step.below_exit_rounds;
        events(JanitorEvent::PressureState(step.active));
        if let Some((level, line)) =
            pressure_transition_event(step, usage, tc_map_pressure_event, tc_map_pressure_cleared_event)
        {
            events(JanitorEvent::Pressure(level, line));
        }
        (true, release_due, false)
    }

    /// maintainTCAssignments: one round if the job is ready; a complete, successful sweep with
    /// released return routes pulls the next round in to their grace expiry.
    pub fn maintain(&mut self, now: Instant, sweeper: &mut dyn TcFlowSweeper, events: &mut dyn FnMut(JanitorEvent)) {
        if !self.job.ready(now) {
            return;
        }
        let (complete, release_due, failed) = self.sweep(sweeper, events);
        let now = Instant::now().max(now);
        self.job.finish(now, complete, self.pressure, failed);
        if !failed && complete && release_due > Duration::ZERO {
            self.job.schedule(now, now + release_due);
        }
    }
}

#[derive(Default)]
struct Signals {
    wake: bool,
    stop: bool,
}

/// startTCAssignmentJanitor / stopTCAssignmentJanitor / requestTCAssignmentMaintenance.
pub struct JanitorHandle {
    signals: Arc<(Mutex<Signals>, Condvar)>,
    thread: Option<JoinHandle<()>>,
}

impl JanitorHandle {
    /// Starts the janitor thread. `events` runs on it.
    pub fn start<S, E>(mut sweeper: S, mut events: E) -> std::io::Result<Self>
    where
        S: TcFlowSweeper + Send + 'static,
        E: FnMut(JanitorEvent) + Send + 'static,
    {
        let signals = Arc::new((Mutex::new(Signals::default()), Condvar::new()));
        let shared = Arc::clone(&signals);
        let thread = std::thread::Builder::new()
            .name("kite-tc-janitor".into())
            .spawn(move || run_janitor(&shared, &mut sweeper, &mut events, DATA_PLANE_MAINTENANCE_SCHEDULE.watchdog))?;
        Ok(Self { signals, thread: Some(thread) })
    }

    /// requestTCAssignmentMaintenance: one wake stays queued; more coalesce into it.
    pub fn request(&self) {
        let (lock, cv) = &*self.signals;
        lock.lock().unwrap_or_else(|e| e.into_inner()).wake = true;
        cv.notify_one();
    }

    /// stopTCAssignmentJanitor: cancel and wait.
    pub fn stop(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        {
            let (lock, cv) = &*self.signals;
            lock.lock().unwrap_or_else(|e| e.into_inner()).stop = true;
            cv.notify_one();
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for JanitorHandle {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

/// runTCAssignmentJanitor: the `select` over cancel, activity (only while no deadline is armed,
/// so a burst leaves one wake queued instead of resetting the timer), the watchdog ticker and the
/// job's own deadline.
fn run_janitor(
    signals: &(Mutex<Signals>, Condvar),
    sweeper: &mut dyn TcFlowSweeper,
    events: &mut dyn FnMut(JanitorEvent),
    watchdog: Duration,
) {
    let mut janitor = TcAssignmentJanitor::new();
    let mut next_tick = Instant::now() + watchdog;
    let (lock, cv) = signals;
    loop {
        let armed_deadline = janitor.job().armed().and(janitor.job().next());
        {
            let mut s = lock.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                if s.stop {
                    janitor.stop();
                    return;
                }
                if s.wake && armed_deadline.is_none() {
                    s.wake = false;
                    break;
                }
                let now = Instant::now();
                if now >= next_tick {
                    next_tick = now + watchdog;
                    break;
                }
                if let Some(d) = armed_deadline {
                    if now >= d {
                        janitor.acknowledge();
                        break;
                    }
                }
                let until = armed_deadline.map_or(next_tick, |d| d.min(next_tick));
                s = cv.wait_timeout(s, until.saturating_duration_since(now)).unwrap_or_else(|e| e.into_inner()).0;
            }
        }
        janitor.maintain(Instant::now(), sweeper, events);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    struct Scripted(Vec<Result<TcFlowSweep, TcError>>, Vec<Duration>);

    impl TcFlowSweeper for Scripted {
        fn closed(&self) -> bool {
            false
        }
        fn sweep_flows(&mut self, max_idle: Duration, budget: u32) -> (TcFlowSweep, Result<(), TcError>) {
            assert_eq!(budget, 1024);
            self.1.push(max_idle);
            if self.0.is_empty() {
                return (full(0, 100), Ok(()));
            }
            match self.0.remove(0) {
                Ok(r) => (r, Ok(())),
                // a failed pass still carries what it got through (SweepFlows returns `result, err`)
                Err(e) => (TcFlowSweep { return_scanned: 7, ..Default::default() }, Err(e)),
            }
        }
    }

    fn full(entries: u32, capacity: u32) -> TcFlowSweep {
        TcFlowSweep {
            complete: true,
            usage_known: true,
            usage: MapUsage { entries, capacity },
            return_usage_known: true,
            return_usage: MapUsage { entries: 0, capacity },
            ..Default::default()
        }
    }

    #[test]
    fn release_interval() {
        assert_eq!(tc_return_release_interval(25, 100), Duration::from_millis(250));
        assert_eq!(tc_return_release_interval(24, 100), Duration::from_secs(1));
        assert_eq!(tc_return_release_interval(5, 0), Duration::from_secs(1));
    }

    #[test]
    fn pressure_enters_shortens_idle_and_clears_after_three_rounds() {
        let mut s = Scripted(vec![Ok(full(80, 100)), Ok(full(10, 100)), Ok(full(10, 100)), Ok(full(10, 100))], vec![]);
        let mut j = TcAssignmentJanitor::new();
        let mut ev = Vec::new();
        for _ in 0..4 {
            j.sweep(&mut s, &mut |e| ev.push(e));
        }
        assert_eq!(s.1[0], TC_ASSIGNMENT_NORMAL_MAX_IDLE);
        assert_eq!(&s.1[1..], &[TC_ASSIGNMENT_PRESSURE_MAX_IDLE; 3]);
        let levels: Vec<_> = ev
            .iter()
            .filter_map(|e| match e {
                JanitorEvent::Pressure(l, line) => Some((*l, line.contains("tc_map_pressure_cleared"))),
                _ => None,
            })
            .collect();
        assert_eq!(levels, vec![(EventLevel::Warn, false), (EventLevel::Info, true)]);
        assert!(!j.pressure());
    }

    /// tc_maintenance.go:150-163: the pressure flag is stored after every complete, clean pass only.
    #[test]
    fn pressure_state_follows_each_complete_pass() {
        let mut partial = full(90, 100);
        partial.complete = false;
        let mut s =
            Scripted(vec![Ok(full(80, 100)), Ok(partial), Err(TcError::kernel("EBADF")), Ok(full(10, 100))], vec![]);
        let mut j = TcAssignmentJanitor::new();
        let mut states = Vec::new();
        for _ in 0..4 {
            j.sweep(&mut s, &mut |e| {
                if let JanitorEvent::PressureState(p) = e {
                    states.push(p)
                }
            });
        }
        assert_eq!(states, vec![true, true], "one per complete pass; still active after one quiet round");
    }

    #[test]
    fn sweep_result_converts_whole() {
        let r = TcFlowSweepResult {
            scanned: 1,
            removed: 2,
            missing: 3,
            superseded: 4,
            in_flight: 5,
            failure: "scan",
            failure_map: "sb_tc_assign",
            released_pending: 6,
            ..Default::default()
        };
        let s = TcFlowSweep::from(r);
        assert_eq!((s.scanned, s.removed, s.missing, s.superseded, s.in_flight), (1, 2, 3, 4, 5));
        assert_eq!((s.failure, s.failure_map, s.released_pending), ("scan", "sb_tc_assign", 6));
    }

    #[test]
    fn return_map_pressure_is_not_hidden() {
        let mut r = full(1, 100);
        r.return_usage = MapUsage { entries: 90, capacity: 100 };
        let mut s = Scripted(vec![Ok(r)], vec![]);
        let mut j = TcAssignmentJanitor::new();
        j.sweep(&mut s, &mut |_| {});
        assert!(j.pressure());
    }

    #[test]
    fn partial_sweep_continues_and_failure_backs_off() {
        let mut partial = full(1, 100);
        partial.complete = false;
        let mut s = Scripted(vec![Ok(partial), Err(TcError::kernel("EBADF"))], vec![]);
        let mut j = TcAssignmentJanitor::new();
        let now = Instant::now();
        j.maintain(now, &mut s, &mut |_| {});
        assert_eq!(j.job().armed(), Some(DATA_PLANE_MAINTENANCE_SCHEDULE.continuation));
        let mut failed = Vec::new();
        j.maintain(now + Duration::from_secs(1), &mut s, &mut |e| failed.push(e));
        assert!(failed.contains(&JanitorEvent::SweepFailed("sweep TC eBPF assignments: EBADF".into())));
        // tc_maintenance.go:139-140: the partial result of the failed pass is recorded first
        let swept = failed
            .iter()
            .position(|e| *e == JanitorEvent::Swept(TcFlowSweep { return_scanned: 7, ..Default::default() }));
        let fail = failed.iter().position(|e| matches!(e, JanitorEvent::SweepFailed(_)));
        assert!(swept.is_some() && swept < fail, "{failed:?}");
        assert_eq!(j.job().armed(), Some(Duration::from_secs(2)));
    }

    #[test]
    fn released_routes_pull_the_next_round_in() {
        let mut r = full(1, 100);
        r.released_pending = 30;
        r.released_due = Duration::from_millis(100);
        let mut s = Scripted(vec![Ok(r)], vec![]);
        let mut j = TcAssignmentJanitor::new();
        j.maintain(Instant::now(), &mut s, &mut |_| {});
        // busy (30 >= 100/4): 250ms beats the 100ms grace and the 2s cooldown
        assert_eq!(j.job().armed().map(|d| d <= Duration::from_millis(250)), Some(true));
    }

    #[test]
    fn closed_backend_is_a_complete_round() {
        struct Closed;
        impl TcFlowSweeper for Closed {
            fn closed(&self) -> bool {
                true
            }
            fn sweep_flows(&mut self, _: Duration, _: u32) -> (TcFlowSweep, Result<(), TcError>) {
                unreachable!()
            }
        }
        let mut j = TcAssignmentJanitor::new();
        assert_eq!(j.sweep(&mut Closed, &mut |_| {}), (true, Duration::ZERO, false));
    }

    #[test]
    fn handle_wakes_sweeps_and_stops() {
        let (tx, rx) = mpsc::channel();
        let h = JanitorHandle::start(Scripted(vec![], vec![]), move |e| {
            let _ = tx.send(e);
        })
        .unwrap();
        h.request();
        let first = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(matches!(first, JanitorEvent::Swept(_)));
        h.stop();
    }

    // maintenance_test.go:71-85 TestReleasedReturnRoutesAreReclaimedInTime, with its 32768
    // capacity: the first pass over released return routes waits at most 2 s (the schedule's
    // cooldown, tc_maintenance.go:23-28), and the release interval branches.
    #[test]
    fn released_return_routes_are_reclaimed_in_time() {
        const CAPACITY: u32 = 32768;
        let first = core_ebpf_config::maintenance::tc_assignment_maintenance_schedule().cooldown;
        assert!(first <= Duration::from_secs(2), "the first pass over released return routes waits {first:?}");
        assert_eq!(tc_return_release_interval(1, CAPACITY), TC_RETURN_RELEASE_MIN_INTERVAL);
        assert_eq!(tc_return_release_interval(CAPACITY / 4, CAPACITY), TC_RETURN_RELEASE_BUSY_INTERVAL);
        assert_eq!(tc_return_release_interval(1, 0), TC_RETURN_RELEASE_MIN_INTERVAL);
    }

    // maintenance_test.go:31-62 TestTCReturnReleaseSchedulesEarlierThanNormalCooldown.
    // scheduleTCReturnRelease (tc_maintenance.go:51-58: `job.Schedule(now + releaseDue)` when
    // releaseDue > 0) is the tail of `maintain` here (`job.schedule(now, now + release_due)`), so
    // the Go cases run on the same MaintenanceJob calls with Go's custom schedules: not ready before
    // the grace period (lower bound), ready well before the 30 s cooldown (upper bound).
    #[test]
    fn return_release_schedules_earlier_than_normal_cooldown() {
        use core_ebpf_config::maintenance::{MaintenanceJob, MaintenanceSchedule};
        let now = Instant::now();
        let mut job = MaintenanceJob::new(MaintenanceSchedule {
            watchdog: Duration::from_secs(60),
            continuation: Duration::from_secs(1),
            cooldown: Duration::from_secs(30),
            pressure: Duration::from_secs(1),
            max_failures: 0,
        });
        job.finish(now, true, false, false);
        job.schedule(now, now + Duration::from_secs(2));
        assert!(!job.ready(now + Duration::from_millis(1500)), "eligible before its grace period");
        assert!(job.ready(now + Duration::from_secs(3)), "did not shorten the normal 30-second cooldown");
        job.stop();

        let mut job = MaintenanceJob::new(MaintenanceSchedule {
            watchdog: Duration::from_secs(60),
            continuation: Duration::ZERO,
            cooldown: Duration::from_secs(30),
            pressure: Duration::ZERO,
            max_failures: 0,
        });
        job.finish(now, true, false, false);
        job.schedule(now, now + tc_return_release_interval(1, 100));
        assert!(!job.ready(now + Duration::from_millis(500)), "release interval became eligible too early");
        assert!(job.ready(now + Duration::from_secs(2)), "minimum release deadline did not become eligible");
        job.stop();
    }

    // The same through `maintain` with the real schedule: a busy release (30 >= 100/4) is due at
    // max(grace 100 ms, busy interval 250 ms), never before it, and before the 2 s cooldown.
    #[test]
    fn released_routes_are_not_swept_before_their_release_interval() {
        let mut r = full(1, 100);
        r.released_pending = 30;
        r.released_due = Duration::from_millis(100);
        let mut s = Scripted(vec![Ok(r)], vec![]);
        let mut j = TcAssignmentJanitor::new();
        let t = Instant::now();
        j.maintain(t, &mut s, &mut |_| {});
        let next = j.job().next().expect("scheduled");
        assert!(next >= t + TC_RETURN_RELEASE_BUSY_INTERVAL);
        assert!(next < t + Duration::from_secs(2));
    }
}
