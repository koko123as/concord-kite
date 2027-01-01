//! Map-pressure hysteresis and the coalesced maintenance schedule of the TC assignment sweeper and
//! the shared-network flow janitor.
//!
//! Ported from reF1nd/sing-ebpf @ c897f17c110c `runtime/maintenance.go`
//! (`MapUsageAtLeastPercent`, `MapUsageAbovePercent`, `UpdateMapPressure`, `MapPressureHysteresis`,
//! `MaintenanceSchedule`, `MaintenanceJob::{Ready, Finish, Schedule, Stop, Acknowledge, Channel}`)
//! and reF1nd/sing-box @ 8fcc403 `protocol/ebpf/maintenance_scheduler.go`
//! (`dataPlaneMaintenanceSchedule`, `updateMapPressure`), `tc_maintenance.go`
//! (`tcAssignment*` constants, `tcAssignmentMaintenanceSchedule`, `updateTCAssignmentPressure`, the
//! pressure-usage choice and the `tc_map_pressure` / `tc_map_pressure_cleared` events of
//! `sweepTCAssignmentMaintenance`) and `shared_rewrite.go` / `shared_rewrite_maintenance.go`
//! (`sharedFlow*` constants, `updateSharedFlowPressure`, `flowUsagePressure`,
//! `updateSharedFlowWakeState`, the `shared_map_pressure` / `shared_map_pressure_cleared` events of
//! `runFlowJanitor`).
//!
//! Pure: the janitors that sample the maps, sleep and log are B1b's. [`MaintenanceJob`] keeps the
//! upstream deadline and backoff state with the Go `time.Timer` reduced to "armed with this delay"
//! ([`MaintenanceJob::armed`]); the owner sleeps on it.

use std::time::{Duration, Instant};

use crate::duration::format_duration;
use crate::events::{ebpf_structured_event, field, EventFields};

/// sing-ebpf `MapUsage`: a sampled map occupancy; `capacity == 0` means unknown.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MapUsage {
    pub entries: u32,
    pub capacity: u32,
}

/// runtime/maintenance.go::MapPressureHysteresis
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MapPressureHysteresis {
    pub enter_percent: u64,
    pub exit_percent: u64,
    pub exit_rounds: u32,
}

/// runtime/maintenance.go::MapUsageAtLeastPercent
pub fn map_usage_at_least_percent(usage: MapUsage, percent: u64) -> bool {
    usage.capacity != 0 && u64::from(usage.entries) * 100 >= u64::from(usage.capacity) * percent
}

/// runtime/maintenance.go::MapUsageAbovePercent
pub fn map_usage_above_percent(usage: MapUsage, percent: u64) -> bool {
    usage.capacity != 0 && u64::from(usage.entries) * 100 > u64::from(usage.capacity) * percent
}

/// The result of one hysteresis step: `(next_active, next_below_exit_rounds, entered, exited)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PressureStep {
    pub active: bool,
    pub below_exit_rounds: u32,
    pub entered: bool,
    pub exited: bool,
}

const fn step(active: bool, below_exit_rounds: u32, entered: bool, exited: bool) -> PressureStep {
    PressureStep { active, below_exit_rounds, entered, exited }
}

/// runtime/maintenance.go::UpdateMapPressure — entry at `enter_percent`, stable exit after
/// `exit_rounds` consecutive samples at or below `exit_percent`. Unknown usage changes nothing.
pub fn update_map_pressure(
    active: bool,
    below_exit_rounds: u32,
    usage: MapUsage,
    policy: MapPressureHysteresis,
) -> PressureStep {
    if usage.capacity == 0 {
        return step(active, 0, false, false);
    }
    if !active {
        if map_usage_at_least_percent(usage, policy.enter_percent) {
            return step(true, 0, true, false);
        }
        return step(false, 0, false, false);
    }
    if map_usage_above_percent(usage, policy.exit_percent) {
        return step(true, 0, false, false);
    }
    let rounds = below_exit_rounds + 1;
    if rounds < policy.exit_rounds {
        return step(true, rounds, false, false);
    }
    step(false, 0, false, true)
}

/// runtime/maintenance.go::MaintenanceSchedule
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MaintenanceSchedule {
    pub watchdog: Duration,
    pub continuation: Duration,
    pub cooldown: Duration,
    pub pressure: Duration,
    pub max_failures: u32,
}

/// maintenance_scheduler.go::maintenanceMaxFailures
pub const MAINTENANCE_MAX_FAILURES: u32 = 5;

/// maintenance_scheduler.go::dataPlaneMaintenanceSchedule
pub const DATA_PLANE_MAINTENANCE_SCHEDULE: MaintenanceSchedule = MaintenanceSchedule {
    watchdog: Duration::from_secs(60),
    continuation: Duration::from_millis(100),
    cooldown: Duration::from_secs(5),
    pressure: Duration::from_secs(1),
    max_failures: MAINTENANCE_MAX_FAILURES,
};

/// runtime/maintenance.go::MaintenanceJob — the timer and retry state of one maintenance stream.
/// Wakeups coalesce while its deadline is armed; activity never moves that deadline later.
#[derive(Debug, Clone)]
pub struct MaintenanceJob {
    config: MaintenanceSchedule,
    /// The Go timer channel: `Some(delay)` while a continuation, pressure check or retry is armed.
    armed: Option<Duration>,
    next: Option<Instant>,
    failures: u32,
}

impl MaintenanceJob {
    /// runtime/maintenance.go::NewMaintenanceJob
    pub fn new(mut config: MaintenanceSchedule) -> Self {
        if config.max_failures == 0 {
            config.max_failures = 1;
        }
        Self { config, armed: None, next: None, failures: 0 }
    }

    /// `Channel() != nil`: the delay the owner should wait for, while armed.
    pub fn armed(&self) -> Option<Duration> {
        self.armed
    }

    /// The deadline the job is waiting for (`j.next`; zero time is None).
    pub fn next(&self) -> Option<Instant> {
        self.next
    }

    /// Acknowledge: consumes the timer notification the owner selected.
    pub fn acknowledge(&mut self) {
        self.armed = None;
    }

    /// Ready: the common coalescing rule before a bounded scan.
    pub fn ready(&mut self, now: Instant) -> bool {
        let delay = self.next.map_or(Duration::ZERO, |n| n.saturating_duration_since(now));
        if delay > Duration::ZERO {
            if self.armed.is_none() {
                self.armed = Some(delay);
            }
            return false;
        }
        true
    }

    /// Finish: records a bounded scan result and arms the next required deadline.
    pub fn finish(&mut self, now: Instant, complete: bool, pressure: bool, failed: bool) {
        let mut delay = self.config.cooldown;
        if failed {
            self.failures = (self.failures + 1).min(self.config.max_failures);
            let shifted = self.config.cooldown.checked_mul(1 << (self.failures - 1)).unwrap_or(Duration::MAX);
            delay = shifted.min(self.config.watchdog);
        } else {
            self.failures = 0;
            if !complete {
                delay = self.config.continuation;
            } else if pressure {
                delay = self.config.pressure;
            }
        }
        self.next = Some(now + delay);
        if failed || !complete || pressure {
            self.armed = Some(delay);
        } else {
            self.stop();
        }
    }

    /// Schedule: shares the continuation timer with deadline-driven cleanup. An earlier pending
    /// deadline wins, so activity cannot postpone unfinished work.
    pub fn schedule(&mut self, now: Instant, deadline: Instant) {
        if self.armed.is_some() && self.next.is_some_and(|n| deadline >= n) {
            return;
        }
        self.next = Some(deadline);
        self.armed = Some(deadline.saturating_duration_since(now));
    }

    /// Stop: disarms the job; safe to call repeatedly.
    pub fn stop(&mut self) {
        self.armed = None;
    }
}

// --- TC assignment sweeper (tc_maintenance.go) ---

pub const TC_ASSIGNMENT_PRESSURE_MAX_IDLE: Duration = Duration::from_secs(15);
pub const TC_ASSIGNMENT_NORMAL_MAX_IDLE: Duration = Duration::from_secs(120);
pub const TC_ASSIGNMENT_MAINTENANCE_BUDGET: u32 = 1024;
pub const TC_ASSIGNMENT_PRESSURE_ENTER_PERCENT: u64 = 70;
pub const TC_ASSIGNMENT_PRESSURE_EXIT_PERCENT: u64 = 50;
pub const TC_ASSIGNMENT_PRESSURE_EXIT_ROUNDS: u32 = 3;
pub const TC_RETURN_RELEASE_MIN_INTERVAL: Duration = Duration::from_secs(1);
pub const TC_RETURN_RELEASE_BUSY_INTERVAL: Duration = Duration::from_millis(250);
pub const TC_RETURN_RELEASE_BUSY_DENOMINATOR: u32 = 4;
pub const TC_ASSIGNMENT_MAINTENANCE_COOLDOWN: Duration = Duration::from_secs(2);

/// tc_maintenance.go::tcAssignmentMaintenanceSchedule
pub fn tc_assignment_maintenance_schedule() -> MaintenanceSchedule {
    MaintenanceSchedule { cooldown: TC_ASSIGNMENT_MAINTENANCE_COOLDOWN, ..DATA_PLANE_MAINTENANCE_SCHEDULE }
}

/// tc_maintenance.go::updateTCAssignmentPressure
pub fn update_tc_assignment_pressure(active: bool, below_exit_rounds: u32, usage: MapUsage) -> PressureStep {
    update_map_pressure(
        active,
        below_exit_rounds,
        usage,
        MapPressureHysteresis {
            enter_percent: TC_ASSIGNMENT_PRESSURE_ENTER_PERCENT,
            exit_percent: TC_ASSIGNMENT_PRESSURE_EXIT_PERCENT,
            exit_rounds: TC_ASSIGNMENT_PRESSURE_EXIT_ROUNDS,
        },
    )
}

/// tc_maintenance.go::sweepTCAssignmentMaintenance — both maps share the worker, but a nearly-full
/// return map must not be hidden behind a mostly-empty assignment map: the sample with the higher
/// fill ratio is the pressure evidence.
pub fn tc_pressure_usage(assignment: MapUsage, return_usage: Option<MapUsage>) -> MapUsage {
    match return_usage {
        Some(r)
            if u64::from(r.entries) * u64::from(assignment.capacity)
                > u64::from(assignment.entries) * u64::from(r.capacity) =>
        {
            r
        }
        _ => assignment,
    }
}

// --- shared-network flow janitor (shared_rewrite.go, shared_rewrite_maintenance.go) ---

pub const SHARED_FLOW_MAX_IDLE: Duration = Duration::from_secs(300);
pub const SHARED_FLOW_PRESSURE_MAX_IDLE: Duration = Duration::from_secs(15);
pub const SHARED_FLOW_PRESSURE_ENTER_PERCENT: u64 = 70;
pub const SHARED_FLOW_PRESSURE_EXIT_PERCENT: u64 = 50;
pub const SHARED_FLOW_PRESSURE_EXIT_ROUNDS: u32 = 3;

/// shared_rewrite_maintenance.go::updateSharedFlowPressure
pub fn update_shared_flow_pressure(active: bool, below_exit_rounds: u32, usage: MapUsage) -> PressureStep {
    update_map_pressure(
        active,
        below_exit_rounds,
        usage,
        MapPressureHysteresis {
            enter_percent: SHARED_FLOW_PRESSURE_ENTER_PERCENT,
            exit_percent: SHARED_FLOW_PRESSURE_EXIT_PERCENT,
            exit_rounds: SHARED_FLOW_PRESSURE_EXIT_ROUNDS,
        },
    )
}

/// shared_rewrite_maintenance.go::flowUsagePressure
pub fn flow_usage_pressure(active: bool, usage: MapUsage) -> bool {
    if active {
        map_usage_above_percent(usage, SHARED_FLOW_PRESSURE_EXIT_PERCENT)
    } else {
        map_usage_at_least_percent(usage, SHARED_FLOW_PRESSURE_ENTER_PERCENT)
    }
}

/// shared_rewrite_maintenance.go::updateSharedFlowWakeState — `(known_pressure, sweep_requested)`.
pub fn update_shared_flow_wake_state(
    pressure: bool,
    mut known_pressure: bool,
    scan_in_progress: bool,
    usage: MapUsage,
) -> (bool, bool) {
    if !known_pressure {
        known_pressure = flow_usage_pressure(false, usage);
    } else if !flow_usage_pressure(true, usage) {
        known_pressure = false;
    }
    (known_pressure, pressure || known_pressure || scan_in_progress)
}

/// runFlowJanitor: the max idle of a sweep — the pressure value under map or reservation pressure.
pub fn shared_flow_max_idle(pressure: bool, reservation_pressure: bool) -> Duration {
    if pressure || reservation_pressure {
        SHARED_FLOW_PRESSURE_MAX_IDLE
    } else {
        SHARED_FLOW_MAX_IDLE
    }
}

/// runFlowJanitor: reservation pressure holds map pressure on and its exit count at zero.
pub fn hold_shared_reservation_pressure(step: PressureStep, reservation_pressure: bool) -> PressureStep {
    if reservation_pressure {
        PressureStep { active: true, below_exit_rounds: 0, ..step }
    } else {
        step
    }
}

// --- events ---

fn usage_fields(usage: MapUsage) -> EventFields {
    [("entries".to_string(), field(&usage.entries)), ("capacity".to_string(), field(&usage.capacity))]
        .into_iter()
        .collect()
}

fn pressure_event(event: &str, usage: MapUsage, max_idle: Duration) -> String {
    let mut fields = usage_fields(usage);
    // Go time.Duration.String()
    fields.insert("max_idle".into(), field(&format_duration(max_idle.as_nanos() as i64)));
    ebpf_structured_event(event, fields)
}

/// sweepTCAssignmentMaintenance — `tc_map_pressure` (Warn, on entry).
pub fn tc_map_pressure_event(usage: MapUsage) -> String {
    pressure_event("tc_map_pressure", usage, TC_ASSIGNMENT_PRESSURE_MAX_IDLE)
}

/// sweepTCAssignmentMaintenance — `tc_map_pressure_cleared` (Info, on exit).
pub fn tc_map_pressure_cleared_event(usage: MapUsage) -> String {
    ebpf_structured_event("tc_map_pressure_cleared", usage_fields(usage))
}

/// runFlowJanitor — `shared_map_pressure` (Warn, on entry).
pub fn shared_map_pressure_event(usage: MapUsage) -> String {
    pressure_event("shared_map_pressure", usage, SHARED_FLOW_PRESSURE_MAX_IDLE)
}

/// runFlowJanitor — `shared_map_pressure_cleared` (Info, on exit).
pub fn shared_map_pressure_cleared_event(usage: MapUsage) -> String {
    ebpf_structured_event("shared_map_pressure_cleared", usage_fields(usage))
}

/// The event one hysteresis step logs: `(is_warn, line)` on entry or exit, None otherwise.
pub fn pressure_transition_event(
    step: PressureStep,
    usage: MapUsage,
    entered: fn(MapUsage) -> String,
    cleared: fn(MapUsage) -> String,
) -> Option<(crate::events::EventLevel, String)> {
    if step.entered {
        Some((crate::events::EventLevel::Warn, entered(usage)))
    } else if step.exited {
        Some((crate::events::EventLevel::Info, cleared(usage)))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn usage(entries: u32, capacity: u32) -> MapUsage {
        MapUsage { entries, capacity }
    }

    // sing-ebpf runtime/maintenance_test.go:58-74 TestUpdateMapPressure
    #[test]
    fn test_update_map_pressure() {
        let policy = MapPressureHysteresis { enter_percent: 70, exit_percent: 50, exit_rounds: 3 };
        let mut s = update_map_pressure(false, 0, usage(70, 100), policy);
        assert_eq!(s, step(true, 0, true, false), "pressure entry");
        for expected in 1..=2 {
            s = update_map_pressure(s.active, s.below_exit_rounds, usage(50, 100), policy);
            assert_eq!(s, step(true, expected, false, false), "stable-exit round {expected}");
        }
        s = update_map_pressure(s.active, s.below_exit_rounds, usage(50, 100), policy);
        assert_eq!(s, step(false, 0, false, true), "pressure exit");
    }

    // sing-ebpf runtime/maintenance_test.go:13-56 TestMaintenanceJobSchedule
    #[test]
    fn test_maintenance_job_schedule() {
        let config = MaintenanceSchedule {
            watchdog: Duration::from_secs(60),
            continuation: Duration::from_millis(100),
            cooldown: Duration::from_secs(5),
            pressure: Duration::from_secs(1),
            max_failures: 5,
        };
        let mut job = MaintenanceJob::new(config);
        let mut now = Instant::now();

        job.finish(now, true, false, false);
        assert!(job.armed().is_none(), "completed maintenance armed a continuation");
        assert!(!job.ready(now + config.cooldown / 2), "maintenance ignored cooldown");
        assert!(job.armed().is_some(), "cooldown did not arm a deadline");
        job.acknowledge();
        now += config.cooldown;
        assert!(job.ready(now), "maintenance remained blocked after cooldown");

        job.finish(now, false, false, false);
        assert!(job.armed().is_some(), "partial maintenance did not arm continuation");
        job.acknowledge();
        now += config.continuation;
        job.finish(now, true, true, false);
        assert!(job.armed().is_some(), "pressure maintenance did not arm pressure check");

        job.acknowledge();
        now += config.pressure;
        job.finish(now, false, true, true);
        job.acknowledge();
        assert!(!job.ready(now + config.cooldown / 2), "failed maintenance ignored retry backoff");
        job.stop();
    }

    // sing-ebpf runtime/maintenance_test.go:76-89 TestMaintenanceDeadlineCannotPostponePendingWork
    #[test]
    fn test_maintenance_deadline_cannot_postpone_pending_work() {
        let mut job = MaintenanceJob::new(MaintenanceSchedule::default());
        let now = Instant::now();
        let first = now + Duration::from_secs(60);
        job.schedule(now, first);
        job.schedule(now, first + Duration::from_secs(60));
        assert_eq!(job.next(), Some(first), "new activity postponed cleanup");
        job.schedule(now, first - Duration::from_secs(1));
        assert_eq!(job.next(), Some(first - Duration::from_secs(1)), "earlier deadline did not win");
        job.stop();
    }

    // Retry backoff doubles the cooldown per failure and is capped by the watchdog
    // (Finish: min(Cooldown<<(failures-1), Watchdog)); a success resets it.
    #[test]
    fn maintenance_failure_backoff_is_capped() {
        let mut job = MaintenanceJob::new(DATA_PLANE_MAINTENANCE_SCHEDULE);
        let now = Instant::now();
        let want = [5, 10, 20, 40, 60, 60];
        for secs in want {
            job.finish(now, true, false, true);
            assert_eq!(job.armed(), Some(Duration::from_secs(secs)));
        }
        job.finish(now, true, false, false);
        assert!(job.armed().is_none());
        job.finish(now, true, false, true);
        assert_eq!(job.armed(), Some(Duration::from_secs(5)));
        assert_eq!(MaintenanceJob::new(MaintenanceSchedule::default()).config.max_failures, 1);
    }

    // sing-box protocol/ebpf/maintenance_test.go:13-29 TestTCAssignmentPressureHysteresis
    #[test]
    fn test_tc_assignment_pressure_hysteresis() {
        let mut s = update_tc_assignment_pressure(false, 0, usage(70, 100));
        assert_eq!(s, step(true, 0, true, false), "pressure did not enter");
        for round in 1..=TC_ASSIGNMENT_PRESSURE_EXIT_ROUNDS {
            s = update_tc_assignment_pressure(s.active, s.below_exit_rounds, usage(50, 100));
            if round < TC_ASSIGNMENT_PRESSURE_EXIT_ROUNDS {
                assert_eq!(s, step(true, round, false, false), "pressure exited too early at round {round}");
            }
        }
        assert_eq!(s, step(false, 0, false, true), "pressure did not clear");
    }

    // sing-box protocol/ebpf/maintenance_test.go:64-69 TestTCAssignmentPartialUsageIsNotPressureEvidence
    #[test]
    fn test_tc_assignment_partial_usage_is_not_pressure_evidence() {
        assert_eq!(update_tc_assignment_pressure(false, 0, MapUsage::default()), step(false, 0, false, false));
    }

    // sing-box tc_maintenance.go: the fuller map is the pressure evidence.
    #[test]
    fn tc_pressure_usage_takes_the_fuller_map() {
        assert_eq!(tc_pressure_usage(usage(10, 100), Some(usage(30, 50))), usage(30, 50));
        assert_eq!(tc_pressure_usage(usage(60, 100), Some(usage(30, 50))), usage(60, 100));
        assert_eq!(tc_pressure_usage(usage(10, 100), None), usage(10, 100));
        assert_eq!(tc_assignment_maintenance_schedule().cooldown, Duration::from_secs(2));
        assert_eq!(tc_assignment_maintenance_schedule().watchdog, Duration::from_secs(60));
    }

    // sing-box shared_rewrite_test.go::TestUpdateSharedRewriteFlowPressure
    #[test]
    fn test_update_shared_rewrite_flow_pressure() {
        let mut s = update_shared_flow_pressure(false, 0, usage(0, 100));
        assert_eq!(s, step(false, 0, false, false), "empty map unexpectedly entered pressure mode");
        s = update_shared_flow_pressure(s.active, s.below_exit_rounds, usage(70, 100));
        assert!(s.active && s.entered && !s.exited, "70% map usage did not enter pressure mode");
        for expected in 1..SHARED_FLOW_PRESSURE_EXIT_ROUNDS {
            s = update_shared_flow_pressure(s.active, s.below_exit_rounds, usage(50, 100));
            assert_eq!(s, step(true, expected, false, false), "unexpected pressure exit state at round {expected}");
        }
        s = update_shared_flow_pressure(s.active, s.below_exit_rounds, usage(50, 100));
        assert_eq!(s, step(false, 0, false, true), "pressure mode did not exit after stable low usage");
    }

    // sing-box shared_rewrite_test.go::TestFlowUsagePressure
    #[test]
    fn test_flow_usage_pressure() {
        assert!(!flow_usage_pressure(false, usage(0, 100)), "empty flow usage unexpectedly entered pressure mode");
        assert!(flow_usage_pressure(false, usage(70, 100)), "70% flow usage did not enter pressure mode");
        assert!(!flow_usage_pressure(true, usage(50, 100)), "50% flow usage did not reach the pressure exit threshold");
        assert!(!flow_usage_pressure(true, usage(49, 100)), "flow usage pressure did not clear below exit threshold");
    }

    // sing-box shared_rewrite_test.go::TestSharedFlowWakeMaintainsPressureSweeps
    #[test]
    fn test_shared_flow_wake_maintains_pressure_sweeps() {
        let (known, requested) = update_shared_flow_wake_state(true, true, false, usage(80, 100));
        assert!(known && requested, "pressure wake did not request a maintenance sweep");
        let (known, requested) = update_shared_flow_wake_state(true, true, false, usage(40, 100));
        assert!(!known && requested, "pressure recovery wake stopped maintenance before exit rounds");
    }

    // sing-box shared_rewrite_test.go::TestSharedFlowWakeContinuesIncompleteScan
    #[test]
    fn test_shared_flow_wake_continues_incomplete_scan() {
        let (known, requested) = update_shared_flow_wake_state(false, false, true, usage(0, 100));
        assert!(!known && requested, "incomplete scan wake was not scheduled");
    }

    // runFlowJanitor: reservation pressure forces the short max idle and holds pressure.
    #[test]
    fn shared_reservation_pressure_holds() {
        assert_eq!(shared_flow_max_idle(false, false), SHARED_FLOW_MAX_IDLE);
        assert_eq!(shared_flow_max_idle(false, true), SHARED_FLOW_PRESSURE_MAX_IDLE);
        let s = hold_shared_reservation_pressure(step(true, 2, false, false), true);
        assert_eq!(s, step(true, 0, false, false));
        let s = hold_shared_reservation_pressure(step(false, 0, false, true), true);
        assert!(s.active && s.exited, "the cleared event still fires; pressure stays on");
    }

    // The event lines: field set and order as ebpfStructuredEvent (keys sorted), max_idle as Go
    // time.Duration.String().
    #[test]
    fn pressure_events() {
        assert_eq!(
            tc_map_pressure_event(usage(70, 100)),
            r#"{"capacity":100,"entries":70,"event":"tc_map_pressure","max_idle":"15s"}"#
        );
        assert_eq!(
            tc_map_pressure_cleared_event(usage(50, 100)),
            r#"{"capacity":100,"entries":50,"event":"tc_map_pressure_cleared"}"#
        );
        assert_eq!(
            shared_map_pressure_event(usage(7, 10)),
            r#"{"capacity":10,"entries":7,"event":"shared_map_pressure","max_idle":"15s"}"#
        );
        assert_eq!(
            shared_map_pressure_cleared_event(usage(1, 10)),
            r#"{"capacity":10,"entries":1,"event":"shared_map_pressure_cleared"}"#
        );
        let entered = step(true, 0, true, false);
        let (level, line) =
            pressure_transition_event(entered, usage(70, 100), tc_map_pressure_event, tc_map_pressure_cleared_event)
                .unwrap();
        assert_eq!(level, crate::events::EventLevel::Warn);
        assert!(line.contains("tc_map_pressure"));
        assert!(pressure_transition_event(
            step(true, 1, false, false),
            usage(50, 100),
            tc_map_pressure_event,
            tc_map_pressure_cleared_event
        )
        .is_none());
    }
}
