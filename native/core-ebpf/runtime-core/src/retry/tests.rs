//! sing-box interface_monitor_retry_test.go and interface_monitor_retry_components_test.go.
//!
//! The Go harness steps the loop goroutine one round at a time through channels and a fake timer
//! that records every arm and disarm. Here the loop runs synchronously over a scripted
//! [`LoopSource`]: each step triggers one round (a notification, a policy wake, a drift tick, or a
//! timer fire, which like the Go `fire` is only legal while the timer is armed) and fixes the
//! outcome its update reports; an update may also queue a further trigger while it runs. The fake
//! timer records the same actions, drops a queued fire on arm/disarm as the real one does, and
//! the script ending is the context being cancelled.

use super::*;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

const SETTLED: ComponentOutcome = ComponentOutcome::Settled;
const RECOVERABLE: ComponentOutcome = ComponentOutcome::Recoverable;
const UNKNOWN: ComponentOutcome = ComponentOutcome::Unknown;
const UNRECOVERABLE: ComponentOutcome = ComponentOutcome::Unrecoverable;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Trigger {
    Notify,
    Policy,
    Fire,
    Drift,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    Armed(Duration),
    Disarmed,
}

struct Step {
    trigger: Trigger,
    outcome: TcUpdateOutcome,
    /// queued while this round's update runs
    during: Option<Trigger>,
    /// the outcome the next (queued) round reports
    then: Option<TcUpdateOutcome>,
    healthy: bool,
}

#[derive(Default)]
struct State {
    script: VecDeque<Step>,
    queued_events: VecDeque<Wake>,
    fired: bool,
    armed: bool,
    delays: Vec<Duration>,
    /// (number of updates run so far, action)
    actions: Vec<(usize, Action)>,
    outcome: TcUpdateOutcome,
    during: Option<Trigger>,
    then: Option<TcUpdateOutcome>,
    healthy: bool,
    ran: usize,
    health_checks: usize,
    cancelled: bool,
    now: Option<Instant>,
}

impl State {
    fn enact(&mut self, trigger: Trigger) {
        match trigger {
            Trigger::Notify => self.queued_events.push_back(Wake::Update),
            Trigger::Policy => self.queued_events.push_back(Wake::Policy),
            Trigger::Drift => self.queued_events.push_back(Wake::DriftCheck),
            Trigger::Fire => {
                assert!(self.armed, "the retry timer is not armed; a fire here would be dropped");
                self.fired = true;
            }
        }
    }
}

struct Source(Rc<RefCell<State>>);
struct Timer(Rc<RefCell<State>>);

impl LoopSource for Source {
    fn wait(&mut self, retry_armed: bool) -> Option<Wake> {
        let mut s = self.0.borrow_mut();
        loop {
            if let Some(w) = s.queued_events.pop_front() {
                return Some(w);
            }
            if retry_armed && std::mem::take(&mut s.fired) {
                return Some(Wake::Timer);
            }
            let step = s.script.pop_front()?;
            s.outcome = step.outcome;
            s.during = step.during;
            s.then = step.then;
            s.healthy = step.healthy;
            s.enact(step.trigger);
        }
    }
    fn cancelled(&self) -> bool {
        self.0.borrow().cancelled
    }
    fn now(&self) -> Instant {
        self.0.borrow().now.unwrap_or_else(Instant::now)
    }
}

impl RetryTimer for Timer {
    fn arm(&mut self, delay: Duration) {
        let mut s = self.0.borrow_mut();
        s.fired = false;
        s.armed = true;
        s.delays.push(delay);
        let ran = s.ran;
        s.actions.push((ran, Action::Armed(delay)));
    }
    fn disarm(&mut self) {
        let mut s = self.0.borrow_mut();
        s.fired = false;
        s.armed = false;
        let ran = s.ran;
        s.actions.push((ran, Action::Disarmed));
    }
}

fn shared(outcome: ComponentOutcome) -> TcUpdateOutcome {
    TcUpdateOutcome { shared_rewrite: outcome, general: SETTLED, bypass_rule_set: SETTLED }
}

fn step(trigger: Trigger, outcome: TcUpdateOutcome) -> Step {
    Step { trigger, outcome, during: None, then: None, healthy: false }
}

struct Run {
    state: Rc<RefCell<State>>,
    schedule: Vec<Option<Instant>>,
}

impl Run {
    /// The actions of the rounds, without the final disarm on exit.
    fn round_actions(&self) -> Vec<(usize, Action)> {
        let s = self.state.borrow();
        let mut a = s.actions.clone();
        let last = a.pop();
        assert_eq!(last.map(|l| l.1), Some(Action::Disarmed), "the timer was not disarmed on exit");
        a
    }
    fn ran(&self) -> usize {
        self.state.borrow().ran
    }
}

fn run_with(steps: Vec<Step>, health: bool, policy: bool, now: Option<Instant>) -> Run {
    let state = Rc::new(RefCell::new(State { script: steps.into(), now, ..Default::default() }));
    let mut source = Source(state.clone());
    let mut timer = Timer(state.clone());
    let s1 = state.clone();
    let mut update = move || {
        let mut s = s1.borrow_mut();
        s.ran += 1;
        if let Some(t) = s.during.take() {
            s.enact(t);
        }
        let outcome = s.outcome;
        if let Some(then) = s.then.take() {
            s.outcome = then;
        }
        outcome
    };
    let s2 = state.clone();
    let mut health_check = move || {
        let mut s = s2.borrow_mut();
        s.health_checks += 1;
        s.healthy
    };
    let s3 = state.clone();
    let mut policy_update = move || {
        let mut s = s3.borrow_mut();
        s.ran += 1;
        s.outcome.bypass_rule_set
    };
    let mut schedule = Vec::new();
    let mut on_schedule = |d: Option<Instant>| schedule.push(d);
    run_tc_interface_update_loop_with_policy(
        &mut source,
        &mut timer,
        LoopHooks {
            health_check: if health { Some(&mut health_check) } else { None },
            update: &mut update,
            policy_update: if policy { Some(&mut policy_update) } else { None },
            on_schedule_change: Some(&mut on_schedule),
        },
    );
    Run { state, schedule }
}

fn run(steps: Vec<Step>) -> Run {
    run_with(steps, false, false, None)
}

fn delays(r: &Run) -> Vec<Duration> {
    r.state.borrow().delays.clone()
}

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

// TestNextTCRetryDelay
#[test]
fn test_next_tc_retry_delay() {
    for (current, next) in [(0, 2), (2, 4), (4, 8), (32, 60), (60, 60)] {
        assert_eq!(next_tc_retry_delay(secs(current)), secs(next), "nextTCRetryDelay({current}s)");
    }
}

// TestRetryLoopArmsAndDisarms
#[test]
fn test_retry_loop_arms_and_disarms() {
    let r = run(vec![
        step(Trigger::Notify, shared(RECOVERABLE)),
        step(Trigger::Fire, shared(SETTLED)),
        step(Trigger::Notify, shared(RECOVERABLE)),
    ]);
    assert_eq!(
        r.round_actions(),
        vec![
            (1, Action::Armed(TC_RETRY_INITIAL_DELAY)),
            (2, Action::Disarmed),
            (3, Action::Armed(TC_RETRY_INITIAL_DELAY)), // the backoff reset after recovery
        ]
    );
}

// TestRetryLoopBacksOffToCap
#[test]
fn test_retry_loop_backs_off_to_cap() {
    let mut steps = vec![step(Trigger::Notify, shared(RECOVERABLE))];
    for _ in 0..8 {
        steps.push(step(Trigger::Fire, shared(RECOVERABLE)));
    }
    let r = run(steps);
    assert_eq!(delays(&r), [2, 4, 8, 16, 32, 60, 60, 60, 60].map(secs).to_vec());
    assert_eq!(r.round_actions().len(), 9, "the retry timer is armed while a recovery is outstanding");
}

// TestRetryLoopEventDoesNotResetBackoff
#[test]
fn test_retry_loop_event_does_not_reset_backoff() {
    let r = run(vec![
        step(Trigger::Notify, shared(RECOVERABLE)),
        step(Trigger::Fire, shared(RECOVERABLE)),
        step(Trigger::Notify, shared(RECOVERABLE)),
    ]);
    assert_eq!(r.round_actions().last().unwrap().1, Action::Armed(secs(8)), "an event must not shorten the delay");
}

// TestRetryLoopEventWithUnknownKeepsDeadline
#[test]
fn test_retry_loop_event_with_unknown_keeps_deadline() {
    let mut steps = vec![step(Trigger::Notify, shared(RECOVERABLE)), step(Trigger::Fire, shared(RECOVERABLE))];
    for _ in 0..3 {
        steps.push(step(Trigger::Notify, shared(UNKNOWN)));
    }
    steps.push(step(Trigger::Fire, shared(RECOVERABLE)));
    let r = run(steps);
    // three event rounds made no timer action; the pending retry survived (the fire was legal)
    assert_eq!(
        r.round_actions(),
        vec![(1, Action::Armed(secs(2))), (2, Action::Armed(secs(4))), (6, Action::Armed(secs(8)))]
    );
}

// TestRetryLoopTimerWithUnknownReschedules
#[test]
fn test_retry_loop_timer_with_unknown_reschedules() {
    let r = run(vec![
        step(Trigger::Notify, shared(RECOVERABLE)),
        step(Trigger::Fire, shared(RECOVERABLE)),
        step(Trigger::Fire, shared(UNKNOWN)),
    ]);
    assert_eq!(r.round_actions().last().unwrap().1, Action::Armed(secs(4)), "re-armed at the delay it had reached");
}

// TestRetryLoopIgnoresUnknownWithNothingPending
#[test]
fn test_retry_loop_ignores_unknown_with_nothing_pending() {
    let r = run(vec![step(Trigger::Notify, shared(UNKNOWN))]);
    assert_eq!(r.ran(), 1);
    assert!(r.round_actions().is_empty(), "a timer was armed with no recovery outstanding");
}

// TestRetryLoopStopsWhenUnrecoverable
#[test]
fn test_retry_loop_stops_when_unrecoverable() {
    let r = run(vec![step(Trigger::Notify, shared(RECOVERABLE)), step(Trigger::Fire, shared(UNRECOVERABLE))]);
    assert_eq!(r.round_actions().last().unwrap().1, Action::Disarmed);
    assert!(!r.state.borrow().armed);
}

// TestRetryLoopDropsTickThatArrivesDuringEventRound
#[test]
fn test_retry_loop_drops_tick_that_arrives_during_event_round() {
    let r = run(vec![
        step(Trigger::Notify, shared(RECOVERABLE)),
        Step { during: Some(Trigger::Fire), ..step(Trigger::Notify, shared(SETTLED)) },
    ]);
    assert_eq!(r.round_actions(), vec![(1, Action::Armed(secs(2))), (2, Action::Disarmed)]);
    assert_eq!(r.ran(), 2, "the discarded tick drove another round");
    assert!(!r.state.borrow().fired, "stale ticks are still queued");
}

// TestRetryLoopHandlesEventQueuedDuringTimerRound
#[test]
fn test_retry_loop_handles_event_queued_during_timer_round() {
    let r = run(vec![
        step(Trigger::Notify, shared(RECOVERABLE)),
        Step { during: Some(Trigger::Notify), then: Some(shared(SETTLED)), ..step(Trigger::Fire, shared(RECOVERABLE)) },
    ]);
    assert_eq!(r.ran(), 3, "the notification queued during the timer round was dropped");
    assert_eq!(
        r.round_actions(),
        vec![
            (1, Action::Armed(TC_RETRY_INITIAL_DELAY)),
            (2, Action::Armed(2 * TC_RETRY_INITIAL_DELAY)),
            (3, Action::Disarmed),
        ]
    );
}

// TestRetryLoopExitsOnCancel
#[test]
fn test_retry_loop_exits_on_cancel() {
    let r = run(vec![step(Trigger::Notify, shared(RECOVERABLE))]);
    let s = r.state.borrow();
    assert_eq!(s.actions.last(), Some(&(1, Action::Disarmed)), "the timer was not disarmed on exit");
}

// TestRetryLoopStopsBeforeUpdateWhenCancelled
#[test]
fn test_retry_loop_stops_before_update_when_cancelled() {
    let state = Rc::new(RefCell::new(State {
        script: vec![step(Trigger::Notify, shared(SETTLED))].into(),
        cancelled: true,
        ..Default::default()
    }));
    let mut update = || -> TcUpdateOutcome { panic!("an update ran after cancellation") };
    run_tc_interface_update_loop(&mut Source(state.clone()), &mut Timer(state.clone()), &mut update, None);
    assert_eq!(state.borrow().actions, vec![(0, Action::Disarmed)]);
}

fn general(outcome: ComponentOutcome) -> TcUpdateOutcome {
    TcUpdateOutcome { general: outcome, ..TcUpdateOutcome::all(SETTLED) }
}

// TestRetryLoopGeneralComponentBacksOffIndependently
#[test]
fn test_retry_loop_general_component_backs_off_independently() {
    let r = run(vec![
        step(Trigger::Notify, general(RECOVERABLE)),
        step(Trigger::Fire, general(RECOVERABLE)),
        step(Trigger::Fire, TcUpdateOutcome::all(SETTLED)),
    ]);
    assert_eq!(
        r.round_actions(),
        vec![(1, Action::Armed(secs(2))), (2, Action::Armed(secs(4))), (3, Action::Disarmed)]
    );
}

// TestRetryLoopBypassRuleSetComponentBacksOffIndependently
#[test]
fn test_retry_loop_bypass_rule_set_component_backs_off_independently() {
    let failing = TcUpdateOutcome { bypass_rule_set: RECOVERABLE, ..TcUpdateOutcome::all(SETTLED) };
    let r = run(vec![step(Trigger::Notify, failing), step(Trigger::Fire, TcUpdateOutcome::all(SETTLED))]);
    assert_eq!(r.round_actions(), vec![(1, Action::Armed(secs(2))), (2, Action::Disarmed)]);
}

// TestRetryLoopComponentsAreIndependent
#[test]
fn test_retry_loop_components_are_independent() {
    let both = TcUpdateOutcome { shared_rewrite: RECOVERABLE, general: RECOVERABLE, bypass_rule_set: SETTLED };
    let r = run(vec![
        step(Trigger::Notify, both),
        step(Trigger::Fire, both),
        // sharedRewrite settling must not reset or clear general's backoff
        step(Trigger::Fire, general(RECOVERABLE)),
        // sharedRewrite's backoff restarted
        step(Trigger::Fire, shared(RECOVERABLE)),
    ]);
    assert_eq!(delays(&r), [2, 4, 8, 2].map(secs).to_vec());
}

// TestRetryLoopReportsNextRetryTime
#[test]
fn test_retry_loop_reports_next_retry_time() {
    let now = Instant::now();
    let r = run_with(
        vec![step(Trigger::Notify, general(RECOVERABLE)), step(Trigger::Fire, TcUpdateOutcome::all(SETTLED))],
        false,
        false,
        Some(now),
    );
    assert_eq!(r.schedule, vec![Some(now + TC_RETRY_INITIAL_DELAY), None], "armed deadline, then the zero time");
}

// TestRetryLoopHealthCheckRunsWithNothingOutstanding (no health check: every drift tick updates)
#[test]
fn test_retry_loop_health_check_runs_with_nothing_outstanding() {
    let r = run(vec![
        step(Trigger::Drift, TcUpdateOutcome::all(SETTLED)),
        step(Trigger::Drift, TcUpdateOutcome::all(SETTLED)),
    ]);
    assert_eq!(r.ran(), 2, "the health check did not recur");
}

// TestRetryLoopHealthyWatchdogSkipsFullReconcile
#[test]
fn test_retry_loop_healthy_watchdog_skips_full_reconcile() {
    let r = run_with(
        vec![
            Step { healthy: true, ..step(Trigger::Drift, TcUpdateOutcome::all(SETTLED)) },
            Step { healthy: false, ..step(Trigger::Drift, TcUpdateOutcome::all(SETTLED)) },
        ],
        true,
        false,
        None,
    );
    assert_eq!(r.state.borrow().health_checks, 2);
    assert_eq!(r.ran(), 1, "a healthy tick ran a full reconcile, or an unhealthy one did not");
}

// TestRetryLoopWithoutHealthCheckWaitsForEvent: a disabled interval delivers no drift ticks, so
// nothing runs until an event.
#[test]
fn test_retry_loop_without_health_check_waits_for_event() {
    assert_eq!(run(vec![]).ran(), 0, "disabled health check drove an update without an event");
    assert_eq!(run(vec![step(Trigger::Notify, TcUpdateOutcome::all(SETTLED))]).ran(), 1);
}

// runTCInterfaceUpdateLoopWithPolicy: a policy wake runs only the bypass_rule_set refresh; the
// other components report Unknown and keep their pending retries.
#[test]
fn policy_wake_runs_only_the_rule_set_refresh() {
    let now = Instant::now();
    let mut scheduler = TcRetryScheduler::new();
    assert_eq!(
        scheduler.round(now, false, shared(RECOVERABLE)),
        Some(ScheduleChange::Arm { delay: secs(2), deadline: now + secs(2) })
    );
    let policy_round = TcUpdateOutcome { bypass_rule_set: RECOVERABLE, ..TcUpdateOutcome::all(UNKNOWN) };
    assert_eq!(
        scheduler.round(now + secs(1), false, policy_round),
        Some(ScheduleChange::Arm { delay: secs(1), deadline: now + secs(2) }),
        "the earlier shared deadline still wins"
    );
    assert_eq!(scheduler.delay(RetryComponent::SharedRewrite), secs(2));
    assert_eq!(scheduler.delay(RetryComponent::BypassRuleSet), secs(2));
    assert_eq!(RetryComponent::BypassRuleSet.to_string(), "bypass_rule_set");

    // through the loop: a policy wake calls the policy hook (its bypass_rule_set outcome arms),
    // a notification the full update
    let failing = TcUpdateOutcome { bypass_rule_set: RECOVERABLE, ..TcUpdateOutcome::all(SETTLED) };
    let r = run_with(
        vec![step(Trigger::Policy, failing), step(Trigger::Notify, TcUpdateOutcome::all(SETTLED))],
        false,
        true,
        None,
    );
    assert_eq!(r.ran(), 2);
    assert_eq!(r.round_actions(), vec![(1, Action::Armed(secs(2))), (2, Action::Disarmed)]);
    // without a policy hook a policy wake runs the full update
    let r = run(vec![step(Trigger::Policy, TcUpdateOutcome::all(SETTLED))]);
    assert_eq!(r.ran(), 1);
}
