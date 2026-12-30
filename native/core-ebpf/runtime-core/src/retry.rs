//! The interface-update scheduler: netlink events, the drift health check and one retry timer
//! backing off each component independently.
//!
//! Ported from reF1nd/sing-box @ 8fcc403 `protocol/ebpf/interface_retry.go`
//! (`tcRetryInitialDelay`, `tcRetryMaximumDelay`, `tcDriftCheckInterval`,
//! `tcSharedRewriteOutcome`, `tcRetryComponent`, `tcUpdateOutcome`, `tcRetryTimer`, `tcRetryState`,
//! `runTCInterfaceUpdateLoop`, `runTCInterfaceUpdateLoopWithHealth`) and
//! `interface_reconcile.go::nextTCRetryDelay`; re-checked against NetProxy's pinned
//! reF1nd/sing-box v1.15.0-beta.6-reF1nd.1 `interface_retry.go`, which has no
//! `runTCInterfaceUpdateLoopWithPolicy` and no policy channel in the loop (Q-I,
//! docs/open-questions.md): a rule-set change is refreshed by its own worker
//! (`inbound_policy.go:135-161`), which only notifies this loop when the refresh fails.
//!
//! The Go loop's `select` over the update, drift-ticker and retry-timer channels is a
//! [`LoopSource`] here, and its `*time.Timer` a [`RetryTimer`]; the owner (the B1b interface
//! monitor) implements both over its runtime. The per-round bookkeeping is [`TcRetryScheduler`],
//! pure and driven with explicit instants.

use std::time::{Duration, Instant};

/// interface_retry.go::tcRetryInitialDelay
pub const TC_RETRY_INITIAL_DELAY: Duration = Duration::from_secs(2);
/// interface_retry.go::tcRetryMaximumDelay
pub const TC_RETRY_MAXIMUM_DELAY: Duration = Duration::from_secs(60);
/// interface_retry.go::tcDriftCheckInterval — the low-frequency health check while a TC or shared
/// packet-rewrite data plane is active; a pure cgroup data plane passes a disabled interval.
pub const TC_DRIFT_CHECK_INTERVAL: Duration = Duration::from_secs(600);

/// interface_retry.go::tcSharedRewriteOutcome — what one component of an interface update reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ComponentOutcome {
    /// The step did not run (the update returned before it): a pending retry is left alone.
    #[default]
    Unknown,
    /// Nothing to recover: the step succeeded or has no data plane to run.
    Settled,
    Recoverable,
    /// The backend is closed or has to be rebuilt; repeating the step cannot succeed.
    Unrecoverable,
}

/// interface_retry.go::tcRetryComponent
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryComponent {
    SharedRewrite = 0,
    General = 1,
    BypassRuleSet = 2,
}

const COMPONENT_COUNT: usize = 3;

impl RetryComponent {
    pub const ALL: [RetryComponent; COMPONENT_COUNT] =
        [RetryComponent::SharedRewrite, RetryComponent::General, RetryComponent::BypassRuleSet];
}

impl std::fmt::Display for RetryComponent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            RetryComponent::SharedRewrite => "shared packet-rewrite",
            RetryComponent::General => "TC attachment/infrastructure/host policy",
            RetryComponent::BypassRuleSet => "bypass_rule_set",
        })
    }
}

/// interface_retry.go::tcUpdateOutcome — one full interface-update pass, per component.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TcUpdateOutcome {
    pub shared_rewrite: ComponentOutcome,
    pub general: ComponentOutcome,
    pub bypass_rule_set: ComponentOutcome,
}

impl TcUpdateOutcome {
    pub const fn all(outcome: ComponentOutcome) -> Self {
        Self { shared_rewrite: outcome, general: outcome, bypass_rule_set: outcome }
    }

    fn get(&self, c: RetryComponent) -> ComponentOutcome {
        match c {
            RetryComponent::SharedRewrite => self.shared_rewrite,
            RetryComponent::General => self.general,
            RetryComponent::BypassRuleSet => self.bypass_rule_set,
        }
    }
}

/// interface_reconcile.go::nextTCRetryDelay
pub fn next_tc_retry_delay(current: Duration) -> Duration {
    if current.is_zero() {
        return TC_RETRY_INITIAL_DELAY;
    }
    (current * 2).min(TC_RETRY_MAXIMUM_DELAY)
}

/// interface_retry.go::tcRetryState — `delay` zero means nothing pending; `deadline` is measured
/// from the round's single `now` snapshot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct RetryState {
    delay: Duration,
    deadline: Option<Instant>,
}

/// What a round did to the single physical timer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScheduleChange {
    /// Armed for `delay`, i.e. at `deadline` (reported to onScheduleChange).
    Arm { delay: Duration, deadline: Instant },
    /// Disarmed (onScheduleChange gets the zero time).
    Disarm,
}

/// The per-round bookkeeping of runTCInterfaceUpdateLoopWithHealth.
#[derive(Debug, Clone, Default)]
pub struct TcRetryScheduler {
    states: [RetryState; COMPONENT_COUNT],
}

impl TcRetryScheduler {
    pub fn new() -> Self {
        Self::default()
    }

    /// One component's pending backoff delay (zero when nothing is pending).
    pub fn delay(&self, c: RetryComponent) -> Duration {
        self.states[c as usize].delay
    }

    /// Applies one round's outcome; `None` when the timer must be left exactly as it is.
    pub fn round(
        &mut self,
        now: Instant,
        triggered_by_timer: bool,
        outcome: TcUpdateOutcome,
    ) -> Option<ScheduleChange> {
        let mut changed = false;
        for component in RetryComponent::ALL {
            let state = &mut self.states[component as usize];
            match outcome.get(component) {
                ComponentOutcome::Recoverable => {
                    // Advance on every failed round, including event- or health-check-driven
                    // ones, so a stream of those cannot hold this component's delay down.
                    state.delay = next_tc_retry_delay(state.delay);
                    state.deadline = Some(now + state.delay);
                    changed = true;
                }
                ComponentOutcome::Unknown => {
                    // The step did not run. Only a timer-woken round re-arms (its deadline may be
                    // the one that passed); an event round leaves the deadline alone, or a stream
                    // of early returns would postpone the retry indefinitely.
                    if triggered_by_timer && !state.delay.is_zero() {
                        state.deadline = Some(now + state.delay);
                        changed = true;
                    }
                }
                ComponentOutcome::Settled | ComponentOutcome::Unrecoverable => {
                    // sharedRewrite always touches the timer; general and bypass_rule_set only on
                    // a transition (the common case for both is nothing to recover).
                    if component == RetryComponent::SharedRewrite || state.deadline.is_some() {
                        changed = true;
                    }
                    *state = RetryState::default();
                }
            }
        }
        if !changed {
            return None;
        }
        let earliest = self.states.iter().filter_map(|s| s.deadline).min();
        Some(match earliest {
            None => ScheduleChange::Disarm,
            Some(deadline) => ScheduleChange::Arm { delay: deadline.saturating_duration_since(now), deadline },
        })
    }
}

/// interface_retry.go::tcRetryTimer — arming hides the stop-and-drain a bare Reset needs, so a
/// fire from an earlier delay never leaks into the next one. Disarming drops a queued fire.
pub trait RetryTimer {
    fn arm(&mut self, delay: Duration);
    fn disarm(&mut self);
}

/// What woke one round of the loop (the Go `select` cases).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wake {
    /// A netlink notification (`updates`), including the rule-set worker's
    /// `notifyTCInterfaceUpdate` after a failed refresh (inbound_policy.go:158).
    Update,
    /// The drift health-check ticker; only delivered when the interval is positive.
    DriftCheck,
    /// The retry timer; only delivered while it is armed.
    Timer,
}

/// The Go `select`: blocks for the next wake, or None once the context is cancelled.
pub trait LoopSource {
    /// `retry_armed`: whether the timer channel is selected on this time (`retryChannel != nil`).
    fn wait(&mut self, retry_armed: bool) -> Option<Wake>;
    /// `ctx.Err() != nil`, checked after the wake and before the update runs.
    fn cancelled(&self) -> bool;
    /// The round's `time.Now()` snapshot.
    fn now(&self) -> Instant;
}

/// The callbacks of runTCInterfaceUpdateLoopWithHealth.
pub struct LoopHooks<'a> {
    /// Two-stage watchdog: a drift tick whose health check passes skips the full reconcile.
    pub health_check: Option<&'a mut dyn FnMut() -> bool>,
    pub update: &'a mut dyn FnMut() -> TcUpdateOutcome,
    /// Called with the armed deadline, or None when disarmed (Go's zero time).
    pub on_schedule_change: Option<&'a mut dyn FnMut(Option<Instant>)>,
}

/// interface_retry.go:219-340 (beta.6-reF1nd.1) runTCInterfaceUpdateLoopWithHealth. Returns when
/// the source is cancelled; the timer is disarmed on the way out. Every round that is not skipped by
/// a healthy drift check runs the full `update` (interface_retry.go:269).
pub fn run_tc_interface_update_loop_with_health(
    source: &mut dyn LoopSource,
    timer: &mut dyn RetryTimer,
    mut hooks: LoopHooks<'_>,
) {
    let mut scheduler = TcRetryScheduler::new();
    let mut retry_armed = false;
    loop {
        let Some(wake) = source.wait(retry_armed) else {
            break;
        };
        if source.cancelled() {
            break;
        }
        if wake == Wake::DriftCheck {
            if let Some(check) = hooks.health_check.as_mut() {
                if check() {
                    continue;
                }
            }
        }
        let now = source.now();
        let outcome = (hooks.update)();
        let Some(change) = scheduler.round(now, wake == Wake::Timer, outcome) else {
            continue;
        };
        match change {
            ScheduleChange::Disarm => {
                timer.disarm();
                retry_armed = false;
                if let Some(report) = hooks.on_schedule_change.as_mut() {
                    report(None);
                }
            }
            ScheduleChange::Arm { delay, deadline } => {
                timer.arm(delay);
                retry_armed = true;
                if let Some(report) = hooks.on_schedule_change.as_mut() {
                    report(Some(deadline));
                }
            }
        }
    }
    timer.disarm();
}

/// interface_retry.go::runTCInterfaceUpdateLoop (no health check).
pub fn run_tc_interface_update_loop<'a>(
    source: &mut dyn LoopSource,
    timer: &mut dyn RetryTimer,
    update: &'a mut dyn FnMut() -> TcUpdateOutcome,
    on_schedule_change: Option<&'a mut dyn FnMut(Option<Instant>)>,
) {
    run_tc_interface_update_loop_with_health(
        source,
        timer,
        LoopHooks { health_check: None, update, on_schedule_change },
    )
}

#[cfg(test)]
mod tests;
