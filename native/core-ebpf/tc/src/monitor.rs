//! The interface-monitor hooks: the retry loop the TC interface monitor runs and the bypass
//! rule-set retry it carries.
//!
//! sing-box `protocol/ebpf/interface_retry.go::runTCInterfaceUpdateLoopWithHealth` (ported as
//! `core-ebpf-runtime-core::retry`), `interface_reconcile.go::tcInterfaceHealthCheck` (line 96:
//! `outcome.bypassRuleSet = i.retryBypassRuleSetIfNeededLocked()`) and
//! `inbound_policy.go::{reconcilePolicyLocked, wakePolicyUpdateIfDirty}` (ported as
//! `core-ebpf-config::ruleset_retry`). This module only joins them: a full interface update also
//! retries a rule set that failed recoverably.
//!
//! Q-I (docs/open-questions.md), NetProxy's pinned reF1nd/sing-box v1.15.0-beta.6-reF1nd.1: the
//! interface loop has no policy wake round. A rule-set change is refreshed by its own worker
//! (`inbound_policy.go:135-161` `bypassRuleSetWorker` / `refreshDirtyRuleSets`, here
//! [`refresh_dirty_rule_sets`]); a failed refresh leaves the retry to the loop and wakes it with an
//! ordinary interface update (`notifyTCInterfaceUpdate`, :158), so the loop only ever records full
//! update rounds.
//!
//! With ext's `config::policy_update::PolicyUpdater` (which keeps each scope's retry state itself),
//! the rule-set half is [`UpdaterRuleSet`]: `reconcile(is_retry, source, builder, targets)` with
//! the TC backend as a [`crate::target::TcPolicyTarget`]. [`RuleSetRetry`] stays for a caller that
//! keeps the states outside an updater (tests, B1c).
//!
//! The pass itself is [`crate::interfaces::update_tc_interfaces`]; the netlink subscription that
//! wakes the loop is [`crate::rtnl_monitor`]; ext's `interfaces.rs` joins them to the inbound.

use core_ebpf_config::ruleset_retry::{reconcile_policy, PolicyOutcome, ReconcileStep, RuleSetRetryState};
use core_ebpf_config::warning_limiter::WarningLimiter;
use core_ebpf_runtime_core::retry::{
    run_tc_interface_update_loop_with_health, ComponentOutcome, LoopHooks, LoopSource, RetryTimer, TcUpdateOutcome,
};

/// The scheduler sees the rule-set reconcile as one more component.
pub fn component_outcome(outcome: PolicyOutcome) -> ComponentOutcome {
    match outcome {
        PolicyOutcome::Settled => ComponentOutcome::Settled,
        PolicyOutcome::Recoverable => ComponentOutcome::Recoverable,
        PolicyOutcome::Unrecoverable => ComponentOutcome::Unrecoverable,
    }
}

/// The interface side of one round (implemented in ext).
pub trait TcInterfaceUpdater {
    /// updateTCInterfaces: reconcile attachments, delivery and routes; report each component.
    fn update(&mut self) -> TcUpdateOutcome;
    /// One full round with the bypass rule-set retry. Upstream runs the retry inside
    /// `updateTCInterfaces` (interface_reconcile.go:96), after the assignment sweep request and
    /// before the network-generation / inventory steps; an updater that follows that order
    /// ([`crate::interfaces::update_tc_interfaces`]) overrides this. The default keeps the earlier
    /// order (interface steps, then the retry).
    fn update_with_rule_set(&mut self, rule_set: &mut dyn FnMut() -> ComponentOutcome) -> TcUpdateOutcome {
        let mut outcome = self.update();
        outcome.bypass_rule_set = rule_set();
        outcome
    }
    /// tcInterfaceHealthCheck's cheap half: true when the attachments are intact and the drift
    /// tick can skip the full reconcile.
    fn healthy(&mut self) -> bool {
        false
    }
    /// Called with the armed retry deadline, or None when disarmed (diagnostics).
    fn schedule_changed(&mut self, _deadline: Option<std::time::Instant>) {}
    /// interface_retry.go:150-156 (beta.6-reF1nd.1) `recordTCUpdateOutcome`: every update round's
    /// outcome (diagnostics, I3). There is no policy round to record (Q-I).
    fn record_outcome(&mut self, _outcome: TcUpdateOutcome) {}
}

/// The bypass rule-set state of both scopes and the step that applies a recompiled policy.
pub struct RuleSetRetry<'a> {
    pub local: &'a mut RuleSetRetryState,
    pub shared: &'a mut RuleSetRetryState,
    pub step: &'a mut dyn ReconcileStep,
}

impl RuleSetRetry<'_> {
    /// retryBypassRuleSetIfNeededLocked (`reconcilePolicyLocked(true)`).
    pub fn retry_if_needed(&mut self) -> ComponentOutcome {
        component_outcome(reconcile_policy(self.local, self.shared, true, self.step))
    }

    /// The rule-set worker's refresh (`reconcilePolicyLocked(false)`).
    pub fn reconcile(&mut self) -> ComponentOutcome {
        component_outcome(reconcile_policy(self.local, self.shared, false, self.step))
    }

    /// [`refresh_dirty_rule_sets`] over these states: a refresh that did not settle wakes the
    /// interface loop (inbound_policy.go:155-158).
    pub fn refresh_dirty(&mut self, notify_update: &mut dyn FnMut()) -> ComponentOutcome {
        let outcome = self.reconcile();
        if outcome != ComponentOutcome::Settled {
            notify_update();
        }
        outcome
    }

    /// wakePolicyUpdateIfDirty: whether a policy wake should be sent to the loop.
    pub fn wake_if_dirty(&self) -> bool {
        self.local.wake_if_dirty() || self.shared.wake_if_dirty()
    }
}

/// A policy updater pass (ext's `PolicyUpdater::reconcile`) as the loop's rule-set component;
/// `warnings` receives its WARN lines (`policyWarnings`).
pub trait UpdaterRuleSet {
    fn reconcile(&mut self, is_retry: bool, warnings: &mut dyn FnMut(String)) -> PolicyOutcome;
}

/// inbound_policy.go:147-161 (beta.6-reF1nd.1) `refreshDirtyRuleSets`, run by the rule-set worker
/// (`bypassRuleSetWorker`, :135-145) on each policy wake, outside the interface update loop. A
/// refresh that fails is left to the loop's retry (`needsRetry = true`) and wakes the loop with an
/// ordinary interface update (`i.notifyTCInterfaceUpdate()`); nothing is recorded as a round.
/// Returns the refresh's outcome.
pub fn refresh_dirty_rule_sets(
    rule_set: &mut dyn UpdaterRuleSet,
    warnings: &mut dyn FnMut(String),
    notify_update: &mut dyn FnMut(),
) -> PolicyOutcome {
    let outcome = rule_set.reconcile(false, warnings);
    if outcome != PolicyOutcome::Settled {
        notify_update();
    }
    outcome
}

/// [`run_tc_interface_monitor`] with the rule-set half run by a policy updater.
pub fn run_tc_interface_monitor_with_updater(
    source: &mut dyn LoopSource,
    timer: &mut dyn RetryTimer,
    updater: &mut dyn TcInterfaceUpdater,
    rule_set: &mut dyn UpdaterRuleSet,
    warnings: &mut dyn FnMut(String),
) {
    struct Bridge<'a> {
        rule_set: &'a mut dyn UpdaterRuleSet,
        warnings: &'a mut dyn FnMut(String),
    }
    let cells = std::cell::RefCell::new((updater, Bridge { rule_set, warnings }));
    let mut health = || cells.borrow_mut().0.healthy();
    let mut update = || {
        let mut c = cells.borrow_mut();
        let (updater, b) = &mut *c;
        let outcome = updater.update_with_rule_set(&mut || component_outcome(b.rule_set.reconcile(true, b.warnings)));
        updater.record_outcome(outcome);
        outcome
    };
    let mut schedule = |d| cells.borrow_mut().0.schedule_changed(d);
    run_tc_interface_update_loop_with_health(
        source,
        timer,
        LoopHooks { health_check: Some(&mut health), update: &mut update, on_schedule_change: Some(&mut schedule) },
    );
}

/// inbound_policy.go:746, :817, :935 `i.policyWarnings.warn(...)`: every policy WARN line (compile,
/// update, revert) goes through the inbound's one `warningLimiter` (warning_limiter.go:12,104-113),
/// so a rule set that keeps failing logs at most one line per 10 s, the next one carrying the
/// suppressed count (review P2).
pub fn policy_warning(limiter: &WarningLimiter, line: &str, log: impl FnOnce(String)) {
    limiter.warn(line, log);
}

/// [`run_tc_interface_monitor_with_updater`] with every WARN line of the rule-set half through
/// `limiter` (inbound.go:106 `policyWarnings`): one limiter for the compile / update / revert lines,
/// kept across the loop's rounds; `log` receives the lines it lets through.
pub fn run_tc_interface_monitor_with_policy_warnings(
    source: &mut dyn LoopSource,
    timer: &mut dyn RetryTimer,
    updater: &mut dyn TcInterfaceUpdater,
    rule_set: &mut dyn UpdaterRuleSet,
    limiter: &WarningLimiter,
    log: &mut dyn FnMut(String),
) {
    let mut warn = |line: String| policy_warning(limiter, &line, &mut *log);
    run_tc_interface_monitor_with_updater(source, timer, updater, rule_set, &mut warn);
}

/// startTCInterfaceMonitor's loop: runs until `source` is cancelled.
pub fn run_tc_interface_monitor(
    source: &mut dyn LoopSource,
    timer: &mut dyn RetryTimer,
    updater: &mut dyn TcInterfaceUpdater,
    rule_set: Option<RuleSetRetry<'_>>,
) {
    // Both closures need the updater and the rule set; the loop calls them one at a time.
    let cells = std::cell::RefCell::new((updater, rule_set));
    let mut health = || cells.borrow_mut().0.healthy();
    let mut update = || {
        let mut c = cells.borrow_mut();
        let (updater, rule_set) = &mut *c;
        let outcome = match rule_set.as_mut() {
            Some(rs) => updater.update_with_rule_set(&mut || rs.retry_if_needed()),
            None => updater.update(),
        };
        updater.record_outcome(outcome);
        outcome
    };
    let mut schedule = |d| cells.borrow_mut().0.schedule_changed(d);
    run_tc_interface_update_loop_with_health(
        source,
        timer,
        LoopHooks { health_check: Some(&mut health), update: &mut update, on_schedule_change: Some(&mut schedule) },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_ebpf_config::ruleset_retry::{PolicyError, PolicyErrorKind};
    use core_ebpf_runtime_core::retry::Wake;
    use std::time::{Duration, Instant};

    struct Script(Vec<Wake>, Instant);
    impl LoopSource for Script {
        fn wait(&mut self, _: bool) -> Option<Wake> {
            if self.0.is_empty() {
                None
            } else {
                Some(self.0.remove(0))
            }
        }
        fn cancelled(&self) -> bool {
            false
        }
        fn now(&self) -> Instant {
            self.1
        }
    }

    #[derive(Default)]
    struct Timer(Vec<Option<Duration>>);
    impl RetryTimer for Timer {
        fn arm(&mut self, d: Duration) {
            self.0.push(Some(d));
        }
        fn disarm(&mut self) {
            self.0.push(None);
        }
    }

    #[derive(Default)]
    struct Updater {
        updates: u32,
        healthy: bool,
        outcomes: Vec<TcUpdateOutcome>,
    }
    impl TcInterfaceUpdater for Updater {
        fn record_outcome(&mut self, outcome: TcUpdateOutcome) {
            self.outcomes.push(outcome);
        }
        fn update(&mut self) -> TcUpdateOutcome {
            self.updates += 1;
            TcUpdateOutcome::all(ComponentOutcome::Settled)
        }
        fn healthy(&mut self) -> bool {
            self.healthy
        }
    }

    /// Fails `fail` times with a transient error, then succeeds.
    struct Step {
        fail: u32,
        calls: u32,
    }
    impl ReconcileStep for Step {
        fn compile_and_apply(&mut self) -> Result<(), PolicyError> {
            self.calls += 1;
            if self.fail > 0 {
                self.fail -= 1;
                return Err(PolicyError::new(PolicyErrorKind::Other, "EAGAIN"));
            }
            Ok(())
        }
    }

    #[test]
    fn outcomes_map_one_to_one() {
        assert_eq!(component_outcome(PolicyOutcome::Settled), ComponentOutcome::Settled);
        assert_eq!(component_outcome(PolicyOutcome::Recoverable), ComponentOutcome::Recoverable);
        assert_eq!(component_outcome(PolicyOutcome::Unrecoverable), ComponentOutcome::Unrecoverable);
    }

    // Q-I: inbound_policy.go:147-161 (beta.6-reF1nd.1): the worker's refresh fails -> needsRetry +
    // notifyTCInterfaceUpdate; the notified update round retries (interface_reconcile.go:96) and,
    // failing again, arms the timer; the timer round's retry settles.
    #[test]
    fn failed_rule_set_is_retried_by_the_interface_round_and_arms_the_timer() {
        let mut local = RuleSetRetryState { started: true, ..Default::default() };
        let mut shared = RuleSetRetryState::default();
        let mut step = Step { fail: 2, calls: 0 };
        local.update_rule_set();
        let mut notified = 0;
        let worker = RuleSetRetry { local: &mut local, shared: &mut shared, step: &mut step }
            .refresh_dirty(&mut || notified += 1);
        assert_eq!(worker, ComponentOutcome::Recoverable);
        assert_eq!(notified, 1, "a failed refresh wakes the interface loop");
        assert!(local.needs_retry);
        let mut updater = Updater::default();
        let mut timer = Timer::default();
        let mut src = Script(vec![Wake::Update, Wake::Timer], Instant::now());
        run_tc_interface_monitor(
            &mut src,
            &mut timer,
            &mut updater,
            Some(RuleSetRetry { local: &mut local, shared: &mut shared, step: &mut step }),
        );
        assert_eq!(step.calls, 3);
        assert_eq!(updater.updates, 2, "both rounds are full updates");
        assert_eq!(timer.0.first(), Some(&Some(Duration::from_secs(2))));
        assert_eq!(timer.0.last(), Some(&None));
        assert!(!local.needs_retry);
        assert_eq!(local.retry_count, 2);
        // only the two update rounds were recorded, no {Unknown, Unknown, policy} round
        assert_eq!(updater.outcomes.len(), 2);
        assert!(updater.outcomes.iter().all(|o| o.general == ComponentOutcome::Settled));
    }

    // Q-I: a refresh that settles does not wake the loop (inbound_policy.go:155 only on error).
    #[test]
    fn settled_refresh_does_not_notify_the_loop() {
        let mut local = RuleSetRetryState { started: true, ..Default::default() };
        let mut shared = RuleSetRetryState::default();
        let mut step = Step { fail: 0, calls: 0 };
        local.update_rule_set();
        let mut notified = 0;
        let outcome = RuleSetRetry { local: &mut local, shared: &mut shared, step: &mut step }
            .refresh_dirty(&mut || notified += 1);
        assert_eq!((outcome, notified, step.calls), (ComponentOutcome::Settled, 0, 1));
        struct Rs;
        impl UpdaterRuleSet for Rs {
            fn reconcile(&mut self, is_retry: bool, _: &mut dyn FnMut(String)) -> PolicyOutcome {
                assert!(!is_retry, "the worker refreshes with isRetry = false");
                PolicyOutcome::Settled
            }
        }
        assert_eq!(refresh_dirty_rule_sets(&mut Rs, &mut |_| {}, &mut || notified += 1), PolicyOutcome::Settled);
        assert_eq!(notified, 0);
    }

    #[test]
    fn updater_rule_set_runs_plain_in_the_worker_and_as_retry_in_rounds() {
        struct Rs(Vec<bool>);
        impl UpdaterRuleSet for Rs {
            fn reconcile(&mut self, is_retry: bool, warnings: &mut dyn FnMut(String)) -> PolicyOutcome {
                self.0.push(is_retry);
                warnings("w".into());
                if is_retry {
                    PolicyOutcome::Settled
                } else {
                    PolicyOutcome::Recoverable
                }
            }
        }
        let mut rs = Rs(vec![]);
        let mut updater = Updater::default();
        let mut timer = Timer::default();
        let mut warned = 0;
        let mut notified = false;
        let worker = refresh_dirty_rule_sets(&mut rs, &mut |_| warned += 1, &mut || notified = true);
        assert_eq!(worker, PolicyOutcome::Recoverable);
        assert!(notified);
        let mut src = Script(vec![Wake::Update], Instant::now());
        run_tc_interface_monitor_with_updater(&mut src, &mut timer, &mut updater, &mut rs, &mut |_| warned += 1);
        assert_eq!(rs.0, vec![false, true]);
        assert_eq!(warned, 2);
        // interface_retry.go:150-156 (beta.6-reF1nd.1): only the update round is recorded (I3, Q-I)
        assert_eq!(updater.outcomes, vec![TcUpdateOutcome::all(ComponentOutcome::Settled)]);
        assert_eq!(timer.0, vec![None, None], "settled round disarms, then the exit disarm");
    }

    #[test]
    fn updater_can_run_the_rule_set_inside_its_round() {
        // interface_reconcile.go:94-97: sweep request, then the rule-set retry, then the rest
        struct Ordered(Vec<&'static str>);
        impl TcInterfaceUpdater for Ordered {
            fn update(&mut self) -> TcUpdateOutcome {
                unreachable!()
            }
            fn update_with_rule_set(&mut self, rule_set: &mut dyn FnMut() -> ComponentOutcome) -> TcUpdateOutcome {
                self.0.push("sweep");
                let rs = rule_set();
                self.0.push("interfaces");
                TcUpdateOutcome { bypass_rule_set: rs, ..TcUpdateOutcome::all(ComponentOutcome::Settled) }
            }
        }
        struct Rs;
        impl UpdaterRuleSet for Rs {
            fn reconcile(&mut self, _: bool, _: &mut dyn FnMut(String)) -> PolicyOutcome {
                PolicyOutcome::Recoverable
            }
        }
        let mut updater = Ordered(vec![]);
        let mut timer = Timer::default();
        let mut src = Script(vec![Wake::Update], Instant::now());
        run_tc_interface_monitor_with_updater(&mut src, &mut timer, &mut updater, &mut Rs, &mut |_| {});
        assert_eq!(updater.0, vec!["sweep", "interfaces"]);
        // the rule set's Recoverable armed the retry
        assert_eq!(timer.0.first(), Some(&Some(Duration::from_secs(2))));
    }

    // warning_limiter.go:12 (10 s) and :104-113 through inbound_policy.go:746/:817/:935: the three
    // kinds share one limiter; repeats inside the interval are dropped and counted (review P2).
    // Moved from ext/src/interfaces.rs (review T1).
    #[test]
    fn policy_warnings_share_one_ten_second_limiter() {
        let limiter = WarningLimiter::default();
        let mut logged = Vec::new();
        policy_warning(&limiter, "compile eBPF dynamic policy: boom", |l| logged.push(l));
        policy_warning(&limiter, "update eBPF policy: boom", |l| logged.push(l));
        policy_warning(&limiter, "revert eBPF policy on TC: boom", |l| logged.push(l));
        assert_eq!(logged, vec!["compile eBPF dynamic policy: boom".to_string()]);
        // diagnostics keep the latest line even when it was suppressed (warning_limiter.go:56-61)
        assert_eq!(limiter.last().0, "revert eBPF policy on TC: boom");
    }

    // inbound.go:106: `policyWarnings` belongs to the inbound, not to one reconcile, so one limiter
    // holds across the rule-set worker and the loop's rounds: the worker's compile line, then the
    // update round's update and revert lines, log once (review P2, T1; worker split per Q-I).
    #[test]
    fn loop_policy_warnings_share_the_limiter_across_rounds() {
        struct Rs(u32);
        impl UpdaterRuleSet for Rs {
            fn reconcile(&mut self, is_retry: bool, warnings: &mut dyn FnMut(String)) -> PolicyOutcome {
                self.0 += 1;
                if is_retry {
                    warnings("update eBPF policy: boom".into());
                    warnings("revert eBPF policy on TC: boom".into());
                    PolicyOutcome::Settled
                } else {
                    warnings("compile eBPF dynamic policy: boom".into());
                    PolicyOutcome::Recoverable
                }
            }
        }
        let limiter = WarningLimiter::default();
        let mut rs = Rs(0);
        let mut updater = Updater::default();
        let mut timer = Timer::default();
        let mut logged = Vec::new();
        let mut warn = |l: String| policy_warning(&limiter, &l, |l| logged.push(l));
        refresh_dirty_rule_sets(&mut rs, &mut warn, &mut || {});
        let mut src = Script(vec![Wake::Update], Instant::now());
        run_tc_interface_monitor_with_policy_warnings(
            &mut src,
            &mut timer,
            &mut updater,
            &mut rs,
            &limiter,
            &mut |l| logged.push(l),
        );
        refresh_dirty_rule_sets(&mut rs, &mut |l| policy_warning(&limiter, &l, |l| logged.push(l)), &mut || {});
        assert_eq!(rs.0, 3);
        assert_eq!(logged, vec!["compile eBPF dynamic policy: boom".to_string()]);
        assert_eq!(limiter.last().0, "compile eBPF dynamic policy: boom");
    }

    #[test]
    fn healthy_drift_tick_skips_the_update() {
        let mut updater = Updater { healthy: true, ..Default::default() };
        let mut timer = Timer::default();
        let mut src = Script(vec![Wake::DriftCheck, Wake::Update], Instant::now());
        run_tc_interface_monitor(&mut src, &mut timer, &mut updater, None);
        assert_eq!(updater.updates, 1);
    }
}
