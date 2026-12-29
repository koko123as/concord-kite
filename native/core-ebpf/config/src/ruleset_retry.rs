//! The bypass rule-set retry state of one scope and its reconcile step.
//!
//! Ported from reF1nd/sing-box @ 8fcc403 `protocol/ebpf/inbound_policy.go`:
//! the `started`, `dirty`, `needsRetry`, `inconsistent`, `retryCount`, `generation` /
//! `appliedGeneration` fields of `bypassRuleSetState`, `updateRuleSet` (a rule-set callback marks
//! the scope dirty, bumps its generation and wakes the policy worker), `wakePolicyUpdateIfDirty`,
//! `isDeterministicPolicyError`, `recordCompileFailureLocked`, the retry bookkeeping of
//! `reconcilePolicyLocked(isRetry)` and `retryBypassRuleSetIfNeededLocked` (the interface monitor's
//! `tcInterfaceHealthCheck` calls it every round; `runtime-core::retry` backs the outcome off), and
//! the `needsRetry` classification at the end of `applyCompiledPolicyToBackends`.
//!
//! The policy compile and the backend apply are injected ([`ReconcileStep`]); the apply itself is
//! `ruleset::apply_rule_set_policy_to_backends`. Single pass: the upstream coalescing loop
//! (`maxPolicyCoalescePasses`, re-run when a newer generation arrived while compiling) is the
//! caller's, which owns the rule-set subscriptions.

/// sing-ebpf `ErrPolicyCapacity` / `ErrUnsupportedPolicy` / `ErrImmutablePolicy`, or anything else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyErrorKind {
    Capacity,
    Unsupported,
    Immutable,
    /// A kernel or transient error: worth a retry.
    Other,
}

/// A failed compile or apply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyError {
    pub kind: PolicyErrorKind,
    pub message: String,
    /// The apply left a backend needing a rebuild, or a revert failed (`left inconsistent on`).
    pub unrecoverable: bool,
}

impl PolicyError {
    pub fn new(kind: PolicyErrorKind, message: impl Into<String>) -> Self {
        Self { kind, message: message.into(), unrecoverable: false }
    }
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// inbound_policy.go::isDeterministicPolicyError — retrying the same content cannot succeed.
pub fn is_deterministic_policy_error(kind: PolicyErrorKind) -> bool {
    matches!(kind, PolicyErrorKind::Capacity | PolicyErrorKind::Unsupported | PolicyErrorKind::Immutable)
}

/// The scheduler outcome (sing-box `tcSharedRewriteOutcome`; `runtime-core::retry::ComponentOutcome`
/// is the same set, which the interface monitor maps one to one).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyOutcome {
    Settled,
    Recoverable,
    Unrecoverable,
}

/// The retry half of sing-box `bypassRuleSetState` for one scope.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleSetRetryState {
    /// The scope's subscriptions are running (`startPolicySubscriptions`).
    pub started: bool,
    /// A rule-set or route-rule change has not been reconciled yet.
    pub dirty: bool,
    /// The last attempt failed with a non-deterministic error.
    pub needs_retry: bool,
    /// A backend's maps are unknown; only a rebuild settles it.
    pub inconsistent: bool,
    /// Scheduler-driven retries actually attempted (diagnostics).
    pub retry_count: u64,
    pub generation: u64,
    pub applied_generation: u64,
}

impl RuleSetRetryState {
    /// inbound_policy.go::updateRuleSet — the rule-set callback: dirty, a new generation, and
    /// (returned true) a policy wake; a scope that is not started ignores it.
    pub fn update_rule_set(&mut self) -> bool {
        if !self.started {
            return false;
        }
        self.generation += 1;
        self.dirty = true;
        true
    }

    /// inbound_policy.go::wakePolicyUpdateIfDirty, one scope.
    pub fn wake_if_dirty(&self) -> bool {
        self.started && (self.dirty || self.generation != self.applied_generation)
    }

    fn pending(&self) -> bool {
        self.started && (self.dirty || self.needs_retry)
    }

    /// recordCompileFailureLocked's retry classification.
    pub fn record_failure(&mut self, err: &PolicyError) {
        if err.unrecoverable {
            self.needs_retry = false;
            self.inconsistent = true;
        } else {
            self.needs_retry = !is_deterministic_policy_error(err.kind);
        }
    }

    fn record_success(&mut self, generation: u64) {
        self.applied_generation = generation;
        self.needs_retry = false;
        self.inconsistent = false;
    }
}

/// One reconcile attempt: compile the scopes' policies and apply them; the error says why not.
pub trait ReconcileStep {
    /// sing-ebpf `RequiresRebuild` of any backend this scope targets.
    fn requires_rebuild(&self) -> bool {
        false
    }
    fn compile_and_apply(&mut self) -> Result<(), PolicyError>;
}

/// inbound_policy.go::reconcilePolicyLocked(isRetry) for the local and shared scopes.
/// `retry_bypass_rule_set_if_needed` is `is_retry = true`, a rule-set wake `false`.
pub fn reconcile_policy(
    local: &mut RuleSetRetryState,
    shared: &mut RuleSetRetryState,
    is_retry: bool,
    step: &mut dyn ReconcileStep,
) -> PolicyOutcome {
    if !local.started && !shared.started {
        return PolicyOutcome::Settled;
    }
    if step.requires_rebuild() {
        for s in [&mut *local, &mut *shared] {
            if s.started {
                s.inconsistent = true;
                s.needs_retry = false;
            }
        }
        return PolicyOutcome::Unrecoverable;
    }
    if !local.pending() && !shared.pending() {
        return PolicyOutcome::Settled;
    }
    if is_retry {
        for s in [&mut *local, &mut *shared] {
            if s.needs_retry {
                s.retry_count += 1;
            }
        }
    }
    local.dirty = false;
    shared.dirty = false;
    let (local_gen, shared_gen) = (local.generation, shared.generation);
    match step.compile_and_apply() {
        Ok(()) => {
            for (s, generation) in [(&mut *local, local_gen), (&mut *shared, shared_gen)] {
                if s.started {
                    s.record_success(generation);
                }
            }
            PolicyOutcome::Settled
        }
        Err(err) => {
            for s in [&mut *local, &mut *shared] {
                if s.started {
                    s.record_failure(&err);
                }
            }
            if err.unrecoverable {
                PolicyOutcome::Unrecoverable
            } else if is_deterministic_policy_error(err.kind) {
                PolicyOutcome::Settled
            } else {
                PolicyOutcome::Recoverable
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Step {
        result: Result<(), PolicyError>,
        rebuild: bool,
        calls: usize,
    }

    impl Step {
        fn ok() -> Self {
            Self { result: Ok(()), rebuild: false, calls: 0 }
        }
        fn err(kind: PolicyErrorKind) -> Self {
            Self { result: Err(PolicyError::new(kind, "x")), rebuild: false, calls: 0 }
        }
    }

    impl ReconcileStep for Step {
        fn requires_rebuild(&self) -> bool {
            self.rebuild
        }
        fn compile_and_apply(&mut self) -> Result<(), PolicyError> {
            self.calls += 1;
            self.result.clone()
        }
    }

    fn started() -> RuleSetRetryState {
        RuleSetRetryState { started: true, ..Default::default() }
    }

    // sing-box inbound_policy_test.go::TestBypassRuleSetRetryCountOnlyCountsSchedulerRetries
    #[test]
    fn test_bypass_rule_set_retry_count_only_counts_scheduler_retries() {
        let (mut local, mut shared) = (started(), RuleSetRetryState::default());
        let mut step = Step::ok();
        // an ordinary refresh (a rule-set wake) is not a retry
        assert!(local.update_rule_set());
        assert_eq!(reconcile_policy(&mut local, &mut shared, false, &mut step), PolicyOutcome::Settled);
        assert_eq!(local.retry_count, 0, "after an ordinary refresh that was not a retry");
        // nothing needed a retry, so none is counted
        assert_eq!(reconcile_policy(&mut local, &mut shared, true, &mut step), PolicyOutcome::Settled);
        assert_eq!(local.retry_count, 0);
        local.needs_retry = true;
        assert_eq!(reconcile_policy(&mut local, &mut shared, true, &mut step), PolicyOutcome::Settled);
        assert_eq!(local.retry_count, 1, "after exactly one scheduler-driven retry");
        assert!(!local.needs_retry);
        assert_eq!(step.calls, 2);
    }

    // sing-box inbound_policy_test.go::TestUpdateBypassRuleSetWakesTheSchedulerOnFailure: the
    // callback records one dirty generation and wakes the policy worker.
    #[test]
    fn test_update_bypass_rule_set_wakes_the_scheduler_on_failure() {
        let mut local = started();
        assert!(local.update_rule_set(), "rule-set callback did not wake the policy worker");
        assert!(local.dirty && local.generation == 1);
        assert!(local.wake_if_dirty());
        // the wake runs a reconcile; the backend is never usable, so the failure asks for a retry
        let mut shared = RuleSetRetryState::default();
        let outcome = reconcile_policy(&mut local, &mut shared, false, &mut Step::err(PolicyErrorKind::Other));
        assert_eq!(outcome, PolicyOutcome::Recoverable);
        assert!(local.needs_retry && !local.dirty);
        assert!(local.wake_if_dirty(), "the generation was not applied");
        assert!(!RuleSetRetryState::default().update_rule_set(), "a stopped scope ignores callbacks");
    }

    // reconcilePolicyLocked / recordCompileFailureLocked / isDeterministicPolicyError: a
    // deterministic error settles without a retry; a backend needing a rebuild is unrecoverable.
    #[test]
    fn deterministic_and_unrecoverable_failures() {
        for kind in [PolicyErrorKind::Capacity, PolicyErrorKind::Unsupported, PolicyErrorKind::Immutable] {
            let (mut local, mut shared) = (started(), started());
            local.dirty = true;
            assert_eq!(reconcile_policy(&mut local, &mut shared, false, &mut Step::err(kind)), PolicyOutcome::Settled);
            assert!(!local.needs_retry && !shared.needs_retry, "{kind:?}");
        }
        let (mut local, mut shared) = (started(), RuleSetRetryState::default());
        local.needs_retry = true;
        let mut step = Step { rebuild: true, ..Step::ok() };
        assert_eq!(reconcile_policy(&mut local, &mut shared, true, &mut step), PolicyOutcome::Unrecoverable);
        assert!(local.inconsistent && !local.needs_retry && step.calls == 0);

        let (mut local, mut shared) = (started(), RuleSetRetryState::default());
        local.dirty = true;
        let mut step = Step {
            result: Err(PolicyError {
                unrecoverable: true,
                ..PolicyError::new(PolicyErrorKind::Other, "left inconsistent")
            }),
            ..Step::ok()
        };
        assert_eq!(reconcile_policy(&mut local, &mut shared, false, &mut step), PolicyOutcome::Unrecoverable);
        assert!(local.inconsistent && !local.needs_retry);

        // nothing started, or nothing pending: settled without an attempt
        let mut step = Step::ok();
        let (mut a, mut b) = (RuleSetRetryState::default(), RuleSetRetryState::default());
        assert_eq!(reconcile_policy(&mut a, &mut b, true, &mut step), PolicyOutcome::Settled);
        let (mut a, mut b) = (started(), started());
        assert_eq!(reconcile_policy(&mut a, &mut b, true, &mut step), PolicyOutcome::Settled);
        assert_eq!(step.calls, 0);
    }
}
