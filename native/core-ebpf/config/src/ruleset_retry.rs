//! The rule-set error and outcome types the bypass rule sets and the TC backends share.
//!
//! [`PolicyOutcome`] is sing-box `tcSharedRewriteOutcome` (reF1nd/sing-box @ e04d310
//! `protocol/ebpf/interface_retry.go:31-46`), the result of `retryRuleSetLocked`
//! (`inbound_policy.go:203-234`). [`PolicyError`] classifies a TC `UpdatePolicy` failure
//! (`tc::error::policy_error`) for its message only.
//!
//! r27-c3 (docs/port-baseline-diff.md B1, user ruling 2027-01-01 "align with NetProxy"): the
//! 8fcc403 `reconcilePolicyLocked` shape that lived here (`RuleSetRetryState`, `ReconcileStep`,
//! `reconcile_policy`: one joint compile-and-apply for both scopes) is retired. The pinned core
//! refreshes each scope on its own (`refreshRuleSetsLocked`, :242-266), marks any failed refresh
//! `needsRetry` and warns `refresh <scope>.bypass_rule_set: <err>` (:155-158), and retries per scope
//! warning `retry <scope>.bypass_rule_set: <err>` (:224); that is `bypass_rule_set`'s
//! `BypassRuleSetScopes`. Migrated tests: native/concordd/tests/MIGRATION.md.

/// sing-ebpf `ErrPolicyCapacity` / `ErrUnsupportedPolicy` / `ErrImmutablePolicy`, or anything else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyErrorKind {
    Capacity,
    Unsupported,
    Immutable,
    /// A kernel or transient error: worth a retry.
    Other,
}

/// N1c/B3 (docs/port-baseline-diff.md B1): the pinned core (e04d310 inbound_policy.go:155,
/// :203-234) has no deterministic-error class; `isDeterministicPolicyError` and
/// `wakePolicyUpdateIfDirty` (8fcc403) are retired with the old PolicyUpdater, so a failure is
/// retried unless it is unrecoverable. The live rule-set path is `bypass_rule_set`.
///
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

/// The scheduler outcome (sing-box `tcSharedRewriteOutcome`; `runtime-core::retry::ComponentOutcome`
/// is the same set, which the interface monitor maps one to one).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyOutcome {
    Settled,
    Recoverable,
    Unrecoverable,
}

#[cfg(test)]
mod tests {
    use super::*;

    // e04d310 inbound_policy.go:156, :224: the error is logged as its own text (`": ", err`), so
    // the Display of a policy error is its message; a new error is recoverable.
    #[test]
    fn policy_error_displays_its_message_and_starts_recoverable() {
        let e = PolicyError::new(PolicyErrorKind::Capacity, "TC eBPF bypass CIDR policy exceeds map capacity");
        assert_eq!(e.to_string(), "TC eBPF bypass CIDR policy exceeds map capacity");
        assert!(!e.unrecoverable);
        assert_eq!(e.kind, PolicyErrorKind::Capacity);
    }

    // interface_retry.go:31-46: the three outcomes a rule-set retry reports are distinct.
    #[test]
    fn policy_outcomes_are_the_three_retry_results() {
        let all = [PolicyOutcome::Settled, PolicyOutcome::Recoverable, PolicyOutcome::Unrecoverable];
        for (i, a) in all.iter().enumerate() {
            for (j, b) in all.iter().enumerate() {
                assert_eq!(i == j, a == b);
            }
        }
    }
}
