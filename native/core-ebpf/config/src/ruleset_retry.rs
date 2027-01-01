//! The rule-set outcome type the bypass rule sets and the TC backends share.
//!
//! [`PolicyOutcome`] is sing-box `tcSharedRewriteOutcome` (reF1nd/sing-box @ e04d310
//! `protocol/ebpf/interface_retry.go:31-46`), the result of `retryRuleSetLocked`
//! (`inbound_policy.go:203-234`).
//!
//! r28-c3: `PolicyError` / `PolicyErrorKind` (the sing-ebpf c897f17 `ErrPolicyCapacity` /
//! `ErrUnsupportedPolicy` / `ErrImmutablePolicy` classes of a TC `UpdatePolicy` failure) are
//! retired with `tc::policy_update`: no production caller, and neither the pinned sing-ebpf 57b271b
//! nor sing-box e04d310 has those classes or `UpdatePolicy` (native/concordd/tests/MIGRATION.md).
//!
//! r27-c3 (docs/port-baseline-diff.md B1, user ruling 2027-01-01 "align with NetProxy"): the
//! 8fcc403 `reconcilePolicyLocked` shape that lived here (`RuleSetRetryState`, `ReconcileStep`,
//! `reconcile_policy`: one joint compile-and-apply for both scopes) is retired. The pinned core
//! refreshes each scope on its own (`refreshRuleSetsLocked`, :242-266), marks any failed refresh
//! `needsRetry` and warns `refresh <scope>.bypass_rule_set: <err>` (:155-158), and retries per scope
//! warning `retry <scope>.bypass_rule_set: <err>` (:224); that is `bypass_rule_set`'s
//! `BypassRuleSetScopes`. Migrated tests: native/concordd/tests/MIGRATION.md.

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
