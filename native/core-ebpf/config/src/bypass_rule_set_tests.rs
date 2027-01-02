//! Behaviour list of reF1nd/sing-box @ e04d310 `protocol/ebpf/inbound_policy.go` (one test each,
//! upstream line in the name's comment); `inbound_policy_test.go` tests are ported where they test
//! these functions (`applyRuleSetPolicyToBackends` ones live in `ruleset.rs`).

use super::*;
use crate::policy::Decision;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

fn pass(s: &str) -> CidrDecision {
    CidrDecision::new(Prefix::must(s), Decision::PASS)
}

#[derive(Default)]
struct Be {
    name: &'static str,
    /// fail every apply while set
    fail: Option<String>,
    /// the failure also makes it RequiresRebuild
    rebuild_on_fail: bool,
    rebuild: bool,
    applied: Vec<Vec<CidrDecision>>,
    /// apply calls so far, and the (0-based) calls that fail with "revert refused"
    calls: usize,
    fail_calls: Vec<usize>,
}

impl PolicyBackend for Be {
    fn name(&self) -> &str {
        self.name
    }
    fn apply(&mut self, policy: &[CidrDecision]) -> Result<(), String> {
        let call = self.calls;
        self.calls += 1;
        if self.fail_calls.contains(&call) {
            return Err("revert refused".into());
        }
        if let Some(e) = &self.fail {
            if self.rebuild_on_fail {
                self.rebuild = true;
            }
            return Err(e.clone());
        }
        self.applied.push(policy.to_vec());
        Ok(())
    }
    fn requires_rebuild(&self) -> bool {
        self.rebuild
    }
}

#[derive(Default)]
struct Host {
    sets: BTreeMap<String, Vec<Prefix>>,
    tc: Be,
    cgroup: Be,
    rewrite: Be,
    events: Vec<String>,
    warns: Vec<String>,
    policy_warns: Vec<String>,
    notified: usize,
    published: Vec<Vec<CidrDecision>>,
}

impl Host {
    fn new() -> Self {
        let mut h = Host::default();
        h.tc.name = "TC";
        h.cgroup.name = "cgroup";
        h.rewrite.name = "packet_rewrite";
        h
    }
}

impl BypassRuleSetHost for Host {
    fn extract_ip_set(&mut self, tag: &str) -> Vec<Prefix> {
        self.sets.get(tag).cloned().unwrap_or_default()
    }
    fn subscribe(&mut self, shared: bool, tag: &str) {
        self.events.push(format!("sub {shared} {tag}"));
    }
    fn unsubscribe(&mut self, shared: bool, tag: &str) {
        self.events.push(format!("unsub {shared} {tag}"));
    }
    fn policy_backends(&mut self, shared: bool) -> Vec<&mut dyn PolicyBackend> {
        if shared {
            vec![&mut self.tc, &mut self.rewrite]
        } else {
            vec![&mut self.tc, &mut self.cgroup]
        }
    }
    fn publish_shared_destination_policy(&mut self, policy: &[CidrDecision]) {
        self.events.push("publish".into());
        self.published.push(policy.to_vec());
    }
    fn warn(&mut self, line: String) {
        self.warns.push(line);
    }
    fn policy_warn(&mut self, line: String) {
        self.policy_warns.push(line);
    }
    fn notify_tc_interface_update(&mut self) {
        self.notified += 1;
    }
}

fn scopes(local_sets: &[&str], shared_sets: &[&str]) -> BypassRuleSetScopes {
    BypassRuleSetScopes::new(
        ScopeState {
            rule_sets: local_sets.iter().map(|s| s.to_string()).collect(),
            initial: vec![pass("192.168.0.0/16")],
            ..Default::default()
        },
        ScopeState { rule_sets: shared_sets.iter().map(|s| s.to_string()).collect(), ..Default::default() },
    )
}

// :78-99 startBypassRuleSets — local then shared: subscribe every rule set, mark started, refresh at
// startup (the startup WARN for a rule set without IP CIDR), applying the initial destinations even
// with no rule sets at all.
#[test]
fn start_subscribes_and_applies_each_scope_in_order() {
    let mut h = Host::new();
    h.sets.insert("cn".into(), vec![Prefix::must("1.0.1.0/24")]);
    let mut s = scopes(&["cn", "ads"], &[]);
    s.start(&mut h).unwrap();
    assert!(s.local.started && s.shared.started);
    assert_eq!(h.events, ["sub false cn", "sub false ads", "publish"]);
    assert_eq!(h.warns, ["local.bypass-rule-set: no destination IP CIDR rules found in rule-provider: ads"]);
    // TC got local then shared; cgroup local; packet_rewrite shared (an empty policy)
    assert_eq!(h.tc.applied, vec![vec![pass("1.0.1.0/24"), pass("192.168.0.0/16")], vec![]]);
    assert_eq!(h.cgroup.applied, vec![vec![pass("1.0.1.0/24"), pass("192.168.0.0/16")]]);
    assert_eq!(h.rewrite.applied, vec![Vec::<CidrDecision>::new()]);
    assert_eq!((s.local.policy.policy_version, s.local.applied_generation), (1, 0));
    // :81-83 a started scope is skipped by a second start
    h.events.clear();
    s.start(&mut h).unwrap();
    assert!(h.events.is_empty());
}

// :91-95 a failed startup refresh stops the started scopes (unsubscribe, started=false) and returns
// the error.
#[test]
fn start_failure_stops_started_scopes() {
    let mut h = Host::new();
    h.rewrite.fail = Some("rewrite down".into());
    let mut s = scopes(&["a"], &["b"]);
    let e = s.start(&mut h).unwrap_err();
    assert_eq!(e.0, "rewrite down");
    assert!(!s.local.started && !s.shared.started);
    assert_eq!(h.events, ["sub false a", "sub true b", "publish", "unsub false a", "unsub true b"]);
}

// :179-193 updateRuleSet — a scope that is not started ignores the callback; a started one records
// one dirty generation and wakes the worker (inbound_policy_test.go:458
// TestUpdateBypassRuleSetWakesTheSchedulerOnFailure: the callback never applies anything itself).
#[test]
fn update_rule_set_records_a_dirty_generation() {
    let mut s = scopes(&[], &[]);
    assert!(!s.update_rule_set(false));
    assert_eq!((s.local.generation, s.local.dirty), (0, false));
    s.local.started = true;
    assert!(s.update_rule_set(false));
    assert_eq!((s.local.generation, s.local.dirty), (1, true));
    assert_eq!(s.shared.generation, 0);
}

// :147-161 refreshDirtyRuleSets — only started and dirty scopes; dirty is cleared before the refresh;
// a success moves appliedGeneration (:264); a failure sets needsRetry, warns through the policy
// warning limiter with `refresh <scope>.bypass_rule_set: <err>` and wakes the interface loop.
#[test]
fn refresh_dirty_refreshes_and_leaves_failures_to_the_loop() {
    let mut h = Host::new();
    let mut s = scopes(&["a"], &["b"]);
    s.start(&mut h).unwrap();
    h.tc.applied.clear();
    s.refresh_dirty(&mut h);
    assert!(h.tc.applied.is_empty(), "nothing dirty");
    h.sets.insert("a".into(), vec![Prefix::must("10.0.0.0/8")]);
    s.update_rule_set(false);
    s.refresh_dirty(&mut h);
    assert_eq!(h.tc.applied.len(), 1, "local only");
    assert_eq!((s.local.dirty, s.local.applied_generation, s.local.needs_retry), (false, 1, false));

    h.cgroup.fail = Some("cgroup busy".into());
    h.sets.insert("a".into(), vec![Prefix::must("11.0.0.0/8")]);
    s.update_rule_set(false);
    s.refresh_dirty(&mut h);
    assert_eq!((s.local.dirty, s.local.needs_retry, s.local.applied_generation), (false, true, 1));
    assert_eq!(h.policy_warns, ["refresh local.bypass-rule-set: cgroup busy"]);
    assert_eq!(h.notified, 1);
    // TC was reverted to the confirmed policy (LIFO revert, :308-312)
    assert_eq!(h.tc.applied.last().unwrap(), &vec![pass("10.0.0.0/8"), pass("192.168.0.0/16")]);
}

// :203-234 retryRuleSetLocked, ported inbound_policy_test.go:295
// TestBypassRuleSetRetryCountOnlyCountsSchedulerRetries: an ordinary refresh is not a retry; a retry
// with nothing to do is settled and not counted; a needed retry that succeeds counts once.
#[test]
fn retry_count_only_counts_scheduler_retries() {
    let mut h = Host::new();
    let mut s = scopes(&[], &[]);
    s.local.started = true;
    s.refresh(false, false, &mut h).unwrap();
    assert_eq!(s.local.retry_count, 0);
    assert_eq!(s.retry_if_needed(&mut h), PolicyOutcome::Settled);
    assert_eq!(s.local.retry_count, 0);
    s.local.needs_retry = true;
    assert_eq!(s.retry_if_needed(&mut h), PolicyOutcome::Settled);
    assert_eq!((s.local.retry_count, s.local.needs_retry), (1, false));
}

// :205-207 a scope that is not started is settled without looking at its backends.
#[test]
fn retry_not_started_is_settled() {
    let mut h = Host::new();
    h.tc.rebuild = true;
    let mut s = scopes(&[], &[]);
    s.local.needs_retry = true;
    assert_eq!(s.retry(false, &mut h), PolicyOutcome::Settled);
    assert!(s.local.needs_retry);
}

// :208-219 a backend that requires a rebuild ends the retry before any refresh: needsRetry false,
// unrecoverable, retryCount unchanged.
#[test]
fn retry_requires_rebuild_first_is_unrecoverable() {
    let mut h = Host::new();
    let mut s = scopes(&[], &[]);
    s.local.started = true;
    s.local.needs_retry = true;
    h.cgroup.rebuild = true;
    assert_eq!(s.retry(false, &mut h), PolicyOutcome::Unrecoverable);
    assert_eq!((s.local.needs_retry, s.local.retry_count), (false, 0));
    assert!(h.tc.applied.is_empty());
    // with needsRetry false it is still unrecoverable (:216 runs before :220)
    assert_eq!(s.retry(false, &mut h), PolicyOutcome::Unrecoverable);
}

// :223-230 a failed retry warns `retry <scope>.bypass_rule_set: <err>` and stays recoverable with
// needsRetry kept — whatever the error is. The pinned core has no deterministic-error class
// (8fcc403 isDeterministicPolicyError), so a capacity error is retried every round.
#[test]
fn retry_failure_is_recoverable_even_for_a_capacity_error() {
    let mut h = Host::new();
    let mut s = scopes(&[], &[]);
    s.local.started = true;
    s.local.needs_retry = true;
    h.tc.fail = Some("TC eBPF bypass CIDR policy exceeds map capacity".into());
    for round in 1..=3 {
        assert_eq!(s.retry(false, &mut h), PolicyOutcome::Recoverable);
        assert_eq!((s.local.needs_retry, s.local.retry_count), (true, round));
    }
    assert_eq!(h.policy_warns[0], "retry local.bypass-rule-set: TC eBPF bypass CIDR policy exceeds map capacity");
    assert_eq!(h.policy_warns.len(), 3);
}

// :225-228 a failed retry that left a backend needing a rebuild is unrecoverable and stops retrying.
#[test]
fn retry_failure_that_requires_rebuild_is_unrecoverable() {
    let mut h = Host::new();
    let mut s = scopes(&[], &[]);
    s.local.started = true;
    s.local.needs_retry = true;
    h.cgroup.fail = Some("rollback failed".into());
    h.cgroup.rebuild_on_fail = true;
    assert_eq!(s.retry(false, &mut h), PolicyOutcome::Unrecoverable);
    assert_eq!((s.local.needs_retry, s.local.retry_count), (false, 1));
    assert!(s.local.policy.inconsistent, ":306-309 a backend that requires a rebuild marks the scope");
}

// :195-199 both scopes are retried (local first, shared even when local is unrecoverable) and the
// worse outcome wins; :200-202 the local-only variant leaves shared alone.
#[test]
fn retry_if_needed_runs_both_scopes_and_takes_the_worse() {
    let mut h = Host::new();
    let mut s = scopes(&[], &[]);
    s.local.started = true;
    s.shared.started = true;
    s.local.needs_retry = true;
    s.shared.needs_retry = true;
    h.rewrite.fail = Some("rewrite busy".into());
    assert_eq!(s.retry_if_needed(&mut h), PolicyOutcome::Recoverable);
    assert_eq!((s.local.needs_retry, s.shared.needs_retry), (false, true));
    assert_eq!((s.local.retry_count, s.shared.retry_count), (1, 1));
    assert_eq!(s.retry_local_if_needed(&mut h), PolicyOutcome::Settled);
    assert_eq!(s.shared.retry_count, 1);
    h.cgroup.rebuild = true;
    assert_eq!(s.retry_if_needed(&mut h), PolicyOutcome::Unrecoverable);
    assert_eq!(s.shared.retry_count, 2, "shared still retried");
}

// :242-266 refreshRuleSetsLocked — prefixes of every rule set in order, compiled canonically
// (IPSetBuilder merge) on top of the initial destinations; the startup WARN only at startup; the
// applied generation moves only when the apply succeeded.
#[test]
fn refresh_compiles_canonical_policy_and_moves_generation_on_success_only() {
    let mut h = Host::new();
    h.sets.insert("a".into(), vec![Prefix::must("10.0.0.0/9"), Prefix::must("10.128.0.0/9")]);
    h.sets.insert("b".into(), vec![Prefix::must("192.168.1.0/24")]);
    let mut s = scopes(&["a", "b", "empty"], &[]);
    s.local.started = true;
    s.local.generation = 4;
    s.refresh(false, false, &mut h).unwrap();
    assert!(h.warns.is_empty(), "no WARN outside startup");
    assert_eq!(h.tc.applied[0], vec![pass("10.0.0.0/8"), pass("192.168.0.0/16")]);
    assert_eq!(s.local.applied_generation, 4);
    s.local.generation = 5;
    h.tc.fail = Some("x".into());
    assert!(s.refresh(false, false, &mut h).is_err());
    assert_eq!(s.local.applied_generation, 4);
}

// :352-366 combineDestinationDecisions — a non-pass initial decision fails the refresh.
#[test]
fn refresh_rejects_a_non_pass_initial_decision() {
    let mut h = Host::new();
    let mut s = scopes(&[], &[]);
    s.local.initial = vec![CidrDecision::new(Prefix::must("10.0.0.0/8"), Decision::INTERCEPT)];
    let e = s.refresh(false, false, &mut h).unwrap_err();
    assert_eq!(e.0, "invalid eBPF destination pass decision");
    assert!(h.tc.applied.is_empty());
}

// :285-293 the shared scope publishes its policy before looking up the backends, even when the
// apply then fails; the local scope never publishes.
#[test]
fn shared_scope_publishes_before_apply() {
    let mut h = Host::new();
    h.tc.fail = Some("TC down".into());
    let mut s = scopes(&[], &[]);
    s.shared.initial = vec![pass("100.64.0.0/10")];
    assert!(s.refresh(true, false, &mut h).is_err());
    assert_eq!(h.published, vec![vec![pass("100.64.0.0/10")]]);
    assert!(s.refresh(false, false, &mut h).is_err());
    assert_eq!(h.published.len(), 1);
}

// inbound_policy_test.go:391 TestBypassRuleSetExpectedVersionTracksTheLatestAttemptEvenOnFailure,
// through the refresh path: each failed, different attempt moves expectedVersion; the eventual
// success lands the latest content and catches policyVersion up.
#[test]
fn expected_version_tracks_the_latest_attempt_even_on_failure() {
    let mut h = Host::new();
    h.cgroup.fail = Some("cgroup unusable".into());
    let mut s = scopes(&["a"], &[]);
    s.local.initial.clear();
    s.local.started = true;
    h.sets.insert("a".into(), vec![Prefix::must("10.0.0.0/8")]);
    assert!(s.refresh(false, false, &mut h).is_err());
    assert_eq!((s.local.policy.expected_version, s.local.policy.policy_version), (1, 0));
    h.sets.insert("a".into(), vec![Prefix::must("172.16.0.0/12")]);
    assert!(s.refresh(false, false, &mut h).is_err());
    assert_eq!((s.local.policy.expected_version, s.local.policy.policy_version), (2, 0));
    h.cgroup.fail = None;
    s.refresh(false, false, &mut h).unwrap();
    assert_eq!((s.local.policy.expected_version, s.local.policy.policy_version), (2, 2));
    assert_eq!(s.local.policy.policy, vec![pass("172.16.0.0/12")]);
}

// :162-175 stopBypassRuleSetsLocked — unsubscribe every rule set of each started scope.
#[test]
fn stop_unsubscribes_started_scopes() {
    let mut h = Host::new();
    let mut s = scopes(&["a"], &["b"]);
    s.local.started = true;
    s.stop(&mut h);
    assert_eq!(h.events, ["unsub false a"]);
    assert!(!s.local.started);
}

struct CountingHost {
    inner: Host,
    refreshed: Arc<AtomicUsize>,
}

impl BypassRuleSetHost for CountingHost {
    fn extract_ip_set(&mut self, tag: &str) -> Vec<Prefix> {
        self.refreshed.fetch_add(1, Ordering::SeqCst);
        self.inner.extract_ip_set(tag)
    }
    fn policy_backends(&mut self, shared: bool) -> Vec<&mut dyn PolicyBackend> {
        self.inner.policy_backends(shared)
    }
    fn warn(&mut self, line: String) {
        self.inner.warn(line)
    }
    fn policy_warn(&mut self, line: String) {
        self.inner.policy_warn(line)
    }
    fn notify_tc_interface_update(&mut self) {
        self.inner.notify_tc_interface_update()
    }
}

fn wait_until(mut f: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + Duration::from_secs(5);
    while Instant::now() < end {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    false
}

// :108-119 + :135-145 + :121-133 — no worker without rule sets; with rule sets the worker refreshes
// a dirty scope after the callback; stop cancels and joins it, and a later callback on a stopped
// scope does nothing.
#[test]
fn worker_lifecycle() {
    let none = BypassRuleSets::new(
        scopes(&[], &[]),
        CountingHost { inner: Host::new(), refreshed: Arc::new(AtomicUsize::new(0)) },
    );
    none.start().unwrap();
    assert!(!none.worker_running());
    none.stop();

    let refreshed = Arc::new(AtomicUsize::new(0));
    let rs =
        BypassRuleSets::new(scopes(&["a"], &[]), CountingHost { inner: Host::new(), refreshed: refreshed.clone() });
    rs.start().unwrap();
    assert!(rs.worker_running());
    assert_eq!(refreshed.load(Ordering::SeqCst), 1, "startup refresh");
    rs.update_rule_set(false);
    assert!(wait_until(|| refreshed.load(Ordering::SeqCst) == 2));
    assert!(wait_until(|| !rs.lock().0.local.dirty));
    rs.stop();
    assert!(!rs.worker_running());
    assert!(!rs.lock().0.local.started);
    rs.update_rule_set(false);
    std::thread::sleep(Duration::from_millis(20));
    assert_eq!(refreshed.load(Ordering::SeqCst), 2);
    // the loop's retry reaches the same locked state
    assert_eq!(rs.retry_if_needed(), PolicyOutcome::Settled);
}

// The tc::monitor UpdaterRuleSet contract: false = refreshDirtyRuleSets (:147-161, a failure reads
// recoverable so the loop is woken), true = retryBypassRuleSetIfNeededLocked (:195-199).
#[test]
fn reconcile_maps_worker_refresh_and_loop_retry() {
    let mut h = Host::new();
    let mut s = scopes(&["a"], &[]);
    s.start(&mut h).unwrap();
    assert_eq!(s.reconcile(false, &mut h), PolicyOutcome::Settled);
    h.cgroup.fail = Some("busy".into());
    s.update_rule_set(false);
    assert_eq!(s.reconcile(false, &mut h), PolicyOutcome::Recoverable);
    assert!(s.local.needs_retry);
    assert_eq!(h.notified, 1);
    assert_eq!(s.reconcile(true, &mut h), PolicyOutcome::Recoverable);
    h.cgroup.fail = None;
    assert_eq!(s.reconcile(true, &mut h), PolicyOutcome::Settled);
    assert_eq!((s.local.needs_retry, s.local.retry_count), (false, 2));
    // the loop's retry (:195-234) runs inside the round and never wakes the loop itself
    assert_eq!(h.notified, 1);
}

// Migrated from the retired `ruleset_retry.rs` (8fcc403 reconcilePolicyLocked shape, r27-c3;
// native/concordd/tests/MIGRATION.md). Same scenarios, driven per scope through the pinned
// e04d310 functions.

// was ruleset_retry::test_bypass_rule_set_retry_count_only_counts_scheduler_retries.
// inbound_policy_test.go:295 TestBypassRuleSetRetryCountOnlyCountsSchedulerRetries over
// inbound_policy.go:147-161 (the worker's refresh is not a retry) and :220-223 (retryCount++ only
// when needsRetry).
#[test]
fn migrated_retry_count_counts_only_scheduler_retries_after_a_worker_refresh() {
    let mut h = Host::new();
    let mut s = scopes(&["a"], &[]);
    s.local.started = true;
    assert!(s.update_rule_set(false));
    assert!(!s.refresh_dirty(&mut h), "the worker refresh settles");
    assert_eq!(s.local.retry_count, 0, "after an ordinary refresh that was not a retry");
    assert_eq!(s.retry_if_needed(&mut h), PolicyOutcome::Settled);
    assert_eq!(s.local.retry_count, 0, "nothing needed a retry");
    s.local.needs_retry = true;
    assert_eq!(s.retry_if_needed(&mut h), PolicyOutcome::Settled);
    assert_eq!(s.local.retry_count, 1, "after exactly one scheduler-driven retry");
    assert!(!s.local.needs_retry);
    assert_eq!(h.tc.applied.len(), 2, "one refresh, one retry");
}

// was ruleset_retry::test_update_bypass_rule_set_wakes_the_scheduler_on_failure.
// inbound_policy_test.go:458 TestUpdateBypassRuleSetWakesTheSchedulerOnFailure over
// inbound_policy.go:179-193 (one dirty generation, wake) and :147-161 (a failed refresh sets
// needsRetry, warns `refresh <scope>: <err>`, notifies the loop; :265 the generation is not
// applied).
#[test]
fn migrated_update_rule_set_wakes_and_a_failed_refresh_asks_for_a_retry() {
    let mut h = Host::new();
    let mut s = scopes(&["a"], &[]);
    s.local.started = true;
    assert!(s.update_rule_set(false), "rule-set callback did not wake the policy worker");
    assert!(s.local.dirty && s.local.generation == 1);
    h.tc.fail = Some("backend never usable".into());
    assert!(s.refresh_dirty(&mut h));
    assert!(s.local.needs_retry && !s.local.dirty);
    assert_ne!(s.local.generation, s.local.applied_generation, "the generation was not applied");
    assert_eq!(h.policy_warns, ["refresh local.bypass-rule-set: backend never usable"]);
    assert_eq!(h.notified, 1);
    let mut stopped = scopes(&["a"], &[]);
    assert!(!stopped.update_rule_set(false), "a stopped scope ignores callbacks");
}

// was ruleset_retry::every_recoverable_failure_is_retried_and_rebuild_is_unrecoverable.
// inbound_policy.go:155 (any refresh error -> needsRetry), :208-219 (RequiresRebuild first ->
// unrecoverable, no refresh), :225-230 (a failed retry is unrecoverable only when a backend now
// requires a rebuild), :205-207 / :220-222 (not started or nothing pending: settled, no apply).
// Pinned difference from the retired test: a failed revert (`left inconsistent on`) without
// RequiresRebuild stays recoverable (:318-321 only marks the scope inconsistent).
#[test]
fn migrated_every_failure_is_retried_and_only_rebuild_is_unrecoverable() {
    for msg in ["TC eBPF bypass CIDR policy exceeds map capacity", "unsupported eBPF policy", "immutable eBPF policy"] {
        let mut h = Host::new();
        let mut s = scopes(&["a"], &["b"]);
        s.local.started = true;
        s.shared.started = true;
        s.update_rule_set(false);
        s.update_rule_set(true);
        h.tc.fail = Some(msg.into());
        assert!(s.refresh_dirty(&mut h));
        assert!(s.local.needs_retry && s.shared.needs_retry, "{msg}");
        assert_eq!(s.retry_if_needed(&mut h), PolicyOutcome::Recoverable, "{msg}");
        assert!(s.local.needs_retry && s.shared.needs_retry, "{msg}");
    }

    let mut h = Host::new();
    let mut s = scopes(&[], &[]);
    s.local.started = true;
    s.local.needs_retry = true;
    h.tc.rebuild = true;
    assert_eq!(s.retry_if_needed(&mut h), PolicyOutcome::Unrecoverable);
    assert!(!s.local.needs_retry && h.tc.applied.is_empty());

    // TC applied, cgroup fails, TC's revert (its 2nd apply) fails too: :318-321 marks the scope
    // inconsistent and returns `left inconsistent on: TC`; no backend requires a rebuild, so the
    // retry stays recoverable and needsRetry is kept (:225-230)
    let mut h = Host::new();
    let mut s = scopes(&[], &[]);
    s.local.started = true;
    s.local.needs_retry = true;
    h.cgroup.fail = Some("cgroup busy".into());
    h.tc.fail_calls = vec![1];
    assert_eq!(s.retry(false, &mut h), PolicyOutcome::Recoverable);
    assert!(s.local.needs_retry && s.local.policy.inconsistent);
    assert!(
        h.policy_warns
            .iter()
            .any(|w| w.starts_with("retry local.bypass-rule-set: ") && w.contains("left inconsistent on: TC")),
        "{:?}",
        h.policy_warns
    );

    // nothing started, or nothing pending: settled without an apply
    let mut h = Host::new();
    let mut s = scopes(&[], &[]);
    assert_eq!(s.retry_if_needed(&mut h), PolicyOutcome::Settled);
    s.local.started = true;
    s.shared.started = true;
    assert_eq!(s.retry_if_needed(&mut h), PolicyOutcome::Settled);
    assert!(!s.refresh_dirty(&mut h));
    assert!(h.tc.applied.is_empty() && h.cgroup.applied.is_empty() && h.rewrite.applied.is_empty());
}

// r13 ② (inbound_policy.go:89-93 stop + return on a failed start; Go's `go` at :118 cannot fail,
// NetProxy dfa0788 has no counterpart): a worker thread that cannot be spawned is a start error,
// not a panic; the scopes just started are stopped again (subscriptions released), no worker is
// recorded, and a later start with a working spawner succeeds.
#[test]
fn r13_worker_spawn_failure_is_an_error_and_stops_the_scopes() {
    let rs = BypassRuleSets::new(scopes(&["a"], &["b"]), Host::new());
    let refuse: &SpawnWorker<'_> = &|_, _| Err(std::io::Error::from_raw_os_error(libc_eagain()));
    let err = rs.start_with(refuse).unwrap_err();
    assert!(err.0.starts_with("start bypass rule-set worker: "), "{}", err.0);
    assert!(!rs.worker_running());
    {
        let guard = rs.lock();
        let (s, h) = &*guard;
        assert!(!s.local.started && !s.shared.started);
        assert_eq!(h.events.iter().filter(|e| e.starts_with("sub ")).count(), 2);
        assert!(h.events.contains(&"unsub false a".to_string()), "{:?}", h.events);
        assert!(h.events.contains(&"unsub true b".to_string()), "{:?}", h.events);
    }
    rs.start().unwrap();
    assert!(rs.worker_running());
    rs.stop();
}

/// EAGAIN, what `pthread_create` answers when no thread can be made.
fn libc_eagain() -> i32 {
    11
}
