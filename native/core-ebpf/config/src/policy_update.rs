//! Runtime policy updates: the rule-set subscriptions of both scopes, the policy plan and the
//! coalescing reconcile loop.
//!
//! Ported from reF1nd/sing-box @ 8fcc403 `protocol/ebpf/inbound_policy.go` (the NetProxy core):
//! `startPolicySubscriptions`, `onRouteRuleStatusChanged`, `updateRuleSetSubscription`,
//! `wakePolicyUpdate` / `wakePolicyUpdateIfDirty`, `prepareScopeSubscriptionPlan`,
//! `scopeSubscriptionPlan.commitLocked`, `preparePolicyPlanLocked`,
//! `commitInitialPolicyCandidateLocked`, `recordInitialPolicyBackendsLocked`,
//! `reconcilePolicyLocked` (with `maxPolicyCoalescePasses`), `recordCompileFailureLocked` and
//! `applyCompiledPolicyToBackends`. The per-scope retry fields are
//! [`RuleSetRetryState`](crate::ruleset_retry::RuleSetRetryState).
//!
//! Where concord differs (docs/ebpf-config.md, settled): the pre-match is always empty, so a scope's
//! rule sets are its explicit `bypass-rule-set` providers only (no routed sets); a "subscription" is
//! the scope's interest in one provider name, fed by the engine's `RuleProviderUpdated` event
//! ([`PolicyUpdater::on_rule_set_updated`]) instead of a per-set callback; providers are not
//! reference counted. The rule-status callback is every engine event that can change what the
//! providers hold (`Reloaded`, `RuleStatusChanged`). The kernel backends and the candidate compiler
//! are injected, so this module runs without a data plane.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

use crate::action_policy::{compile_bypass_cidr_decisions, CompiledPolicyCandidate, ScopePolicyFingerprint};
use crate::policy::{CidrDecision, CompiledPolicy};
use crate::prefix::Prefix;
use crate::ruleset::{rule_set_scope_name, BackendVersion};
use crate::ruleset_retry::{is_deterministic_policy_error, PolicyError, PolicyOutcome, RuleSetRetryState};

/// inbound_policy.go `maxPolicyCoalescePasses`.
pub const MAX_POLICY_COALESCE_PASSES: usize = 4;

/// The rule providers as the policy reads them (sing-box `adapter.RuleSet.ExtractIPSet`).
pub trait RuleSetSource {
    /// The destination prefixes the named provider holds now; `None` when there is no such provider.
    fn destination_prefixes(&self, tag: &str) -> Option<Vec<Prefix>>;
}

/// action_policy.go::buildCandidatePolicy with the scopes' dynamic (rule-set) destinations.
pub trait CandidateBuilder {
    fn build(
        &self,
        local_dynamic: &[CidrDecision],
        shared_dynamic: &[CidrDecision],
        local_has_rule_sets: bool,
        shared_has_rule_sets: bool,
    ) -> Result<CompiledPolicyCandidate, PolicyError>;
}

/// One kernel backend of the compiled policy (inbound_policy.go `compiledPolicyBackend`: `TC`,
/// `cgroup`, `packet_rewrite`).
pub trait CompiledPolicyTarget {
    fn name(&self) -> &str;
    /// It holds local-scope state.
    fn local(&self) -> bool;
    /// It holds shared-scope state.
    fn shared(&self) -> bool;
    /// sing-ebpf `UpdatePolicy`.
    fn apply(&mut self, policy: &CompiledPolicy) -> Result<(), PolicyError>;
    /// sing-ebpf `RequiresRebuild`.
    fn requires_rebuild(&self) -> bool {
        false
    }
}

/// One scope's interest in one provider (inbound_policy.go `ruleSetSubscription`).
#[derive(Debug)]
pub struct RuleSetSubscription {
    pub tag: String,
    session: u64,
    active: AtomicBool,
}

impl RuleSetSubscription {
    pub fn active(&self) -> bool {
        self.active.load(Ordering::SeqCst)
    }
}

/// inbound_policy.go `bypassRuleSetState`, one scope.
#[derive(Debug, Default)]
struct Scope {
    retry: RuleSetRetryState,
    explicit: Vec<String>,
    /// committed subscriptions by tag
    subscriptions: BTreeMap<String, Arc<RuleSetSubscription>>,
    /// every subscription whose updates count: committed ones and those of a plan in flight
    live: Vec<Arc<RuleSetSubscription>>,
    rule_sets: Vec<String>,
    policy: Vec<CidrDecision>,
    expected_policy: Vec<CidrDecision>,
    /// `None` is Go's zero fingerprint, which no candidate equals.
    confirmed_fingerprint: Option<ScopePolicyFingerprint>,
    expected_fingerprint: Option<ScopePolicyFingerprint>,
    policy_version: u64,
    expected_version: u64,
    /// per backend name (`TC`, `cgroup`, `packet_rewrite`)
    backends: BTreeMap<String, BackendVersion>,
}

impl Scope {
    fn release(&mut self, subs: &[Arc<RuleSetSubscription>]) {
        for sub in subs {
            sub.active.store(false, Ordering::SeqCst);
            self.live.retain(|s| !Arc::ptr_eq(s, sub));
        }
    }

    fn backend(&mut self, name: &str) -> &mut BackendVersion {
        self.backends.entry(name.to_string()).or_default()
    }
}

/// A scope's state as diagnostics and tests read it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScopeView {
    pub retry: RuleSetRetryState,
    pub rule_sets: Vec<String>,
    pub subscribed: Vec<String>,
    pub policy: Vec<CidrDecision>,
    pub policy_version: u64,
    pub expected_version: u64,
    pub backends: BTreeMap<String, BackendVersion>,
}

/// inbound_policy.go `scopeSubscriptionPlan`.
#[derive(Debug, Default)]
pub struct ScopeSubscriptionPlan {
    pub enabled: bool,
    pub desired: Vec<String>,
    pub added: Vec<Arc<RuleSetSubscription>>,
    pub dynamic: Vec<CidrDecision>,
    pub has_rule_sets: bool,
}

/// inbound_policy.go `preparedPolicyPlan`, plus the WARN lines of a startup read.
#[derive(Debug, Default)]
pub struct PreparedPolicyPlan {
    pub candidate: CompiledPolicyCandidate,
    pub local: ScopeSubscriptionPlan,
    pub shared: ScopeSubscriptionPlan,
    pub target_local_gen: u64,
    pub target_shared_gen: u64,
    pub warnings: Vec<String>,
}

#[derive(Default)]
struct Inner {
    session: u64,
    local: Scope,
    shared: Scope,
    confirmed: CompiledPolicyCandidate,
}

impl Inner {
    fn scope(&mut self, shared: bool) -> &mut Scope {
        if shared {
            &mut self.shared
        } else {
            &mut self.local
        }
    }
}

/// What [`PolicyUpdater::wait_for_wake`] returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wake {
    Woken,
    TimedOut,
    Closed,
}

#[derive(Default)]
struct WakeState {
    pending: bool,
    closed: bool,
}

/// The policy half of sing-box's eBPF `Inbound`: `bypassRuleSetAccess` guards [`Inner`],
/// `policyWake` is the one-slot wake.
pub struct PolicyUpdater {
    local_enabled: bool,
    shared_enabled: bool,
    inner: Mutex<Inner>,
    wake: Mutex<WakeState>,
    wake_cv: Condvar,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn dedup(tags: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(tags.len());
    for t in tags {
        if !out.contains(t) {
            out.push(t.clone());
        }
    }
    out
}

impl PolicyUpdater {
    /// `localEnabled` / `sharedEnabled` of the data plane plan and each scope's explicit
    /// `bypass-rule-set` providers.
    pub fn new(
        local_enabled: bool,
        shared_enabled: bool,
        local_rule_sets: &[String],
        shared_rule_sets: &[String],
    ) -> Self {
        let mut inner = Inner::default();
        inner.local.explicit = local_rule_sets.to_vec();
        inner.shared.explicit = shared_rule_sets.to_vec();
        Self {
            local_enabled,
            shared_enabled,
            inner: Mutex::new(inner),
            wake: Mutex::default(),
            wake_cv: Condvar::new(),
        }
    }

    fn enabled(&self, shared: bool) -> bool {
        if shared {
            self.shared_enabled
        } else {
            self.local_enabled
        }
    }

    /// startPolicySubscriptions: a new session (callbacks of an older one are ignored) and both
    /// scopes started. Register the engine callback right after, before the initial plan reads
    /// any provider.
    pub fn start_subscriptions(&self) -> u64 {
        let mut inner = lock(&self.inner);
        inner.session += 1;
        inner.local.retry.started = true;
        inner.shared.retry.started = true;
        inner.session
    }

    /// stopPolicySubscriptions + stopBypassRuleSets: no scope reacts any more, every subscription
    /// is dropped and a waiting worker returns [`Wake::Closed`].
    pub fn stop(&self) {
        {
            let mut inner = lock(&self.inner);
            inner.session += 1;
            for shared in [false, true] {
                let scope = inner.scope(shared);
                scope.retry.started = false;
                let live = std::mem::take(&mut scope.live);
                scope.release(&live);
                scope.subscriptions.clear();
            }
        }
        lock(&self.wake).closed = true;
        self.wake_cv.notify_all();
    }

    /// The current subscription session.
    pub fn session(&self) -> u64 {
        lock(&self.inner).session
    }

    /// onRouteRuleStatusChanged: every enabled, started scope gets a new generation.
    pub fn on_route_rule_status_changed(&self, session: u64) {
        let woke = {
            let mut inner = lock(&self.inner);
            if inner.session != session || (!inner.local.retry.started && !inner.shared.retry.started) {
                return;
            }
            let mut woke = false;
            for shared in [false, true] {
                if self.enabled(shared) && inner.scope(shared).retry.update_rule_set() {
                    woke = true;
                }
            }
            woke
        };
        if woke {
            self.wake_policy_update();
        }
    }

    /// updateRuleSetSubscription for every scope subscribed to `tag` in `session`.
    pub fn on_rule_set_updated(&self, session: u64, tag: &str) {
        let woke = {
            let mut inner = lock(&self.inner);
            if inner.session != session {
                return;
            }
            let mut woke = false;
            for shared in [false, true] {
                let scope = inner.scope(shared);
                let subscribed = scope.live.iter().any(|s| s.tag == tag && s.session == session && s.active());
                if subscribed && scope.retry.update_rule_set() {
                    woke = true;
                }
            }
            woke
        };
        if woke {
            self.wake_policy_update();
        }
    }

    /// wakePolicyUpdate: the one-slot, non-blocking wake.
    pub fn wake_policy_update(&self) {
        lock(&self.wake).pending = true;
        self.wake_cv.notify_one();
    }

    /// wakePolicyUpdateIfDirty: a started scope with an unreconciled change wakes the worker.
    pub fn wake_policy_update_if_dirty(&self) -> bool {
        let dirty = {
            let inner = lock(&self.inner);
            inner.local.retry.wake_if_dirty() || inner.shared.retry.wake_if_dirty()
        };
        if dirty {
            self.wake_policy_update();
        }
        dirty
    }

    /// The policy worker's receive on `policyWake`: takes the pending wake, or waits for one.
    pub fn wait_for_wake(&self, timeout: Option<Duration>) -> Wake {
        let mut w = lock(&self.wake);
        loop {
            if w.closed {
                return Wake::Closed;
            }
            if w.pending {
                w.pending = false;
                return Wake::Woken;
            }
            match timeout {
                None => w = self.wake_cv.wait(w).unwrap_or_else(|e| e.into_inner()),
                Some(t) => {
                    let (g, r) = self.wake_cv.wait_timeout(w, t).unwrap_or_else(|e| e.into_inner());
                    w = g;
                    if r.timed_out() && !w.pending && !w.closed {
                        return Wake::TimedOut;
                    }
                }
            }
        }
    }

    /// Replaces a scope's explicit rule sets; the next plan subscribes and drops accordingly.
    /// Test-only (P8, docs/port-review-policy-update.md): Go's explicit rule sets are fixed when the
    /// inbound is built, and nothing outside the unit tests calls this.
    #[cfg(test)]
    pub fn set_explicit_rule_sets(&self, shared: bool, tags: &[String]) {
        let mut inner = lock(&self.inner);
        let scope = inner.scope(shared);
        scope.explicit = tags.to_vec();
        scope.retry.update_rule_set();
    }

    /// The confirmed candidate (`currentCompiledPolicy` and the initial destinations).
    pub fn confirmed(&self) -> CompiledPolicyCandidate {
        lock(&self.inner).confirmed.clone()
    }

    pub fn scope_view(&self, shared: bool) -> ScopeView {
        let mut inner = lock(&self.inner);
        let s = inner.scope(shared);
        ScopeView {
            retry: s.retry.clone(),
            rule_sets: s.rule_sets.clone(),
            subscribed: s.subscriptions.keys().cloned().collect(),
            policy: s.policy.clone(),
            policy_version: s.policy_version,
            expected_version: s.expected_version,
            backends: s.backends.clone(),
        }
    }

    fn release(&self, plan: &PreparedPolicyPlan) {
        let mut inner = lock(&self.inner);
        inner.local.release(&plan.local.added);
        inner.shared.release(&plan.shared.added);
    }

    /// prepareScopeSubscriptionPlan: subscribe what is new BEFORE reading any provider, so an
    /// update that lands while the candidate is built marks the scope dirty.
    fn prepare_scope(
        &self,
        shared: bool,
        startup: bool,
        session: u64,
        explicit: &[String],
        existing: &[String],
        source: &dyn RuleSetSource,
        warnings: &mut Vec<String>,
    ) -> ScopeSubscriptionPlan {
        let mut plan = ScopeSubscriptionPlan { enabled: self.enabled(shared), ..Default::default() };
        if !plan.enabled {
            return plan;
        }
        plan.desired = dedup(explicit);
        plan.has_rule_sets = !plan.desired.is_empty();
        {
            let mut inner = lock(&self.inner);
            let scope = inner.scope(shared);
            for tag in plan.desired.iter().filter(|t| !existing.contains(t)) {
                let sub = Arc::new(RuleSetSubscription { tag: tag.clone(), session, active: AtomicBool::new(true) });
                scope.live.push(sub.clone());
                plan.added.push(sub);
            }
        }
        let name = rule_set_scope_name(shared);
        let mut prefixes = Vec::new();
        for tag in &plan.desired {
            let ip_set = source.destination_prefixes(tag).unwrap_or_default();
            if startup && ip_set.is_empty() {
                warnings.push(format!("{name}: no destination IP CIDR rules found in rule-provider: {tag}"));
            }
            prefixes.extend(ip_set);
        }
        plan.dynamic = compile_bypass_cidr_decisions(&prefixes);
        plan
    }

    /// preparePolicyPlanLocked: snapshot the session, the target generations and the subscriptions,
    /// plan both scopes, build the candidate; on an error every subscription it added is released.
    pub fn prepare_policy_plan(
        &self,
        startup: bool,
        source: &dyn RuleSetSource,
        builder: &dyn CandidateBuilder,
    ) -> Result<PreparedPolicyPlan, PolicyError> {
        let (
            session,
            target_local_gen,
            target_shared_gen,
            local_explicit,
            shared_explicit,
            local_existing,
            shared_existing,
        ) = {
            let inner = lock(&self.inner);
            (
                inner.session,
                inner.local.retry.generation,
                inner.shared.retry.generation,
                inner.local.explicit.clone(),
                inner.shared.explicit.clone(),
                inner.local.subscriptions.keys().cloned().collect::<Vec<_>>(),
                inner.shared.subscriptions.keys().cloned().collect::<Vec<_>>(),
            )
        };
        let mut warnings = Vec::new();
        let local =
            self.prepare_scope(false, startup, session, &local_explicit, &local_existing, source, &mut warnings);
        let shared =
            self.prepare_scope(true, startup, session, &shared_explicit, &shared_existing, source, &mut warnings);
        let mut plan =
            PreparedPolicyPlan { local, shared, target_local_gen, target_shared_gen, warnings, ..Default::default() };
        match builder.build(
            &plan.local.dynamic,
            &plan.shared.dynamic,
            plan.local.has_rule_sets,
            plan.shared.has_rule_sets,
        ) {
            Ok(candidate) => {
                plan.candidate = candidate;
                Ok(plan)
            }
            Err(e) => {
                self.release(&plan);
                Err(e)
            }
        }
    }

    /// scopeSubscriptionPlan.commitLocked: drop what is no longer desired, keep the plan's new ones.
    fn commit_scope(scope: &mut Scope, plan: &ScopeSubscriptionPlan) {
        let removed: Vec<_> =
            scope.subscriptions.iter().filter(|(tag, _)| !plan.desired.contains(tag)).map(|(_, s)| s.clone()).collect();
        for sub in &removed {
            scope.subscriptions.remove(&sub.tag);
        }
        scope.release(&removed);
        for sub in &plan.added {
            scope.subscriptions.entry(sub.tag.clone()).or_insert_with(|| sub.clone());
        }
        scope.rule_sets = plan.desired.clone();
    }

    /// commitInitialPolicyCandidateLocked: the startup candidate is confirmed at version 1.
    pub fn commit_initial(&self, plan: PreparedPolicyPlan) {
        let mut inner = lock(&self.inner);
        Self::commit_scope(&mut inner.local, &plan.local);
        Self::commit_scope(&mut inner.shared, &plan.shared);
        let c = &plan.candidate;
        for (shared, destinations, fingerprint, generation) in [
            (false, &c.local_destinations, &c.local_fingerprint, plan.target_local_gen),
            (true, &c.shared_destinations, &c.shared_fingerprint, plan.target_shared_gen),
        ] {
            if !self.enabled(shared) {
                continue;
            }
            let s = inner.scope(shared);
            s.policy = destinations.clone();
            s.expected_policy = destinations.clone();
            s.confirmed_fingerprint = Some(fingerprint.clone());
            s.expected_fingerprint = Some(fingerprint.clone());
            s.policy_version = 1;
            s.expected_version = 1;
            s.retry.applied_generation = generation;
            s.retry.inconsistent = false;
            s.retry.needs_retry = false;
        }
        inner.confirmed = plan.candidate;
    }

    /// recordInitialPolicyBackendsLocked: the backends that loaded the startup policy hold its version.
    pub fn record_initial_backends(&self, targets: &[&dyn CompiledPolicyTarget]) {
        let mut inner = lock(&self.inner);
        for t in targets {
            for shared in [false, true] {
                if if shared { t.shared() } else { t.local() } {
                    let s = inner.scope(shared);
                    let version = s.policy_version;
                    *s.backend(t.name()) = BackendVersion { version, known: true };
                }
            }
        }
    }

    /// recordCompileFailureLocked.
    fn record_compile_failure(&self, err: &PolicyError) {
        let deterministic = is_deterministic_policy_error(err.kind);
        let mut inner = lock(&self.inner);
        for shared in [false, true] {
            if !self.enabled(shared) {
                continue;
            }
            let s = inner.scope(shared);
            if s.expected_version == s.policy_version {
                s.expected_version += 1;
                s.expected_fingerprint = None;
            }
            s.retry.needs_retry = !deterministic;
        }
    }

    /// reconcilePolicyLocked(isRetry): a rule-set wake (`false`) or the interface monitor's retry
    /// (`true`). Returns the outcome and the WARN lines (`policyWarnings`).
    pub fn reconcile(
        &self,
        is_retry: bool,
        source: &dyn RuleSetSource,
        builder: &dyn CandidateBuilder,
        targets: &mut [&mut dyn CompiledPolicyTarget],
    ) -> (PolicyOutcome, Vec<String>) {
        let mut warnings = Vec::new();
        {
            let mut inner = lock(&self.inner);
            if !inner.local.retry.started && !inner.shared.retry.started {
                return (PolicyOutcome::Settled, warnings);
            }
            let mut unrecoverable = false;
            for t in targets.iter() {
                if t.requires_rebuild() {
                    unrecoverable = true;
                    for shared in [false, true] {
                        if if shared { t.shared() } else { t.local() } {
                            let s = inner.scope(shared);
                            s.backend(t.name()).known = false;
                            s.retry.inconsistent = true;
                            s.retry.needs_retry = false;
                        }
                    }
                }
            }
            if unrecoverable {
                return (PolicyOutcome::Unrecoverable, warnings);
            }
            let pending = |s: &Scope| s.retry.started && (s.retry.dirty || s.retry.needs_retry);
            if !pending(&inner.local) && !pending(&inner.shared) {
                return (PolicyOutcome::Settled, warnings);
            }
            if is_retry {
                for shared in [false, true] {
                    let s = inner.scope(shared);
                    if s.retry.needs_retry {
                        s.retry.retry_count += 1;
                    }
                }
            }
        }

        for pass in 0..MAX_POLICY_COALESCE_PASSES {
            {
                let mut inner = lock(&self.inner);
                inner.local.retry.dirty = false;
                inner.shared.retry.dirty = false;
            }
            let plan = match self.prepare_policy_plan(false, source, builder) {
                Ok(plan) => plan,
                Err(err) => {
                    self.record_compile_failure(&err);
                    warnings.push(format!("compile eBPF dynamic policy: {err}"));
                    let outcome = if is_deterministic_policy_error(err.kind) {
                        PolicyOutcome::Settled
                    } else {
                        PolicyOutcome::Recoverable
                    };
                    return (outcome, warnings);
                }
            };
            // A newer toggle or rule-set update arrived while compiling: coalesce before any syscall.
            if pass < MAX_POLICY_COALESCE_PASSES - 1 {
                let superseded = {
                    let inner = lock(&self.inner);
                    inner.local.retry.generation != plan.target_local_gen
                        || inner.shared.retry.generation != plan.target_shared_gen
                };
                if superseded {
                    self.release(&plan);
                    continue;
                }
            }

            let c = &plan.candidate;
            let (previous, prev_local, prev_shared, next_local, next_shared, need_apply) = {
                let mut inner = lock(&self.inner);
                for (shared, fingerprint, destinations) in [
                    (false, &c.local_fingerprint, &c.local_destinations),
                    (true, &c.shared_fingerprint, &c.shared_destinations),
                ] {
                    if !self.enabled(shared) {
                        continue;
                    }
                    let s = inner.scope(shared);
                    if s.expected_fingerprint.as_ref() != Some(fingerprint) {
                        s.expected_version += 1;
                        s.expected_fingerprint = Some(fingerprint.clone());
                        s.expected_policy = destinations.clone();
                    }
                }
                let previous = inner.confirmed.compiled.clone();
                let (prev_local, prev_shared) = (inner.local.policy_version, inner.shared.policy_version);
                let (next_local, next_shared) = (inner.local.expected_version, inner.shared.expected_version);
                let mut need = previous != c.compiled
                    || inner.local.retry.inconsistent
                    || inner.shared.retry.inconsistent
                    || prev_local != next_local
                    || prev_shared != next_shared;
                if !need {
                    for t in targets.iter() {
                        let stale = |s: &mut Scope, next: u64| {
                            let b = s.backend(t.name());
                            !b.known || b.version != next
                        };
                        if (t.local() && stale(&mut inner.local, next_local))
                            || (t.shared() && stale(&mut inner.shared, next_shared))
                        {
                            need = true;
                            break;
                        }
                    }
                }
                (previous, prev_local, prev_shared, next_local, next_shared, need)
            };

            if need_apply && !targets.is_empty() {
                if let Err((outcome, err)) = self.apply_to_backends(
                    targets,
                    &previous,
                    &c.compiled,
                    (prev_local, prev_shared),
                    (next_local, next_shared),
                    &mut warnings,
                ) {
                    self.release(&plan);
                    warnings.push(format!("update eBPF policy: {err}"));
                    return (outcome, warnings);
                }
            }

            let more_dirty = {
                let mut inner = lock(&self.inner);
                Self::commit_scope(&mut inner.local, &plan.local);
                Self::commit_scope(&mut inner.shared, &plan.shared);
                for (shared, destinations, fingerprint, generation) in [
                    (false, &c.local_destinations, &c.local_fingerprint, plan.target_local_gen),
                    (true, &c.shared_destinations, &c.shared_fingerprint, plan.target_shared_gen),
                ] {
                    if !self.enabled(shared) {
                        continue;
                    }
                    let s = inner.scope(shared);
                    s.policy = destinations.clone();
                    s.confirmed_fingerprint = Some(fingerprint.clone());
                    s.policy_version = s.expected_version;
                    s.retry.applied_generation = generation;
                    s.retry.needs_retry = false;
                    s.retry.inconsistent = false;
                }
                inner.confirmed = plan.candidate.clone();
                inner.local.retry.dirty || inner.shared.retry.dirty
            };
            if more_dirty {
                self.wake_policy_update();
            }
            return (PolicyOutcome::Settled, warnings);
        }
        self.wake_policy_update();
        (PolicyOutcome::Settled, warnings)
    }

    /// applyCompiledPolicyToBackends: apply in order; on a failure revert the ones already applied,
    /// newest first, and classify.
    fn apply_to_backends(
        &self,
        targets: &mut [&mut dyn CompiledPolicyTarget],
        previous: &CompiledPolicy,
        next: &CompiledPolicy,
        (prev_local, prev_shared): (u64, u64),
        (next_local, next_shared): (u64, u64),
        warnings: &mut Vec<String>,
    ) -> Result<(), (PolicyOutcome, PolicyError)> {
        let set = |this: &Self, t: &dyn CompiledPolicyTarget, versions: Option<(u64, u64)>, inconsistent: bool| {
            let mut inner = lock(&this.inner);
            for (shared, version) in [(false, versions.map(|v| v.0)), (true, versions.map(|v| v.1))] {
                if if shared { t.shared() } else { t.local() } {
                    let s = inner.scope(shared);
                    let backend = s.backend(t.name());
                    match version {
                        Some(version) => *backend = BackendVersion { version, known: true },
                        None => backend.known = false,
                    }
                    if inconsistent {
                        s.retry.inconsistent = true;
                    }
                }
            }
        };
        for index in 0..targets.len() {
            let err = match targets[index].apply(next) {
                Ok(()) => {
                    set(self, &*targets[index], Some((next_local, next_shared)), false);
                    continue;
                }
                Err(err) => err,
            };
            let mut unrecoverable = targets[index].requires_rebuild();
            if unrecoverable {
                set(self, &*targets[index], None, true);
            }
            let mut failed = Vec::new();
            for applied in targets[..index].iter_mut().rev() {
                match applied.apply(previous) {
                    Err(revert_err) => {
                        failed.push(applied.name().to_string());
                        if applied.requires_rebuild() {
                            unrecoverable = true;
                        }
                        set(self, &**applied, None, true);
                        warnings.push(format!("revert eBPF policy on {}: {revert_err}", applied.name()));
                    }
                    Ok(()) => set(self, &**applied, Some((prev_local, prev_shared)), false),
                }
            }
            let deterministic = is_deterministic_policy_error(err.kind) && !unrecoverable && failed.is_empty();
            {
                let t = &*targets[index];
                let mut inner = lock(&self.inner);
                for shared in [false, true] {
                    if (if shared { t.shared() } else { t.local() }) || self.enabled(shared) {
                        inner.scope(shared).retry.needs_retry =
                            !(unrecoverable || !failed.is_empty()) && !deterministic;
                    }
                }
            }
            if !failed.is_empty() {
                let mut e = PolicyError::new(
                    err.kind,
                    format!("eBPF policy left inconsistent on: {}: {err}", failed.join(", ")),
                );
                e.unrecoverable = true;
                return Err((PolicyOutcome::Unrecoverable, e));
            }
            if unrecoverable {
                return Err((PolicyOutcome::Unrecoverable, err));
            }
            if deterministic {
                return Err((PolicyOutcome::Settled, err));
            }
            return Err((PolicyOutcome::Recoverable, err));
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "policy_update_goref.rs"]
mod goref;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Decision;
    use crate::ruleset_retry::PolicyErrorKind;
    use std::cell::{Cell, RefCell};
    use std::collections::HashMap;

    /// Providers by tag; `on_read` runs inside a read (an update racing the compile).
    #[derive(Default)]
    struct Source {
        sets: RefCell<HashMap<String, Vec<Prefix>>>,
        on_read: RefCell<Option<Box<dyn Fn(&str)>>>,
        reads: Cell<usize>,
    }

    impl Source {
        fn set(&self, tag: &str, prefixes: &[&str]) {
            self.sets.borrow_mut().insert(tag.into(), prefixes.iter().map(|p| Prefix::must(p)).collect());
        }
    }

    impl RuleSetSource for Source {
        fn destination_prefixes(&self, tag: &str) -> Option<Vec<Prefix>> {
            self.reads.set(self.reads.get() + 1);
            if let Some(f) = self.on_read.borrow().as_ref() {
                f(tag);
            }
            self.sets.borrow().get(tag).cloned()
        }
    }

    /// The candidate is the dynamic destinations themselves (the compiler is action_policy's).
    #[derive(Default)]
    struct Builder {
        fail: RefCell<Option<PolicyErrorKind>>,
        builds: Cell<usize>,
    }

    impl CandidateBuilder for Builder {
        fn build(
            &self,
            local: &[CidrDecision],
            shared: &[CidrDecision],
            _: bool,
            _: bool,
        ) -> Result<CompiledPolicyCandidate, PolicyError> {
            self.builds.set(self.builds.get() + 1);
            if let Some(kind) = *self.fail.borrow() {
                return Err(PolicyError::new(kind, "compile failed"));
            }
            let mut c = CompiledPolicyCandidate {
                local_destinations: local.to_vec(),
                shared_destinations: shared.to_vec(),
                ..Default::default()
            };
            c.local_fingerprint.destinations = local.to_vec();
            c.shared_fingerprint.destinations = shared.to_vec();
            c.compiled.uid_default_bypass = !local.is_empty();
            Ok(c)
        }
    }

    struct Target {
        name: &'static str,
        local: bool,
        shared: bool,
        fail_next: Cell<Option<PolicyErrorKind>>,
        fail_revert: bool,
        rebuild: Cell<bool>,
        applied: RefCell<Vec<CompiledPolicy>>,
    }

    impl Target {
        fn new(name: &'static str, local: bool, shared: bool) -> Self {
            Target {
                name,
                local,
                shared,
                fail_next: Cell::new(None),
                fail_revert: false,
                rebuild: Cell::new(false),
                applied: RefCell::default(),
            }
        }
    }

    impl CompiledPolicyTarget for Target {
        fn name(&self) -> &str {
            self.name
        }
        fn local(&self) -> bool {
            self.local
        }
        fn shared(&self) -> bool {
            self.shared
        }
        fn apply(&mut self, policy: &CompiledPolicy) -> Result<(), PolicyError> {
            let n = self.applied.borrow().len();
            if self.fail_revert && n >= 1 {
                return Err(PolicyError::new(PolicyErrorKind::Other, "revert failed"));
            }
            if let Some(kind) = self.fail_next.take() {
                return Err(PolicyError::new(kind, "apply failed"));
            }
            self.applied.borrow_mut().push(policy.clone());
            Ok(())
        }
        fn requires_rebuild(&self) -> bool {
            self.rebuild.get()
        }
    }

    fn tags(t: &[&str]) -> Vec<String> {
        t.iter().map(|s| s.to_string()).collect()
    }

    fn pass(p: &str) -> CidrDecision {
        CidrDecision::new(Prefix::must(p), Decision::PASS)
    }

    /// startPolicySubscriptions → prepareInitialPolicyLocked → commitInitialPolicyCandidateLocked.
    fn started(local: &[&str], shared: &[&str], src: &Source, b: &Builder) -> (PolicyUpdater, u64) {
        let u = PolicyUpdater::new(true, !shared.is_empty(), &tags(local), &tags(shared));
        let session = u.start_subscriptions();
        let plan = u.prepare_policy_plan(true, src, b).unwrap();
        u.commit_initial(plan);
        (u, session)
    }

    #[test]
    fn initial_plan_compiles_subscribes_and_confirms_version_one() {
        let src = Source::default();
        src.set("cn", &["10.1.0.0/16", "10.0.0.0/8"]);
        let b = Builder::default();
        let (u, _) = started(&["cn", "cn", "empty"], &[], &src, &b);
        let local = u.scope_view(false);
        assert_eq!(local.subscribed, tags(&["cn", "empty"]));
        assert_eq!(local.rule_sets, tags(&["cn", "empty"]));
        assert_eq!(local.policy, vec![pass("10.0.0.0/8")]);
        assert_eq!((local.policy_version, local.expected_version), (1, 1));
        assert_eq!(u.confirmed().local_destinations, vec![pass("10.0.0.0/8")]);
        assert!(!u.wake_policy_update_if_dirty());
        // the disabled shared scope subscribes nothing
        assert!(u.scope_view(true).subscribed.is_empty());
    }

    #[test]
    fn startup_warns_for_providers_without_destination_ranges() {
        let src = Source::default();
        let u = PolicyUpdater::new(true, false, &tags(&["domains"]), &[]);
        u.start_subscriptions();
        let plan = u.prepare_policy_plan(true, &src, &Builder::default()).unwrap();
        assert_eq!(
            plan.warnings,
            vec!["local.bypass_rule_set: no destination IP CIDR rules found in rule-provider: domains"]
        );
        let plan = u.prepare_policy_plan(false, &src, &Builder::default()).unwrap();
        assert!(plan.warnings.is_empty());
    }

    // The subscription is registered before the snapshot is read: an update during the initial
    // compile leaves the scope a generation ahead, and wakePolicyUpdateIfDirty (the last start
    // stage) wakes the worker.
    #[test]
    fn update_during_initial_compile_is_not_lost() {
        let src = Rc::new(Source::default());
        src.set("cn", &["10.0.0.0/8"]);
        let u = Arc::new(PolicyUpdater::new(true, false, &tags(&["cn"]), &[]));
        let session = u.start_subscriptions();
        let (u2, s2) = (u.clone(), src.clone());
        *src.on_read.borrow_mut() = Some(Box::new(move |tag| {
            s2.set("cn", &["10.0.0.0/8", "192.168.0.0/16"]);
            u2.on_rule_set_updated(session, tag);
        }));
        let plan = u.prepare_policy_plan(true, &*src, &Builder::default()).unwrap();
        u.commit_initial(plan);
        *src.on_read.borrow_mut() = None;
        let v = u.scope_view(false);
        assert_eq!((v.retry.generation, v.retry.applied_generation), (1, 0));
        assert!(u.wake_policy_update_if_dirty());
        assert_eq!(u.wait_for_wake(Some(Duration::ZERO)), Wake::Woken);
        let (outcome, _) = u.reconcile(false, &*src, &Builder::default(), &mut []);
        assert_eq!(outcome, PolicyOutcome::Settled);
        let v = u.scope_view(false);
        assert_eq!(v.policy, vec![pass("10.0.0.0/8"), pass("192.168.0.0/16")]);
        // the initial read already saw the new content: reconciled, nothing new to version
        assert_eq!((v.policy_version, v.retry.applied_generation), (1, 1));
        assert!(!u.wake_policy_update_if_dirty());
    }

    use std::rc::Rc;

    #[test]
    fn updates_are_scoped_to_subscribed_tags_and_the_current_session() {
        let src = Source::default();
        let b = Builder::default();
        let (u, session) = started(&["cn"], &["lan"], &src, &b);
        u.on_rule_set_updated(session, "other");
        assert_eq!(u.wait_for_wake(Some(Duration::ZERO)), Wake::TimedOut);
        u.on_rule_set_updated(session + 1, "cn");
        assert_eq!(u.scope_view(false).retry.generation, 0);
        u.on_rule_set_updated(session, "cn");
        assert_eq!((u.scope_view(false).retry.generation, u.scope_view(true).retry.generation), (1, 0));
        assert_eq!(u.wait_for_wake(Some(Duration::ZERO)), Wake::Woken);
        // onRouteRuleStatusChanged moves every enabled scope
        u.on_route_rule_status_changed(session);
        assert_eq!((u.scope_view(false).retry.generation, u.scope_view(true).retry.generation), (2, 1));
        // after stop nothing reacts and the worker is released
        u.stop();
        u.on_route_rule_status_changed(session);
        assert_eq!(u.scope_view(false).retry.generation, 2);
        assert!(u.scope_view(false).subscribed.is_empty());
        assert_eq!(u.wait_for_wake(None), Wake::Closed);
    }

    #[test]
    fn rule_status_change_skips_disabled_scopes() {
        let src = Source::default();
        let (u, session) = started(&["cn"], &[], &src, &Builder::default());
        u.on_route_rule_status_changed(session);
        assert_eq!((u.scope_view(false).retry.generation, u.scope_view(true).retry.generation), (1, 0));
    }

    #[test]
    fn reconcile_applies_changes_and_skips_the_kernel_when_nothing_moved() {
        let src = Source::default();
        src.set("cn", &["10.0.0.0/8"]);
        let b = Builder::default();
        let (u, session) = started(&["cn"], &[], &src, &b);
        let mut tc = Target::new("TC", true, false);
        u.record_initial_backends(&[&tc]);
        assert_eq!(u.scope_view(false).backends["TC"], BackendVersion { version: 1, known: true });

        // nothing dirty: settled without a compile
        let builds = b.builds.get();
        assert_eq!(u.reconcile(false, &src, &b, &mut [&mut tc]).0, PolicyOutcome::Settled);
        assert_eq!(b.builds.get(), builds);

        // same content after an update: compiled, but no kernel write
        u.on_rule_set_updated(session, "cn");
        assert_eq!(u.reconcile(false, &src, &b, &mut [&mut tc]).0, PolicyOutcome::Settled);
        assert!(tc.applied.borrow().is_empty());
        assert_eq!(u.scope_view(false).policy_version, 1);

        // new content: one write, version 2 on the policy and on the backend
        src.set("cn", &["10.0.0.0/8", "172.16.0.0/12"]);
        u.on_rule_set_updated(session, "cn");
        assert_eq!(u.reconcile(false, &src, &b, &mut [&mut tc]).0, PolicyOutcome::Settled);
        assert_eq!(tc.applied.borrow().len(), 1);
        let v = u.scope_view(false);
        assert_eq!((v.policy_version, v.expected_version, v.retry.applied_generation), (2, 2, 2));
        assert_eq!(v.backends["TC"], BackendVersion { version: 2, known: true });

        // a backend that does not hold the current version is rewritten even without a change
        let mut cg = Target::new("cgroup", true, false);
        u.on_route_rule_status_changed(session);
        assert_eq!(u.reconcile(false, &src, &b, &mut [&mut tc, &mut cg]).0, PolicyOutcome::Settled);
        assert_eq!((tc.applied.borrow().len(), cg.applied.borrow().len()), (2, 1));
    }

    // maxPolicyCoalescePasses: a generation that moves during the compile restarts it; on the last
    // pass the candidate is applied anyway and the worker is woken again for the newer one.
    #[test]
    fn updates_while_compiling_are_coalesced() {
        let src = Rc::new(Source::default());
        src.set("cn", &["10.0.0.0/8"]);
        let b = Builder::default();
        let u = Arc::new(PolicyUpdater::new(true, false, &tags(&["cn"]), &[]));
        let session = u.start_subscriptions();
        u.commit_initial(u.prepare_policy_plan(true, &*src, &b).unwrap());

        let remaining = Rc::new(Cell::new(1));
        let (u2, r2) = (u.clone(), remaining.clone());
        *src.on_read.borrow_mut() = Some(Box::new(move |tag| {
            if r2.get() > 0 {
                r2.set(r2.get() - 1);
                u2.on_rule_set_updated(session, tag);
            }
        }));
        u.on_rule_set_updated(session, "cn");
        let builds = b.builds.get();
        assert_eq!(u.reconcile(false, &*src, &b, &mut []).0, PolicyOutcome::Settled);
        assert_eq!(b.builds.get() - builds, 2, "one superseded pass, one committed");
        let v = u.scope_view(false);
        assert_eq!((v.retry.generation, v.retry.applied_generation), (2, 2));
        assert_eq!(u.wait_for_wake(Some(Duration::ZERO)), Wake::Woken);

        remaining.set(usize::MAX);
        u.on_rule_set_updated(session, "cn");
        let builds = b.builds.get();
        assert_eq!(u.reconcile(false, &*src, &b, &mut []).0, PolicyOutcome::Settled);
        assert_eq!(b.builds.get() - builds, MAX_POLICY_COALESCE_PASSES);
        let v = u.scope_view(false);
        assert_ne!(v.retry.generation, v.retry.applied_generation);
        assert!(u.wake_policy_update_if_dirty());
    }

    #[test]
    fn compile_failures_retry_only_when_not_deterministic() {
        let src = Source::default();
        let b = Builder::default();
        let (u, session) = started(&["cn"], &[], &src, &b);
        *b.fail.borrow_mut() = Some(PolicyErrorKind::Capacity);
        u.on_rule_set_updated(session, "cn");
        let (outcome, warnings) = u.reconcile(false, &src, &b, &mut []);
        assert_eq!(outcome, PolicyOutcome::Settled);
        assert_eq!(warnings, vec!["compile eBPF dynamic policy: compile failed"]);
        let v = u.scope_view(false);
        assert!(!v.retry.needs_retry);
        assert_eq!((v.policy_version, v.expected_version), (1, 2));

        *b.fail.borrow_mut() = Some(PolicyErrorKind::Other);
        u.on_rule_set_updated(session, "cn");
        assert_eq!(u.reconcile(false, &src, &b, &mut []).0, PolicyOutcome::Recoverable);
        assert!(u.scope_view(false).retry.needs_retry);
        // the monitor's retry counts attempts; success clears the retry
        assert_eq!(u.reconcile(true, &src, &b, &mut []).0, PolicyOutcome::Recoverable);
        *b.fail.borrow_mut() = None;
        assert_eq!(u.reconcile(true, &src, &b, &mut []).0, PolicyOutcome::Settled);
        let v = u.scope_view(false);
        assert_eq!(v.retry.retry_count, 2);
        assert!(!v.retry.needs_retry);
        // the deterministic failure bumped the expected version and cleared its fingerprint, so
        // the next successful candidate is version 3 (recordCompileFailureLocked)
        assert_eq!((v.policy_version, v.expected_version), (3, 3));
    }

    #[test]
    fn a_failed_apply_reverts_the_applied_backends() {
        let src = Source::default();
        src.set("cn", &["10.0.0.0/8"]);
        let b = Builder::default();
        let (u, session) = started(&["cn"], &["cn"], &src, &b);
        let (mut tc, mut rw) = (Target::new("TC", true, true), Target::new("packet_rewrite", false, true));
        u.record_initial_backends(&[&tc, &rw]);
        let before = u.confirmed();
        rw.fail_next.set(Some(PolicyErrorKind::Other));
        src.set("cn", &["10.0.0.0/8", "192.0.2.0/24"]);
        u.on_rule_set_updated(session, "cn");
        let (outcome, warnings) = u.reconcile(false, &src, &b, &mut [&mut tc, &mut rw]);
        assert_eq!(outcome, PolicyOutcome::Recoverable);
        assert_eq!(warnings, vec!["update eBPF policy: apply failed"]);
        // TC got the new policy, then the previous one back
        assert_eq!(*tc.applied.borrow(), vec![CompiledPolicy { uid_default_bypass: true, ..Default::default() }; 2]);
        assert_eq!(u.confirmed().local_destinations, before.local_destinations);
        let (l, s) = (u.scope_view(false), u.scope_view(true));
        assert_eq!(l.backends["TC"], BackendVersion { version: 1, known: true });
        assert!(l.retry.needs_retry && s.retry.needs_retry);
        assert_eq!((l.policy_version, l.expected_version), (1, 2));
        // the retry applies the same expected version everywhere
        assert_eq!(u.reconcile(true, &src, &b, &mut [&mut tc, &mut rw]).0, PolicyOutcome::Settled);
        assert_eq!(u.scope_view(true).backends["packet_rewrite"], BackendVersion { version: 2, known: true });
        assert_eq!(u.scope_view(false).policy_version, 2);
    }

    #[test]
    fn a_failed_revert_or_a_rebuild_is_unrecoverable() {
        let src = Source::default();
        let b = Builder::default();
        let (u, session) = started(&["cn"], &[], &src, &b);
        let mut tc = Target::new("TC", true, false);
        tc.fail_revert = true;
        let mut cg = Target::new("cgroup", true, false);
        cg.fail_next.set(Some(PolicyErrorKind::Capacity));
        src.set("cn", &["10.0.0.0/8"]);
        u.on_rule_set_updated(session, "cn");
        let (outcome, warnings) = u.reconcile(false, &src, &b, &mut [&mut tc, &mut cg]);
        assert_eq!(outcome, PolicyOutcome::Unrecoverable);
        assert_eq!(warnings[0], "revert eBPF policy on TC: revert failed");
        // inbound_policy.go:966 E.Cause(err, "eBPF policy left inconsistent on: ", names):
        // the names first, then ": " and the apply error (review P1)
        assert_eq!(warnings[1], "update eBPF policy: eBPF policy left inconsistent on: TC: apply failed");
        let v = u.scope_view(false);
        assert!(v.retry.inconsistent && !v.retry.needs_retry);
        assert!(!v.backends["TC"].known);

        let mut rebuild = Target::new("TC", true, false);
        rebuild.rebuild.set(true);
        u.on_rule_set_updated(session, "cn");
        assert_eq!(u.reconcile(false, &src, &b, &mut [&mut rebuild]).0, PolicyOutcome::Unrecoverable);
    }

    #[test]
    fn dropped_rule_sets_are_unsubscribed_on_commit() {
        let src = Source::default();
        let b = Builder::default();
        let (u, session) = started(&["cn", "ads"], &[], &src, &b);
        u.set_explicit_rule_sets(false, &tags(&["cn"]));
        assert_eq!(u.reconcile(false, &src, &b, &mut []).0, PolicyOutcome::Settled);
        assert_eq!(u.scope_view(false).subscribed, tags(&["cn"]));
        let generation = u.scope_view(false).retry.generation;
        u.on_rule_set_updated(session, "ads");
        assert_eq!(u.scope_view(false).retry.generation, generation);
    }

    #[test]
    fn a_failed_compile_releases_the_new_subscriptions() {
        let src = Source::default();
        let b = Builder::default();
        let u = PolicyUpdater::new(true, false, &tags(&["cn"]), &[]);
        let session = u.start_subscriptions();
        *b.fail.borrow_mut() = Some(PolicyErrorKind::Other);
        assert!(u.prepare_policy_plan(true, &src, &b).is_err());
        u.on_rule_set_updated(session, "cn");
        assert_eq!(u.scope_view(false).retry.generation, 0);
    }
}
