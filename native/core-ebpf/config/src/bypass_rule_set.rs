//! The bypass rule-set runtime of both scopes: each scope refreshes on its own and rewrites the
//! whole destination pass policy of its backends.
//!
//! Ported from reF1nd/sing-box @ e04d310 (v1.15.0-beta.6-reF1nd.1, the core NetProxy ships)
//! `protocol/ebpf/inbound_policy.go`:
//! - `bypassRuleSetState` (:17-30) → [`ScopeState`] (the policy / version half is
//!   [`BypassRuleSetState`], shared with `applyRuleSetPolicyToBackends`);
//! - `ruleSetScope` (:71-76) → [`BypassRuleSetScopes::scope`] with [`rule_set_scope_name`];
//! - `startBypassRuleSets` (:78-99), `stopBypassRuleSets` (:101-106), `startBypassRuleSetWorkerLocked`
//!   (:108-119), `stopBypassRuleSetWorker` (:121-133), `bypassRuleSetWorker` (:135-145) →
//!   [`BypassRuleSets`];
//! - `refreshDirtyRuleSets` (:147-161), `stopBypassRuleSetsLocked` (:162-175), `updateRuleSet`
//!   (:179-193), `retryBypassRuleSetIfNeededLocked` (:195-199), `retryRuleSetLocked` (:203-234),
//!   `refreshRuleSetsLocked` (:242-266), `applyRuleSetPolicyLocked` (:283-294) →
//!   [`BypassRuleSetScopes`]; `applyRuleSetPolicyToBackends` / `revertBypassCIDRBackends`
//!   (:269-337) are [`apply_rule_set_policy_to_backends`]; `compileBypassCIDRDecisions` /
//!   `combineDestinationDecisions` (:339-370) are `action_policy`'s.
//!
//! Decisions (docs/port-baseline-diff.md B1, user ruling: behave as NetProxy):
//! - Only the destination pass decisions change at run time; the compiled action policy
//!   (ports, source CIDR / MAC, force, UID) is fixed at start (the pinned core never calls
//!   sing-ebpf `UpdatePolicy`).
//! - A failed refresh always sets `needsRetry` (:155) and a failed retry stays recoverable unless a
//!   backend `RequiresRebuild` (:225-229). The pinned core has no deterministic-error class
//!   (`isDeterministicPolicyError` is 8fcc403 only), so a capacity error is retried every round,
//!   not settled; only `RequiresRebuild` stops the retries.
//! - Concord has no rule-set objects: a scope's rule sets are rule-provider tags, `ExtractIPSet` /
//!   `IncRef` + `RegisterCallback` / `UnregisterCallback` + `DecRef` are the host's
//!   ([`BypassRuleSetHost`]); the startup warning names a rule-provider (docs/port-review-policy-update.md
//!   P6).
//! - The worker's wake is a one-slot flag like the `make(chan struct{}, 1)` of inbound.go:361; a stop
//!   that races a pending wake ends the worker (Go's `select` picks either).

use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;

use crate::action_policy::{combine_destination_decisions, compile_bypass_cidr_decisions};
use crate::policy::CidrDecision;
use crate::prefix::Prefix;
use crate::ruleset::{apply_rule_set_policy_to_backends, rule_set_scope_name, BypassRuleSetState, PolicyBackend};
use crate::ruleset_retry::PolicyOutcome;

/// What a scope reaches outside itself (the `Inbound` fields inbound_policy.go uses).
pub trait BypassRuleSetHost {
    /// `ruleSet.ExtractIPSet()` flattened by `ipSet.Prefixes()` (:245-252). A provider the host no
    /// longer has reads as empty.
    fn extract_ip_set(&mut self, tag: &str) -> Vec<Prefix>;
    /// `ruleSet.IncRef()` + `RegisterCallback(updateRuleSet(shared))` (:86-87).
    fn subscribe(&mut self, _shared: bool, _tag: &str) {}
    /// `UnregisterCallback` + `DecRef` (:168-169).
    fn unsubscribe(&mut self, _shared: bool, _tag: &str) {}
    /// `policyBackends(shared)` (:49-69): local → TC, cgroup; shared → TC, packet_rewrite; only the
    /// enabled, running ones, in that order.
    fn policy_backends(&mut self, shared: bool) -> Vec<&mut dyn PolicyBackend>;
    /// `sharedDestinationPolicy.Store(&policy)` (:287-292), before the backends are looked up.
    fn publish_shared_destination_policy(&mut self, _policy: &[CidrDecision]) {}
    /// `i.logger.Warn` (:248).
    fn warn(&mut self, line: String);
    /// `i.policyWarnings.warn` (:156, :224, :311): the inbound's warning limiter.
    fn policy_warn(&mut self, line: String);
    /// `i.notifyTCInterfaceUpdate()` (:158).
    fn notify_tc_interface_update(&mut self);
}

/// inbound_policy.go:17-30 `bypassRuleSetState` for one scope.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScopeState {
    /// The scope's explicit `bypass-rule-set` providers.
    pub rule_sets: Vec<String>,
    /// `localInitialDestinations` / `sharedInitialDestinations` (:73-75).
    pub initial: Vec<CidrDecision>,
    pub started: bool,
    /// policy, expectedPolicy, policyVersion, expectedVersion, inconsistent, per-backend versions.
    pub policy: BypassRuleSetState,
    pub retry_count: u64,
    pub generation: u64,
    pub applied_generation: u64,
    pub dirty: bool,
    pub needs_retry: bool,
}

/// `tcSharedRewriteOutcome` order (interface_retry.go:38-47): Settled < Recoverable < Unrecoverable.
fn rank(outcome: PolicyOutcome) -> u8 {
    match outcome {
        PolicyOutcome::Settled => 1,
        PolicyOutcome::Recoverable => 2,
        PolicyOutcome::Unrecoverable => 3,
    }
}

/// Both scopes behind `bypassRuleSetAccess`: every method here is a `...Locked` function.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BypassRuleSetScopes {
    pub local: ScopeState,
    pub shared: ScopeState,
}

impl BypassRuleSetScopes {
    pub fn new(local: ScopeState, shared: ScopeState) -> Self {
        Self { local, shared }
    }

    /// inbound_policy.go:71-76 `ruleSetScope`.
    pub fn scope(&mut self, shared: bool) -> (&mut ScopeState, &'static str) {
        let name = rule_set_scope_name(shared);
        if shared {
            (&mut self.shared, name)
        } else {
            (&mut self.local, name)
        }
    }

    /// inbound_policy.go:78-99 `startBypassRuleSets` without the worker: local then shared; a
    /// started scope is skipped; a failed startup refresh stops every started scope and returns.
    pub fn start(&mut self, host: &mut dyn BypassRuleSetHost) -> crate::Result<()> {
        for shared in [false, true] {
            let (state, _) = self.scope(shared);
            if state.started {
                continue;
            }
            for tag in state.rule_sets.clone() {
                host.subscribe(shared, &tag);
            }
            let (state, _) = self.scope(shared);
            state.started = true;
            if let Err(err) = self.refresh(shared, true, host) {
                self.stop(host);
                return Err(err);
            }
        }
        Ok(())
    }

    /// inbound_policy.go:162-175 `stopBypassRuleSetsLocked`.
    pub fn stop(&mut self, host: &mut dyn BypassRuleSetHost) {
        for shared in [false, true] {
            let (state, _) = self.scope(shared);
            if !state.started {
                continue;
            }
            for tag in state.rule_sets.clone() {
                host.unsubscribe(shared, &tag);
            }
            let (state, _) = self.scope(shared);
            state.started = false;
        }
    }

    /// :112-114: the worker runs only when a scope has rule sets.
    pub fn has_rule_sets(&self) -> bool {
        !self.local.rule_sets.is_empty() || !self.shared.rule_sets.is_empty()
    }

    /// inbound_policy.go:179-193 `updateRuleSet` (the rule-set callback), the locked part: a new
    /// generation and dirty; returns whether to wake the worker (a scope that is not started ignores
    /// the callback).
    pub fn update_rule_set(&mut self, shared: bool) -> bool {
        let (state, _) = self.scope(shared);
        if !state.started {
            return false;
        }
        state.generation += 1;
        state.dirty = true;
        true
    }

    /// inbound_policy.go:147-161 `refreshDirtyRuleSets`: each started, dirty scope is refreshed; a
    /// failure leaves the retry to the interface loop (`needsRetry`), warns
    /// `refresh <scope>.bypass-rule-set: <err>` and wakes the loop.
    /// Returns whether a refresh failed.
    pub fn refresh_dirty(&mut self, host: &mut dyn BypassRuleSetHost) -> bool {
        let mut failed = false;
        for shared in [false, true] {
            let (state, name) = self.scope(shared);
            if !state.started || !state.dirty {
                continue;
            }
            state.dirty = false;
            if let Err(err) = self.refresh(shared, false, host) {
                let (state, _) = self.scope(shared);
                state.needs_retry = true;
                host.policy_warn(format!("refresh {name}: {err}"));
                host.notify_tc_interface_update();
                failed = true;
            }
        }
        failed
    }

    /// The contract of `core-ebpf-tc::monitor::UpdaterRuleSet::reconcile` (ext's `PolicyRuleSet`):
    /// `is_retry = false` is the worker's `refreshDirtyRuleSets` (:147-161; a failure reads
    /// `Recoverable`, so `refresh_dirty_rule_sets` wakes the loop), `true` the loop's
    /// `retryBypassRuleSetIfNeededLocked` (:195-199). A host driven this way leaves
    /// `notify_tc_interface_update` to the tc side.
    pub fn reconcile(&mut self, is_retry: bool, host: &mut dyn BypassRuleSetHost) -> PolicyOutcome {
        if is_retry {
            self.retry_if_needed(host)
        } else if self.refresh_dirty(host) {
            PolicyOutcome::Recoverable
        } else {
            PolicyOutcome::Settled
        }
    }

    /// inbound_policy.go:195-199 `retryBypassRuleSetIfNeededLocked`: both scopes, local first, the
    /// worse outcome.
    pub fn retry_if_needed(&mut self, host: &mut dyn BypassRuleSetHost) -> PolicyOutcome {
        let local = self.retry(false, host);
        let shared = self.retry(true, host);
        if rank(shared) > rank(local) {
            shared
        } else {
            local
        }
    }

    /// inbound_policy.go:200-202 `retryLocalBypassRuleSetIfNeededLocked`.
    pub fn retry_local_if_needed(&mut self, host: &mut dyn BypassRuleSetHost) -> PolicyOutcome {
        self.retry(false, host)
    }

    fn requires_rebuild(host: &mut dyn BypassRuleSetHost, shared: bool) -> bool {
        host.policy_backends(shared).iter().any(|b| b.requires_rebuild())
    }

    /// inbound_policy.go:203-234 `retryRuleSetLocked`.
    pub fn retry(&mut self, shared: bool, host: &mut dyn BypassRuleSetHost) -> PolicyOutcome {
        let (state, name) = self.scope(shared);
        if !state.started {
            return PolicyOutcome::Settled;
        }
        if Self::requires_rebuild(host, shared) {
            self.scope(shared).0.needs_retry = false;
            return PolicyOutcome::Unrecoverable;
        }
        let (state, _) = self.scope(shared);
        if !state.needs_retry {
            return PolicyOutcome::Settled;
        }
        state.retry_count += 1;
        if let Err(err) = self.refresh(shared, false, host) {
            host.policy_warn(format!("retry {name}: {err}"));
            if Self::requires_rebuild(host, shared) {
                self.scope(shared).0.needs_retry = false;
                return PolicyOutcome::Unrecoverable;
            }
            return PolicyOutcome::Recoverable;
        }
        self.scope(shared).0.needs_retry = false;
        PolicyOutcome::Settled
    }

    /// inbound_policy.go:242-266 `refreshRuleSetsLocked`: the scope's rule-set prefixes as canonical
    /// pass decisions on top of its initial destinations, applied to its backends; the applied
    /// generation moves only on success.
    pub fn refresh(&mut self, shared: bool, startup: bool, host: &mut dyn BypassRuleSetHost) -> crate::Result<()> {
        let (state, name) = self.scope(shared);
        let mut prefixes = Vec::new();
        for tag in state.rule_sets.clone() {
            let ip_set = host.extract_ip_set(&tag);
            if startup && ip_set.is_empty() {
                host.warn(format!("{name}: no destination IP CIDR rules found in rule-provider: {tag}"));
            }
            prefixes.extend(ip_set);
        }
        let dynamic = compile_bypass_cidr_decisions(&prefixes);
        let (state, _) = self.scope(shared);
        let policy = combine_destination_decisions(&state.initial, &dynamic)?;
        self.apply(shared, &policy, host)?;
        let (state, _) = self.scope(shared);
        state.applied_generation = state.generation;
        Ok(())
    }

    /// inbound_policy.go:283-294 `applyRuleSetPolicyLocked`: the shared scope publishes its policy
    /// before the backends are looked up.
    pub fn apply(
        &mut self,
        shared: bool,
        policy: &[CidrDecision],
        host: &mut dyn BypassRuleSetHost,
    ) -> crate::Result<()> {
        if shared {
            host.publish_shared_destination_policy(policy);
        }
        let (state, name) = self.scope(shared);
        let mut warnings = Vec::new();
        let result = {
            let mut targets = host.policy_backends(shared);
            apply_rule_set_policy_to_backends(&mut state.policy, name, policy, &mut targets, |w| warnings.push(w))
        };
        for line in warnings {
            host.policy_warn(line);
        }
        result
    }
}

#[derive(Default)]
struct Signal {
    /// one buffered wake (`policyWake`, capacity 1)
    pending: bool,
    /// bumped by every worker stop (`policyCancel`)
    epoch: u64,
}

struct Shared<H> {
    /// `bypassRuleSetAccess`
    locked: Mutex<(BypassRuleSetScopes, H)>,
    signal: Mutex<Signal>,
    cv: Condvar,
    /// `policyCancel` / `policyDone`
    worker: Mutex<Option<(u64, JoinHandle<()>)>>,
}

/// r13 ②: how [`BypassRuleSets`] spawns its worker thread (`std::thread::Builder::spawn` in
/// production): the thread's name and its body.
pub(crate) type SpawnWorker<'a> =
    dyn Fn(&str, Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<JoinHandle<()>> + 'a;

/// The scopes, their host and the rule-set worker (inbound_policy.go:78-193).
pub struct BypassRuleSets<H: BypassRuleSetHost + Send + 'static> {
    shared: Arc<Shared<H>>,
}

impl<H: BypassRuleSetHost + Send + 'static> Clone for BypassRuleSets<H> {
    fn clone(&self) -> Self {
        Self { shared: self.shared.clone() }
    }
}

impl<H: BypassRuleSetHost + Send + 'static> BypassRuleSets<H> {
    pub fn new(scopes: BypassRuleSetScopes, host: H) -> Self {
        Self {
            shared: Arc::new(Shared {
                locked: Mutex::new((scopes, host)),
                signal: Mutex::new(Signal::default()),
                cv: Condvar::new(),
                worker: Mutex::new(None),
            }),
        }
    }

    /// `bypassRuleSetAccess.Lock()`: the scopes and the host, for the interface loop's retry and
    /// for diagnostics.
    pub fn lock(&self) -> MutexGuard<'_, (BypassRuleSetScopes, H)> {
        self.shared.locked.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// inbound_policy.go:78-99 `startBypassRuleSets`, then `startBypassRuleSetWorkerLocked`.
    pub fn start(&self) -> crate::Result<()> {
        self.start_with(&|name, work| std::thread::Builder::new().name(name.into()).spawn(work))
    }

    /// r13 ②: [`Self::start`] with the worker thread's spawner (tests make it fail).
    ///
    /// Decision: a worker that cannot be spawned (EAGAIN / ENOMEM from `pthread_create`) is a
    /// start error, not a panic: the scopes just started are stopped again (their rule-set
    /// subscriptions released) and the error goes back to the listener, whose start then rolls
    /// back as for any other step. Reference: sing-box e04d310 inbound_policy.go:89-93 (a failed
    /// startup refresh `stopBypassRuleSetsLocked()` and returns the error); Go's `go` statement
    /// (:118) cannot fail, and NetProxy dfa0788 has no bypass rule-set worker (no counterpart), so
    /// the spawn failure takes the refresh failure's path. Reason: the `expect` panicked inside
    /// the listener's start, with no `catch_unwind`, so nothing rolled the start back and the
    /// self-bypass slot could stay claimed.
    pub(crate) fn start_with(&self, spawn: &SpawnWorker<'_>) -> crate::Result<()> {
        let mut guard = self.lock();
        let (scopes, host) = &mut *guard;
        scopes.start(host)?;
        let has_rule_sets = scopes.has_rule_sets();
        if let Err(err) = self.start_worker_locked(has_rule_sets, spawn) {
            scopes.stop(host);
            return Err(err);
        }
        Ok(())
    }

    /// inbound_policy.go:108-119: one worker at a time, none without rule sets.
    fn start_worker_locked(&self, has_rule_sets: bool, spawn: &SpawnWorker<'_>) -> crate::Result<()> {
        let mut worker = self.shared.worker.lock().unwrap_or_else(|e| e.into_inner());
        if worker.is_some() || !has_rule_sets {
            return Ok(());
        }
        let epoch = self.shared.signal.lock().unwrap_or_else(|e| e.into_inner()).epoch;
        let shared = self.shared.clone();
        let handle = spawn("ebpf-bypass-rule-set", Box::new(move || Self::worker(shared, epoch)))
            .map_err(|e| crate::Error::new(format!("start bypass rule-set worker: {e}")))?;
        *worker = Some((epoch, handle));
        Ok(())
    }

    /// inbound_policy.go:135-145 `bypassRuleSetWorker`.
    fn worker(shared: Arc<Shared<H>>, epoch: u64) {
        loop {
            {
                let mut signal = shared.signal.lock().unwrap_or_else(|e| e.into_inner());
                while !signal.pending && signal.epoch == epoch {
                    signal = shared.cv.wait(signal).unwrap_or_else(|e| e.into_inner());
                }
                if signal.epoch != epoch {
                    return;
                }
                signal.pending = false;
            }
            let mut guard = shared.locked.lock().unwrap_or_else(|e| e.into_inner());
            let (scopes, host) = &mut *guard;
            scopes.refresh_dirty(host);
        }
    }

    /// inbound_policy.go:179-193 `updateRuleSet`: the provider callback; never blocks on the
    /// refresh.
    pub fn update_rule_set(&self, shared: bool) {
        let wake = self.lock().0.update_rule_set(shared);
        if wake {
            self.wake();
        }
    }

    /// `select { case i.policyWake <- struct{}{}: default: }` (:189-192).
    fn wake(&self) {
        self.shared.signal.lock().unwrap_or_else(|e| e.into_inner()).pending = true;
        self.shared.cv.notify_all();
    }

    /// inbound_policy.go:195-199, called by the interface loop's health check.
    pub fn retry_if_needed(&self) -> PolicyOutcome {
        let mut guard = self.lock();
        let (scopes, host) = &mut *guard;
        scopes.retry_if_needed(host)
    }

    /// inbound_policy.go:121-133 `stopBypassRuleSetWorker`: cancel, then wait for the worker with
    /// the scopes unlocked.
    pub fn stop_worker(&self) {
        let taken = self.shared.worker.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some((_, handle)) = taken {
            self.shared.signal.lock().unwrap_or_else(|e| e.into_inner()).epoch += 1;
            self.shared.cv.notify_all();
            let _ = handle.join();
        }
    }

    /// inbound_policy.go:101-106 `stopBypassRuleSets`.
    pub fn stop(&self) {
        self.stop_worker();
        let mut guard = self.lock();
        let (scopes, host) = &mut *guard;
        scopes.stop(host);
    }

    /// Whether the worker runs (tests, diagnostics).
    pub fn worker_running(&self) -> bool {
        self.shared.worker.lock().unwrap_or_else(|e| e.into_inner()).is_some()
    }
}

#[cfg(test)]
#[path = "bypass_rule_set_tests.rs"]
mod tests;
