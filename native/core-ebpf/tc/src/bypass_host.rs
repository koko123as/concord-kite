//! The bypass rule sets as the TC interface loop reaches them (N1c): the host of
//! [`core_ebpf_config::bypass_rule_set::BypassRuleSets`] and its place in the loop's round.
//!
//! reF1nd/sing-box @ e04d310 `protocol/ebpf/inbound_policy.go` keeps the rule sets on the inbound:
//! their worker (`bypassRuleSetWorker`, :135-145) refreshes a changed set and, on failure, warns
//! through `i.policyWarnings` and wakes the interface loop (`refreshDirtyRuleSets`, :147-161); the
//! loop's update round retries a failed set (`interface_reconcile.go:95-96` →
//! `retryBypassRuleSetIfNeededLocked`, :195-199). [`RuleSetHost`] is that inbound for one listener.
//!
//! Review §42 (docs/port-review-round5.md), the three points this module settles:
//! 1. One wake per failed refresh. Decision: the worker's own `notify_tc_interface_update`
//!    (inbound_policy.go:158) is the only one; the loop never runs the worker's refresh, so
//!    `monitor::refresh_dirty_rule_sets`' `notify_update` is not used with these rule sets. Reason:
//!    it is the pinned call site, and the worker runs whether or not the loop does (the wake is
//!    dropped while the loop is not active, interface_events.go:302-312, see [`NotifySlot`]).
//! 2. One warning limiter. Every `policy_warn` line goes through the inbound's
//!    [`WarningLimiter`] (inbound.go:106 `policyWarnings`), the same `Arc` the loop gets, so the
//!    worker's and the loop's lines share its 10 s window.
//! 3. No `Interfaces` lock in the loop's retry. The round calls [`UpdaterRuleSet::reconcile`] with
//!    `lifecycleAccess` (ext `Interfaces`) held, as `updateTCInterfaces` does; the retry takes only
//!    `bypassRuleSetAccess` (the [`BypassRuleSets`] mutex) and reaches its backends through
//!    [`RuleSetHost`]'s own list, never through `Interfaces`.

use std::sync::{Arc, Mutex};

use core_ebpf_config::bypass_rule_set::{BypassRuleSetHost, BypassRuleSets};
use core_ebpf_config::policy::CidrDecision;
use core_ebpf_config::prefix::Prefix;
use core_ebpf_config::ruleset::PolicyBackend;
use core_ebpf_config::ruleset_retry::PolicyOutcome;
use core_ebpf_config::warning_limiter::WarningLimiter;

use crate::monitor::{policy_warning, UpdaterRuleSet};

/// `notifyTCInterfaceUpdate` (interface_events.go:302-312): the running loop's update notifier,
/// empty while no loop runs, when the wake is dropped.
#[derive(Clone, Default)]
pub struct NotifySlot(Arc<Mutex<Option<Arc<dyn Fn() + Send + Sync>>>>);

impl NotifySlot {
    /// The loop started (`state.updates` set).
    pub fn set(&self, notify: Arc<dyn Fn() + Send + Sync>) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(notify);
    }

    /// The loop stopped.
    pub fn clear(&self) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    pub fn notify(&self) {
        let notify = self.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(notify) = notify {
            notify();
        }
    }
}

/// A policy backend the rule sets write (`bypassPolicyBackend`, inbound_policy.go:36-42).
pub type SharedPolicyBackend = Box<dyn PolicyBackend + Send>;

/// `policyBackends(shared)` (inbound_policy.go:49-69) as the inbound evaluates it: on every
/// lookup, from the backends running at that moment (`i.tcBackend()`, `i.cgroupBackendInstance()`,
/// `i.sharedRewriteInstance()`), so a rebuilt backend is the one written next.
pub type BackendProvider = Box<dyn FnMut(bool) -> Vec<SharedPolicyBackend> + Send>;

/// The inbound fields inbound_policy.go uses, for one listener.
pub struct RuleSetHost {
    /// `ruleSet.ExtractIPSet()` of a rule provider (empty when the provider is gone).
    pub extract: Box<dyn FnMut(&str) -> Vec<Prefix> + Send>,
    /// `policyBackends(false)` / `policyBackends(true)` (:49-69): the last lookup's lists. In
    /// production [`Self::backends`] fills them (TC from the current backend,
    /// [`crate::destination_backend::rule_set_backend_provider`]; cgroup / packet-rewrite once B1c /
    /// B1d wire them); never reached through ext's `Interfaces` (§42 ③).
    pub local_backends: Vec<SharedPolicyBackend>,
    pub shared_backends: Vec<SharedPolicyBackend>,
    /// When set, every `policy_backends(shared)` replaces that scope's list with what it returns
    /// (B2d: the backends are looked up dynamically, :49-69).
    pub backends: Option<BackendProvider>,
    /// `sharedDestinationPolicy` (:287-292).
    pub shared_destination_policy: Arc<Mutex<Vec<CidrDecision>>>,
    /// `i.logger.Warn`.
    pub log_warn: Arc<dyn Fn(String) + Send + Sync>,
    /// `i.policyWarnings`, shared with the interface loop (§42 ②).
    pub policy_warnings: Arc<WarningLimiter>,
    /// `i.notifyTCInterfaceUpdate` (§42 ①).
    pub notify: NotifySlot,
}

impl RuleSetHost {
    pub fn new(
        extract: Box<dyn FnMut(&str) -> Vec<Prefix> + Send>,
        log_warn: Arc<dyn Fn(String) + Send + Sync>,
        policy_warnings: Arc<WarningLimiter>,
        notify: NotifySlot,
    ) -> Self {
        Self {
            extract,
            local_backends: Vec::new(),
            shared_backends: Vec::new(),
            backends: None,
            shared_destination_policy: Arc::default(),
            log_warn,
            policy_warnings,
            notify,
        }
    }
}

impl BypassRuleSetHost for RuleSetHost {
    fn extract_ip_set(&mut self, tag: &str) -> Vec<Prefix> {
        (self.extract)(tag)
    }
    fn policy_backends(&mut self, shared: bool) -> Vec<&mut dyn PolicyBackend> {
        let current = self.backends.as_mut().map(|provider| provider(shared));
        let list = if shared { &mut self.shared_backends } else { &mut self.local_backends };
        if let Some(current) = current {
            *list = current;
        }
        list.iter_mut().map(|b| &mut **b as &mut dyn PolicyBackend).collect()
    }
    fn publish_shared_destination_policy(&mut self, policy: &[CidrDecision]) {
        *self.shared_destination_policy.lock().unwrap_or_else(|e| e.into_inner()) = policy.to_vec();
    }
    fn warn(&mut self, line: String) {
        (self.log_warn)(line);
    }
    fn policy_warn(&mut self, line: String) {
        let log = self.log_warn.clone();
        policy_warning(&self.policy_warnings, &line, |l| log(l));
    }
    fn notify_tc_interface_update(&mut self) {
        self.notify.notify();
    }
}

/// The rule sets as the loop's rule-set component. `reconcile(true)` is the round's
/// `retryBypassRuleSetIfNeededLocked`; its WARN lines go through the host's limiter, which is the
/// loop's (`warnings` is the same limiter's sink, so it is not used twice). `reconcile(false)` is
/// the worker's refresh, which the loop does not call (§42 ①).
pub struct LoopRuleSets(pub BypassRuleSets<RuleSetHost>);

impl UpdaterRuleSet for LoopRuleSets {
    fn reconcile(&mut self, is_retry: bool, _warnings: &mut dyn FnMut(String)) -> PolicyOutcome {
        if is_retry {
            return self.0.retry_if_needed();
        }
        let mut guard = self.0.lock();
        let (scopes, host) = &mut *guard;
        scopes.reconcile(false, host)
    }
}

#[cfg(test)]
#[path = "bypass_host_tests.rs"]
mod tests;
