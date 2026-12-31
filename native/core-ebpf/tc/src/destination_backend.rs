//! W3: the bypass rule sets' TC target (sing-box @e04d310 `protocol/ebpf/inbound_policy.go`
//! `bypassPolicyBackend{"TC", backend.Update{Local,Shared}DestinationDecisions,
//! backend.RequiresRebuild, …}`, :36-42, 49-69) and the bypass tries a TC object hands the backend
//! for it (sing-ebpf @57b271b `tc.go:1121-1133`, `b.runtime.maps[ipv4MapName]` / `[ipv6MapName]`).
//!
//! The backend half (record, flags, rollback) is [`crate::backend::TcBackend::update_destination_decisions`]
//! over [`crate::policy::update_destination_decisions`]. Behaviour list W1–W14:
//! docs/next-gaps/07-w3-behaviour-list.md; tests in `backend_destination_tests.rs`.

use std::sync::Arc;

use core_ebpf_config::policy::CidrDecision;
use core_ebpf_config::prefix::Prefix;
use core_ebpf_config::ruleset::{PolicyBackend, PrefixMapError, PrefixSetMap};

use crate::backend::TcBackend;
use crate::bypass_host::{BackendProvider, SharedPolicyBackend};
use crate::policy::DestinationScope;
use crate::tc_start::CurrentTcBackend;
use crate::TcError;

/// One scope's two bypass tries as the object holds them (`maps[name]`): `None` is a map the
/// object lacks, a nil `*Map` upstream (W10).
#[derive(Default)]
pub struct DestinationTrieMaps {
    pub ipv4: Option<Box<dyn PrefixSetMap + Send>>,
    pub ipv6: Option<Box<dyn PrefixSetMap + Send>>,
}

/// A trie that cannot be written: a map the object lacks (`replaceCIDRPolicyMap`'s `mapInstance ==
/// nil` → `errBackendClosed`, policy_runtime.go:197-199, map.go:417), or one whose descriptor could
/// not be taken (its error). Reached only when the update has entries to add or remove, as upstream
/// checks nil only after the delta (W10).
pub(crate) struct UnavailableTrie(pub(crate) String);

impl UnavailableTrie {
    pub(crate) fn missing() -> Self {
        Self(TcError::closed().message)
    }
}

impl PrefixSetMap for UnavailableTrie {
    fn capacity(&self) -> u32 {
        0
    }
    fn insert(&mut self, _: &Prefix, _: bool) -> Result<(), PrefixMapError> {
        Err(PrefixMapError::Other(self.0.clone()))
    }
    fn delete(&mut self, _: &Prefix) -> Result<(), PrefixMapError> {
        Err(PrefixMapError::Other(self.0.clone()))
    }
}

/// A scope's tries ready for the write: absent maps and a failed lookup become [`UnavailableTrie`].
pub(crate) fn writable_tries(
    found: Result<DestinationTrieMaps, TcError>,
) -> (Box<dyn PrefixSetMap + Send>, Box<dyn PrefixSetMap + Send>) {
    match found {
        Ok(DestinationTrieMaps { ipv4, ipv6 }) => (
            ipv4.unwrap_or_else(|| Box::new(UnavailableTrie::missing())),
            ipv6.unwrap_or_else(|| Box::new(UnavailableTrie::missing())),
        ),
        Err(e) => (Box::new(UnavailableTrie(e.message.clone())), Box::new(UnavailableTrie(e.message))),
    }
}

/// W12: `bypassPolicyBackend` for the TC backend of one scope. The version state is the rule
/// sets' (`BypassRuleSetState.backends["TC"]`), kept across backends (W13).
pub struct TcDestinationBackend {
    backend: Arc<TcBackend>,
    scope: DestinationScope,
    /// `checkLPMTriePolicyCompatibility` ([`crate::process_lpm_check`] in production).
    lpm: LpmGate,
}

/// The LPM gate an apply runs (W2), as a plain function so the target stays `Send`.
pub type LpmGate = fn(&str, usize) -> Result<(), String>;

impl TcDestinationBackend {
    pub fn new(backend: Arc<TcBackend>, scope: DestinationScope) -> Self {
        Self::with_lpm_gate(backend, scope, crate::process_lpm_check)
    }

    pub fn with_lpm_gate(backend: Arc<TcBackend>, scope: DestinationScope, lpm: LpmGate) -> Self {
        Self { backend, scope, lpm }
    }

    pub fn scope(&self) -> DestinationScope {
        self.scope
    }
}

impl PolicyBackend for TcDestinationBackend {
    fn name(&self) -> &str {
        "TC"
    }
    /// `UpdateLocalDestinationDecisions` / `UpdateSharedDestinationDecisions`; the changed flag is
    /// dropped as `applyRuleSetPolicyToBackends` does (`if _, err := backend.apply(policy)`).
    fn apply(&mut self, policy: &[CidrDecision]) -> Result<(), String> {
        self.backend.update_destination_decisions_with(self.scope, policy, &self.lpm).map(|_| ()).map_err(|e| e.message)
    }
    fn requires_rebuild(&self) -> bool {
        self.backend.requires_rebuild()
    }
}

/// W12: the TC entry of `policyBackends(shared)` (inbound_policy.go:52-54, 61-63): listed when the
/// scope's data plane is socket_assign (`enabled`: `localSocketAssignEnabled` /
/// `sharedSocketAssignEnabled`, inbound.go:198-212) and a TC backend is current. The caller puts it
/// first in the scope's list (before cgroup / packet_rewrite) and evaluates this on every lookup,
/// so a rebuilt backend is the one written next (W13).
pub fn tc_policy_backends(
    backend: Option<Arc<TcBackend>>,
    scope: DestinationScope,
    enabled: bool,
) -> Vec<SharedPolicyBackend> {
    tc_policy_backends_with_lpm_gate(backend, scope, enabled, crate::process_lpm_check)
}

/// [`tc_policy_backends`] with the LPM gate given (tests).
pub fn tc_policy_backends_with_lpm_gate(
    backend: Option<Arc<TcBackend>>,
    scope: DestinationScope,
    enabled: bool,
    lpm: LpmGate,
) -> Vec<SharedPolicyBackend> {
    match backend {
        Some(b) if enabled => vec![Box::new(TcDestinationBackend::with_lpm_gate(b, scope, lpm))],
        _ => Vec::new(),
    }
}

/// A scope's targets after TC (`policyBackends`: cgroup for the local scope, packet_rewrite for
/// the shared one, inbound_policy.go:55-59, 64-66); empty until B1c / B1d wire those backends.
pub type LaterPolicyBackends = Box<dyn FnMut(bool) -> Vec<SharedPolicyBackend> + Send>;

/// R1–R7 (docs/next-gaps/07, W3 接线): `policyBackends(shared)` (inbound_policy.go:49-69) as the
/// rule sets' [`crate::bypass_host::RuleSetHost::backends`]. Each lookup reads the current TC
/// backend (`i.tcBackend()`, lifecycle_resources.go:50-57) from `current` alone, never through the
/// interface lock (review §113), and lists it first, before `later` (cgroup / packet_rewrite), when
/// that scope's data plane is socket_assign (`local_socket_assign` / `shared_socket_assign`,
/// inbound.go:198-212).
pub fn rule_set_backend_provider(
    current: CurrentTcBackend,
    local_socket_assign: bool,
    shared_socket_assign: bool,
    later: LaterPolicyBackends,
) -> BackendProvider {
    rule_set_backend_provider_with_lpm_gate(
        current,
        local_socket_assign,
        shared_socket_assign,
        later,
        crate::process_lpm_check,
    )
}

/// [`rule_set_backend_provider`] with the LPM gate given (tests).
pub fn rule_set_backend_provider_with_lpm_gate(
    current: CurrentTcBackend,
    local_socket_assign: bool,
    shared_socket_assign: bool,
    mut later: LaterPolicyBackends,
    lpm: LpmGate,
) -> BackendProvider {
    Box::new(move |shared| {
        let (scope, enabled) = if shared {
            (DestinationScope::Shared, shared_socket_assign)
        } else {
            (DestinationScope::Local, local_socket_assign)
        };
        // `current.get()` takes and drops CurrentTcBackend's lock before `later` runs
        let mut targets = tc_policy_backends_with_lpm_gate(current.get(), scope, enabled, lpm);
        targets.extend(later(shared));
        targets
    })
}
