//! The shared packet-rewrite backend as a target of the shared bypass rule sets (B6 PB):
//! `policyBackends(true)`'s `packet_rewrite` entry.
//!
//! sing-box reF1nd @e04d310 `protocol/ebpf/inbound_policy.go:49-69 (policyBackends)`,
//! `:303-330 (applyRuleSetPolicyToBackends)`; sing-ebpf `internal/core/
//! shared_network_policy_runtime.go:160-168 (UpdateDestinationDecisions)`,
//! `shared_network_backend.go:556-572 (RequiresRebuild, IsClosed)`.
//!
//! Behaviour list (one test each, in `shared_destination_backend_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | PB1 | the target is named `packet_rewrite`; apply is UpdateDestinationDecisions with the LPM gate, its changed flag dropped and its error the text; RequiresRebuild is the backend's | inbound_policy.go:57, 310-314 |
//! | PB2 | listed only for the shared scope, only when the shared data plane is packet_rewrite and a backend is current (a closed one is not) | inbound_policy.go:55-59 |
//!
//! Decision (推断): PB2's current backend is the one the shared rewrite's factory last prepared,
//! held apart from the interface lock (as the TC backend's own slot, review §113); a closed one
//! stands for `sharedRewriteInstance() == nil` / `Backend() == nil` after the close.

use std::sync::Arc;

use core_ebpf_config::policy::CidrDecision;
use core_ebpf_config::ruleset::PolicyBackend;

use crate::bypass_host::SharedPolicyBackend;
use crate::destination_backend::LpmGate;
use crate::shared_backend_ops::SharedFlowBackend;

/// PB1: inbound_policy.go:57 `bypassPolicyBackend{"packet_rewrite", ...}`.
pub struct SharedRewriteDestinationBackend {
    backend: Arc<dyn SharedFlowBackend>,
    lpm: LpmGate,
}

impl SharedRewriteDestinationBackend {
    pub fn new(backend: Arc<dyn SharedFlowBackend>, lpm: LpmGate) -> Self {
        Self { backend, lpm }
    }
}

impl PolicyBackend for SharedRewriteDestinationBackend {
    fn name(&self) -> &str {
        "packet_rewrite"
    }
    fn apply(&mut self, policy: &[CidrDecision]) -> Result<(), String> {
        self.backend.update_destination_decisions(policy, &self.lpm).map(|_| ()).map_err(|e| e.message)
    }
    fn requires_rebuild(&self) -> bool {
        self.backend.requires_rebuild()
    }
}

/// PB2: inbound_policy.go:55-59.
pub fn shared_rewrite_policy_backends(
    backend: Option<Arc<dyn SharedFlowBackend>>,
    shared: bool,
    shared_rewrite_enabled: bool,
) -> Vec<SharedPolicyBackend> {
    shared_rewrite_policy_backends_with_lpm_gate(backend, shared, shared_rewrite_enabled, crate::process_lpm_check)
}

/// [`shared_rewrite_policy_backends`] with the LPM gate given (tests).
pub fn shared_rewrite_policy_backends_with_lpm_gate(
    backend: Option<Arc<dyn SharedFlowBackend>>,
    shared: bool,
    shared_rewrite_enabled: bool,
    lpm: LpmGate,
) -> Vec<SharedPolicyBackend> {
    match backend {
        Some(b) if shared && shared_rewrite_enabled && !b.is_closed() => {
            vec![Box::new(SharedRewriteDestinationBackend::new(b, lpm))]
        }
        _ => Vec::new(),
    }
}

#[cfg(test)]
#[path = "shared_destination_backend_tests.rs"]
mod tests;
