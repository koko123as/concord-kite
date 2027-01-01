//! The selection registry helpers of sing-ebpf @57b271b `internal/core/selection.go` the backends
//! share: probe status, rejections recorded into a registry, the batch / consume command
//! selections and the four policy batch selections. The model itself is
//! [`core_ebpf_selfbypass::selection`] (`internal/selection/model.go`).
//!
//! Behaviour list (each has a test in `selection_registry_tests.rs`):
//! | id | behaviour | upstream |
//! |----|-----------|----------|
//! | SR1 | a probe reads `pass` when supported, `fail` otherwise | selection.go:44-49 |
//! | SR2 | a rejection is recorded on the named entry, created empty when missing (`rejectBackend` / `cgroupRuntime.rejectSelection`); the error is its rendered text, none is a nil error | selection.go:51-58, :186-193 |
//! | SR3 | a batch command's selection: requested `batch` at stage `operation`, probe `unknown`; unverified and unselected until a command answered; `batch` once supported; `per_key` with one `batch` / `batch_unavailable` rejection once unsupported | selection.go:174-184 |
//! | SR4 | a consume command's selection: requested `lookup_and_delete`; unverified until answered; `lookup_and_delete` once supported; `lookup_only` with a `lookup_and_delete_unavailable` rejection once unsupported | selection.go:162-172 |
//! | SR5 | the four policy batch entries `policy_uid_update_batch`, `policy_cidr_update_batch`, `policy_cidr_delete_batch`, `policy_mac_update_batch` | selection.go:127-132 |
//!
//! Decision (SR5, c1 r27 D1): the CIDR policy maps are updated entry by entry here
//! (`core_ebpf_config::ruleset::replace_cidr_policy_map`, same outcome as the batch path), so no
//! batch command ever answers for them: `policy_cidr_update_batch` / `policy_cidr_delete_batch`
//! report `mapBatchSupport`'s zero state (unknown: requested `batch`, not verified). Reference
//! NetProxy sing-ebpf 57b271b policy_runtime.go:36-37, :259-283 and selection.go:174-184; reason:
//! neither `batch` nor `per_key` was observed, and unknown is upstream's "not yet proven".

use core_ebpf_maps::{CommandSupport, SupportMode};
use core_ebpf_selfbypass::selection::{selected_backend, BackendSelection, BackendSelections};

use crate::populate_sys::{SOURCE_MAC_UPDATE_BATCH_SUPPORT, UID_POLICY_UPDATE_BATCH_SUPPORT};

/// SR1: selection.go:44-49 `probeStatus`.
pub fn probe_status(supported: bool) -> &'static str {
    if supported {
        "pass"
    } else {
        "fail"
    }
}

/// SR2: selection.go:51-58 `rejectBackend` / :186-193 `rejectSelection`; `err` is `err.Error()`,
/// `None` or an empty text is a nil error.
pub fn reject_backend(
    states: &mut BackendSelections,
    name: &str,
    candidate: &str,
    stage: &str,
    reason: &str,
    err: Option<&str>,
) {
    states.entry(name.to_string()).or_default().reject_text(candidate, stage, reason, err.filter(|e| !e.is_empty()));
}

/// SR3: selection.go:174-184 `mapBatchSupport.selection`.
pub fn batch_selection(mode: SupportMode) -> BackendSelection {
    let mut selection = selected_backend("batch", "", "operation", false);
    match mode {
        SupportMode::Supported => selection.activate("batch", "operation"),
        SupportMode::Unsupported => {
            selection.activate("per_key", "operation");
            selection.reject_text("batch", "operation", "batch_unavailable", None);
        }
        SupportMode::Unknown => {}
    }
    selection
}

/// SR3 over a live command support.
pub fn support_batch_selection(support: &CommandSupport) -> BackendSelection {
    batch_selection(support.mode())
}

/// SR4: selection.go:162-172 `mapConsumeSelection`.
pub fn map_consume_selection(mode: SupportMode) -> BackendSelection {
    let mut selection = selected_backend("lookup_and_delete", "", "operation", false);
    match mode {
        SupportMode::Supported => selection.activate("lookup_and_delete", "operation"),
        SupportMode::Unsupported => {
            selection.activate("lookup_only", "operation");
            selection.reject_text("lookup_and_delete", "operation", "lookup_and_delete_unavailable", None);
        }
        SupportMode::Unknown => {}
    }
    selection
}

/// The four global batch supports `appendPolicySelections` reads, as modes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyBatchModes {
    pub uid_update: SupportMode,
    pub cidr_update: SupportMode,
    pub cidr_delete: SupportMode,
    pub mac_update: SupportMode,
}

impl PolicyBatchModes {
    /// The process-wide supports (policy_runtime.go:35-38); CIDR stays unknown (decision above).
    pub fn current() -> Self {
        PolicyBatchModes {
            uid_update: UID_POLICY_UPDATE_BATCH_SUPPORT.mode(),
            cidr_update: SupportMode::Unknown,
            cidr_delete: SupportMode::Unknown,
            mac_update: SOURCE_MAC_UPDATE_BATCH_SUPPORT.mode(),
        }
    }
}

/// SR5: selection.go:127-132 `appendPolicySelections` with the given modes.
pub fn append_policy_selections_with(states: &mut BackendSelections, modes: PolicyBatchModes) {
    states.insert("policy_uid_update_batch".into(), batch_selection(modes.uid_update));
    states.insert("policy_cidr_update_batch".into(), batch_selection(modes.cidr_update));
    states.insert("policy_cidr_delete_batch".into(), batch_selection(modes.cidr_delete));
    states.insert("policy_mac_update_batch".into(), batch_selection(modes.mac_update));
}

/// SR5 over the process-wide supports.
pub fn append_policy_selections(states: &mut BackendSelections) {
    append_policy_selections_with(states, PolicyBatchModes::current())
}

#[cfg(test)]
#[path = "selection_registry_tests.rs"]
mod tests;
