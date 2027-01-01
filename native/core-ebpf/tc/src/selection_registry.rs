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
//! | SR6 | the TC backend's effective selections over its recorded ones (`selectionsLocked`): with the TCP flag `tcp_assignment_consume` (the assignment consume command) and `tcp_listener` activated with the TCP lookup mode at `registration` once no enabled family with a listener map is unregistered, without it both dropped; with the UDP flag the same for `udp_listener` (UDP lookup mode) and `udp_sk_lookup` activated `sk_lookup` at `object_load` when its program loaded, without it both dropped; a recorded `self_visibility` activated `sk_storage` (storage active) or `cookie_hash` at `object_load`; `assignment_batch` (the assignment sweep's batch lookup); the policy entries (SR5) | selection.go:71-125 |
//! | SR7 | the shared packet-rewrite backend's selections: none once closed, otherwise only the policy entries | selection.go:134-146 |
//!
//! Decision (SR5, c3 r28, replaces c1 r27 D1 "CIDR stays unknown"): the CIDR policy maps are
//! written through the batch command (`FdPrefixSet::insert_batch` / `delete_batch`, populate_sys
//! S8) with the process-wide `BYPASS_CIDR_UPDATE_BATCH_SUPPORT` / `BYPASS_CIDR_DELETE_BATCH_SUPPORT`,
//! and `policy_cidr_update_batch` / `policy_cidr_delete_batch` read those supports like the UID and
//! MAC entries. Reference: NetProxy sing-ebpf 57b271b policy_runtime.go:36-37, :259-283 (the two
//! supports updated by every CIDR policy write) and selection.go:129-130; reason: upstream is not
//! constantly unknown — after the first CIDR write the entry reads `batch` or `per_key`.

#[cfg(test)]
use core_ebpf_maps::CommandSupport;
use core_ebpf_maps::SupportMode;
use core_ebpf_selfbypass::selection::{selected_backend, BackendSelection, BackendSelections};

use crate::listener::{ListenerMode, TcListenerState};
use crate::populate_sys::{
    BYPASS_CIDR_DELETE_BATCH_SUPPORT, BYPASS_CIDR_UPDATE_BATCH_SUPPORT, SOURCE_MAC_UPDATE_BATCH_SUPPORT,
    UID_POLICY_UPDATE_BATCH_SUPPORT,
};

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

/// SR3 over a live command support (test-only: production reads modes, not supports).
#[cfg(test)]
pub(crate) fn support_batch_selection(support: &CommandSupport) -> BackendSelection {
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
    /// The process-wide supports (policy_runtime.go:35-38).
    pub fn current() -> Self {
        PolicyBatchModes {
            uid_update: UID_POLICY_UPDATE_BATCH_SUPPORT.mode(),
            cidr_update: BYPASS_CIDR_UPDATE_BATCH_SUPPORT.mode(),
            cidr_delete: BYPASS_CIDR_DELETE_BATCH_SUPPORT.mode(),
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

/// SR5 over the process-wide supports (test-only: production passes `PolicyBatchModes` explicitly).
#[cfg(test)]
pub(crate) fn append_policy_selections(states: &mut BackendSelections) {
    append_policy_selections_with(states, PolicyBatchModes::current())
}

/// What `selectionsLocked` reads from an open TC backend besides its recorded selections.
pub struct TcSelectionInputs<'a> {
    /// `b.control.Flags & tcFlagTCP != 0`, `& tcFlagUDP != 0`
    pub tcp_flag: bool,
    pub udp_flag: bool,
    /// `b.flowStore.assignment.consumeMode`
    pub consume: SupportMode,
    /// `tcpListenerEnabled` / `tcpListenerMap` / `tcpListenerModes` and the UDP ones
    pub listener: &'a TcListenerState,
    /// `b.runtime.programs[tcProgramUDPSKLookup] != nil`
    pub udp_sk_lookup_loaded: bool,
    /// `b.selfStorageActive`
    pub self_storage_active: bool,
    /// `b.flowStore.assignment.sweepScratch.lookupSupport`
    pub assignment_batch: SupportMode,
    pub policy: PolicyBatchModes,
}

fn listeners_registered(enabled: &[bool; 2], map: bool, modes: &[ListenerMode; 2]) -> bool {
    !(0..2).any(|family| enabled[family] && map && modes[family] == ListenerMode::Unregistered)
}

/// SR6: selection.go:71-125 `selectionsLocked` for an open runtime (`b.runtime != nil`; a closed
/// one answers its recorded selections unchanged, :73-75).
pub fn tc_effective_selections(recorded: &BackendSelections, i: &TcSelectionInputs<'_>) -> BackendSelections {
    let mut states = recorded.clone();
    let l = i.listener;
    if i.tcp_flag {
        states.insert("tcp_assignment_consume".into(), map_consume_selection(i.consume));
        let s = states.entry("tcp_listener".into()).or_default();
        if listeners_registered(&l.tcp_enabled, l.tcp_map, &l.tcp_modes) {
            s.activate(l.tcp_lookup_mode(), "registration");
        }
    } else {
        states.remove("tcp_listener");
        states.remove("tcp_assignment_consume");
    }
    if i.udp_flag {
        let s = states.entry("udp_listener".into()).or_default();
        if listeners_registered(&l.udp_enabled, l.udp_map, &l.udp_modes) {
            s.activate(l.udp_lookup_mode(true), "registration");
        }
        let s = states.entry("udp_sk_lookup".into()).or_default();
        if i.udp_sk_lookup_loaded {
            s.activate("sk_lookup", "object_load");
        }
    } else {
        states.remove("udp_listener");
        states.remove("udp_sk_lookup");
    }
    if let Some(s) = states.get_mut("self_visibility") {
        s.activate(if i.self_storage_active { "sk_storage" } else { "cookie_hash" }, "object_load");
    }
    states.insert("assignment_batch".into(), batch_selection(i.assignment_batch));
    append_policy_selections_with(&mut states, i.policy);
    states
}

/// SR7: selection.go:134-146 `SharedPacketRewriteBackend.Selections`; `open` is
/// `b.runtime != nil`. `None` is Go's nil (nothing appended).
pub fn shared_rewrite_selections(open: bool, policy: PolicyBatchModes) -> Option<BackendSelections> {
    if !open {
        return None;
    }
    let mut states = BackendSelections::new();
    append_policy_selections_with(&mut states, policy);
    Some(states)
}

#[cfg(test)]
#[path = "selection_registry_tests.rs"]
mod tests;
