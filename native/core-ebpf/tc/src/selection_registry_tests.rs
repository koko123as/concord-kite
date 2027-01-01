//! SR1–SR5 (selection_registry.rs), sing-ebpf @57b271b internal/core/selection.go.
use super::*;

/// SR1: selection.go:44-49
#[test]
fn sr1_probe_status() {
    assert_eq!(probe_status(true), "pass");
    assert_eq!(probe_status(false), "fail");
}

/// SR2: selection.go:51-58, :186-193 — a missing entry is created, later rejections append in
/// order, the last reason wins, an empty error text is a nil error.
#[test]
fn sr2_reject_backend_creates_and_appends() {
    let mut states = BackendSelections::new();
    reject_backend(&mut states, "cgroup_attachment", "bpf_link", "attach", "bpf_link_unavailable", Some("a  b"));
    reject_backend(&mut states, "cgroup_attachment", "bpf_link", "attach", "again", Some(""));
    let s = &states["cgroup_attachment"];
    assert_eq!(s.requested, "");
    assert_eq!(s.fallback_reason, "again");
    assert_eq!(s.fallback_attempts.len(), 2);
    assert_eq!(s.fallback_attempts[0].detail, "a b");
    assert_eq!(s.fallback_attempts[1].detail, "");
    assert_eq!(s.fallback_attempts[0].stage, "attach");
}

/// SR3: selection_test.go::TestBatchSelectionUsesObservedCommandResult (selection.go:174-184).
#[test]
fn test_batch_selection_uses_observed_command_result() {
    let support = CommandSupport::new();
    let s = support_batch_selection(&support);
    assert!(!s.verified, "unknown batch support advertised as active");
    assert_eq!((s.requested.as_str(), s.selected.as_str(), s.stage.as_str()), ("batch", "", "operation"));
    assert_eq!(s.probed, "unknown");
    let s = batch_selection(SupportMode::Supported);
    assert!(s.verified && s.selected == "batch" && s.fallback_attempts.is_empty());
    support.mark_unsupported();
    let s = support_batch_selection(&support);
    assert!(s.verified && s.selected == "per_key" && s.fallback_attempts.len() == 1);
    assert_eq!(s.fallback_reason, "batch_unavailable");
    assert_eq!(s.fallback_attempts[0].candidate, "batch");
}

/// SR4: map_consume_test.go::TestMapConsumeSelection (selection.go:162-172).
#[test]
fn test_map_consume_selection() {
    for mode in [SupportMode::Unknown, SupportMode::Supported, SupportMode::Unsupported] {
        let s = map_consume_selection(mode);
        assert_eq!(s.requested, "lookup_and_delete");
        match mode {
            SupportMode::Unknown => assert!(!s.verified && s.selected.is_empty(), "{s:?}"),
            SupportMode::Supported => assert!(s.verified && s.selected == "lookup_and_delete", "{s:?}"),
            SupportMode::Unsupported => {
                assert!(s.verified && s.selected == "lookup_only", "{s:?}");
                assert_eq!(s.fallback_reason, "lookup_and_delete_unavailable");
            }
        }
    }
}

/// SR5: selection.go:127-132 — the four keys, each the batch selection of its mode; the CIDR two
/// read unknown from the process supports (decision D1).
#[test]
fn sr5_append_policy_selections() {
    let mut states = BackendSelections::new();
    let modes = PolicyBatchModes {
        uid_update: SupportMode::Supported,
        cidr_update: SupportMode::Unknown,
        cidr_delete: SupportMode::Unsupported,
        mac_update: SupportMode::Unknown,
    };
    append_policy_selections_with(&mut states, modes);
    assert_eq!(
        states.keys().collect::<Vec<_>>(),
        ["policy_cidr_delete_batch", "policy_cidr_update_batch", "policy_mac_update_batch", "policy_uid_update_batch"]
    );
    assert_eq!(states["policy_uid_update_batch"].selected, "batch");
    assert!(!states["policy_cidr_update_batch"].verified);
    assert_eq!(states["policy_cidr_delete_batch"].selected, "per_key");
    let current = PolicyBatchModes::current();
    assert_eq!((current.cidr_update, current.cidr_delete), (SupportMode::Unknown, SupportMode::Unknown));
    let mut live = BackendSelections::new();
    append_policy_selections(&mut live);
    assert_eq!(live.len(), 4);
}
