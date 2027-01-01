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

/// SR5: selection.go:127-132 — the four keys, each the batch selection of its mode; the process
/// modes are the four supports, the CIDR two included (policy_runtime.go:35-38; decision c3 r28).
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
    assert_eq!(
        (current.cidr_update, current.cidr_delete),
        (
            crate::populate_sys::BYPASS_CIDR_UPDATE_BATCH_SUPPORT.mode(),
            crate::populate_sys::BYPASS_CIDR_DELETE_BATCH_SUPPORT.mode()
        )
    );
    let mut live = BackendSelections::new();
    append_policy_selections(&mut live);
    assert_eq!(live.len(), 4);
}

fn unknown_policy() -> PolicyBatchModes {
    PolicyBatchModes {
        uid_update: SupportMode::Unknown,
        cidr_update: SupportMode::Unknown,
        cidr_delete: SupportMode::Unknown,
        mac_update: SupportMode::Unknown,
    }
}

fn inputs(listener: &TcListenerState) -> TcSelectionInputs<'_> {
    TcSelectionInputs {
        tcp_flag: true,
        udp_flag: true,
        consume: SupportMode::Unknown,
        listener,
        udp_sk_lookup_loaded: false,
        self_storage_active: false,
        assignment_batch: SupportMode::Unknown,
        policy: unknown_policy(),
    }
}

/// SR6: selection_test.go::TestTCSelectionRequiresListenerRegistration (selection.go:76-113) —
/// an unregistered enabled family keeps its listener unverified; once every enabled family is
/// registered the listener is activated with the lookup mode at `registration`.
#[test]
fn test_tc_selection_requires_listener_registration() {
    let mut l = TcListenerState {
        tcp_map: true,
        udp_map: true,
        udp_enabled_path: true,
        tcp_enabled: [true, true],
        udp_enabled: [true, false],
        ..Default::default()
    };
    let recorded = BackendSelections::new();
    let states = tc_effective_selections(&recorded, &inputs(&l));
    for name in ["tcp_listener", "udp_listener", "udp_sk_lookup"] {
        assert!(!states[name].verified, "unregistered listener reported as verified: {name}");
    }
    l.tcp_modes[0] = ListenerMode::InSockmap;
    assert!(!tc_effective_selections(&recorded, &inputs(&l))["tcp_listener"].verified, "IPv4 hid IPv6");
    l.tcp_modes[1] = ListenerMode::InSockmap;
    l.udp_modes[0] = ListenerMode::ByPort;
    let states = tc_effective_selections(&recorded, &inputs(&l));
    assert_eq!(states["tcp_listener"].selected, "sockmap");
    assert_eq!(states["udp_listener"].selected, "direct");
    assert_eq!(states["tcp_listener"].stage, "registration");
}

/// SR6: selection.go:76-92, :93-113 — without a transport flag its entries are dropped (even
/// recorded ones); with it the consume selection and `udp_sk_lookup` from the loaded program;
/// recorded rejections are kept.
#[test]
fn sr6_flags_consume_and_sk_lookup() {
    let l = TcListenerState { tcp_map: false, udp_map: false, ..Default::default() };
    let mut recorded = BackendSelections::new();
    reject_backend(&mut recorded, "tcp_listener", "sockmap", "object_load", "tcp_sockmap_unavailable", None);
    reject_backend(&mut recorded, "udp_sk_lookup", "sk_lookup", "object_load", "sockmap_unavailable", None);
    let mut i = inputs(&l);
    i.tcp_flag = false;
    i.udp_flag = false;
    let states = tc_effective_selections(&recorded, &i);
    for name in ["tcp_listener", "tcp_assignment_consume", "udp_listener", "udp_sk_lookup"] {
        assert!(!states.contains_key(name), "{name} kept without its flag");
    }
    let mut i = inputs(&l);
    i.consume = SupportMode::Unsupported;
    i.udp_sk_lookup_loaded = true;
    let states = tc_effective_selections(&recorded, &i);
    assert_eq!(states["tcp_assignment_consume"].selected, "lookup_only");
    // no listener map: registered by definition, the direct lookup
    assert_eq!(states["tcp_listener"].selected, "direct");
    assert_eq!(states["tcp_listener"].fallback_reason, "tcp_sockmap_unavailable");
    let sk = &states["udp_sk_lookup"];
    assert_eq!((sk.selected.as_str(), sk.stage.as_str()), ("sk_lookup", "object_load"));
    assert_eq!(sk.fallback_attempts.len(), 1);
}

/// SR6: selection.go:114-123 — a recorded `self_visibility` follows the storage in use; none is
/// added when not recorded; `assignment_batch` and the policy entries are always there.
#[test]
fn sr6_self_visibility_batch_and_policy() {
    let l = TcListenerState::default();
    let mut i = inputs(&l);
    i.tcp_flag = false;
    i.udp_flag = false;
    i.assignment_batch = SupportMode::Supported;
    let states = tc_effective_selections(&BackendSelections::new(), &i);
    assert!(!states.contains_key("self_visibility"));
    assert_eq!(states["assignment_batch"].selected, "batch");
    assert_eq!(states.len(), 5);
    let mut recorded = BackendSelections::new();
    recorded.insert(
        "self_visibility".into(),
        BackendSelection { requested: "sk_storage".into(), probed: "unknown".into(), ..Default::default() },
    );
    let s = tc_effective_selections(&recorded, &i);
    assert_eq!(
        (s["self_visibility"].selected.as_str(), s["self_visibility"].stage.as_str()),
        ("cookie_hash", "object_load")
    );
    i.self_storage_active = true;
    assert_eq!(tc_effective_selections(&recorded, &i)["self_visibility"].selected, "sk_storage");
    // the record itself is not changed (Snapshot, :72)
    assert!(!recorded["self_visibility"].verified);
}

/// SR7: selection.go:134-146 — closed: nil; open: only the four policy entries.
#[test]
fn sr7_shared_rewrite_selections() {
    assert!(shared_rewrite_selections(false, unknown_policy()).is_none());
    let s = shared_rewrite_selections(true, unknown_policy()).unwrap();
    assert_eq!(s.len(), 4);
    assert!(s.keys().all(|k| k.starts_with("policy_")));
}
