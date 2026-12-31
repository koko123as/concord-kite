//! T1-T9 of `tc_diagnostics.rs` (sing-ebpf @57b271b runtime/api.go:143-230).

use super::*;
use crate::tc_start::unstarted_tc_diagnostics;

fn sel(selected: &str) -> BackendSelection {
    BackendSelection { requested: selected.into(), selected: selected.into(), verified: true, ..Default::default() }
}
fn att(t: Option<AttachmentType>, shared: bool, framing: LinkFraming) -> AttachmentView {
    AttachmentView { attachment_type: t, shared, framing }
}
fn delivery() -> DeliveryView {
    DeliveryView {
        delivery_name: "ckd0".into(),
        delivery_index: Some(42),
        delivery_selection: sel("netkit"),
        hook_selection: sel("clsact"),
        shared_redirect: sel("peer_redirect"),
        ..Default::default()
    }
}

/// T1 — api.go:147-149: no runtime, the zero snapshot; a runtime with nothing recorded (an
/// unstarted one whose backend is closed) reads the same.
#[test]
fn t1_no_runtime_is_zero() {
    assert_eq!(tc_diagnostics(TcDiagnosticsInput::default()), TcDiagnostics::default());
    assert_eq!(unstarted_tc_diagnostics(None), TcDiagnostics::default());
}

/// T2 — api.go:153-168, tc_namespace.go:50-59
#[test]
fn t2_network_info() {
    let d = tc_diagnostics(TcDiagnosticsInput {
        namespace_path: "/proc/1/fd/7".into(),
        delivery: Some(delivery()),
        routing: Some(RoutingView { mark: 0x2023, table: 2022, priority: 9000, slot: 3 }),
        ..Default::default()
    });
    assert_eq!(
        d.network_info,
        TcNetworkInfo {
            namespace: "/proc/1/fd/7".into(),
            delivery_interface: "ckd0".into(),
            delivery_interface_index: 42,
            routing_mark: 0x2023,
            routing_table: 2022,
            routing_priority: 9000,
            routing_slot: 3,
        }
    );
    // the peer's attributes are missing: name kept, index 0; no routing: zeros
    let d = tc_diagnostics(TcDiagnosticsInput {
        delivery: Some(DeliveryView { delivery_index: None, ..delivery() }),
        ..Default::default()
    });
    assert_eq!((d.network_info.delivery_interface.as_str(), d.network_info.delivery_interface_index), ("ckd0", 0));
    assert_eq!(
        (d.network_info.routing_mark, d.network_info.routing_table, d.network_info.namespace.as_str()),
        (0, 0, "")
    );
}

/// T2 — tc_namespace.go:50-59 `Path`: `/proc/<pid>/fd/<fd>` while open, empty once closed.
#[test]
fn t2_namespace_path() {
    use std::os::fd::{AsRawFd, OwnedFd};
    let fd: OwnedFd = std::fs::File::open("/dev/null").unwrap().into();
    let raw = fd.as_raw_fd();
    let ns = crate::delivery_prod::TcNamespace::from_handle(fd);
    assert_eq!(ns.path(), format!("/proc/{}/fd/{raw}", std::process::id()));
    ns.close().unwrap();
    assert_eq!(ns.path(), "");
}

/// T3 — api.go:169-178
#[test]
fn t3_attachment_mode() {
    use AttachmentType::*;
    let mode = |a: Vec<AttachmentView>| {
        tc_diagnostics(TcDiagnosticsInput { attachments: a, ..Default::default() }).attachment_mode
    };
    assert_eq!(mode(vec![]), "");
    assert_eq!(mode(vec![att(None, false, LinkFraming::Raw)]), "");
    assert_eq!(mode(vec![att(None, false, LinkFraming::Raw), att(Some(Clsact), false, LinkFraming::Raw)]), "clsact");
    assert_eq!(
        mode(vec![att(Some(Clsact), false, LinkFraming::Raw), att(Some(Clsact), true, LinkFraming::Raw)]),
        "clsact"
    );
    assert_eq!(mode(vec![att(Some(Clsact), false, LinkFraming::Raw), att(Some(Tcx), true, LinkFraming::Raw)]), "mixed");
    assert_eq!(attachment_type_str(Tcx), "tcx");
}

/// T4 — api.go:183-189, selection.go:150-160
#[test]
fn t4_backend_snapshot() {
    let mut selections = BackendSelections::new();
    selections.insert("self_visibility".into(), sel("cookie_hash"));
    let d = tc_diagnostics(TcDiagnosticsInput {
        backend: Some(BackendSnapshot {
            selections: selections.clone(),
            tcp_listener_lookup_mode: "sockmap".into(),
            udp_listener_lookup_mode: "direct".into(),
            requires_rebuild: true,
        }),
        ..Default::default()
    });
    assert_eq!(d.selections, selections);
    assert_eq!((d.listener_lookup_mode.as_str(), d.udp_listener_lookup_mode.as_str()), ("sockmap", "direct"));
    assert!(d.requires_rebuild);
    // no backend: empty selections, empty modes, no rebuild
    let d = tc_diagnostics(TcDiagnosticsInput::default());
    assert!(d.selections.is_empty() && d.listener_lookup_mode.is_empty() && !d.requires_rebuild);
    assert_eq!(BackendSnapshot::default().selections.len(), 0);
}

/// T5 — api.go:190-194: the link's UDP mode replaces the backend's even when empty.
#[test]
fn t5_delivery_overrides_udp_mode_and_adds_link_selections() {
    let backend = BackendSnapshot { udp_listener_lookup_mode: "sockmap".into(), ..Default::default() };
    let d = tc_diagnostics(TcDiagnosticsInput {
        backend: Some(backend.clone()),
        delivery: Some(delivery()),
        ..Default::default()
    });
    assert_eq!((d.udp_listener_lookup_mode.as_str(), d.udp_listener_lookup_fallback.as_str()), ("", ""));
    assert_eq!(d.selections["delivery_link"], sel("netkit"));
    assert_eq!(d.selections["delivery_hook"], sel("clsact"));
    assert!(!d.selections.contains_key("udp_delivery"));
    let d = tc_diagnostics(TcDiagnosticsInput {
        backend: Some(backend),
        delivery: Some(DeliveryView {
            udp_lookup_mode: "sk_lookup".into(),
            udp_lookup_fallback: "x".into(),
            ..delivery()
        }),
        ..Default::default()
    });
    assert_eq!((d.udp_listener_lookup_mode.as_str(), d.udp_listener_lookup_fallback.as_str()), ("sk_lookup", "x"));
    // without a link the backend's mode stays and no link selection is added
    let d = tc_diagnostics(TcDiagnosticsInput {
        backend: Some(BackendSnapshot { udp_listener_lookup_mode: "sockmap".into(), ..Default::default() }),
        ..Default::default()
    });
    assert_eq!(d.udp_listener_lookup_mode, "sockmap");
    assert!(!d.selections.contains_key("delivery_link"));
}

/// T6 — api.go:195-204
#[test]
fn t6_shared_redirect() {
    let redirect = |a: Vec<AttachmentView>| {
        tc_diagnostics(TcDiagnosticsInput { delivery: Some(delivery()), attachments: a, ..Default::default() })
            .selections
            .get("shared_redirect")
            .cloned()
    };
    let ordinary = ordinary_redirect("interface_classification");
    assert_eq!(redirect(vec![]), None);
    assert_eq!(redirect(vec![att(None, false, LinkFraming::Ethernet)]), None);
    assert_eq!(redirect(vec![att(None, true, LinkFraming::Raw)]), Some(ordinary.clone()));
    assert_eq!(redirect(vec![att(None, true, LinkFraming::Ethernet)]), Some(sel("peer_redirect")));
    // an Ethernet shared attachment after a raw one wins (the loop breaks only on Ethernet)
    assert_eq!(
        redirect(vec![att(None, true, LinkFraming::Raw), att(None, true, LinkFraming::Ethernet)]),
        Some(sel("peer_redirect"))
    );
    assert_eq!(
        redirect(vec![att(None, true, LinkFraming::Ethernet), att(None, true, LinkFraming::Raw)]),
        Some(sel("peer_redirect"))
    );
    // no delivery link: no shared_redirect
    let d = tc_diagnostics(TcDiagnosticsInput {
        attachments: vec![att(None, true, LinkFraming::Ethernet)],
        ..Default::default()
    });
    assert!(!d.selections.contains_key("shared_redirect"));
}

/// T7 — api.go:205-212
#[test]
fn t7_udp_delivery() {
    let mut selections = BackendSelections::new();
    selections.insert(
        "udp_sk_lookup".into(),
        BackendSelection { requested: "sk_lookup".into(), probed: "pass".into(), ..Default::default() },
    );
    let backend = BackendSnapshot { selections, ..Default::default() };
    let d = tc_diagnostics(TcDiagnosticsInput {
        backend: Some(backend.clone()),
        delivery: Some(DeliveryView {
            udp_lookup_mode: "sockmap".into(),
            udp_lookup_fallback: "sk_lookup_attach_failed".into(),
            ..delivery()
        }),
        ..Default::default()
    });
    let u = &d.selections["udp_delivery"];
    assert_eq!((u.requested.as_str(), u.probed.as_str()), ("sk_lookup", "pass"));
    assert_eq!((u.selected.as_str(), u.stage.as_str(), u.verified), ("sockmap", "attach", true));
    assert_eq!(u.fallback_reason, "sk_lookup_attach_failed");
    // the link's own UDP lookup selection replaces it
    let d = tc_diagnostics(TcDiagnosticsInput {
        backend: Some(backend),
        delivery: Some(DeliveryView {
            udp_lookup_mode: "sk_lookup".into(),
            udp_lookup_selection: Some(sel("sk_lookup")),
            ..delivery()
        }),
        ..Default::default()
    });
    assert_eq!(d.selections["udp_delivery"], sel("sk_lookup"));
    // without a backend entry the zero selection is verified
    let d = tc_diagnostics(TcDiagnosticsInput {
        delivery: Some(DeliveryView { udp_lookup_mode: "direct".into(), ..delivery() }),
        ..Default::default()
    });
    let u = &d.selections["udp_delivery"];
    assert_eq!((u.requested.as_str(), u.selected.as_str(), u.stage.as_str()), ("", "direct", "attach"));
}

/// T8 — api.go:213-216: `udp_sk_lookup` never reaches the result, with or without a link.
#[test]
fn t8_udp_sk_lookup_dropped() {
    let mut selections = BackendSelections::new();
    selections.insert("udp_sk_lookup".into(), sel("sk_lookup"));
    selections.insert("tcp_listener".into(), sel("sockmap"));
    for delivery in [None, Some(delivery())] {
        let d = tc_diagnostics(TcDiagnosticsInput {
            backend: Some(BackendSnapshot { selections: selections.clone(), ..Default::default() }),
            delivery,
            ..Default::default()
        });
        assert!(!d.selections.contains_key("udp_sk_lookup"));
        assert!(d.selections.contains_key("tcp_listener"));
    }
}

/// T9 — api.go:218-229
#[test]
fn t9_counts_and_priority() {
    let d = tc_diagnostics(TcDiagnosticsInput {
        attachments: vec![att(None, false, LinkFraming::Raw); 3],
        retired_attachments: 2,
        retired_deliveries: 1,
        priority: 7,
        ..Default::default()
    });
    assert_eq!((d.attachment_count, d.retired_attachment_count, d.retired_delivery_count, d.priority), (3, 2, 1, 7));
}
