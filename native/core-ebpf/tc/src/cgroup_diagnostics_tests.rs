//! A3 CD1–CD6 (cgroup_diagnostics.rs). Upstream lines are sing-ebpf c897f17
//! `internal/core/cgroup_runtime.go`.

use super::*;
use crate::cgroup_attach::mode;
use crate::cgroup_program::CgroupRejection;

fn udp_load(socket_release: bool, observer: bool) -> CgroupLoadState {
    CgroupLoadState {
        enable_udp: true,
        socket_release_supported: socket_release,
        udp_release_observer: observer,
        ..Default::default()
    }
}

fn view<'a>(load: &'a CgroupLoadState, attach: &'a CgroupAttachState, reader: bool) -> CgroupRuntimeView<'a> {
    CgroupRuntimeView {
        load,
        attach,
        reader,
        consume: SupportMode::Unknown,
        cleanup_mode: "socket_release",
        loaded: false,
        recovery_batch: SupportMode::Unknown,
        policy: PolicyBatchModes::current(),
    }
}

/// CD1 — cgroup_runtime.go:70-72
#[test]
fn cd1_no_backend_is_closed_and_disabled() {
    let d = no_backend_diagnostics();
    assert!(d.closed);
    assert_eq!(
        (d.attach_mode.as_str(), d.udp_time.as_str(), d.udp_storage.as_str()),
        ("disabled", "disabled", "disabled")
    );
    assert_eq!(d.path, "");
}

/// CD2 — cgroup_runtime.go:75-81, :153-158
#[test]
fn cd2_closed_backend_keeps_its_path() {
    let d = cgroup_diagnostics("/sys/fs/cgroup/x", None, 4);
    assert!(d.closed);
    assert_eq!(d.path, "/sys/fs/cgroup/x");
    assert_eq!(d.attach_mode, "disabled");
    assert_eq!(
        (d.udp.state.as_str(), d.udp.cleanup_mode.as_str(), d.udp.recovery_mode.as_str()),
        ("disabled", "disabled", "disabled")
    );
    assert_eq!(d.udp.recovery_consume_mode, "unknown");
}

/// CD3 — cgroup_runtime.go:89-98
#[test]
fn cd3_attach_mode_of_the_attached_slots() {
    let mut a = CgroupAttachState::default();
    assert_eq!(attach_mode(&a), "disabled");
    a.modes[0] = mode::LINK_CREATE;
    assert_eq!(attach_mode(&a), "disabled", "a mode without the attachment is skipped");
    a.attached[0] = true;
    a.attached[1] = true; // attached with no mode: skipped
    assert_eq!(attach_mode(&a), "link_create");
    a.modes[2] = mode::LINK_CREATE;
    a.attached[2] = true;
    assert_eq!(attach_mode(&a), "link_create");
    a.modes[3] = mode::LEGACY_MULTI;
    a.attached[3] = true;
    assert_eq!(attach_mode(&a), "mixed");
}

/// CD4 — cgroup_runtime.go:99-107
#[test]
fn cd4_udp_time_and_storage() {
    let attach = CgroupAttachState::default();
    let mut load = udp_load(true, false);
    let d = cgroup_diagnostics("/c", Some(view(&load, &attach, false)), 0);
    assert_eq!((d.udp_time.as_str(), d.udp_storage.as_str()), ("precise", "lru"));
    load.coarse_time_supported = true;
    load.sk_storage = true;
    let d = cgroup_diagnostics("/c", Some(view(&load, &attach, false)), 0);
    assert_eq!((d.udp_time.as_str(), d.udp_storage.as_str()), ("coarse", "socket_storage"));
    assert!(!d.closed);
    let tcp_only = CgroupLoadState { coarse_time_supported: true, sk_storage: true, ..Default::default() };
    let d = cgroup_diagnostics("/c", Some(view(&tcp_only, &attach, false)), 0);
    assert_eq!((d.udp_time.as_str(), d.udp_storage.as_str()), ("disabled", "disabled"));
    assert_eq!(d.udp.state, "disabled");
}

/// CD5 — cgroup_runtime.go:151-184
#[test]
fn cd5_udp_state() {
    // ringbuf: socket release, observer and a reader
    let load = udp_load(true, true);
    let u = udp_state_diagnostics(Some((&load, true, "socket_release")), 7, SupportMode::Unknown);
    assert_eq!(u.state, "release_notification");
    assert_eq!((u.cleanup_mode.as_str(), u.userspace_cleanup_mode.as_str()), ("socket_release", "ringbuf"));
    assert!(u.socket_release && u.release_observer);
    assert_eq!((u.release_program.as_str(), u.release_fallback_reason.as_str()), ("sb_ebpf_rel_notify", ""));
    assert_eq!((u.network_generation, u.recovery_mode.as_str()), (7, "reverse_index"));
    assert_eq!(u.map_pressure, "");
    // the reader is gone: deadline, no observer
    let u = udp_state_diagnostics(Some((&load, false, "socket_release")), 7, SupportMode::Unknown);
    assert_eq!((u.state.as_str(), u.userspace_cleanup_mode.as_str()), ("socket_release", "deadline"));
    assert!(!u.release_observer);
    assert_eq!(u.release_program, "sb_ebpf_rel");
    // no socket release: timeout fallback with its reason
    let load = udp_load(false, false);
    let u = udp_state_diagnostics(Some((&load, false, "lru_fallback")), 0, SupportMode::Unknown);
    assert_eq!(u.state, "timeout_fallback");
    assert_eq!(
        (u.cleanup_mode.as_str(), u.release_fallback_reason.as_str()),
        ("lru_fallback", "socket_release_unsupported")
    );
    assert_eq!(u.release_program, "");
    // a recorded reason is kept
    let mut load = udp_load(true, false);
    load.udp_release_fallback_reason = "release_notification_reader_failed".into();
    let u = udp_state_diagnostics(Some((&load, false, "socket_release")), 0, SupportMode::Unknown);
    assert_eq!(u.release_fallback_reason, "release_notification_reader_failed");
    // without UDP
    let u = udp_state_diagnostics(Some((&CgroupLoadState::default(), true, "disabled")), 3, SupportMode::Supported);
    assert_eq!((u.state.as_str(), u.userspace_cleanup_mode.as_str()), ("disabled", "disabled"));
    assert_eq!((u.network_generation, u.recovery_consume_mode.as_str()), (0, "lookup_and_delete"));
}

/// CD6 — cgroup_runtime.go:186-195
#[test]
fn cd6_recovery_consume_mode() {
    assert_eq!(recovery_consume_mode(SupportMode::Supported), "lookup_and_delete");
    assert_eq!(recovery_consume_mode(SupportMode::Unsupported), "lookup_only");
    assert_eq!(recovery_consume_mode(SupportMode::Unknown), "unknown");
    let load = udp_load(true, false);
    let attach = CgroupAttachState::default();
    let mut v = view(&load, &attach, false);
    v.consume = SupportMode::Unsupported;
    assert_eq!(cgroup_diagnostics("/c", Some(v), 0).udp.recovery_consume_mode, "lookup_only");
}

fn rejection(
    name: &'static str,
    candidate: &'static str,
    stage: &'static str,
    reason: &'static str,
    error: &str,
) -> CgroupRejection {
    CgroupRejection { name, candidate, stage, reason, error: error.into() }
}

/// CD7 — cgroup_runtime.go:79-84 with cgroup_backend.go:268-273: a closed backend has no
/// selections; a running one starts from the probe seeds with the initial probe results (the
/// stepped-down `sk_storage` / coarse flags do not rewrite `probed`), `udp_release` re-probed by
/// cgroup_maps.go:117-122, even without UDP.
#[test]
fn cd7_registry_seeds_from_the_probes() {
    assert!(cgroup_diagnostics("/c", None, 0).selections.is_empty());
    assert!(no_backend_diagnostics().selections.is_empty());
    let tcp_only = CgroupLoadState { sk_storage_probed: true, sk_storage: false, ..Default::default() };
    let attach = CgroupAttachState::default();
    let d = cgroup_diagnostics("/c", Some(view(&tcp_only, &attach, false)), 0);
    let s = &d.selections["udp_storage"];
    assert_eq!((s.requested.as_str(), s.probed.as_str(), s.stage.as_str()), ("sk_storage", "pass", "probe"));
    assert!(!s.verified && s.selected.is_empty());
    assert_eq!(d.selections["udp_time"].probed, "fail");
    assert_eq!(d.selections["udp_time"].requested, "coarse");
    assert_eq!(d.selections["udp_release"].requested, "ringbuf");
    assert_eq!(d.selections["udp_release"].probed, "fail");
    // cgroup_maps.go:117-122: socket release supported but no ring buffer reads `fail`
    let reprobed =
        CgroupLoadState { socket_release_supported: true, udp_release_probed: Some(false), ..udp_load(true, false) };
    assert_eq!(cgroup_registry(&reprobed, &attach)["udp_release"].probed, "fail");
    let unprobed = CgroupLoadState { udp_release_probed: None, ..udp_load(true, false) };
    assert_eq!(cgroup_registry(&unprobed, &attach)["udp_release"].probed, "pass");
}

/// CD7 — selection.go:186-193 replayed in order: cgroup_backend.go:294 (storage map),
/// cgroup_maps.go:140 / :174, cgroup_program.go:83 / :94, cgroup_runtime.go:458 (nil error),
/// then cgroup_attachment.go:544.
#[test]
fn cd7_registry_replays_rejections_in_order() {
    let load = CgroupLoadState {
        rejections: vec![
            rejection("udp_storage", "sk_storage", "map_create", "storage_map_load_failed", "map  create\nfailed"),
            rejection("udp_release", "ringbuf", "map_create", "ringbuf_map_load_failed", "e1"),
            rejection("udp_time", "coarse", "object_load", "coarse_object_load_failed", "e2"),
            rejection("udp_release", "ringbuf", "read", "release_notification_reader_failed", ""),
        ],
        ..udp_load(true, true)
    };
    let attach = CgroupAttachState {
        rejections: vec![rejection("cgroup_attachment", "bpf_link", "attach", "bpf_link_unavailable", "EINVAL")],
        ..Default::default()
    };
    let r = cgroup_registry(&load, &attach);
    assert_eq!(r["udp_storage"].fallback_attempts[0].detail, "map create failed");
    assert_eq!(r["udp_storage"].fallback_reason, "storage_map_load_failed");
    let release = &r["udp_release"];
    assert_eq!(release.fallback_attempts.len(), 2);
    assert_eq!(release.fallback_attempts[0].stage, "map_create");
    assert_eq!(
        (release.fallback_attempts[1].stage.as_str(), release.fallback_attempts[1].detail.as_str()),
        ("read", "")
    );
    assert_eq!(release.fallback_reason, "release_notification_reader_failed");
    assert_eq!(r["udp_time"].fallback_attempts[0].reason, "coarse_object_load_failed");
    let a = &r["cgroup_attachment"];
    assert_eq!((a.requested.as_str(), a.fallback_attempts[0].detail.as_str()), ("", "EINVAL"));
}

/// CD8 — cgroup_runtime.go:108-122: with UDP and a loaded program the three UDP entries are
/// activated with the current modes at `object_load`; `udp_release` takes the release fallback
/// reason; without a loaded program they stay at the probe.
#[test]
fn cd8_udp_selections_follow_the_loaded_modes() {
    let load = CgroupLoadState {
        coarse_time_supported: false,
        coarse_time_probed: true,
        sk_storage: true,
        sk_storage_probed: true,
        ..udp_load(false, false)
    };
    let attach = CgroupAttachState::default();
    let mut v = view(&load, &attach, false);
    v.loaded = true;
    let d = cgroup_diagnostics("/c", Some(v), 0);
    let s = &d.selections;
    assert_eq!(
        (s["udp_storage"].selected.as_str(), s["udp_storage"].stage.as_str()),
        ("socket_storage", "object_load")
    );
    assert!(s["udp_storage"].verified);
    assert_eq!(s["udp_time"].selected, "precise");
    assert_eq!(s["udp_release"].selected, d.udp.userspace_cleanup_mode);
    assert_eq!(s["udp_release"].fallback_reason, "socket_release_unsupported");
    // not loaded: still the probe
    let d = cgroup_diagnostics("/c", Some(view(&load, &attach, false)), 0);
    assert!(!d.selections["udp_time"].verified);
    assert_eq!(d.selections["udp_time"].stage, "probe");
    assert_eq!(d.selections["udp_release"].fallback_reason, "socket_release_unsupported");
    // without UDP nothing is activated
    let tcp = CgroupLoadState { enable_udp: false, ..load.clone() };
    let mut v = view(&tcp, &attach, false);
    v.loaded = true;
    let d = cgroup_diagnostics("/c", Some(v), 0);
    assert!(!d.selections["udp_storage"].verified);
    assert_eq!(d.selections["udp_release"].fallback_reason, "");
}

/// CD9 — cgroup_runtime.go:124-136: policy batch entries, `recovery_batch`, `cgroup_attachment`
/// and `recovery_consume`.
#[test]
fn cd9_policy_recovery_and_attachment_selections() {
    let load = udp_load(true, false);
    let mut attach = CgroupAttachState {
        rejections: vec![rejection("cgroup_attachment", "bpf_link", "attach", "bpf_link_unavailable", "x")],
        ..Default::default()
    };
    let mut v = view(&load, &attach, false);
    v.recovery_batch = SupportMode::Unsupported;
    v.consume = SupportMode::Supported;
    v.policy = PolicyBatchModes {
        uid_update: SupportMode::Supported,
        cidr_update: SupportMode::Unknown,
        cidr_delete: SupportMode::Unknown,
        mac_update: SupportMode::Unsupported,
    };
    let d = cgroup_diagnostics("/c", Some(v), 0);
    let s = &d.selections;
    assert_eq!(s["policy_uid_update_batch"].selected, "batch");
    assert_eq!(s["policy_mac_update_batch"].selected, "per_key");
    assert!(!s["policy_cidr_update_batch"].verified && !s["policy_cidr_delete_batch"].verified);
    assert_eq!(s["recovery_batch"].selected, "per_key");
    // attach mode disabled: requested bpf_link, unselected, the rejection kept
    let a = &s["cgroup_attachment"];
    assert_eq!((a.requested.as_str(), a.selected.as_str(), a.verified), ("bpf_link", "", false));
    assert_eq!(a.fallback_reason, "bpf_link_unavailable");
    let c = &s["recovery_consume"];
    assert_eq!(
        (c.requested.as_str(), c.selected.as_str(), c.stage.as_str()),
        ("lookup_and_delete", "lookup_and_delete", "operation")
    );
    assert!(c.verified);
    // attached: activated with the mode at `attach`
    attach.attached[0] = true;
    attach.modes[0] = mode::LINK_CREATE;
    let d = cgroup_diagnostics("/c", Some(view(&load, &attach, false)), 0);
    let a = &d.selections["cgroup_attachment"];
    assert_eq!((a.selected.as_str(), a.stage.as_str(), a.verified), (mode::LINK_CREATE, "attach", true));
    assert_eq!(a.fallback_attempts.len(), 1);
    // unknown consume mode, or no UDP: recovery_consume unverified and unselected
    assert!(!d.selections["recovery_consume"].verified);
    let tcp = CgroupLoadState { enable_udp: false, ..load.clone() };
    let mut v = view(&tcp, &attach, false);
    v.consume = SupportMode::Supported;
    let d = cgroup_diagnostics("/c", Some(v), 0);
    assert!(!d.selections["recovery_consume"].verified && d.selections["recovery_consume"].selected.is_empty());
}
