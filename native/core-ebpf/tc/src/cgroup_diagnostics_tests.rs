//! A3 CD1–CD6 (cgroup_diagnostics.rs). Upstream lines are sing-ebpf c897f17
//! `internal/core/cgroup_runtime.go`.

use super::*;
use crate::cgroup_attach::mode;

fn udp_load(socket_release: bool, observer: bool) -> CgroupLoadState {
    CgroupLoadState {
        enable_udp: true,
        socket_release_supported: socket_release,
        udp_release_observer: observer,
        ..Default::default()
    }
}

fn view<'a>(load: &'a CgroupLoadState, attach: &'a CgroupAttachState, reader: bool) -> CgroupRuntimeView<'a> {
    CgroupRuntimeView { load, attach, reader, consume: SupportMode::Unknown, cleanup_mode: "socket_release" }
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
