//! A3 T1–T9 (sing-ebpf 57b271b internal/core/cgroup_attachment.go), one test each.

use super::*;
use std::collections::HashMap;

#[derive(Default)]
struct Ops {
    calls: Vec<String>,
    link: HashMap<usize, AttachFailure>,
    legacy: HashMap<usize, Result<LegacyAttachment, AttachFailure>>,
    close: HashMap<usize, String>,
    restore: HashMap<usize, KernelError>,
    detach: HashMap<usize, KernelError>,
}

fn n(slot: CgroupSlot) -> &'static str {
    slot.kernel_program_name()
}

impl CgroupAttachOps for Ops {
    fn link_create(&mut self, s: CgroupSlot) -> Result<(), AttachFailure> {
        self.calls.push(format!("link:{}", n(s)));
        self.link.get(&slot_index(s)).cloned().map_or(Ok(()), Err)
    }
    fn legacy_attach(&mut self, s: CgroupSlot) -> Result<LegacyAttachment, AttachFailure> {
        self.calls.push(format!("legacy:{}", n(s)));
        self.legacy
            .get(&slot_index(s))
            .cloned()
            .unwrap_or(Ok(LegacyAttachment { mode: mode::LEGACY_MULTI, displaced: false }))
    }
    fn close_link(&mut self, s: CgroupSlot) -> Result<(), String> {
        self.calls.push(format!("close:{}", n(s)));
        self.close.get(&slot_index(s)).cloned().map_or(Ok(()), Err)
    }
    fn restore_displaced(&mut self, s: CgroupSlot) -> Result<(), KernelError> {
        self.calls.push(format!("restore:{}", n(s)));
        self.restore.get(&slot_index(s)).cloned().map_or(Ok(()), Err)
    }
    fn raw_detach(&mut self, s: CgroupSlot) -> Result<(), KernelError> {
        self.calls.push(format!("detach:{}", n(s)));
        self.detach.get(&slot_index(s)).cloned().map_or(Ok(()), Err)
    }
}

fn state(slots: &[CgroupSlot]) -> CgroupAttachState {
    let mut s = CgroupAttachState::default();
    for slot in slots {
        s.programs[slot_index(*slot)] = true;
    }
    s
}

use CgroupSlot::*;
const UDP4: [CgroupSlot; 4] = [Connect4, Udp4Sendmsg, Udp4Recvmsg, SocketRelease];

// cgroup_attachment.go:512-519
#[test]
fn t1_closed_and_rebuild_required() {
    let mut ops = Ops::default();
    let mut s = CgroupAttachState { closed: true, ..state(&[Connect4]) };
    assert_eq!(attach(&mut s, &mut ops).unwrap_err(), TcError::closed());
    let mut s = CgroupAttachState { rebuild_required: Some("rebuild".into()), ..state(&[Connect4]) };
    assert_eq!(attach(&mut s, &mut ops).unwrap_err().kind, TcErrorKind::RebuildRequired);
    assert!(ops.calls.is_empty());
}

// cgroup_attachment.go:520-534
#[test]
fn t2_release_first_then_slot_order() {
    let mut ops = Ops::default();
    let mut s = state(&[Connect4, Udp4Sendmsg, Udp4Recvmsg, Connect6, SocketRelease, Getpeername6]);
    attach(&mut s, &mut ops).unwrap();
    assert_eq!(
        ops.calls,
        [
            "link:sb_ebpf_rel",
            "link:sb_ebpf_conn4",
            "link:sb_ebpf_udp4",
            "link:sb_ebpf_urcv4",
            "link:sb_ebpf_conn6",
            "link:sb_ebpf_peer6"
        ]
    );
}

// cgroup_attachment.go:535-542
#[test]
fn t3_link_create_recorded() {
    let mut ops = Ops::default();
    let mut s = state(&[Connect4]);
    attach(&mut s, &mut ops).unwrap();
    assert!(s.links[0] && s.attached[0]);
    assert_eq!(s.modes[0], mode::LINK_CREATE);
    assert!(s.rejections.is_empty());
}

// cgroup_attachment.go:543-550, :571-577
#[test]
fn t4_legacy_fallback_only_for_link_unavailable() {
    for errno in [libc::EINVAL, libc::ENOSYS, libc::EOPNOTSUPP, libc::EPERM, libc::EACCES, 524] {
        assert!(cgroup_link_unavailable(&AttachFailure::errno(errno)), "{errno}");
    }
    assert!(cgroup_link_unavailable(&AttachFailure { not_supported: true, ..AttachFailure::errno(libc::EIO) }));
    assert!(!cgroup_link_unavailable(&AttachFailure::errno(libc::EBUSY)));

    let mut ops = Ops::default();
    ops.link.insert(0, AttachFailure::errno(libc::EINVAL));
    ops.legacy.insert(0, Ok(LegacyAttachment { mode: mode::NETD_REPLACE, displaced: true }));
    let mut s = state(&[Connect4]);
    attach(&mut s, &mut ops).unwrap();
    assert_eq!(ops.calls, ["link:sb_ebpf_conn4", "legacy:sb_ebpf_conn4"]);
    assert_eq!((s.links[0], s.attached[0], s.modes[0], s.displaced[0]), (false, true, mode::NETD_REPLACE, true));
    assert_eq!(
        s.rejections,
        [CgroupRejection {
            name: "cgroup_attachment",
            candidate: "bpf_link",
            stage: "attach",
            reason: "bpf_link_unavailable",
            error: "invalid argument".into(),
        }]
    );
    // EBUSY is not retried through the legacy path
    let mut ops = Ops::default();
    ops.link.insert(0, AttachFailure::errno(libc::EBUSY));
    let e = attach(&mut state(&[Connect4]), &mut ops).unwrap_err();
    assert_eq!(ops.calls, ["link:sb_ebpf_conn4"]);
    assert_eq!(
        e.message,
        "another eBPF data plane is already active on this attach point: attach eBPF cgroup programs: sb_ebpf_conn4: device or resource busy"
    );
}

// cgroup_attachment.go:551-554, cgroup_getpeername.go:34-41
#[test]
fn t5_optional_getpeername_is_skipped() {
    let mut ops = Ops::default();
    ops.link.insert(slot_index(Getpeername4), AttachFailure::errno(libc::EIO));
    let e = attach(&mut state(&[Connect4, Getpeername4]), &mut ops).unwrap_err();
    assert!(e.message.starts_with("attach eBPF cgroup programs: sb_ebpf_peer4: "));
    let mut ops = Ops::default();
    let g = slot_index(Getpeername4);
    ops.link.insert(g, AttachFailure::errno(libc::EINVAL));
    ops.legacy.insert(g, Err(AttachFailure::errno(libc::EINVAL)));
    let mut s = state(&[Connect4, Getpeername4]);
    attach(&mut s, &mut ops).unwrap();
    assert!(s.attached[0] && !s.attached[g]);
    assert!(getpeername_unavailable(&AttachFailure::errno(libc::ENOSYS)));
    assert!(!getpeername_unavailable(&AttachFailure::errno(libc::EBUSY)));
    // a non-getpeername slot with the same error is fatal
    let mut ops = Ops::default();
    ops.link.insert(0, AttachFailure::errno(libc::EINVAL));
    ops.legacy.insert(0, Err(AttachFailure::errno(libc::EINVAL)));
    assert!(attach(&mut state(&[Connect4]), &mut ops).is_err());
}

// cgroup_attachment.go:555-558
#[test]
fn t6_failure_detaches_what_was_attached() {
    let mut ops = Ops::default();
    ops.link.insert(slot_index(Connect6), AttachFailure::errno(libc::E2BIG));
    let mut s = state(&[Connect4, Connect6]);
    let e = attach(&mut s, &mut ops).unwrap_err();
    assert_eq!(
        e.message,
        "eBPF data plane exceeds this kernel's eBPF limits: attach eBPF cgroup programs: sb_ebpf_conn6: argument list too long"
    );
    assert_eq!(ops.calls, ["link:sb_ebpf_conn4", "link:sb_ebpf_conn6", "close:sb_ebpf_conn4"]);
    assert_eq!(s.attached, [false; CGROUP_PROGRAM_COUNT]);
}

// cgroup_attachment.go:561-565
#[test]
fn t7_udp_cleanup_must_be_attached() {
    let mut ops = Ops::default();
    let mut s = CgroupAttachState { enable_udp: true, socket_release_supported: true, ..state(&UDP4[..3]) };
    let e = attach(&mut s, &mut ops).unwrap_err();
    assert_eq!(
        e.message,
        "eBPF data plane is not supported by this kernel: attach eBPF cgroup UDP cleanup: invalid argument"
    );
    assert!(e.is_errno(libc::EINVAL));
    assert_eq!(&ops.calls[3..], ["close:sb_ebpf_urcv4", "close:sb_ebpf_udp4", "close:sb_ebpf_conn4"]);
    let mut s = CgroupAttachState { enable_udp: true, socket_release_supported: true, ..state(&UDP4) };
    assert!(attach(&mut s, &mut Ops::default()).is_ok());
}

// cgroup_attachment.go:578-617
#[test]
fn t8_detach_order_and_retained_slots() {
    let mut s = state(&[Connect4, Udp4Sendmsg, Udp4Recvmsg, Connect6]);
    s.attached = [true, true, true, true, false, false, false, false, false];
    s.links[3] = true;
    s.displaced[2] = true;
    s.modes = [mode::LEGACY_MULTI, mode::LEGACY_EXCLUSIVE, mode::NETD_REPLACE, mode::LINK_CREATE, "", "", "", "", ""];
    let mut ops = Ops::default();
    ops.close.insert(3, "close link: bad fd".into());
    ops.restore.insert(2, KernelError::errno(libc::EBUSY));
    ops.detach.insert(1, KernelError::errno(libc::ENOENT));
    ops.detach.insert(0, KernelError::errno(libc::EIO));
    let e = detach_programs(&mut s, &mut ops).unwrap_err();
    assert_eq!(
        ops.calls,
        ["close:sb_ebpf_conn6", "restore:sb_ebpf_urcv4", "detach:sb_ebpf_udp4", "detach:sb_ebpf_conn4"]
    );
    assert_eq!(e, "(close link: bad fd | device or resource busy | input/output error)");
    assert_eq!(e.parts(), ["close link: bad fd", "device or resource busy", "input/output error"]);
    assert_eq!(&s.attached[..4], [true, false, true, false]);
    assert!(!s.links[3] && s.modes[3].is_empty());
    assert!(s.displaced[2], "a failed restore keeps the displaced owner");
    assert_eq!(s.modes[0], mode::LEGACY_MULTI);
    // the retry restores the displaced owner and detaches the rest
    let mut ops = Ops::default();
    assert!(detach_programs(&mut s, &mut ops).is_ok());
    assert_eq!(ops.calls, ["restore:sb_ebpf_urcv4", "detach:sb_ebpf_conn4"]);
    assert!(!s.displaced[2] && s.attached == [false; CGROUP_PROGRAM_COUNT]);
}

// cgroup_attachment.go:41-50, :135-155
#[test]
fn t9_link_close_completion() {
    assert!(link_close_complete(false, Some(false)));
    assert!(link_close_complete(true, None));
    assert!(!link_close_complete(true, Some(false)));
    assert!(link_close_complete(true, Some(true)));
    assert_eq!(legacy_link_close(false, || unreachable!(), || unreachable!()), (Ok(()), false));
    assert_eq!(
        legacy_link_close(true, || Err(KernelError::errno(libc::EBUSY)), || unreachable!()),
        (Err("device or resource busy".into()), true)
    );
    assert_eq!(legacy_link_close(true, || Err(KernelError::errno(libc::ESRCH)), || Ok(())), (Ok(()), false));
    assert_eq!(legacy_link_close(true, || Ok(()), || Err("close: x".into())), (Err("close: x".into()), false));
}

// cgroup_attachment.go:596/:614 `detachErr = E.Errors(detachErr, err)`, sing multi.go:24-38: one
// failure is that error alone, repeated texts collapse.
#[test]
fn t8_detach_errors_join_like_sing() {
    let mut s = state(&[Connect4, Udp4Sendmsg, Udp4Recvmsg]);
    s.attached = [true, true, true, false, false, false, false, false, false];
    let mut ops = Ops::default();
    ops.detach.insert(0, KernelError::errno(libc::EIO));
    let e = detach_programs(&mut s, &mut ops).unwrap_err();
    assert_eq!(e, "input/output error");
    assert!(!e.is_multi());
    let mut s = state(&[Connect4, Udp4Sendmsg, Udp4Recvmsg]);
    s.attached = [true, true, true, false, false, false, false, false, false];
    let mut ops = Ops::default();
    for i in 0..3 {
        ops.detach.insert(i, KernelError::errno(libc::EIO));
    }
    let e = detach_programs(&mut s, &mut ops).unwrap_err();
    assert_eq!(e, "input/output error");
    ops.detach.insert(1, KernelError::errno(libc::EBUSY));
    let e = detach_programs(&mut s, &mut ops).unwrap_err();
    assert_eq!(e, "(input/output error | device or resource busy)");
}
