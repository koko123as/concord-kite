//! A3 P1–P13 (sing-ebpf 57b271b internal/core/cgroup_program.go), one test each.

use super::*;
use std::collections::VecDeque;

#[derive(Default)]
struct FakeOps {
    calls: Vec<String>,
    controls: Vec<CgroupControl>,
    loads: VecDeque<Result<(), LoadFailure>>,
    control_errors: VecDeque<Option<KernelError>>,
    close_reader: Option<String>,
    fallback: Option<String>,
    closed: Vec<Vec<String>>,
}

impl CgroupProgramOps for FakeOps {
    type Program = String;
    fn update_control(&mut self, control: &CgroupControl) -> Result<(), KernelError> {
        self.calls.push(format!("control:{}", control.listener_port));
        self.controls.push(*control);
        match self.control_errors.pop_front().flatten() {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
    fn load(
        &mut self,
        variant: &str,
        selections: &[(CgroupSlot, ProgramSelection)],
    ) -> Result<Vec<String>, LoadFailure> {
        let sections: Vec<&str> = selections.iter().map(|(_, p)| p.section.as_str()).collect();
        self.calls.push(format!("load:{variant}:{}", sections.join(",")));
        match self.loads.pop_front().unwrap_or(Ok(())) {
            Ok(()) => Ok(selections.iter().map(|(_, p)| p.kernel_name.clone()).collect()),
            Err(f) => Err(f),
        }
    }
    fn close_release_reader(&mut self) -> Result<(), String> {
        self.calls.push("close_reader".into());
        self.close_reader.clone().map_or(Ok(()), Err)
    }
    fn fallback_direct_cgroup(&mut self) -> Result<(), String> {
        self.calls.push("fallback_direct".into());
        self.fallback.clone().map_or(Ok(()), Err)
    }
    fn verify_direct_cgroup(&mut self) {
        self.calls.push("verify_direct".into());
    }
    fn close_programs(&mut self, programs: Vec<String>) {
        self.closed.push(programs);
    }
}

fn state() -> CgroupLoadState {
    CgroupLoadState {
        redirect_ipv4: Some((Ipv4Addr::new(198, 18, 0, 0), 15)),
        enable_tcp: true,
        network_generation: 7,
        ..Default::default()
    }
}

fn names(p: &[Option<String>]) -> Vec<Option<&str>> {
    p.iter().map(|x| x.as_deref()).collect()
}

// cgroup_program.go:20-27, map.go:430-435
#[test]
fn p1_closed_and_rebuild_required() {
    let mut ops = FakeOps::default();
    let mut s = CgroupLoadState { closed: true, ..state() };
    assert_eq!(load_programs(&mut s, &mut ops, false, 1).unwrap_err(), TcError::closed());
    let mut s = CgroupLoadState { rebuild_required: Some("cgroup backend requires rebuild".into()), ..state() };
    let e = load_programs(&mut s, &mut ops, false, 1).unwrap_err();
    assert_eq!(e.kind, TcErrorKind::RebuildRequired);
    assert_eq!(e.message, "cgroup backend requires rebuild");
    assert!(ops.calls.is_empty());
}

// cgroup_program.go:28-32
#[test]
fn p2_already_loaded_is_ealready() {
    let mut ops = FakeOps::default();
    let e = load_programs(&mut state(), &mut ops, true, 1).unwrap_err();
    assert_eq!(e.message, "load eBPF cgroup programs: operation already in progress");
    assert!(e.is_errno(libc::EALREADY));
    assert!(ops.calls.is_empty());
}

// cgroup_program.go:33-35
#[test]
fn p3_port_zero_is_refused() {
    let mut ops = FakeOps::default();
    let e = load_programs(&mut state(), &mut ops, false, 0).unwrap_err();
    assert_eq!(e.message, "missing eBPF redirect listener port");
    assert!(ops.calls.is_empty());
}

// cgroup_program.go:36-40
#[test]
fn p4_control_written_first_and_failure_clears_port() {
    let mut ops = FakeOps::default();
    ops.control_errors.push_back(Some(KernelError::other("update: key too big")));
    let mut s = state();
    let e = load_programs(&mut s, &mut ops, false, 7890).unwrap_err();
    assert_eq!(e.message, "update cgroup control map: update: key too big");
    assert_eq!(s.listener_port, 0);
    assert_eq!(ops.calls, vec!["control:7890"]);
}

// cgroup_program.go:288-330, cgroup_abi.go:97-103
#[test]
fn p5_control_value() {
    assert_eq!(cgroup_ipv4_redirect(None), (0, 0));
    assert_eq!(cgroup_ipv4_redirect(Some((Ipv4Addr::new(198, 19, 3, 4), 15))), (0xC612_0000, 0x0001_FFFF));
    let marks: Vec<MarkMatch> = (0..MAX_BYPASS_MARKS as u32 + 2).map(|i| MarkMatch { mark: i, mask: 0xff }).collect();
    let s = CgroupLoadState {
        redirect_ipv6: Some("fdfe:dcba:9876:1::".parse().unwrap()),
        enable_ipv6: true,
        enable_udp: true,
        host_ipv6: true,
        udp_release_observer: true,
        udp_timeout_seconds: 300,
        self_bypass_tgid: 42,
        bypass_marks: marks.clone(),
        ..state()
    };
    let c = s.control(7890);
    let expect_flags = PolicyVector {
        enable_tcp: true,
        enable_udp: true,
        enable_ipv4: true,
        enable_local_ipv6: true,
        host_ipv6: true,
        bypass_mark: true,
        ..Default::default()
    }
    .cgroup_flags()
        | cgroup_flag::UDP_RELEASE_NOTIFY;
    assert_eq!(c.flags, expect_flags);
    assert_eq!((c.network_generation, c.udp_timeout_seconds, c.listener_port, c.self_bypass_tgid), (7, 300, 7890, 42));
    assert_eq!((c.redirect_ipv4_prefix, c.redirect_ipv4_host_mask), (0xC612_0000, 0x0001_FFFF));
    assert_eq!(c.bypass_mark_count as usize, marks.len());
    assert_eq!(&c.bypass_marks[..], &marks[..MAX_BYPASS_MARKS]);
    assert_eq!(c.redirect_ipv6_prefix, [0xfd, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0, 1]);
    // HostIPv6 only with IPv6 enabled (:299)
    let s = CgroupLoadState { host_ipv6: true, enable_ipv6: false, ..state() };
    assert_eq!(s.control(1).flags & PolicyVector { host_ipv6: true, ..Default::default() }.cgroup_flags(), 0);
}

// cgroup_program.go:53-74, :129-181
#[test]
fn p6_variant_and_slots() {
    let mut ops = FakeOps::default();
    let mut s = CgroupLoadState { enable_udp: true, sk_storage: true, coarse_time_supported: true, ..state() };
    let p = load_programs(&mut s, &mut ops, false, 7890).unwrap();
    assert_eq!(
        ops.calls,
        vec![
            "control:7890",
            "load:cgroup_storage_coarse:cgroup/connect4_cookie,cgroup/sendmsg4_cookie,cgroup/recvmsg4,cgroup/connect6_mapped_cookie,cgroup/sendmsg6_mapped_cookie,cgroup/recvmsg6_mapped",
        ]
    );
    assert_eq!(
        names(&p),
        vec![
            Some("sb_ebpf_conn4"),
            Some("sb_ebpf_udp4"),
            Some("sb_ebpf_urcv4"),
            Some("sb_ebpf_conn6"),
            Some("sb_ebpf_udp6"),
            Some("sb_ebpf_urcv6"),
            None,
            None,
            None
        ]
    );
    assert_eq!(s.listener_port, 7890);
}

// cgroup_program.go:75-81
#[test]
fn p7_getpeername_failure_drops_both_hooks() {
    let mut ops = FakeOps::default();
    ops.loads.push_back(Err(LoadFailure::errno(libc::EACCES)));
    let mut s = CgroupLoadState { getpeername4_supported: true, getpeername6_supported: true, ..state() };
    let p = load_programs(&mut s, &mut ops, false, 1).unwrap();
    assert_eq!(ops.calls[1], "load:cgroup:cgroup/connect4_cookie_tcp,cgroup/connect6_mapped_cookie_tcp,cgroup/getpeername4,cgroup/getpeername6_mapped");
    assert_eq!(ops.calls[2], "load:cgroup:cgroup/connect4_cookie_tcp,cgroup/connect6_mapped_cookie_tcp");
    assert!(!s.getpeername4_supported && !s.getpeername6_supported);
    assert!(p[7].is_none() && p[8].is_none());
    assert!(s.rejections.is_empty());
}

// cgroup_program.go:82-91, :196-200
#[test]
fn p8_coarse_time_fallback() {
    for (errno, falls) in [(libc::EINVAL, true), (libc::ENOSYS, true), (libc::EOPNOTSUPP, true), (libc::EACCES, false)]
    {
        let mut ops = FakeOps::default();
        ops.loads.push_back(Err(LoadFailure::errno(errno)));
        let mut s = CgroupLoadState { coarse_time_supported: true, ..state() };
        let r = load_programs(&mut s, &mut ops, false, 1);
        assert_eq!(r.is_ok(), falls, "errno {errno}");
        assert_eq!(!s.coarse_time_supported, falls);
        if falls {
            assert_eq!(ops.calls.len(), 3);
            assert!(ops.calls[1].starts_with("load:cgroup_coarse:") && ops.calls[2].starts_with("load:cgroup:"));
            assert_eq!(
                s.rejections,
                vec![CgroupRejection {
                    name: "udp_time",
                    candidate: "coarse",
                    stage: "object_load",
                    reason: "coarse_object_load_failed",
                    error: KernelError::errno(errno).message,
                }]
            );
        }
    }
    let not_supported = LoadFailure { not_supported: true, ..LoadFailure::other("not supported") };
    assert!(coarse_time_unavailable(&not_supported));
    // the second coarse-less failure goes on to the next fallback, not a third coarse retry
    let mut ops = FakeOps::default();
    ops.loads.extend([Err(LoadFailure::errno(libc::EINVAL)), Err(LoadFailure::errno(libc::EINVAL))]);
    let mut s = CgroupLoadState { coarse_time_supported: true, ..state() };
    assert!(load_programs(&mut s, &mut ops, false, 1).is_err());
    assert_eq!(ops.calls.len(), 3);
}

// cgroup_program.go:93-100, :183-194
#[test]
fn p9_release_observer_fallback() {
    let mut ops = FakeOps::default();
    ops.loads.push_back(Err(LoadFailure::other("ringbuf rejected")));
    let mut s =
        CgroupLoadState { enable_udp: true, socket_release_supported: true, udp_release_observer: true, ..state() };
    let p = load_programs(&mut s, &mut ops, false, 7890).unwrap();
    assert!(ops.calls[1].ends_with("cgroup/sock_release_notify"));
    assert_eq!(&ops.calls[2..4], ["close_reader", "control:7890"]);
    assert!(ops.calls[4].ends_with("cgroup/sock_release_cookie"));
    assert_eq!(ops.controls[0].flags & cgroup_flag::UDP_RELEASE_NOTIFY, cgroup_flag::UDP_RELEASE_NOTIFY);
    assert_eq!(ops.controls[1].flags & cgroup_flag::UDP_RELEASE_NOTIFY, 0);
    assert!(!s.udp_release_observer);
    assert_eq!(s.udp_release_fallback_reason, "release_notification_program_load_failed");
    assert_eq!(s.rejections[0].name, "udp_release");
    assert_eq!(s.rejections[0].candidate, "ringbuf");
    assert_eq!(s.rejections[0].reason, "release_notification_program_load_failed");
    assert_eq!(p[6].as_deref(), Some("sb_ebpf_rel"));
    // a failing disable is joined to the load error
    let mut ops = FakeOps { close_reader: Some("close ring".into()), ..Default::default() };
    ops.loads.push_back(Err(LoadFailure::other("ringbuf rejected")));
    let mut s =
        CgroupLoadState { enable_udp: true, socket_release_supported: true, udp_release_observer: true, ..state() };
    let e = load_programs(&mut s, &mut ops, false, 7890).unwrap_err();
    assert_eq!(e.message, "load eBPF cgroup programs: (ringbuf rejected | close ring)");
    assert_eq!(s.listener_port, 0);
}

fn kerr(message: &str) -> KernelError {
    KernelError { errno: None, message: message.into() }
}

// cgroup_program.go:97 + :193, sing multi.go:24-38: disableErr is itself E.Errors(closeErr,
// updateErr), and the outer E.Errors expands it into three flat parts, de-duplicated by text.
#[test]
fn p9_disable_errors_expand_and_dedup() {
    let observer =
        || CgroupLoadState { enable_udp: true, socket_release_supported: true, udp_release_observer: true, ..state() };
    // close and control rewrite both fail: one flat (a | b | c), not (a | (b | c))
    let mut ops = FakeOps { close_reader: Some("close ring".into()), ..Default::default() };
    ops.control_errors.extend([None, Some(kerr("control busy"))]);
    ops.loads.push_back(Err(LoadFailure::other("ringbuf rejected")));
    let mut s = observer();
    let e = load_programs(&mut s, &mut ops, false, 7890).unwrap_err();
    assert_eq!(e.message, "load eBPF cgroup programs: (ringbuf rejected | close ring | control busy)");
    // only the rewrite fails: a single disableErr is not wrapped twice
    let mut ops = FakeOps::default();
    ops.control_errors.extend([None, Some(kerr("control busy"))]);
    ops.loads.push_back(Err(LoadFailure::other("ringbuf rejected")));
    let mut s = observer();
    let e = load_programs(&mut s, &mut ops, false, 7890).unwrap_err();
    assert_eq!(e.message, "load eBPF cgroup programs: (ringbuf rejected | control busy)");
    // a part repeating the load error is dropped; what is left alone is not a multiError
    let mut ops = FakeOps { close_reader: Some("ringbuf rejected".into()), ..Default::default() };
    ops.loads.push_back(Err(LoadFailure::other("ringbuf rejected")));
    let mut s = observer();
    let e = load_programs(&mut s, &mut ops, false, 7890).unwrap_err();
    assert_eq!(e.message, "load eBPF cgroup programs: ringbuf rejected");
    let mut ops = FakeOps { close_reader: Some("dup".into()), ..Default::default() };
    ops.control_errors.extend([None, Some(kerr("dup"))]);
    ops.loads.push_back(Err(LoadFailure::other("ringbuf rejected")));
    let mut s = observer();
    let e = load_programs(&mut s, &mut ops, false, 7890).unwrap_err();
    assert_eq!(e.message, "load eBPF cgroup programs: (ringbuf rejected | dup)");
}

// cgroup_program.go:101-115
#[test]
fn p10_direct_tgid_fallback() {
    let mut ops = FakeOps::default();
    ops.loads.push_back(Err(LoadFailure::other("tgid rejected")));
    let mut s = CgroupLoadState { direct_tgid: true, self_bypass_tgid: 4242, ..state() };
    load_programs(&mut s, &mut ops, false, 7890).unwrap();
    assert!(ops.calls[1].starts_with("load:cgroup_tgid:"));
    assert_eq!(&ops.calls[2..4], ["fallback_direct", "control:7890"]);
    assert!(ops.calls[4].starts_with("load:cgroup:"));
    assert_eq!(ops.controls[0].self_bypass_tgid, 4242);
    assert_eq!(ops.controls[1].self_bypass_tgid, 0);
    assert!(!s.direct_tgid);
    assert!(!ops.calls.contains(&"verify_direct".to_string()));
    let mut ops = FakeOps { fallback: Some("cookie map gone".into()), ..Default::default() };
    ops.loads.push_back(Err(LoadFailure::other("tgid rejected")));
    let mut s = CgroupLoadState { direct_tgid: true, self_bypass_tgid: 4242, ..state() };
    let e = load_programs(&mut s, &mut ops, false, 7890).unwrap_err();
    assert_eq!(
        e.message,
        "load eBPF cgroup programs: (tgid rejected | activate cookie-based self-bypass fallback: cookie map gone)"
    );
    // :111 E.Errors(err, updateErr) when the control rewrite after the fallback fails
    let mut ops = FakeOps::default();
    ops.control_errors.extend([None, Some(kerr("control busy"))]);
    ops.loads.push_back(Err(LoadFailure::other("tgid rejected")));
    let mut s = CgroupLoadState { direct_tgid: true, self_bypass_tgid: 4242, ..state() };
    let e = load_programs(&mut s, &mut ops, false, 7890).unwrap_err();
    assert_eq!(e.message, "load eBPF cgroup programs: (tgid rejected | control busy)");
    let mut ops = FakeOps::default();
    ops.control_errors.extend([None, Some(kerr("tgid rejected"))]);
    ops.loads.push_back(Err(LoadFailure::other("tgid rejected")));
    let mut s = CgroupLoadState { direct_tgid: true, self_bypass_tgid: 4242, ..state() };
    let e = load_programs(&mut s, &mut ops, false, 7890).unwrap_err();
    assert_eq!(e.message, "load eBPF cgroup programs: tgid rejected");
}

// cgroup_program.go:41-45, loader.go:250-256, bpf_runtime.go:37-59
#[test]
fn p11_final_error_text() {
    let mut ops = FakeOps::default();
    ops.loads.push_back(Err(LoadFailure {
        verifier: Some("R1 invalid mem access".into()),
        ..LoadFailure::other("load program sb_ebpf_conn4: permission denied")
    }));
    let mut s = state();
    let e = load_programs(&mut s, &mut ops, false, 7890).unwrap_err();
    assert_eq!(
        e.message,
        "load eBPF cgroup programs: verifier rejected program: R1 invalid mem access: load program sb_ebpf_conn4: permission denied"
    );
    assert_eq!(s.listener_port, 0);
    let mut ops = FakeOps::default();
    ops.loads.push_back(Err(LoadFailure {
        error: KernelError {
            errno: Some(libc::EPERM),
            message: "load program: operation not permitted (wrapped)".into(),
        },
        not_supported: false,
        verifier: None,
    }));
    let e = load_programs(&mut state(), &mut ops, false, 1).unwrap_err();
    assert_eq!(
        e.message,
        "eBPF data plane is not permitted on this device: load eBPF cgroup programs: operation not permitted"
    );
    assert!(e.is_errno(libc::EPERM));
}

// cgroup_program.go:118-126, :202-217
#[test]
fn p12_inconsistent_release_set_is_closed() {
    assert!(validate_cgroup_program_set(&state(), true).is_ok());
    let s = CgroupLoadState { enable_udp: true, socket_release_supported: false, ..state() };
    assert_eq!(
        validate_cgroup_program_set(&s, true).unwrap_err(),
        "inconsistent UDP cleanup program set: socket_release_program=true, socket_release_probe=false"
    );
    assert!(validate_cgroup_program_set(&s, false).is_ok());
    // a loader that answers fewer programs than the probe expects (the slot stays empty)
    struct Short(FakeOps);
    impl CgroupProgramOps for Short {
        type Program = String;
        fn update_control(&mut self, c: &CgroupControl) -> Result<(), KernelError> {
            self.0.update_control(c)
        }
        fn load(&mut self, v: &str, sel: &[(CgroupSlot, ProgramSelection)]) -> Result<Vec<String>, LoadFailure> {
            let mut p = self.0.load(v, sel)?;
            p.truncate(p.len() - 1);
            Ok(p)
        }
        fn close_release_reader(&mut self) -> Result<(), String> {
            Ok(())
        }
        fn fallback_direct_cgroup(&mut self) -> Result<(), String> {
            Ok(())
        }
        fn verify_direct_cgroup(&mut self) {}
        fn close_programs(&mut self, p: Vec<String>) {
            self.0.close_programs(p)
        }
    }
    let mut ops = Short(FakeOps::default());
    let mut s = CgroupLoadState { enable_udp: true, socket_release_supported: true, ..state() };
    let e = load_programs(&mut s, &mut ops, false, 1).unwrap_err();
    assert_eq!(
        e.message,
        "load eBPF cgroup programs: inconsistent UDP cleanup program set: socket_release_program=false, socket_release_probe=true"
    );
    assert_eq!(ops.0.closed.len(), 1);
    assert_eq!(ops.0.closed[0].len(), 6);
}

// cgroup_program.go:46-50
#[test]
fn p13_success_verifies_direct_self_bypass() {
    let mut ops = FakeOps::default();
    let mut s = CgroupLoadState { direct_tgid: true, self_bypass_tgid: 9, ..state() };
    load_programs(&mut s, &mut ops, false, 1).unwrap();
    assert_eq!(ops.calls.last().unwrap(), "verify_direct");
    assert!(s.direct_tgid);
}
