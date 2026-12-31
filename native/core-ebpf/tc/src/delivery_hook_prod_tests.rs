//! HP1-HP7 of [`super`]. Kernel steps are `#[ignore]`d privileged tests, each in its own
//! throwaway network namespace: `KITE_EBPF_PRIV=1 cargo test -p core-ebpf-tc delivery_hook_prod
//! -- --ignored --test-threads=1` (root). A step the kernel lacks (netkit, clsact / cls_bpf) is
//! skipped unless `KITE_TC_REQUIRE_FEATURES=1`, which a run on a full kernel sets so HP2/HP4-HP7
//! must really run.

use super::*;
use crate::delivery::{DeliveryKernel, PairKind, PairRequest, TC_RETURN_FILTER_HANDLE};
use crate::delivery_hooks::TC_DELIVERY_FILTER_HANDLE;
use crate::delivery_prod::TcNamespace;

/// HP1: link/tcx.go:56-63 over syscalls.go:114 and feature.go:37-42
#[test]
fn hp1_tcx_is_not_supported() {
    let mut k = ProdDeliveryKernel::new(None);
    let e = k.attach_tcx(1, 3).unwrap_err();
    assert_eq!(e, KernelError { errno: None, message: "tcx not supported (requires >= v6.6)".into() });
}

/// HP3a: cilium types.go:205-251 and the stringer in types_string.go:127-151 — every type
/// name by value, Windows-tagged names, and the numeric fallback around each range.
#[test]
fn hp3a_program_type_name_matches_cilium_stringer() {
    // the whole Linux name table, concatenated, is `_ProgramType_name_0` (types_string.go:127)
    assert_eq!(
        PROGRAM_TYPE_NAMES.concat(),
        "UnspecifiedProgramSocketFilterKprobeSchedCLSSchedACTTracePointXDPPerfEventCGroupSKBCGroupSock\
         LWTInLWTOutLWTXmitSockOpsSkSKBCGroupDeviceSkMsgRawTracepointCGroupSockAddrLWTSeg6Local\
         LircMode2SkReuseportFlowDissectorCGroupSysctlRawTracepointWritableCGroupSockoptTracing\
         StructOpsExtensionLSMSkLookupSyscallNetfilter"
    );
    // and its offsets are `_ProgramType_index_0` (types_string.go:133)
    let mut offsets = vec![0usize];
    for n in PROGRAM_TYPE_NAMES {
        offsets.push(offsets.last().unwrap() + n.len());
    }
    assert_eq!(
        offsets,
        [
            0, 18, 30, 36, 44, 52, 62, 65, 74, 83, 93, 98, 104, 111, 118, 123, 135, 140, 153, 167, 179, 188, 199, 212,
            224, 245, 258, 265, 274, 283, 286, 294, 301, 310
        ]
    );
    for (t, name) in [
        (0, "UnspecifiedProgram"),
        (3, "SchedCLS"),
        (5, "TracePoint"),
        (BPF_PROG_TYPE_FLOW_DISSECTOR, "FlowDissector"),
        (BPF_PROG_TYPE_SK_LOOKUP, "SkLookup"),
        (32, "Netfilter"),
        (33, "ProgramType(33)"),
        (268435456, "ProgramType(268435456)"),
        (268435457, "WindowsXDP"),
        (268435460, "WindowsSockOps"),
        (268435461, "ProgramType(268435461)"),
        (268436453, "ProgramType(268436453)"),
        (268436454, "WindowsXDPTest"),
        (268436455, "WindowsSample"),
        (268436456, "ProgramType(268436456)"),
        (u32::MAX, "ProgramType(4294967295)"),
    ] {
        assert_eq!(program_type_name(t), name, "type {t}");
    }
}

/// HP2: link/netkit.go:30-32, 59-63
#[test]
fn hp2_netkit_attach_errors() {
    let present = || Ok(());
    assert_eq!(attach_netkit_with(-1, 3, false, present).unwrap_err().message, "interface -1 is out of bounds");
    // a descriptor that is no program on a kernel with netkit: the kernel's errno, in Go's
    // words, under cilium's prefix
    let e = attach_netkit_with(1, -1, true, present).unwrap_err();
    let errno = e.errno.expect("errno kept (%w)");
    assert_eq!(e.message, format!("attach netkit link: {}", go_errno_text(errno as i64)));
}

/// HP2: link/netkit.go:59-62 — a failed create asks `haveNetkit` first and returns its
/// UnsupportedFeatureError (syscalls.go:149-182 "6.7", feature.go:37-42) instead of the errno
#[test]
fn hp2_netkit_failure_checks_the_feature_first() {
    let t = FeatureTest::new("netkit", "6.7");
    let e = attach_netkit_with(1, -1, false, || t.execute(|| FeatureProbe::NotSupported)).unwrap_err();
    assert_eq!(e, KernelError { errno: None, message: "netkit not supported (requires >= v6.7)".into() });
    // the feature is asked only after a failed create: a valid interface check comes first
    let asked = std::cell::Cell::new(false);
    let e = attach_netkit_with(-2, -1, false, || {
        asked.set(true);
        Ok(())
    })
    .unwrap_err();
    assert_eq!(e.message, "interface -2 is out of bounds");
    assert!(!asked.get());
}

/// internal/feature.go:118-155 `FeatureTest.execute`: conclusive results are kept, an undecided
/// run is `detect support for <name>: %w` and runs again next time
#[test]
fn feature_test_caches_conclusive_results_only() {
    let t = FeatureTest::new("bpf_link", "5.7");
    let e = t.execute(|| FeatureProbe::Undetermined(KernelError::errno(libc::EPERM))).unwrap_err();
    assert_eq!(e.errno, Some(libc::EPERM));
    assert_eq!(e.message, format!("detect support for bpf_link: {}", go_errno_text(libc::EPERM as i64)));
    assert_eq!(
        t.execute(|| FeatureProbe::NotSupported).unwrap_err().message,
        "bpf_link not supported (requires >= v5.7)"
    );
    // cached: the probe is not run again
    assert_eq!(t.execute(|| panic!("ran again")).unwrap_err().message, "bpf_link not supported (requires >= v5.7)");
    let ok = FeatureTest::new("netkit", "6.7");
    assert_eq!(ok.execute(|| FeatureProbe::Supported), Ok(()));
    assert_eq!(ok.execute(|| panic!("ran again")), Ok(()));
}

/// HP3: tc_delivery_hooks.go:118-119 (inside `d.namespace.with`), link_other.go:41-44
#[test]
fn hp3_netns_attach_needs_the_namespace_and_a_program() {
    let mut k = ProdDeliveryKernel::new(None);
    assert_eq!(k.attach_netns(3).unwrap_err().message, "TC network namespace is required");
    let present = || Ok(());
    assert_eq!(attach_netns_with(3, -1, None, present).unwrap_err().message, "invalid program: use of closed file");
}

/// HP3: Go's order — netns.go:20-27 type (no system call, no `get program info:` step), then
/// link_other.go:33-35 haveBPFLink, :37-39 target, :41-44 program
#[test]
fn hp3_netns_attach_checks_in_go_order() {
    let missing = || Err(KernelError::other("bpf_link not supported (requires >= v5.7)"));
    let present = || Ok(());
    let sched_cls = Some(BPF_PROG_TYPE_SCHED_CLS);
    let sk = Some(BPF_PROG_TYPE_SK_LOOKUP);
    let flow = Some(BPF_PROG_TYPE_FLOW_DISSECTOR);
    // the type comes before everything else
    assert_eq!(
        attach_netns_with(-1, -1, sched_cls, missing).unwrap_err().message,
        "can't attach SchedCLS to network namespace"
    );
    assert_eq!(
        attach_netns_with(-1, -1, Some(5), missing).unwrap_err().message,
        "can't attach TracePoint to network namespace"
    );
    assert_eq!(
        attach_netns_with(-1, -1, Some(33), missing).unwrap_err().message,
        "can't attach ProgramType(33) to network namespace"
    );
    // then the link feature
    for t in [sk, flow, None] {
        assert_eq!(
            attach_netns_with(-1, -1, t, missing).unwrap_err().message,
            "bpf_link not supported (requires >= v5.7)"
        );
    }
    // then the target, then the program
    assert_eq!(attach_netns_with(-1, -1, sk, present).unwrap_err().message, "invalid target: use of closed file");
    assert_eq!(attach_netns_with(3, -1, sk, present).unwrap_err().message, "invalid program: use of closed file");
    // a descriptor whose type cannot be read is no extra error: it reaches the create
    assert_eq!(program_type_of(-1), None);
    let e = attach_netns_with(-1, 1_000_000, None, present).unwrap_err();
    assert_eq!(e.message, "invalid target: use of closed file");
    let e = attach_netns_with(1_000_000, 1_000_000, None, present).unwrap_err();
    assert!(e.message.starts_with("create link: "), "{}", e.message);
    assert!(!e.message.contains("get program info"), "{}", e.message);
}

/// HP6: tc_netlink.go:252-275 — `detachTCFilter` returns netlink's error itself, so its errno
/// stays visible to `errors.Is`; Close keeps it
#[test]
fn hp6_filter_close_keeps_the_errno() {
    let e = filter_close_error(core_ebpf_probe::netlink::NlError {
        errno: Some(libc::EPERM),
        message: go_errno_text(libc::EPERM as i64),
    });
    assert_eq!(e, KernelError { errno: Some(libc::EPERM), message: go_errno_text(libc::EPERM as i64) });
    // a real Close on an interface that does not exist: without privileges the kernel refuses
    // (EPERM, kept); with them the device is gone, which detachTCFilter treats as done
    let mut f = OwnedFilter {
        filter: Some(AttachedFilter {
            ifindex: i32::MAX,
            parent: HANDLE_MIN_INGRESS,
            handle: 1,
            priority: 1,
            name: "x".into(),
        }),
        namespace: None,
    };
    match f.close() {
        Ok(()) => assert_eq!(f.fd(), -1),
        Err(e) => {
            let errno = e.errno.expect("errno kept");
            assert_eq!(e.message, go_errno_text(errno as i64));
            assert_eq!(f.fd(), 0, "a failed Close keeps the filter for a retry");
        }
    }
}

/// HP4: bpf_link_info decoding (link/netkit.go:76-90, tcx.go:76-90) and the `%s` info error
#[test]
fn hp4_link_info() {
    let info = |kind: u32, ifindex: u32, attach: u32| {
        let mut b = [0u8; 64];
        put_u32(&mut b, 0, kind);
        put_u32(&mut b, 16, ifindex);
        put_u32(&mut b, 20, attach);
        b
    };
    let p = |ifindex, point| Some(HookLinkInfo { ifindex, point });
    assert_eq!(decode_link_info(&info(13, 7, 54)), p(7, AttachPoint::NetkitPrimary));
    assert_eq!(decode_link_info(&info(13, 8, 55)), p(8, AttachPoint::NetkitPeer));
    assert_eq!(decode_link_info(&info(11, 9, 46)), p(9, AttachPoint::TcxIngress));
    assert_eq!(decode_link_info(&info(5, 9, 36)), None);
    assert_eq!(decode_link_info(&info(11, 9, 47)), None);
    // a closed link: -1, and Info's error has no errno left
    let mut l = BpfLink { fd: None, kind: LinkKind::Netkit };
    assert_eq!(l.fd(), -1);
    let e = l.info().unwrap_err();
    assert_eq!(e.errno, None);
    assert!(e.message.starts_with("netkit link info: "), "{}", e.message);
    l.close().unwrap();
    let mut n = BpfLink { fd: None, kind: LinkKind::NetNs };
    assert!(n.info().unwrap_err().message.starts_with("netns link info: "));
}

/// HP7: tc_redirect_peer_probe.go:66, 106-109
#[test]
fn hp7_probe_frame() {
    assert_eq!(PEER_PROBE_PROTOCOL.to_ne_bytes(), [0x88, 0xb5]);
    let f = peer_probe_frame(&[2, 0, 0, 0, 0, 2], &[2, 0, 0, 0, 0, 1], "sbd0000cafe");
    assert_eq!(&f[..6], &[2, 0, 0, 0, 0, 2]);
    assert_eq!(&f[6..12], &[2, 0, 0, 0, 0, 1]);
    assert_eq!(&f[12..14], &[0x88, 0xb5]);
    // the bind address carries the same network-order protocol (x/sys syscall_linux.go:455, review §94)
    let a = sockaddr_ll(5);
    assert_eq!(a.sll_protocol.to_ne_bytes(), [0x88, 0xb5]);
    assert_eq!((a.sll_family, a.sll_ifindex), (libc::AF_PACKET as u16, 5));
    assert_eq!(&f[14..25], b"sbd0000cafe");
    assert!(f[25..].iter().all(|b| *b == 0));
    assert_eq!(PEER_PROBE_WAIT, Duration::from_millis(100));
}

pub(crate) fn privileged() -> bool {
    if std::env::var("KITE_EBPF_PRIV").as_deref() == Ok("1") {
        return true;
    }
    eprintln!("skipped: set KITE_EBPF_PRIV=1 (root)");
    false
}

/// `BPF_PROG_LOAD` of `r0 = ret; exit` with an expected attach type (sk_lookup needs one).
pub(crate) fn load_test_program(program_type: u32, attach: u32, ret: i32) -> OwnedFd {
    let code: [u8; 16] = {
        let mut c = [0u8; 16];
        c[0] = 0xb7; // mov r0, imm
        c[4..8].copy_from_slice(&ret.to_le_bytes());
        c[8] = 0x95; // exit
        c
    };
    let license = b"GPL\0";
    let mut attr = [0u8; 128];
    attr[0..4].copy_from_slice(&program_type.to_ne_bytes());
    attr[4..8].copy_from_slice(&2u32.to_ne_bytes());
    attr[8..16].copy_from_slice(&(code.as_ptr() as u64).to_ne_bytes());
    attr[16..24].copy_from_slice(&(license.as_ptr() as u64).to_ne_bytes());
    attr[68..72].copy_from_slice(&attach.to_ne_bytes());
    let fd = unsafe { libc::syscall(libc::SYS_bpf, 5, attr.as_mut_ptr(), 128u32) };
    assert!(fd >= 0, "prog load: {}", std::io::Error::last_os_error());
    unsafe { OwnedFd::from_raw_fd(fd as RawFd) }
}

/// Whether this kernel has what the test needs (the sandbox kernel has no clsact, cls_bpf or
/// netkit: `CONFIG_NET_SCH_INGRESS`, `CONFIG_NET_CLS_BPF`, `CONFIG_NETKIT` unset); a missing
/// feature is reported and the test returns, as `privileged()` does without root.
/// A kernel step this kernel cannot run (EOPNOTSUPP; ENOENT only for an unknown qdisc kind, see
/// [`clsact`]) prints `skipped` and returns false, unless `KITE_TC_REQUIRE_FEATURES=1`: then the
/// test fails, so a run on a kernel with sch_ingress / cls_bpf / netkit must exercise the step.
fn kernel_has(feature: &str, r: Result<(), (Option<i32>, String)>) -> bool {
    kernel_has_with(feature, r, std::env::var("KITE_TC_REQUIRE_FEATURES").as_deref() == Ok("1"))
}

fn kernel_has_with(feature: &str, r: Result<(), (Option<i32>, String)>, require: bool) -> bool {
    match r {
        Ok(()) => true,
        Err((Some(libc::EOPNOTSUPP), m)) if !require => {
            eprintln!("skipped: kernel without {feature} ({m})");
            false
        }
        Err((Some(libc::EOPNOTSUPP), m)) => panic!("KITE_TC_REQUIRE_FEATURES=1: kernel without {feature} ({m})"),
        Err((_, m)) => panic!("{feature}: {m}"),
    }
}

/// The skip rule of [`kernel_has`]: only EOPNOTSUPP skips (clsact maps its ENOENT onto it), and
/// KITE_TC_REQUIRE_FEATURES=1 turns the skip into a failure (review §90 ①②).
#[test]
fn kernel_has_skips_only_unsupported() {
    assert!(kernel_has_with("x", Ok(()), true));
    assert!(!kernel_has_with("x", Err((Some(libc::EOPNOTSUPP), "m".into())), false));
    for (errno, require) in [(Some(libc::EOPNOTSUPP), true), (Some(libc::ENOENT), false), (None, false)] {
        let r = std::panic::catch_unwind(|| kernel_has_with("x", Err((errno, "m".into())), require));
        assert!(r.is_err(), "{errno:?} require={require}");
    }
}

pub(crate) fn add_pair(k: &mut ProdDeliveryKernel, kind: PairKind, tag: &str) -> Option<PairView> {
    let request = PairRequest {
        kind,
        host_name: format!("sbt0000{tag}"),
        peer_name: format!("sbd0000{tag}"),
        host_mac: Some([2, 0, 0, 0, 0, 1]),
        peer_mac: Some([2, 0, 0, 0, 0, 2]),
    };
    let added = k.add_pair(&request).map(|ok| assert!(ok)).map_err(|e| (e.errno, e.message));
    if !kernel_has(&format!("{kind:?} pairs"), added) {
        return None;
    }
    Some(pair(k, kind, tag))
}

/// A netlink error of the qdisc / classifier steps (its text only): the kernel answers an unknown
/// qdisc or classifier kind with ENOENT, so only in these two steps does ENOENT mean "not
/// supported" (review §90 ②, §91).
fn kind_unsupported(e: TcError) -> (Option<i32>, String) {
    let errno = (e.message == go_errno_text(libc::ENOENT as i64)).then_some(libc::EOPNOTSUPP);
    (errno, e.message)
}

pub(crate) fn clsact(k: &mut ProdDeliveryKernel, index: i32) -> bool {
    kernel_has("clsact", k.ensure_clsact(index).map_err(kind_unsupported))
}

/// The cls_bpf step: a kernel with sch_ingress (clsact) but without cls_bpf refuses the `bpf`
/// classifier with ENOENT; it is skipped like a missing clsact instead of failing (review §91).
/// A throwaway filter on the host end, removed again.
pub(crate) fn cls_bpf(k: &mut ProdDeliveryKernel, index: i32) -> bool {
    let program = load_test_program(BPF_PROG_TYPE_SCHED_CLS, 0, 0);
    let r = k.attach_filter(index, program.as_raw_fd(), "sb_cls_probe", 0x7ffe, 0x7ffe).map(|mut f| f.close().unwrap());
    kernel_has("cls_bpf", r.map_err(kind_unsupported))
}

/// review §91: the classifier step's ENOENT skips like the qdisc step's; other errors still fail
#[test]
fn cls_bpf_enoent_is_unsupported() {
    let enoent = TcError::kernel(go_errno_text(libc::ENOENT as i64));
    assert_eq!(kind_unsupported(enoent.clone()), (Some(libc::EOPNOTSUPP), enoent.message.clone()));
    assert!(!kernel_has_with("cls_bpf", Err(kind_unsupported(enoent)), false));
    let eperm = TcError::kernel(go_errno_text(libc::EPERM as i64));
    assert_eq!(kind_unsupported(eperm.clone()).0, None);
    assert!(std::panic::catch_unwind(|| kernel_has_with("cls_bpf", Err(kind_unsupported(eperm)), false)).is_err());
}

fn pair(k: &mut ProdDeliveryKernel, kind: PairKind, tag: &str) -> PairView {
    let request = PairRequest {
        kind,
        host_name: format!("sbt0000{tag}"),
        peer_name: format!("sbd0000{tag}"),
        host_mac: Some([2, 0, 0, 0, 0, 1]),
        peer_mac: Some([2, 0, 0, 0, 0, 2]),
    };
    if k.link_by_name(&request.host_name).unwrap().is_none() {
        assert!(k.add_pair(&request).unwrap());
    }
    let redirect = k.link_by_name(&request.host_name).unwrap().unwrap();
    k.link_set_up(redirect.index).unwrap();
    k.enter_namespace().unwrap();
    let delivery = k.link_by_name(&request.peer_name).unwrap().unwrap();
    k.link_set_up(delivery.index).unwrap();
    let delivery = k.link_by_name(&request.peer_name).unwrap();
    k.leave_namespace();
    let redirect = k.link_by_name(&request.host_name).unwrap();
    PairView { redirect_name: request.host_name, delivery_name: request.peer_name, redirect, delivery }
}

pub(crate) fn isolated(test: impl FnOnce() + Send) {
    std::thread::scope(|s| {
        s.spawn(|| {
            assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
            test();
        })
        .join()
        .unwrap();
    });
}

/// HP2 + HP4 on a real netkit pair: primary and peer links made on the host end, their info
/// (a peer link reports the resolved peer device), closed to -1.
#[test]
#[ignore]
fn hp2_hp4_netkit_links() {
    if !privileged() {
        return;
    }
    isolated(|| {
        let n = std::sync::Arc::new(TcNamespace::new().unwrap());
        let mut k = ProdDeliveryKernel::new(Some(n.clone()));
        let Some(p) = add_pair(&mut k, PairKind::Netkit, "a001") else {
            return;
        };
        let (host, peer) = (p.redirect.as_ref().unwrap().index, p.delivery.as_ref().unwrap().index);
        let program = load_test_program(BPF_PROG_TYPE_SCHED_CLS, 0, 0);
        let mut primary = k.attach_netkit(host, program.as_raw_fd(), false).unwrap();
        let mut peer_hook = k.attach_netkit(host, program.as_raw_fd(), true).unwrap();
        assert_eq!(
            primary.info().unwrap(),
            Some(HookLinkInfo { ifindex: host as u32, point: AttachPoint::NetkitPrimary })
        );
        assert_eq!(
            peer_hook.info().unwrap(),
            Some(HookLinkInfo { ifindex: peer as u32, point: AttachPoint::NetkitPeer })
        );
        primary.close().unwrap();
        assert_eq!(primary.fd(), -1);
        // the hooks' attached check sees a closed hook as detached
        let mut slot = Some(primary);
        assert!(!crate::delivery_hooks::delivery_hook_attached(&mut slot, host, AttachPoint::NetkitPrimary).unwrap());
        peer_hook.close().unwrap();
        n.close().unwrap();
    });
}

/// HP3: an sk_lookup program attaches to the namespace's handle only from inside; a SchedCLS one
/// is refused by type.
#[test]
#[ignore]
fn hp3_netns_link() {
    if !privileged() {
        return;
    }
    isolated(|| {
        let n = std::sync::Arc::new(TcNamespace::new().unwrap());
        let mut k = ProdDeliveryKernel::new(Some(n.clone()));
        let lookup = load_test_program(BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP, 1);
        let cls = load_test_program(BPF_PROG_TYPE_SCHED_CLS, 0, 0);
        k.enter_namespace().unwrap();
        let mut link = k.attach_netns(lookup.as_raw_fd()).unwrap().expect("a link");
        assert!(link.fd() >= 0);
        assert_eq!(link.info().unwrap(), None);
        assert_eq!(k.attach_netns(cls.as_raw_fd()).unwrap_err().message, "can't attach SchedCLS to network namespace");
        k.leave_namespace();
        link.close().unwrap();
        n.close().unwrap();
    });
}

/// HP5 + HP6: clsact and filters on both ends of a veth pair; the delivery filter, attached inside
/// the namespace, is detached there by its Close from outside; a second Close does nothing.
#[test]
#[ignore]
fn hp5_hp6_filters_in_and_out_of_the_namespace() {
    if !privileged() {
        return;
    }
    isolated(|| {
        let n = std::sync::Arc::new(TcNamespace::new().unwrap());
        let mut k = ProdDeliveryKernel::new(Some(n.clone()));
        let p = pair(&mut k, PairKind::Veth, "b001");
        if !clsact(&mut k, p.redirect.as_ref().unwrap().index) || !cls_bpf(&mut k, p.redirect.as_ref().unwrap().index) {
            return;
        }
        let (host, peer) = (p.redirect.as_ref().unwrap().index, p.delivery.as_ref().unwrap().index);
        let program = load_test_program(BPF_PROG_TYPE_SCHED_CLS, 0, 0);
        let fd = program.as_raw_fd();
        k.ensure_clsact(host).unwrap();
        k.ensure_clsact(host).unwrap();
        let mut ret = k.attach_filter(host, fd, "sb_tc_return", TC_RETURN_FILTER_HANDLE, 1).unwrap();
        assert!(k.filter_attached(host, "sb_tc_return", TC_RETURN_FILTER_HANDLE, 1).unwrap());
        k.enter_namespace().unwrap();
        k.ensure_clsact(peer).unwrap();
        let mut deliver = k.attach_filter(peer, fd, "sb_tc_deliver", TC_DELIVERY_FILTER_HANDLE, 1).unwrap();
        assert!(k.filter_attached(peer, "sb_tc_deliver", TC_DELIVERY_FILTER_HANDLE, 1).unwrap());
        k.leave_namespace();
        // outside, the peer index names nothing of ours
        assert!(!k.filter_attached(peer, "sb_tc_deliver", TC_DELIVERY_FILTER_HANDLE, 1).unwrap());
        // an unavailable program is refused before netlink
        assert_eq!(k.attach_filter(host, -1, "x", 1, 1).unwrap_err().message, "TC eBPF program is unavailable");
        deliver.close().unwrap();
        assert_eq!(deliver.fd(), -1);
        deliver.close().unwrap();
        k.enter_namespace().unwrap();
        assert!(!k.filter_attached(peer, "sb_tc_deliver", TC_DELIVERY_FILTER_HANDLE, 1).unwrap());
        k.leave_namespace();
        ret.close().unwrap();
        assert!(!k.filter_attached(host, "sb_tc_return", TC_RETURN_FILTER_HANDLE, 1).unwrap());
        n.close().unwrap();
    });
}

/// HP7: the probe on a veth pair: the frame sent from the peer comes back through
/// `bpf_redirect_peer`; the probe filter is left in the return-filter slot for the caller to
/// release. Without the redirect (no filter) the same exchange times out.
#[test]
#[ignore]
fn hp7_probe_peer_on_veth() {
    if !privileged() {
        return;
    }
    isolated(|| {
        let n = std::sync::Arc::new(TcNamespace::new().unwrap());
        let mut k = ProdDeliveryKernel::new(Some(n.clone()));
        let p = pair(&mut k, PairKind::Veth, "c001");
        if !clsact(&mut k, p.redirect.as_ref().unwrap().index) || !cls_bpf(&mut k, p.redirect.as_ref().unwrap().index) {
            return;
        }
        let host = p.redirect.as_ref().unwrap().index;
        let peer = p.delivery.as_ref().unwrap().clone();
        let frame = peer_probe_frame(&peer.hardware_addr, &p.redirect.as_ref().unwrap().hardware_addr, "x");
        assert_eq!(
            n.with(|| peer_probe_exchange(peer.index, &frame, PEER_PROBE_WAIT)).unwrap_err().message,
            "TC peer probe frame was not received"
        );
        let (mut hook, mut filter) = (None, None);
        k.probe_peer(&p, 1, &mut hook, &mut filter).unwrap();
        assert!(hook.is_none());
        let mut f = filter.expect("the probe filter is the caller's");
        assert!(k.filter_attached(host, "sb_peer_probe", TC_RETURN_FILTER_HANDLE, 1).unwrap());
        f.close().unwrap();
        assert!(!k.filter_attached(host, "sb_peer_probe", TC_RETURN_FILTER_HANDLE, 1).unwrap());
        // no namespace: the probe filter is attached, then the exchange cannot run
        let mut none = ProdDeliveryKernel::new(None);
        let mut filter = None;
        assert_eq!(
            none.probe_peer(&p, 1, &mut None, &mut filter).unwrap_err().message,
            "TC network namespace is required"
        );
        filter.unwrap().close().unwrap();
        n.close().unwrap();
    });
}
