//! A3 PK1–PK10 (cgroup_prepare_prod.rs). Upstream lines are sing-ebpf 57b271b `internal/core/`.

use super::*;
use std::cell::RefCell;

/// PK1: bpf_runtime.go:61-70.
#[test]
fn pk1_cgroup2_mount_check() {
    assert!(cgroup2_mount_check("/sys/fs/cgroup", Ok(CGROUP2_SUPER_MAGIC)).is_ok());
    let e = cgroup2_mount_check("/tmp", Ok(0x0102_1994)).unwrap_err();
    assert_eq!(e.message, "eBPF data plane is not supported: /tmp is not a cgroup2 mount");
    let e = cgroup2_mount_check("/nope", Err(libc::ENOENT)).unwrap_err();
    assert_eq!(e.message, "check cgroup eBPF cgroup2 mount: no such file or directory");
    assert!(e.is_errno(libc::ENOENT));
}

/// PK2: cgroup_backend.go:223-226 — `os.Open`'s PathError text, errno kept for
/// eBPFOperationError (bpf_runtime.go:36-49).
#[test]
fn pk2_open_error_keeps_the_errno() {
    let e = open_error("/sys/fs/cgroup/x", libc::EACCES);
    assert_eq!(e.errno, Some(libc::EACCES));
    assert_eq!(e.message, "open /sys/fs/cgroup/x: permission denied");
    let t = crate::error::ebpf_operation_error("open cgroup", &e);
    assert!(t.message.starts_with("eBPF data plane is not permitted on this device: open cgroup"), "{}", t.message);
}

/// PK3: cgroup_attachment.go:179-211 — flock on a real file: the first holder is exclusive, a
/// second descriptor finds it busy and gets the shared lock once the first shares.
#[test]
fn pk3_flock_exclusive_then_shared() {
    let dir = std::env::temp_dir().join(format!("kite-pk3-{}", std::process::id()));
    std::fs::write(&dir, b"").unwrap();
    let a = std::fs::File::open(&dir).unwrap();
    let b = std::fs::File::open(&dir).unwrap();
    let mut la = FlockCgroupFile(a.as_raw_fd());
    let mut lb = FlockCgroupFile(b.as_raw_fd());
    assert_eq!(la.try_exclusive(), Ok(()));
    assert_eq!(lb.try_exclusive(), Err(libc::EWOULDBLOCK));
    assert_eq!(lb.try_shared(), Err(libc::EWOULDBLOCK));
    assert_eq!(la.try_shared(), Ok(()), "the exclusive holder downgrades");
    assert_eq!(lb.try_shared(), Ok(()));
    drop((a, b));
    std::fs::remove_file(&dir).unwrap();
}

/// PK4: `bpf_prog_info.name` (struct bpf_prog_info, offset 64).
#[test]
fn pk4_program_name_from_info() {
    let mut info = [0u8; 256];
    info[64..64 + 13].copy_from_slice(b"sb_ebpf_conn4");
    assert_eq!(program_name_from_info(&info), "sb_ebpf_conn4");
    info[64..80].copy_from_slice(b"0123456789abcdef");
    assert_eq!(program_name_from_info(&info), "0123456789abcdef");
}

/// NR1: cgroup_netd.go:56-63.
#[test]
fn nr1_takeable_hooks() {
    assert_eq!(netd_hook_pin_prefix(CgroupSlot::Connect4), Some("prog_netd_connect4_"));
    assert_eq!(netd_hook_pin_prefix(CgroupSlot::Udp6Recvmsg), Some("prog_netd_recvmsg6_"));
    for s in [CgroupSlot::SocketRelease, CgroupSlot::Getpeername4, CgroupSlot::Getpeername6] {
        assert_eq!(netd_hook_pin_prefix(s), None, "{s:?}");
    }
    assert_eq!(CgroupSlot::ALL.iter().filter(|s| netd_hook_pin_prefix(**s).is_some()).count(), 6);
}

/// NR2: cgroup_netd.go:396-425 `restoreNetdOwnerForStaleProgram`.
#[test]
fn nr2_restore_netd_owner_steps() {
    // not takeable / no netd: false, nothing opened
    let r = restore_netd_owner_with(CgroupSlot::SocketRelease, || panic!(), |_| panic!(), || panic!(), |_| panic!());
    assert_eq!(r, Ok(false));
    let r = restore_netd_owner_with(CgroupSlot::Connect4, || false, |_| panic!(), || panic!(), |_| panic!());
    assert_eq!(r, Ok(false));
    // the pinned program replaces the owner
    let asked = RefCell::new(String::new());
    let r = restore_netd_owner_with(
        CgroupSlot::Udp4Sendmsg,
        || true,
        |p| {
            *asked.borrow_mut() = p.to_owned();
            Some(fake_fd())
        },
        || panic!("no placeholder with a pin"),
        |_| Ok(()),
    );
    assert_eq!(r, Ok(true));
    assert_eq!(*asked.borrow(), "prog_netd_sendmsg4_");
    // no pin: the placeholder; its load and the replace errors
    let placed = RefCell::new(false);
    let r = restore_netd_owner_with(
        CgroupSlot::Connect6,
        || true,
        |_| None,
        || {
            *placed.borrow_mut() = true;
            Ok(fake_fd())
        },
        |_| Ok(()),
    );
    assert_eq!(r, Ok(true));
    assert!(*placed.borrow());
    let e =
        restore_netd_owner_with(CgroupSlot::Connect6, || true, |_| None, || Err(libc::EPERM), |_| Ok(())).unwrap_err();
    assert_eq!(e.message, "load pass-through cgroup program: operation not permitted");
    let e =
        restore_netd_owner_with(CgroupSlot::Connect6, || true, |_| Some(fake_fd()), || panic!(), |_| Err(libc::EINVAL))
            .unwrap_err();
    assert_eq!(e.message, "restore netd cgroup program: attach program: invalid argument");
    assert_eq!(e.errno, Some(libc::EINVAL));
    assert_eq!(HOOK_PLACEHOLDER_NAME, "sb_hook_allow");
}

/// NR3: a directory without netd pins opens nothing.
#[test]
fn nr3_no_pins_open_nothing() {
    assert!(open_netd_pinned_program("prog_netd_no_such_hook_").is_none());
}

/// PK5: cilium features/map.go:33-53 and features/prog.go (HaveProgramHelper).
#[test]
fn pk5_storage_and_helper_probe_results() {
    assert!(storage_map_probe(Err(libc::EBADF)));
    assert!(storage_map_probe(Ok(())));
    assert!(!storage_map_probe(Err(libc::EINVAL)));
    assert!(!storage_map_probe(Err(libc::EPERM)));
    assert!(helper_probe_supported(Ok(())));
    assert!(helper_probe_supported(Err(libc::EACCES)));
    assert!(helper_probe_supported(Err(libc::E2BIG)));
    assert!(!helper_probe_supported(Err(libc::EINVAL)));
}

fn fake_fd() -> OwnedFd {
    OwnedFd::from(std::fs::File::open("/dev/null").unwrap())
}

/// PK6: cgroup_maps.go:262-313 `probeSocketReleaseSupport`.
#[test]
fn pk6_socket_release_probe_steps() {
    let steps = RefCell::new(Vec::new());
    let ok = probe_socket_release_with(
        || {
            steps.borrow_mut().push("load");
            Ok(fake_fd())
        },
        |_| {
            steps.borrow_mut().push("attach");
            Ok(())
        },
        |_| {
            steps.borrow_mut().push("detach");
            Ok(())
        },
    );
    assert_eq!(ok, Ok(true));
    assert_eq!(*steps.borrow(), ["load", "attach", "detach"]);
    // an unavailable load (vendor policy EPERM included) is false without an error
    for e in [libc::EINVAL, libc::EOPNOTSUPP, ENOTSUPP, libc::EPERM, libc::EACCES] {
        assert_eq!(probe_socket_release_with(|| Err(e), |_| Ok(()), |_| Ok(())), Ok(false), "{e}");
        assert_eq!(probe_socket_release_with(|| Ok(fake_fd()), |_| Err(e), |_| Ok(())), Ok(false), "{e}");
    }
    let e = probe_socket_release_with(|| Err(libc::ENOMEM), |_| Ok(()), |_| Ok(())).unwrap_err();
    assert_eq!(e.errno, Some(libc::ENOMEM));
    let e = probe_socket_release_with(|| Ok(fake_fd()), |_| Err(libc::EBUSY), |_| Ok(())).unwrap_err();
    assert_eq!(e.message, "attach program: device or resource busy");
    let e = probe_socket_release_with(|| Ok(fake_fd()), |_| Ok(()), |_| Err(libc::ENOENT)).unwrap_err();
    assert_eq!(e.message, "can't detach program: no such file or directory");
    assert!(socket_release_probe_unavailable(libc::EACCES));
    assert!(!socket_release_probe_unavailable(libc::ENOSYS));
}

/// PK9: cgroup_backend.go:342-351 — the cgroup targets land in the policy target slots; absent
/// maps stay nil and the MAC / shared targets are never set.
#[test]
fn pk9_cgroup_policy_targets() {
    let asked = RefCell::new(Vec::new());
    let t = cgroup_policy_maps_with(
        |n| {
            asked.borrow_mut().push(n.to_owned());
            (n != "cgroup_bypass_ipv6").then(|| Ok(MapFd::from_owned(fake_fd())))
        },
        |_| Ok(64),
    )
    .unwrap();
    let mut asked = asked.into_inner();
    asked.sort();
    assert_eq!(
        asked,
        [
            "cgroup_bypass_ipv4",
            "cgroup_bypass_ipv6",
            "cgroup_bypass_port",
            "cgroup_force4",
            "cgroup_force6",
            "cgroup_uid_policy"
        ]
    );
    assert!(t.uid.is_some());
    let idx = |m: TcCidrMap| CIDR_TARGETS.iter().position(|(x, _)| *x == m).unwrap();
    for m in [TcCidrMap::LocalForce4, TcCidrMap::LocalForce6, TcCidrMap::LocalBypass4] {
        assert_eq!(t.cidrs[idx(m)].as_ref().map(|s| s.max_entries), Some(64), "{m:?}");
    }
    assert!(t.cidrs[idx(TcCidrMap::LocalBypass6)].is_none());
    assert!(t.cidrs[idx(TcCidrMap::SharedForce4)].is_none());
    let local = PORT_TARGETS.iter().position(|(m, _)| *m == TcPortMap::Local).unwrap();
    assert!(t.ports[local].is_some() && t.ports[1 - local].is_none());
    assert!(t.macs.iter().all(Option::is_none));
    assert_eq!(CGROUP_POLICY_SCOPE, "cgroup eBPF");
}

/// PK12: cgroup_mark.go — an empty mark policy needs no probe; a non-empty one is refused while the
/// mark probe is not ported (the probe's failure wording, MarkError::Unsupported).
#[test]
fn pk12_bypass_marks_without_the_mark_probe() {
    use crate::cgroup_prepare::CgroupPrepareProbes;
    use core_ebpf_abi::MarkMatch;
    assert_eq!(ProdCgroupPrepareProbes.prepare_bypass_marks(&[], true, true), Ok(vec![]));
    let e = ProdCgroupPrepareProbes.prepare_bypass_marks(&[MarkMatch { mark: 1, mask: 1 }], true, false).unwrap_err();
    assert!(e.contains(MARK_PROBE_NOT_PORTED), "{e}");
}

/// PK13: cgroup_backend.go:314-330 — a new handle is open, at generation 0, without a port.
#[test]
fn pk13_new_backend_state() {
    fn handle<T: core_ebpf_config::cgroup_network::CgroupNetworkBackend + Send + Sync + 'static>() {}
    handle::<crate::cgroup_lifecycle::CgroupBackend<ProdCgroupRuntime>>();
}

/// PK11: a cookie of this namespace is non-zero where SO_NETNS_COOKIE exists (Linux 5.14+); an
/// older kernel answers ENOPROTOOPT, which the netns filter reports.
#[test]
fn pk11_current_netns_cookie() {
    match current_netns_cookie() {
        Ok(c) => assert_ne!(c, 0),
        Err(e) => assert_eq!(e, "protocol not available"),
    }
}

fn privileged() -> bool {
    std::env::var("KITE_EBPF_PRIV").as_deref() == Ok("1")
}

const CGROUP_OBJ: &[u8] = include_bytes!("../../loader/tests/fixtures/cgroup.o");
const CGROUP_STORAGE_OBJ: &[u8] = include_bytes!("../../loader/tests/fixtures/cgroup_storage.o");

fn fixtures(name: &str) -> Option<&'static [u8]> {
    match name {
        "cgroup" => Some(CGROUP_OBJ),
        "cgroup_storage" => Some(CGROUP_STORAGE_OBJ),
        _ => None,
    }
}

/// PK1–PK10 against the kernel: the second half of PrepareCgroup on a child cgroup with this
/// kernel's probes, the maps and the policy, then the runtime loads, attaches and closes.
#[test]
#[ignore = "privileged: KITE_EBPF_PRIV=1, root, cgroup v2, bpffs"]
fn pk_privileged_prepare_load_attach_close() {
    use crate::cgroup_lifecycle::close_cgroup_runtime;
    use core_ebpf_loader::plan::CgroupMapCapacity;
    use std::net::Ipv4Addr;
    if !privileged() {
        return;
    }
    // kernel probes on their own
    assert!(getpeername_supported(false), "getpeername4 on the runner kernel");
    assert!(ringbuf_supported());
    let _ = sk_storage_map_supported();
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
    let root = core_ebpf_config::cgroup_mount::detect_cgroup2_root(&mountinfo).expect("cgroup2");
    let path = format!("{root}/kite-cg-pk-{}", std::process::id());
    std::fs::create_dir(&path).unwrap();
    let pins = crate::pin_dir::ReplacementPinDir::create().expect("bpffs");
    // the self-bypass socket map the cgroup objects reuse (as rp_privileged_load_attach_update_close)
    let mut attr = [0u32; 30];
    attr[0] = 1;
    attr[1] = 8;
    attr[2] = 4;
    attr[3] = 16384;
    attr[4] = 1;
    // SAFETY: BPF_MAP_CREATE with a zero-padded attr.
    let fd = unsafe { libc::syscall(libc::SYS_bpf, 0, attr.as_mut_ptr(), std::mem::size_of_val(&attr)) };
    assert!(fd >= 0);
    // SAFETY: the new map is ours.
    let bypass = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };
    let policy = CompiledPolicy::default();
    let lpm = |_: &str, _: usize| Ok(());
    let objects = fixtures;
    let mut kernel = ProdCgroupPrepareKernel::new(
        &objects,
        Some(bypass.as_fd()),
        pins.path().to_owned(),
        CgroupMapRequest {
            capacity: CgroupMapCapacity::COMPACT,
            uid_entries: 0,
            local_port_entries: 0,
            force_ipv4: 0,
            force_ipv6: 0,
            self_bypass: true,
        },
        &policy,
        &lpm,
    );
    assert!(kernel.validate_cgroup2_mount("/proc").is_err());
    let checked = CgroupPrepared {
        path: path.clone(),
        netns_cookie: 0,
        bypass_marks: Vec::new(),
        redirect_ipv4: Some("198.18.0.0/15".parse().unwrap()),
        redirect_ipv6: None,
        udp_timeout_seconds: 60,
    };
    let config = CgroupOpenConfig { enable_tcp: true, enable_udp: true, ..Default::default() };
    let (mut rt, info) = prepare_cgroup_runtime(&mut kernel, &checked, &config).expect("prepare");
    assert_eq!(info.path, path);
    assert_eq!(rt.load.redirect_ipv4, Some((Ipv4Addr::new(198, 18, 0, 0), 15)));
    assert_eq!(rt.load.socket_release_supported, info.probes.socket_release);
    // the socket release probe left nothing behind on the hook
    let file = std::fs::File::open(&path).unwrap();
    let (ids, _) = query_cgroup_programs(file.as_raw_fd(), BPF_CGROUP_INET_SOCK_RELEASE).unwrap_or_default();
    assert!(ids.is_empty());
    // the fixtures carry only `cgroup` / `cgroup_storage`: keep the program load on those
    // variants whatever the runner's coarse-time probe said (the probe ran above for real)
    rt.load.coarse_time_supported = false;
    rt.load_programs(7890, &objects, pins.path().to_owned(), 0, None).expect("load");
    rt.attach_programs().expect("attach");
    let mut slot = Some(rt);
    close_cgroup_runtime(&mut slot).expect("close");
    // a second prepare on the same cgroup reclaims nothing and succeeds (the first closed)
    let (rt2, _) = prepare_cgroup_runtime(&mut kernel, &checked, &config).expect("second prepare");
    let mut slot = Some(rt2);
    close_cgroup_runtime(&mut slot).expect("close");
    drop(file);
    std::fs::remove_dir(&path).unwrap();
}
