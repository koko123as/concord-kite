//! A3 RP1–RP4 (cgroup_runtime_prod.rs). Upstream lines are sing-ebpf 57b271b `internal/core/`.

use super::*;
use std::net::Ipv4Addr;

/// RP1: cgroup_program.go:288-330 `updateCgroupControl` with the network state's update
/// (cgroup_network_state.go:22-38).
#[test]
fn rp1_control_update_rewrites_the_full_control() {
    let mut s = CgroupLoadState {
        enable_tcp: true,
        enable_ipv6: true,
        redirect_ipv4: Some((Ipv4Addr::new(198, 18, 0, 0), 15)),
        udp_timeout_seconds: 60,
        ..Default::default()
    };
    let c = apply_control_update(
        &mut s,
        CgroupControlUpdate { network_generation: 9, listener_port: 7890, host_ipv4: true, host_ipv6: true },
    );
    assert_eq!((s.network_generation, s.listener_port, s.host_ipv4, s.host_ipv6), (9, 7890, true, true));
    assert_eq!(c, s.control(7890));
    assert_eq!((c.network_generation, c.listener_port, c.udp_timeout_seconds), (9, 7890, 60));
    let off = apply_control_update(&mut s, CgroupControlUpdate { network_generation: 10, ..Default::default() });
    assert_ne!(off.flags, c.flags, "host flags drop out of the control");
}

/// RP2: cgroup_program.go:46 `b.runtime.programs = programs` and the attach state's view.
#[test]
fn rp2_attach_state_learns_the_loaded_slots() {
    let programs: Vec<Option<u8>> = vec![Some(1), None, Some(2), None, None, None, Some(3)];
    let p = attach_programs_present(&programs);
    assert_eq!(p, [true, false, true, false, false, false, true, false, false]);
    assert_eq!(attach_programs_present::<u8>(&[]), [false; CGROUP_PROGRAM_COUNT]);
}

fn privileged() -> bool {
    std::env::var("KITE_EBPF_PRIV").as_deref() == Ok("1")
}

const CGROUP: &[u8] = include_bytes!("../../loader/tests/fixtures/cgroup.o");

fn fixtures(name: &str) -> Option<&'static [u8]> {
    (name == "cgroup").then_some(CGROUP)
}

/// A loaded and attached production runtime on a child cgroup (the fixture's maps, programs
/// loaded with UDP on and socket release off, the control written for network generation 3).
/// The pin dir and the self-bypass map must outlive the runtime.
struct PrivilegedRuntime {
    rt: ProdCgroupRuntime,
    path: String,
    _pins: crate::pin_dir::ReplacementPinDir,
    _bypass: OwnedFd,
}

fn privileged_runtime(tag: &str) -> PrivilegedRuntime {
    use crate::cgroup_aya::AyaCgroupMapOps;
    use crate::cgroup_maps::{prepare_cgroup_maps, CgroupMapRequest};
    use core_ebpf_loader::plan::CgroupMapCapacity;
    use std::os::fd::{AsFd, FromRawFd, RawFd};
    let _ = core_ebpf_selfbypass::bpf_permission::raise_memlock_limit();
    let mut attr = [0u32; 30];
    attr[0] = 1;
    attr[1] = 8;
    attr[2] = 4;
    attr[3] = 16384;
    attr[4] = 1;
    let fd = unsafe { libc::syscall(libc::SYS_bpf, 0, attr.as_mut_ptr(), std::mem::size_of_val(&attr)) };
    assert!(fd >= 0);
    let bypass = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };
    let pins = crate::pin_dir::ReplacementPinDir::create().expect("bpffs");
    let mut state = CgroupLoadState {
        enable_tcp: true,
        enable_udp: true,
        socket_release_supported: false,
        redirect_ipv4: Some((Ipv4Addr::new(198, 18, 0, 0), 15)),
        udp_timeout_seconds: 60,
        ..Default::default()
    };
    let objects = fixtures;
    let mut mops = AyaCgroupMapOps {
        objects: &objects,
        self_bypass_map: Some(bypass.as_fd()),
        pin_dir: pins.path().to_owned(),
        ringbuf_supported: Box::new(|| true),
    };
    let req = CgroupMapRequest {
        capacity: CgroupMapCapacity::COMPACT,
        uid_entries: 0,
        local_port_entries: 0,
        force_ipv4: 0,
        force_ipv6: 0,
        self_bypass: true,
    };
    let maps = prepare_cgroup_maps(&mut state, &mut mops, &req).expect("maps");
    let host = |n: &str| FdPrefixSet { fd: maps.map_fd(n).unwrap().unwrap(), max_entries: 4096 };
    let (host4, host6) = (host("cgroup_host_ipv4"), host("cgroup_host_ipv6"));
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
    let root = core_ebpf_config::cgroup_mount::detect_cgroup2_root(&mountinfo).expect("cgroup2");
    let path = format!("{root}/kite-cg-{tag}-{}", std::process::id());
    std::fs::create_dir(&path).unwrap();
    let file = OwnedFd::from(std::fs::File::open(&path).unwrap());
    let slot = core_ebpf_runtime_core::ownership::acquire_instance_slot(&|s| {
        format!("@kite-{tag}-test-{}-{s}", std::process::id())
    })
    .expect("slot");
    let mut rt = ProdCgroupRuntime::new(file, slot, maps, state, host4, host6);
    rt.load_programs(7890, &objects, pins.path().to_owned(), 0, None).expect("load");
    assert_eq!(rt.attach.programs.iter().filter(|p| **p).count(), 6);
    rt.attach_programs().expect("attach");
    assert_eq!(rt.attach.attached.iter().filter(|p| **p).count(), 6);
    rt.update_control(CgroupControlUpdate {
        network_generation: 3,
        listener_port: 7890,
        host_ipv4: false,
        host_ipv6: false,
    })
    .expect("control");
    drop(mops);
    PrivilegedRuntime { rt, path, _pins: pins, _bypass: bypass }
}

/// RP2–RP4 against the kernel: maps from the fixture, the programs loaded and attached to a child
/// cgroup (link create), the control written by a network update, then the close detaches.
#[test]
#[ignore = "privileged: KITE_EBPF_PRIV=1, root, cgroup v2, bpffs"]
fn rp_privileged_load_attach_update_close() {
    use crate::cgroup_lifecycle::CgroupBackend;
    if !privileged() {
        return;
    }
    let PrivilegedRuntime { rt, path, _pins, _bypass } = privileged_runtime("rp");
    // A3 CD2-CD5 (cgroup_diagnostics.rs) on the attached runtime, then once it is closed
    let network = core_ebpf_config::cgroup_network::CgroupNetworkState::new(rt, 3);
    let b = CgroupBackend::new(network, Box::new(|| {}));
    let d = b.diagnostics(&path, false);
    assert!(!d.closed);
    assert_ne!(d.attach_mode, "disabled");
    assert!(["precise", "coarse"].contains(&d.udp_time.as_str()));
    assert!(["lru", "socket_storage"].contains(&d.udp_storage.as_str()));
    assert_eq!(d.udp.network_generation, 3);
    assert_eq!((d.udp.state.as_str(), d.udp.cleanup_mode.as_str()), ("timeout_fallback", "lru_fallback"));
    b.close_backend().expect("close");
    assert!(b.diagnostics(&path, false).closed);
    std::fs::remove_dir(&path).unwrap();
}

/// A batch selection as `mapBatchSupport.selection` reports it (sing-ebpf 57b271b selection.go:
/// 174-184): requested `batch` at stage `operation`, probe `unknown`; `batch` or `per_key` once a
/// command answered (verified), nothing selected before.
fn assert_batch_selection(name: &str, s: &core_ebpf_selfbypass::selection::BackendSelection) {
    assert_eq!(
        (s.requested.as_str(), s.probed.as_str(), s.stage.as_str()),
        ("batch", "unknown", "operation"),
        "{name}"
    );
    match s.selected.as_str() {
        "" => assert!(!s.verified && s.fallback_attempts.is_empty(), "{name}: {s:?}"),
        "batch" => assert!(s.verified && s.fallback_attempts.is_empty(), "{name}: {s:?}"),
        "per_key" => {
            assert!(s.verified, "{name}: {s:?}");
            assert_eq!(s.fallback_reason, "batch_unavailable", "{name}");
        }
        other => panic!("{name}: unexpected batch selection {other:?}"),
    }
}

/// CD7–CD9 against the kernel (c3 r28): the `Selections` of a running production backend — what
/// the listener's `GET /ebpf` publishes under `cgroup.` (reF1nd/sing-box e04d310
/// protocol/ebpf/diagnostics_snapshot.go:102-103, `appendBackendSelections` :472-484; the ext side
/// is `diagnostics_snapshot::apply_cgroup_diagnostics` C4). Upstream lines are sing-ebpf 57b271b
/// `internal/core/`:
/// - the keys are the three probe seeds (cgroup_backend.go:268-273), the four policy batch entries
///   (selection.go:127-132), `recovery_batch`, `cgroup_attachment` and `recovery_consume`
///   (cgroup_runtime.go:124-136); every rejection this path can record names one of them;
/// - each seed keeps its requested backend and the probe result (selection.go:44-49), and with UDP
///   and loaded programs is activated at `object_load` with the storage / time / userspace cleanup
///   mode; `udp_release` carries the release fallback reason, here `socket_release_unsupported`
///   as socket release is off (cgroup_runtime.go:108-122, :162-168);
/// - `cgroup_attachment` is requested `bpf_link` and activated with the attach mode at `attach`
///   (:127-133); `recovery_consume` is `selectedBackend("lookup_and_delete", consume mode,
///   "operation", mode != unknown && UDP)` (:135, selection/model.go:49-54);
/// - a closed backend has no selections (:79-81, Go's nil map).
#[test]
#[ignore = "privileged: KITE_EBPF_PRIV=1, root, cgroup v2, bpffs"]
fn cd7_cd9_privileged_selections_of_a_running_backend() {
    use crate::cgroup_lifecycle::CgroupBackend;
    use crate::selection_registry::probe_status;
    if !privileged() {
        return;
    }
    let PrivilegedRuntime { rt, path, _pins, _bypass } = privileged_runtime("cdsel");
    let load = rt.load.clone();
    let network = core_ebpf_config::cgroup_network::CgroupNetworkState::new(rt, 3);
    let b = CgroupBackend::new(network, Box::new(|| {}));
    let d = b.diagnostics(&path, false);
    assert!(!d.closed);
    let s = &d.selections;
    assert_eq!(
        s.keys().map(String::as_str).collect::<Vec<_>>(),
        [
            "cgroup_attachment",
            "policy_cidr_delete_batch",
            "policy_cidr_update_batch",
            "policy_mac_update_batch",
            "policy_uid_update_batch",
            "recovery_batch",
            "recovery_consume",
            "udp_release",
            "udp_storage",
            "udp_time",
        ],
        "{s:?}"
    );
    // cgroup_backend.go:268-273 seeds, activated by cgroup_runtime.go:108-122
    let udp_release_probed = load.udp_release_probed.unwrap_or(load.socket_release_supported);
    for (name, requested, probed, selected) in [
        ("udp_storage", "sk_storage", load.sk_storage_probed, d.udp_storage.as_str()),
        ("udp_time", "coarse", load.coarse_time_probed, d.udp_time.as_str()),
        ("udp_release", "ringbuf", udp_release_probed, d.udp.userspace_cleanup_mode.as_str()),
    ] {
        let e = &s[name];
        assert_eq!((e.requested.as_str(), e.probed.as_str()), (requested, probe_status(probed)), "{name}");
        assert_eq!((e.selected.as_str(), e.stage.as_str(), e.verified), (selected, "object_load", true), "{name}");
    }
    assert!(["socket_storage", "lru"].contains(&s["udp_storage"].selected.as_str()));
    assert!(["coarse", "precise"].contains(&s["udp_time"].selected.as_str()));
    assert_eq!(d.udp.release_fallback_reason, "socket_release_unsupported");
    assert_eq!(s["udp_release"].fallback_reason, d.udp.release_fallback_reason);
    // selection.go:127-132 and cgroup_runtime.go:126
    for name in [
        "policy_uid_update_batch",
        "policy_cidr_update_batch",
        "policy_cidr_delete_batch",
        "policy_mac_update_batch",
        "recovery_batch",
    ] {
        assert_batch_selection(name, &s[name]);
    }
    // cgroup_runtime.go:127-133
    let a = &s["cgroup_attachment"];
    assert_ne!(d.attach_mode, "disabled");
    assert_eq!(
        (a.requested.as_str(), a.selected.as_str(), a.stage.as_str(), a.verified),
        ("bpf_link", d.attach_mode.as_str(), "attach", true)
    );
    // cgroup_runtime.go:135
    let c = &s["recovery_consume"];
    let consume = d.udp.recovery_consume_mode.as_str();
    let verified = consume != "unknown";
    assert_eq!(
        (c.requested.as_str(), c.probed.as_str(), c.stage.as_str()),
        ("lookup_and_delete", "unknown", "operation")
    );
    assert_eq!((c.verified, c.selected.as_str()), (verified, if verified { consume } else { "" }));
    b.close_backend().expect("close");
    let closed = b.diagnostics(&path, false);
    assert!(closed.closed && closed.selections.is_empty(), "{:?}", closed.selections);
    std::fs::remove_dir(&path).unwrap();
}

/// RP4: the production runtime is what the listener's backend handle runs on
/// (`Arc<dyn CgroupNetworkBackend>`, lifecycle_start.go:279-286).
#[test]
fn rp4_production_backend_is_a_listener_backend() {
    fn backend<T: core_ebpf_config::cgroup_network::CgroupNetworkBackend + 'static>() {}
    backend::<crate::cgroup_lifecycle::CgroupBackend<ProdCgroupRuntime>>();
}

/// RP5: cgroup_program.go:20-23 — a closed handle refuses the load and the attach with EBADF.
#[test]
fn rp5_closed_handle_refuses_load_and_attach() {
    use crate::cgroup_lifecycle::CgroupBackend;
    use core_ebpf_config::cgroup_network::CgroupNetworkState;
    let mut network: CgroupNetworkState<ProdCgroupRuntime> = CgroupNetworkState {
        runtime: None,
        rebuild_required: None,
        network_generation: 1,
        listener_port: 0,
        host: Default::default(),
    };
    network.listener_port = 0;
    let b = CgroupBackend::new(network, Box::new(|| {}));
    let objects = fixtures;
    let e = b.load_programs(7890, &objects, "/x".into(), 0, None).unwrap_err();
    assert_eq!(e, TcError::closed());
    assert_eq!(b.attach().unwrap_err(), TcError::closed());
    b.with_state(|s| assert_eq!(s.network.listener_port, 0));
}
