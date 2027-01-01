//! K1-K6 of [`super`] (sing-ebpf @57b271b `internal/core/tc.go`). The decisions run anywhere; the
//! loads over the kernel are `#[ignore]`d privileged tests over the loader's fixtures:
//! `KITE_EBPF_PRIV=1 cargo test -p core-ebpf-tc aya_later -- --ignored --test-threads=1` (root).

use std::os::fd::{AsRawFd, OwnedFd};

use super::*;
use crate::aya_load::{programs_plan, AyaTcLoader, AyaTcObjects};
use crate::backend::TcObjects;
use crate::load::{load_tc_resources, TcLoadInputs};
use crate::native_load::netkit_delivery_selections;
use crate::prepare::{TcProgramInputs, TcProgramSelection};
use core_ebpf_loader::plan::COMPACT_TC_ASSIGNMENT_CAPACITY;

const TC: &[u8] = include_bytes!("../../loader/tests/fixtures/tc.o");
const PRIVATE_LOOKUP: &[u8] = include_bytes!("../../loader/tests/fixtures/private_lookup.o");

fn inputs() -> TcMapInputs {
    TcMapInputs {
        assignment_capacity: COMPACT_TC_ASSIGNMENT_CAPACITY,
        enable_local: true,
        enable_udp: true,
        ..Default::default()
    }
}

fn attempt() -> TcAttempt {
    TcAttempt { legacy_tcp: false, storage: false, sockmap: true }
}

fn context(pin_root: PathBuf, private: Option<&[u8]>, storage: Option<&[u8]>) -> Arc<LaterContext> {
    Arc::new(LaterContext {
        plain: TC.into(),
        storage: storage.map(Into::into),
        map_inputs: inputs(),
        attempt: attempt(),
        netns_cookie: 0,
        loads: AyaLaterLoads { private_lookup_object: private.map(Into::into), pin_root },
    })
}

/// Any open descriptor stands in for a runtime map in the decisions below (nothing is loaded).
fn fake_fd() -> OwnedFd {
    std::fs::File::open("/dev/null").unwrap().into()
}

fn fake_maps(names: &[&str]) -> BTreeMap<String, OwnedFd> {
    names.iter().map(|n| ((*n).to_owned(), fake_fd())).collect()
}

/// A directory that is not bpffs (K6's refusal).
fn not_bpffs() -> PathBuf {
    std::env::temp_dir()
}

/// K1 — without [`AyaLaterLoads`] the later loads keep the NL4 / LP2 errors (tc.go:1325-1349,
/// 1376-1411, 954-980 are not reached), and production's pin root is `/sys/fs/bpf`.
#[test]
fn k1_without_later_loads_keeps_the_interim_errors() {
    let mut objects = AyaTcObjects(Some(AyaTcMaps::for_tests(fake_maps(&["tc_control"]), None)));
    assert_eq!(objects.load_private_lookup().err().unwrap().message, NATIVE_NETKIT_UNAVAILABLE);
    let sel = netkit_delivery_selections(false, false);
    assert_eq!(objects.load_native_programs(false, &sel).err().unwrap().message, NATIVE_NETKIT_UNAVAILABLE);
    assert_eq!(objects.use_direct_tcp_listeners().unwrap_err().message, DIRECT_RELOAD_UNAVAILABLE);
    // a closed object is closed for every later load
    objects.close(false, false).unwrap();
    assert!(objects.load_private_lookup().is_err());
    assert_eq!(AyaLaterLoads::new(None).pin_root, PathBuf::from(BPFFS_ROOT));
}

/// K1 — tc.go:1343 / 967 hand `b.runtime.maps` (the attempt's maps) to `loadObjectPrograms`: a
/// later load's plan is the attempt's map plan with the later selections, the same plan
/// `loadTCResources` used for its own programs.
#[test]
fn k1_later_plan_is_the_attempts_map_plan() {
    let ctx = context(not_bpffs(), None, None);
    let sections = [("classifier/isolated_netkit_delivery", "sb_nk_deliver")];
    let got = ctx.programs_plan(&sections);
    let want = programs_plan(
        &inputs(),
        attempt(),
        0,
        &[TcProgramSelection {
            slot: crate::prepare::slot::DELIVERY_INGRESS,
            section: "classifier/isolated_netkit_delivery".into(),
            kernel_name: "sb_nk_deliver",
        }],
    );
    assert_eq!(got.maps, want.maps);
    assert_eq!(got.programs.len(), 1);
    assert_eq!(got.programs[0].section, "classifier/isolated_netkit_delivery");
    assert_eq!(got.programs[0].kernel_name, "sb_nk_deliver");
    assert!(got.maps.contains_key("tc_control") && got.maps.contains_key("tc_listener_sockets"));
}

/// K2 — tc.go:1385-1401: no private lookup object is the B6 fallback error; the replacements are
/// `private_control_map` ← `tc_control`, `private_listeners` ← `tc_listener_sockets`, and a runtime
/// without the listener SOCKMAP cannot give one.
#[test]
fn k2_private_lookup_object_and_replacements() {
    let maps =
        AyaTcMaps::for_tests(fake_maps(&["tc_control", "tc_listener_sockets"]), Some(context(not_bpffs(), None, None)));
    assert_eq!(load_private_lookup(&maps).err().unwrap().message, NATIVE_NETKIT_UNAVAILABLE);

    let runtime = fake_maps(&["tc_control", "tc_listener_sockets", "tc_assignment"]);
    let r = private_lookup_replacements(&runtime).unwrap();
    let got: Vec<(&str, i32)> = r.iter().map(|(n, fd)| (*n, fd.as_raw_fd())).collect();
    assert_eq!(
        got,
        [
            ("private_control_map", runtime["tc_control"].as_raw_fd()),
            ("private_listeners", runtime["tc_listener_sockets"].as_raw_fd()),
        ]
    );
    let e = private_lookup_replacements(&fake_maps(&["tc_control"])).unwrap_err();
    assert_eq!(e.message, "eBPF object is missing map tc_listener_sockets");
    // the plan renames as tc.go:1389-1392 does
    let p = private_lookup();
    assert_eq!(p.maps["private_control_map"].name, "sb_private_ctl");
    assert_eq!(p.maps["private_listeners"].name, "sb_private_sock");
    assert_eq!(p.maps["private_entry_map"].name, PRIVATE_GATE_MAP);
    assert_eq!(p.programs[0].kernel_name, PRIVATE_LOOKUP_PROGRAM);
}

/// K3 — tc.go:1403 `gate.Put(uint32(0), [2]uint32{ifindex, generation})` (native endian) and
/// map.go:1604-1616 `can't freeze map: <errno>`.
#[test]
fn k3_gate_value_and_freeze_error_text() {
    let v = gate_value(0x0102_0304, 9);
    assert_eq!(u32::from_ne_bytes(v[..4].try_into().unwrap()), 0x0102_0304);
    assert_eq!(u32::from_ne_bytes(v[4..].try_into().unwrap()), 9);
    // a descriptor that is not a map (EBADF / EINVAL, or EPERM without CAP_BPF)
    let e = freeze_map(-1).unwrap_err();
    assert!(e.message.starts_with("can't freeze map: "), "{e}");
    assert!(!e.message.contains("os error"), "{e}");
}

/// K4 — tc.go:1331-1348: the storage object exactly when asked, the selections in order under
/// their kernel names.
#[test]
fn k4_netkit_object_and_sections() {
    let ctx = context(not_bpffs(), None, None);
    assert_eq!(ctx.object(false).unwrap().len(), TC.len());
    let e = ctx.object(true).unwrap_err();
    assert_eq!(e.to_string(), "parse eBPF object: no TC storage object");
    let storage: &[u8] = b"storage";
    let ctx = context(not_bpffs(), None, Some(storage));
    assert_eq!(ctx.object(true).unwrap(), storage);
    assert_eq!(
        native_sections(&netkit_delivery_selections(false, false)),
        [("classifier/isolated_netkit_delivery", "sb_nk_deliver"), ("classifier/isolated_return", "sb_nk_return")]
    );
    assert_eq!(
        native_sections(&netkit_delivery_selections(true, true)),
        [
            ("classifier/isolated_netkit_delivery", "sb_nk_deliver"),
            ("classifier/netkit_reserved_return", "sb_nk_return")
        ]
    );
}

/// K5 — tc.go:961-966: only a loaded delivery program is replaced, by the legacy section under
/// the same kernel name; nothing loaded is nil without any load (V4: nothing is parsed, so even a
/// pin root that is not bpffs is not reached).
#[test]
fn k5_direct_reload_selection_and_nothing_loaded() {
    assert_eq!(direct_reload_sections(true), [("classifier/isolated_delivery_legacy", "sb_tc_deliver")]);
    assert!(direct_reload_sections(false).is_empty());
    let mut maps = AyaTcMaps::for_tests(fake_maps(&["tc_control"]), Some(context(not_bpffs(), None, None)));
    assert!(use_direct_tcp_listeners(&mut maps).unwrap().is_none());
}

/// K6 — every later load with replacements needs its pin directory on bpffs, refused before
/// anything is parsed (pin_dir.rs P2).
#[test]
fn k6_later_loads_refuse_a_pin_root_that_is_not_bpffs() {
    let root = not_bpffs();
    let maps = AyaTcMaps::for_tests(
        fake_maps(&["tc_control", "tc_listener_sockets"]),
        Some(context(root.clone(), Some(PRIVATE_LOOKUP), None)),
    );
    let want = format!("replacement eBPF map pins need bpffs at {}: ", root.display());
    let e = load_native_programs(&maps, true, &netkit_delivery_selections(false, false)).err().unwrap();
    assert!(e.message.starts_with(&want), "{e}");
    let e = load_private_lookup(&maps).err().unwrap();
    assert!(e.message.starts_with(&want), "{e}");
}

// ---- privileged: the loads over the kernel ----

fn privileged() -> bool {
    if std::env::var("KITE_EBPF_PRIV").as_deref() == Ok("1") {
        return true;
    }
    eprintln!("skipped: set KITE_EBPF_PRIV=1 (needs CAP_BPF / root)");
    false
}

/// A bpffs mount for the pin directories, removed on drop.
struct BpfFs(PathBuf);

impl BpfFs {
    fn mount() -> Self {
        let dir = std::env::temp_dir().join(format!("kite-tc-later-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let c = std::ffi::CString::new(dir.to_str().unwrap()).unwrap();
        let t = std::ffi::CString::new("bpf").unwrap();
        // SAFETY: valid C strings, no data argument.
        let rc = unsafe { libc::mount(t.as_ptr(), c.as_ptr(), t.as_ptr(), 0, std::ptr::null()) };
        assert_eq!(rc, 0, "mount bpffs: {}", std::io::Error::last_os_error());
        Self(dir)
    }
    fn entries(&self) -> usize {
        std::fs::read_dir(&self.0).unwrap().count()
    }
}

impl Drop for BpfFs {
    fn drop(&mut self) {
        let c = std::ffi::CString::new(self.0.to_str().unwrap()).unwrap();
        // SAFETY: path from mount() above.
        unsafe { libc::umount2(c.as_ptr(), libc::MNT_DETACH) };
        let _ = std::fs::remove_dir(&self.0);
    }
}

/// `BPF_OBJ_GET_INFO_BY_FD`: (id, name) of a program or map.
fn obj_info(fd: i32, name_off: usize) -> (u32, String) {
    let mut info = [0u8; 256];
    let mut attr = [0u8; 64];
    attr[..4].copy_from_slice(&(fd as u32).to_ne_bytes());
    attr[4..8].copy_from_slice(&(info.len() as u32).to_ne_bytes());
    attr[8..16].copy_from_slice(&(info.as_mut_ptr() as u64).to_ne_bytes());
    // SAFETY: attr points at `info`, which outlives the call.
    let r = unsafe { libc::syscall(libc::SYS_bpf, 15i64, attr.as_mut_ptr(), attr.len() as u32) };
    assert!(r >= 0, "obj info: {}", std::io::Error::last_os_error());
    let id = u32::from_ne_bytes(info[4..8].try_into().unwrap());
    let name = &info[name_off..name_off + 16];
    let end = name.iter().position(|b| *b == 0).unwrap_or(16);
    (id, String::from_utf8_lossy(&name[..end]).into_owned())
}

/// bpf_prog_info: id @4, name @64.
fn prog_info(fd: i32) -> (u32, String) {
    obj_info(fd, 64)
}

/// bpf_map_info: id @4, name @24.
fn map_info(fd: i32) -> (u32, String) {
    obj_info(fd, 24)
}

fn programs() -> TcProgramInputs {
    TcProgramInputs {
        enable_local: true,
        enable_shared: false,
        track_process: false,
        enable_tcp: true,
        enable_udp: true,
    }
}

/// `loadTCResources` over the fixture with later loads under `fs`.
fn runtime(fs: &BpfFs) -> AyaTcMaps {
    let mut loader = AyaTcLoader {
        object: TC,
        storage_object: None,
        map_inputs: inputs(),
        netns_cookie: 0,
        self_bypass_map: None,
        self_bypass_storage: None,
        pin_dir: fs.0.clone(),
        probe_redirect_peer: Box::new(|| false),
        later_loads: Some(AyaLaterLoads { private_lookup_object: Some(PRIVATE_LOOKUP.into()), pin_root: fs.0.clone() }),
    };
    let load_inputs = TcLoadInputs {
        programs: programs(),
        force_legacy_tcp: false,
        self_bypass_map: false,
        self_bypass_storage: false,
    };
    let outcome = load_tc_resources(&load_inputs, &mut loader, |_, _| {}).unwrap_or_else(|e| panic!("load: {e}"));
    let maps = outcome.maps;
    assert!(maps.later().is_some(), "K1: the attempt's maps carry the later-load context");
    assert_eq!(maps.later().unwrap().attempt, outcome.attempt);
    maps
}

fn runtime_map_id(maps: &AyaTcMaps, name: &str) -> u32 {
    map_info(maps.maps_by_name()[name].as_raw_fd()).0
}

/// K2/K3/K6 in the kernel — tc.go:1385-1411: the private lookup object loads over the runtime's
/// `tc_control` / `tc_listener_sockets`, its gate is its own; key 0 is written then frozen, after
/// which a userspace write is refused while the value stays; the owned fd is `sb_private_lkup`'s;
/// no pin is left behind.
#[test]
#[ignore]
fn k2_k3_private_lookup_over_the_runtime_maps() {
    if !privileged() {
        return;
    }
    let fs = BpfFs::mount();
    let maps = runtime(&fs);
    let mut c = load_private_lookup_collection(&maps).unwrap_or_else(|e| panic!("private lookup: {e}"));
    {
        let ebpf = c.ebpf.as_ref().unwrap();
        let id = |n: &str| match ebpf.map(n).unwrap() {
            Map::Array(d) | Map::SockMap(d) => map_info(d.fd().as_fd().as_raw_fd()).0,
            _ => panic!("{n}: unexpected map type"),
        };
        assert_eq!(id("sb_private_ctl"), runtime_map_id(&maps, "tc_control"), "tc_control reused");
        assert_eq!(id("sb_private_sock"), runtime_map_id(&maps, "tc_listener_sockets"), "tc_listener_sockets reused");
        assert_ne!(id(PRIVATE_GATE_MAP), runtime_map_id(&maps, "tc_control"), "the gate is the object's own");
    }
    c.put_gate(21, 4).unwrap();
    c.freeze_gate().unwrap();
    let gate = c.gate().unwrap();
    let mut v = [0u8; 8];
    gate.lookup(&0u32, &mut v).unwrap();
    assert_eq!(v, gate_value(21, 4));
    // frozen: a userspace write is refused (EPERM) and a second put reports it in cilium's words
    assert_eq!(gate.update(&0u32, &gate_value(1, 1), 0).unwrap_err().0, libc::EPERM);
    let e = c.put_gate(1, 1).unwrap_err();
    assert_eq!(e.message, core_ebpf_probe::bpf::map_update_error_text(libc::EPERM));
    let owned = Box::new(c).into_owned();
    assert!(owned.fd() >= 0);
    assert_eq!(prog_info(owned.fd()).1, PRIVATE_LOOKUP_PROGRAM);
    assert_eq!(fs.entries(), 0, "K6: no pin directory left");
}

/// K4/V1 in the kernel — tc.go:1331-1348: both netkit programs load over the runtime maps (every
/// variant), each resource its own fd that outlives the runtime's programs.
#[test]
#[ignore]
fn k4_netkit_programs_load_over_the_runtime_maps() {
    if !privileged() {
        return;
    }
    let fs = BpfFs::mount();
    let maps = runtime(&fs);
    for (private_ingress, reserved) in [(false, false), (true, false), (false, true), (true, true)] {
        let sel = netkit_delivery_selections(private_ingress, reserved);
        let mut got = load_native_programs(&maps, false, &sel)
            .unwrap_or_else(|e| panic!("netkit programs ({private_ingress}, {reserved}): {e}"));
        assert_eq!(got.len(), 2);
        assert_eq!(prog_info(got[0].fd()).1, "sb_nk_deliver");
        assert_eq!(prog_info(got[1].fd()).1, "sb_nk_return");
        assert_ne!(prog_info(got[0].fd()).0, prog_info(got[1].fd()).0);
        got[0].close().unwrap();
        assert_eq!(got[0].fd(), -1);
        assert!(got[1].fd() >= 0, "closing one leaves the other");
    }
    // no storage object in this runtime
    assert!(load_native_programs(&maps, true, &netkit_delivery_selections(false, false)).is_err());
    assert_eq!(fs.entries(), 0, "K6: no pin directory left");
}

/// K5 in the kernel — tc.go:954-980: the delivery program is replaced by the legacy one under the
/// same kernel name; the object's delivery fd is the new program's afterwards.
#[test]
#[ignore]
fn k5_direct_reload_swaps_the_delivery_program() {
    if !privileged() {
        return;
    }
    let fs = BpfFs::mount();
    let maps = runtime(&fs);
    let names = maps.program_names();
    let mut objects = AyaTcObjects(Some(maps));
    let before = objects.program_fd(kernel_name::TC_DELIVERY).expect("delivery loaded");
    let (old_id, old_name) = prog_info(before);
    assert_eq!(old_name, kernel_name::TC_DELIVERY);
    let close = objects.use_direct_tcp_listeners().unwrap_or_else(|e| panic!("reload: {e}"));
    assert!(close.is_none(), "{close:?}");
    let after = objects.program_fd(kernel_name::TC_DELIVERY).expect("delivery reloaded");
    let (new_id, new_name) = prog_info(after);
    assert_eq!(new_name, kernel_name::TC_DELIVERY);
    assert_ne!(new_id, old_id, "a new program");
    // every other program of the runtime is still there
    for n in names {
        assert!(objects.program_fd(n).is_some(), "{n} still loaded");
    }
    assert_eq!(fs.entries(), 0, "K6: no pin directory left");
    objects.close(false, false).unwrap();
}

/// V1 in the kernel (review §115.3): the netkit programs `load_native_programs` loaded through
/// aya — with no expected attach type — attach as Go's do with one (tc.go:1343-1348
/// `AttachNetkitPrimary` / `AttachNetkitPeer`): the delivery program as the primary link and the
/// return program as the peer link of a real netkit pair (tc_delivery_hooks.go:145-150, links
/// made on the host end), for both return variants. On a kernel with `CONFIG_NETKIT=y` a missing
/// netkit pair fails the test instead of skipping it.
#[test]
#[ignore]
fn hp2_hp4_netkit_links_with_the_aya_loaded_programs() {
    use crate::delivery::PairKind;
    use crate::delivery_hooks::{AttachPoint, HookKernel, HookLinkInfo};
    use crate::delivery_prod::{ProdDeliveryKernel, TcNamespace};
    if !privileged() {
        return;
    }
    let netkit_configured = std::fs::read_to_string(format!(
        "/boot/config-{}",
        std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default().trim()
    ))
    .map(|c| c.lines().any(|l| l == "CONFIG_NETKIT=y"))
    .unwrap_or(false);
    crate::delivery_hook_prod::tests::isolated(|| {
        let fs = BpfFs::mount();
        let maps = runtime(&fs);
        let n = Arc::new(TcNamespace::new().unwrap());
        let mut k = ProdDeliveryKernel::new(Some(n.clone()));
        let Some(p) = crate::delivery_hook_prod::tests::add_pair(&mut k, PairKind::Netkit, "a0k4") else {
            assert!(!netkit_configured, "CONFIG_NETKIT=y but no netkit pair");
            return;
        };
        let (host, peer) = (p.redirect.as_ref().unwrap().index, p.delivery.as_ref().unwrap().index);
        for reserved in [false, true] {
            let mut got = load_native_programs(&maps, false, &netkit_delivery_selections(false, reserved))
                .unwrap_or_else(|e| panic!("netkit programs (reserved {reserved}): {}", e.message));
            assert_eq!(prog_info(got[0].fd()).1, "sb_nk_deliver");
            assert_eq!(prog_info(got[1].fd()).1, "sb_nk_return");
            let mut primary = k
                .attach_netkit(host, got[0].fd(), false)
                .unwrap_or_else(|e| panic!("primary attach of sb_nk_deliver (reserved {reserved}): {}", e.message));
            let mut peer_link = k
                .attach_netkit(host, got[1].fd(), true)
                .unwrap_or_else(|e| panic!("peer attach of sb_nk_return (reserved {reserved}): {}", e.message));
            assert_eq!(
                primary.info().unwrap(),
                Some(HookLinkInfo { ifindex: host as u32, point: AttachPoint::NetkitPrimary })
            );
            assert_eq!(
                peer_link.info().unwrap(),
                Some(HookLinkInfo { ifindex: peer as u32, point: AttachPoint::NetkitPeer })
            );
            primary.close().unwrap();
            peer_link.close().unwrap();
            got[0].close().unwrap();
            got[1].close().unwrap();
        }
        drop(maps);
        assert_eq!(fs.entries(), 0, "K6: no pin directory left");
        n.close().unwrap();
    });
}

/// RT2/RD1/RD2 in the kernel (`crate::owner_resources`; runtime_resources.go:32-60, 75, 84-97;
/// tc.go:417): the runtime reports every loaded program with its kernel id and every map of the
/// attempt by C name with its id, its metadata is `tc_map_metadata` of the attempt's inputs; a
/// netkit program reports itself; the private lookup collection reports its program and its maps
/// under their C names, `private_control_map` with the runtime's `tc_control` id; once closed a
/// netkit program reports nothing.
#[test]
#[ignore]
fn rt2_rd2_runtime_and_delivery_infos_over_the_kernel() {
    if !privileged() {
        return;
    }
    let fs = BpfFs::mount();
    let maps = runtime(&fs);
    let infos = maps.runtime_infos();
    let programs: Vec<_> =
        infos.programs.iter().map(|p| p.clone().unwrap().expect("a loaded program has an id")).collect();
    let mut names: Vec<&str> = programs.iter().map(|p| p.name.as_str()).collect();
    names.sort_unstable();
    let mut want = maps.program_names();
    want.sort_unstable();
    assert_eq!(names, want);
    let by_name: BTreeMap<String, u32> =
        infos.maps.iter().map(|(n, m)| (n.clone(), m.clone().unwrap().expect("a map has an id").0)).collect();
    assert_eq!(by_name.keys().collect::<Vec<_>>(), maps.maps_by_name().keys().collect::<Vec<_>>());
    assert_eq!(by_name["tc_control"], runtime_map_id(&maps, "tc_control"));
    assert_eq!(maps.map_metadata(), &core_ebpf_loader::plan::tc_map_metadata(&inputs()));

    let mut netkit = load_native_programs(&maps, false, &netkit_delivery_selections(false, false)).unwrap();
    let p = netkit[0].runtime_infos().programs.remove(0).unwrap().unwrap();
    assert_eq!((p.id, p.name.as_str()), (prog_info(netkit[0].fd()).0, "sb_nk_deliver"));
    netkit[0].close().unwrap();
    assert!(netkit[0].runtime_infos().programs.is_empty(), "a closed program is nil");

    let lookup = Box::new(load_private_lookup_collection(&maps).unwrap()).into_owned();
    let l = lookup.runtime_infos();
    let lp: Vec<_> = l.programs.iter().map(|p| p.clone().unwrap().unwrap().name).collect();
    assert_eq!(lp, vec![PRIVATE_LOOKUP_PROGRAM.to_owned()]);
    let lm: BTreeMap<String, u32> = l.maps.iter().map(|(n, m)| (n.clone(), m.clone().unwrap().unwrap().0)).collect();
    assert_eq!(lm["private_control_map"], runtime_map_id(&maps, "tc_control"));
    assert_eq!(lm["private_listeners"], runtime_map_id(&maps, "tc_listener_sockets"));
    assert!(lm.contains_key("private_entry_map"), "{lm:?}");
}
