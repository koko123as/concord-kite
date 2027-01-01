//! A3 AY1–AY8 (cgroup_aya.rs). Upstream lines are sing-ebpf 57b271b `internal/core/`.

use super::*;
use crate::cgroup_maps::{prepare_cgroup_maps, CgroupMapRequest};
use crate::cgroup_program::{load_programs, CgroupLoadState};
use core_ebpf_loader::plan::{cgroup_maps, CgroupMapCapacity, CgroupMapInputs};
use core_ebpf_loader::rewrite::BPF_MAP_TYPE_ARRAY;
use std::cell::Cell;
use std::net::Ipv4Addr;

const CGROUP: &[u8] = include_bytes!("../../loader/tests/fixtures/cgroup.o");
const CGROUP_STORAGE: &[u8] = include_bytes!("../../loader/tests/fixtures/cgroup_storage.o");

fn fixtures(name: &str) -> Option<&'static [u8]> {
    match name {
        "cgroup" => Some(CGROUP),
        "cgroup_storage" => Some(CGROUP_STORAGE),
        _ => None,
    }
}

fn inputs(ringbuf: bool) -> CgroupMapInputs {
    CgroupMapInputs {
        enable_tcp: true,
        enable_udp: true,
        socket_release_supported: true,
        ringbuf_supported: ringbuf,
        shared_self_bypass: true,
        ..Default::default()
    }
}

fn empty_maps() -> AyaCgroupMaps {
    AyaCgroupMaps { maps: BTreeMap::new(), reader: None, overrides: BTreeMap::new(), metadata: BTreeMap::new() }
}

fn sel(section: &str, kernel: &str) -> (CgroupSlot, ProgramSelection) {
    (CgroupSlot::Connect4, ProgramSelection { section: section.into(), kernel_name: kernel.into() })
}

/// AY1: cgroup_maps.go:138 (`loadObjectMaps` has no programs, no netns filter) and
/// cgroup_program.go:55-74 (the variant `withCgroupNetnsFilter`, the selections).
#[test]
fn ay1_map_and_program_plans() {
    let o = cgroup_maps(CgroupMapCapacity::DEFAULT, &inputs(true));
    let m = cgroup_map_plan(&o);
    assert_eq!(m.programs.len(), 1);
    assert_eq!((m.programs[0].section.as_str(), m.programs[0].kernel_name.as_str()), MAP_PLAN_PROGRAM);
    assert_eq!((m.tc_netns_cookie, m.cgroup_netns_cookie), (0, 0));
    assert_eq!(m.maps, o);
    let p = cgroup_program_plan(&o, &[sel("cgroup/connect4_cookie", "sb_ebpf_conn4")], 42);
    assert_eq!(p.maps, o);
    assert_eq!(p.cgroup_netns_cookie, 42);
    assert_eq!(p.programs[0].kernel_name, "sb_ebpf_conn4");
}

/// AY2: cgroup_maps.go:130-133 — the events map is a map of the set only as a ring buffer.
#[test]
fn ay2_placeholder_events_map_is_not_kept() {
    let with = kept_map_names(&cgroup_maps(CgroupMapCapacity::DEFAULT, &inputs(true)));
    assert!(with.contains(&RELEASE_EVENTS.to_owned()));
    let o = cgroup_maps(CgroupMapCapacity::DEFAULT, &inputs(false));
    assert_eq!(o[RELEASE_EVENTS].map_type, BPF_MAP_TYPE_ARRAY);
    let without = kept_map_names(&o);
    assert!(!without.contains(&RELEASE_EVENTS.to_owned()));
    assert_eq!(without.len(), o.len() - 1);
}

/// AY3: loader.go:327-329 parse failure for an object this build lacks.
#[test]
fn ay3_missing_variant() {
    let objects = |_: &str| -> Option<&'static [u8]> { None };
    let mut ops = AyaCgroupMapOps {
        objects: &objects,
        self_bypass_map: None,
        pin_dir: "/nonexistent".into(),
        ringbuf_supported: Box::new(|| false),
    };
    let e = ops.load_object_maps("cgroup_storage_coarse", &BTreeMap::new()).map(|_| ()).unwrap_err();
    assert_eq!(e.message, "parse eBPF object: missing eBPF object cgroup_storage_coarse");
    let mut maps = empty_maps();
    let mut p = AyaCgroupProgramOps {
        objects: &objects,
        maps: &mut maps,
        netns_cookie: 0,
        pin_dir: "/nonexistent".into(),
        self_bypass: None,
    };
    let f = p.load("cgroup_tgid", &[]).unwrap_err();
    assert_eq!(f.error.message, "parse eBPF object: missing eBPF object cgroup_tgid");
    assert_eq!(f.error.errno, None);
}

/// AY4: cgroup_program.go:288 writes `cgroup_control`; a set without it cannot be written.
#[test]
fn ay4_control_write_needs_the_control_map() {
    let objects = fixtures;
    let mut maps = empty_maps();
    let mut p = AyaCgroupProgramOps {
        objects: &objects,
        maps: &mut maps,
        netns_cookie: 0,
        pin_dir: "/x".into(),
        self_bypass: None,
    };
    let e = p.update_control(&CgroupControl::default()).unwrap_err();
    assert_eq!(e.message, "eBPF object is missing map cgroup_control");
    assert_eq!(std::mem::size_of::<ControlRaw>(), 168);
}

/// AY5: loader.go:464-466 — a loader failure that is no kernel error keeps its text without errno.
#[test]
fn ay5_loader_failure_without_errno() {
    let f = load_failure(&LoadError::MissingMap("cgroup_control".into()));
    assert_eq!(f.error.message, "eBPF object is missing map cgroup_control");
    assert_eq!((f.error.errno, f.not_supported, f.verifier.is_none()), (None, false, true));
    // the real object with a section it lacks fails before the kernel
    let objects = fixtures;
    let mut maps = empty_maps();
    let mut p = AyaCgroupProgramOps {
        objects: &objects,
        maps: &mut maps,
        netns_cookie: 0,
        pin_dir: "/x".into(),
        self_bypass: None,
    };
    let f = p.load("cgroup", &[sel("cgroup/nope", "sb_nope")]).unwrap_err();
    assert!(f.error.message.contains("cgroup/nope"), "{}", f.error.message);
}

/// AY6: cgroup_program.go:122 `closePrograms` closes each descriptor.
#[test]
fn ay6_close_programs_drops_descriptors() {
    let (r, w) = {
        let mut fds = [0; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        use std::os::fd::FromRawFd;
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    };
    let raw = r.as_raw_fd();
    let objects = fixtures;
    let mut maps = empty_maps();
    let mut p = AyaCgroupProgramOps {
        objects: &objects,
        maps: &mut maps,
        netns_cookie: 0,
        pin_dir: "/x".into(),
        self_bypass: None,
    };
    let prog = CgroupProgramFd(r);
    assert_eq!(prog.raw(), raw);
    p.close_programs(vec![prog]);
    assert_eq!(unsafe { libc::fcntl(raw, libc::F_GETFD) }, -1);
    drop(w);
}

/// AY7: cgroup_program.go:186-190 closes the reader when there is one.
#[test]
fn ay7_close_release_reader_without_reader_is_ok() {
    let objects = fixtures;
    let mut maps = empty_maps();
    let mut p = AyaCgroupProgramOps {
        objects: &objects,
        maps: &mut maps,
        netns_cookie: 0,
        pin_dir: "/x".into(),
        self_bypass: None,
    };
    assert_eq!(p.close_release_reader(), Ok(()));
    assert_eq!(p.close_release_reader(), Ok(()));
    assert!(!maps.has_release_reader());
}

struct Bypass {
    fallback: Cell<u32>,
    verify: Cell<u32>,
}

impl CgroupSelfBypass for Bypass {
    fn fallback_direct_cgroup(&self) -> Result<(), String> {
        self.fallback.set(self.fallback.get() + 1);
        Err("no cookie map".into())
    }
    fn verify_direct_cgroup(&self) {
        self.verify.set(self.verify.get() + 1);
    }
}

/// AY8: cgroup_program.go:104 (no self-bypass: nothing to fall back), :48-50.
#[test]
fn ay8_self_bypass_calls() {
    let objects = fixtures;
    let mut maps = empty_maps();
    let mut p = AyaCgroupProgramOps {
        objects: &objects,
        maps: &mut maps,
        netns_cookie: 0,
        pin_dir: "/x".into(),
        self_bypass: None,
    };
    assert_eq!(p.fallback_direct_cgroup(), Ok(()));
    p.verify_direct_cgroup();
    let b = Bypass { fallback: Cell::new(0), verify: Cell::new(0) };
    let mut maps = empty_maps();
    let mut p = AyaCgroupProgramOps {
        objects: &objects,
        maps: &mut maps,
        netns_cookie: 0,
        pin_dir: "/x".into(),
        self_bypass: Some(&b),
    };
    assert_eq!(p.fallback_direct_cgroup(), Err("no cookie map".into()));
    p.verify_direct_cgroup();
    assert_eq!((b.fallback.get(), b.verify.get()), (1, 1));
}

fn privileged() -> bool {
    std::env::var("KITE_EBPF_PRIV").as_deref() == Ok("1")
}

/// BPF_MAP_CREATE HASH u64 -> u32, NO_PREALLOC (the shared self-bypass owner's shape).
fn self_bypass_map() -> OwnedFd {
    let mut attr = [0u32; 30];
    attr[0] = 1; // BPF_MAP_TYPE_HASH
    attr[1] = 8;
    attr[2] = 4;
    attr[3] = 16384;
    attr[4] = 1; // BPF_F_NO_PREALLOC
    let fd = unsafe { libc::syscall(libc::SYS_bpf, 0, attr.as_mut_ptr(), std::mem::size_of_val(&attr)) };
    assert!(fd >= 0, "BPF_MAP_CREATE: {}", std::io::Error::last_os_error());
    use std::os::fd::FromRawFd;
    unsafe { OwnedFd::from_raw_fd(fd as RawFd) }
}

/// AY1–AY5 against the kernel: cgroup_maps.go:49-199 then cgroup_program.go:15-51 over the
/// fixture objects — the maps are created (the self-bypass clone in place, UDP cleanup maps
/// checked), the control written and every enabled program loaded on the kept maps.
#[test]
#[ignore = "privileged: KITE_EBPF_PRIV=1, root, bpffs"]
fn ay_privileged_maps_and_programs_load() {
    if !privileged() {
        return;
    }
    let _ = core_ebpf_selfbypass::bpf_permission::raise_memlock_limit();
    let bypass = self_bypass_map();
    let pins = crate::pin_dir::ReplacementPinDir::create().expect("bpffs");
    let objects = fixtures;
    for sk in [false, true] {
        let mut state = CgroupLoadState {
            enable_tcp: true,
            enable_udp: true,
            enable_ipv6: true,
            sk_storage: sk,
            socket_release_supported: true,
            redirect_ipv4: Some((Ipv4Addr::new(198, 18, 0, 0), 15)),
            redirect_ipv6: Some("fd00::".parse().unwrap()),
            udp_timeout_seconds: 60,
            ..Default::default()
        };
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
        let mut maps = prepare_cgroup_maps(&mut state, &mut mops, &req).unwrap_or_else(|e| panic!("sk={sk}: {e}"));
        assert!(state.udp_release_observer, "sk={sk}: {:?}", state.rejections);
        assert!(maps.has_release_reader());
        let mut pops = AyaCgroupProgramOps {
            objects: &objects,
            maps: &mut maps,
            netns_cookie: 0,
            pin_dir: pins.path().to_owned(),
            self_bypass: None,
        };
        let programs = load_programs(&mut state, &mut pops, false, 7890).unwrap_or_else(|e| panic!("sk={sk}: {e}"));
        let loaded = programs.iter().filter(|p| p.is_some()).count();
        assert!(loaded >= 7, "sk={sk}: {loaded} programs");
    }
}
