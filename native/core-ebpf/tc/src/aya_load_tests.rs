//! A1-A8, D1 of [`super`] (sing-ebpf @57b271b line numbers). The kernel steps (A5, A6, A8 and
//! the whole load) are `#[ignore]` privileged tests over the loader's `tc.o` fixture:
//! `KITE_EBPF_PRIV=1 cargo test -p core-ebpf-tc aya_load -- --ignored --test-threads=1` (root).

use super::*;
use crate::load::{load_tc_resources, TcLoadInputs};
use crate::prepare::{tc_optional_sk_lookup, tc_program_selections, TcProgramInputs};
use core_ebpf_loader::plan::COMPACT_TC_ASSIGNMENT_CAPACITY;
use core_ebpf_loader::rewrite::{BPF_MAP_TYPE_HASH, BPF_MAP_TYPE_SK_STORAGE};

const TC: &[u8] = include_bytes!("../../loader/tests/fixtures/tc.o");

fn attempt(legacy_tcp: bool, storage: bool, sockmap: bool) -> TcAttempt {
    TcAttempt { legacy_tcp, storage, sockmap }
}

fn inputs() -> TcMapInputs {
    TcMapInputs {
        assignment_capacity: COMPACT_TC_ASSIGNMENT_CAPACITY,
        enable_local: true,
        enable_udp: true,
        ..Default::default()
    }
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

/// A1 — tc.go:502-507: `loadSpec := loadTC`, `loadTCStorage` when the attempt keeps storage.
#[test]
fn a1_storage_attempt_parses_the_storage_object() {
    let (plain, storage) = (&b"plain"[..], &b"storage"[..]);
    assert_eq!(attempt_object(plain, Some(storage), attempt(false, false, true)), Some(plain));
    assert_eq!(attempt_object(plain, Some(storage), attempt(false, true, true)), Some(storage));
    assert_eq!(attempt_object(plain, None, attempt(false, true, true)), None);
}

/// A2 — tc.go:496-508, loader.go:331-333 (`clear(spec.Programs)`), 397-418 (selected programs
/// renamed), tc_netns.go:43-49 (every parse of the attempt is guarded when the cookie is set).
#[test]
fn a2_map_and_program_plans() {
    let i = inputs();
    let a = attempt(false, false, true);
    let m = maps_plan(&i, a, 77);
    assert!(m.programs.is_empty());
    assert_eq!(m.tc_netns_cookie, 77);
    assert_eq!(m.cgroup_netns_cookie, 0);
    assert_eq!(m.maps, tc_maps(&i, false, false, true));
    let selected = tc_program_selections(&programs(), a.legacy_tcp, a.sockmap);
    let p = programs_plan(&i, a, 77, &selected);
    assert_eq!(p.maps, m.maps);
    assert_eq!(p.tc_netns_cookie, 77);
    let got: Vec<(&str, &str)> = p.programs.iter().map(|s| (s.section.as_str(), s.kernel_name.as_str())).collect();
    assert_eq!(
        got,
        [
            ("classifier/local_egress_ethernet_isolated", "sb_tc_local_l2"),
            ("classifier/local_egress_raw_ip_isolated", "sb_tc_local_l3"),
            ("classifier/isolated_delivery", "sb_tc_deliver"),
            ("classifier/isolated_delivery_sk_lookup", "sb_tc_sklup"),
            ("classifier/isolated_return", "sb_tc_return"),
        ]
    );
    // no cookie, no guard
    assert_eq!(maps_plan(&i, a, 0).tc_netns_cookie, 0);
}

/// D1 — tc.go:496-501: an attempt without SOCKMAP (or legacy TCP without UDP) drops
/// `tc_listener_sockets`; the plan keeps a 1-entry ARRAY in its place, never a SOCKMAP.
#[test]
fn d1_dropped_listener_map_is_not_a_sockmap() {
    let mut i = inputs();
    let kept = attempt_map_plan(&i, attempt(false, false, true));
    assert_eq!(kept[LISTENER_SOCKETS], tc_maps(&i, false, false, true)[LISTENER_SOCKETS]);
    for (a, udp) in [(attempt(false, false, false), true), (attempt(true, false, true), false)] {
        i.enable_udp = udp;
        let plan = attempt_map_plan(&i, a);
        assert!(!tc_maps(&i, a.legacy_tcp, a.storage, a.sockmap).contains_key(LISTENER_SOCKETS));
        let o = &plan[LISTENER_SOCKETS];
        assert_eq!((o.map_type, o.max_entries, o.flags, o.key_size, o.value_size), (BPF_MAP_TYPE_ARRAY, 1, 0, 0, 0));
        assert_eq!(o.name, "sb_tc_listen");
        // every other map as tc_maps plans it
        let mut rest = plan.clone();
        rest.remove(LISTENER_SOCKETS);
        assert_eq!(rest, tc_maps(&i, a.legacy_tcp, a.storage, a.sockmap));
        // ...and is not one of the attempt's maps (Go: `maps["tc_listener_sockets"]` absent)
        let names = attempt_map_names(&i, a);
        assert!(!names.iter().any(|n| n == LISTENER_SOCKETS));
        assert_eq!(names.len(), plan.len() - 1);
    }
    i.enable_udp = true;
    assert!(attempt_map_names(&i, attempt(false, false, true)).iter().any(|n| n == LISTENER_SOCKETS));
}

/// A3 — loader.go:414-418: a selected section the object lacks fails the rewrite, before any
/// map or program reaches the kernel.
#[test]
fn a3_missing_program_section() {
    let sel = [TcProgramSelection { slot: 0, section: "classifier/nope".into(), kernel_name: "sb_tc_deliver" }];
    let plan = programs_plan(&inputs(), attempt(false, false, true), 0, &sel);
    let e = core_ebpf_loader::rewrite(TC, &plan).unwrap_err();
    let e = load_error(&LoadError::Rewrite(e), "load eBPF programs");
    assert_eq!(e.message, "eBPF object is missing program section classifier/nope");
}

/// A4 — tc.go:513-524: the external map replaces `tc_self_sockets` only with local enabled; the
/// external storage replaces `tc_self_storage` only in a storage attempt.
#[test]
fn a4_external_replacements() {
    let (a, s) = (attempt(false, false, true), attempt(false, true, true));
    assert_eq!(external_replacements(true, true, true, a), [SELF_SOCKETS]);
    assert_eq!(external_replacements(true, true, true, s), [SELF_SOCKETS, SELF_STORAGE]);
    assert_eq!(external_replacements(false, true, true, s), [SELF_STORAGE]);
    assert!(external_replacements(true, false, false, s).is_empty());
    assert_eq!(external_replacements(true, false, true, s), [SELF_STORAGE]);
    // the plan the replaced maps were created from: 1 entry when replaced (tc.go:331-336)
    let mut i = inputs();
    i.shared_self_bypass = true;
    i.self_bypass_storage = true;
    let p = attempt_map_plan(&i, s);
    assert_eq!((p[SELF_SOCKETS].map_type, p[SELF_SOCKETS].max_entries), (BPF_MAP_TYPE_HASH, 1));
    assert_eq!(p[SELF_STORAGE].map_type, BPF_MAP_TYPE_SK_STORAGE);
}

/// A7 — loader.go:327-329 (`parse eBPF object`), 336-349 (plan errors as is), 365-367
/// (`eBPFOperationError("create eBPF maps")`), 464-466 (`"load eBPF programs"`).
#[test]
fn a7_error_texts() {
    let e = load_error(&LoadError::Rewrite(core_ebpf_loader::Error::Elf("bad magic")), "create eBPF maps");
    assert_eq!(e.message, "parse eBPF object: eBPF object: bad magic");
    let e =
        load_error(&LoadError::Rewrite(core_ebpf_loader::Error::Plan("invalid eBPF map override for x".into())), "x");
    assert_eq!(e.message, "invalid eBPF map override for x");
    let e = load_error(&LoadError::MissingMap("tc_control".into()), "x");
    assert_eq!(e.message, "eBPF object is missing map tc_control");
    let e = load_error(&LoadError::Replacement { map: "m".into(), detail: "d".into() }, "x");
    assert_eq!(e.message, "inspect replacement eBPF map m: d");
    // an errno in the chain is classified like eBPFOperationError
    let io = std::io::Error::from_raw_os_error(libc::EPERM);
    let k = kernel_error(&io);
    assert_eq!(k.errno, Some(libc::EPERM));
    let e = ebpf_operation_error("load eBPF programs", &k);
    assert!(e.message.starts_with("eBPF data plane is not permitted on this device: load eBPF programs: "), "{e}");
    assert_eq!(kernel_error(&std::fmt::Error).errno, None);
}

/// N-E2 — bpf_runtime.go:37-52 over loader.go:367-369 / 466-468: a classified errno is the bare
/// Go errno text (`E.Cause(errno, reason, operation)`), wherever it sits in the aya chain; any other
/// errno keeps aya's outermost text and ends in Go's errno text (syscall_unix.go:110-118 over
/// zerrors_linux_arm64.go:1633-1765), not the C library's "(os error N)".
#[test]
fn n_e2_kernel_error_is_go_text() {
    #[derive(Debug)]
    struct Wrapped(std::io::Error);
    impl std::fmt::Display for Wrapped {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("the BPF_PROG_LOAD syscall failed. Verifier output: R1 invalid mem access")
        }
    }
    impl std::error::Error for Wrapped {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.0)
        }
    }
    let io = |e| std::io::Error::from_raw_os_error(e);
    // classified (bpf_runtime.go:41-48): the errno alone, 524 = linuxErrnoNotSupported is "errno 524"
    for (e, text) in [
        (libc::EACCES, "permission denied"),
        (libc::EINVAL, "invalid argument"),
        (libc::E2BIG, "argument list too long"),
        (libc::EBUSY, "device or resource busy"),
        (524, "errno 524"),
    ] {
        assert_eq!(kernel_error(&Wrapped(io(e))), KernelError { errno: Some(e), message: text.into() }, "{e}");
    }
    let e = ebpf_operation_error("load eBPF programs", &kernel_error(&Wrapped(io(libc::EACCES))));
    assert_eq!(e.message, "eBPF data plane is not permitted on this device: load eBPF programs: permission denied");
    let e = ebpf_operation_error("create eBPF maps", &kernel_error(&Wrapped(io(524))));
    assert_eq!(e.message, "eBPF data plane is not supported by this kernel: create eBPF maps: errno 524");
    // unclassified (bpf_runtime.go:51 `E.Cause(err, operation)`): the chain, ending in Go's text
    let k = kernel_error(&Wrapped(io(libc::ENOMEM)));
    assert_eq!(k.errno, Some(libc::ENOMEM));
    assert_eq!(
        k.message,
        "the BPF_PROG_LOAD syscall failed. Verifier output: R1 invalid mem access: cannot allocate memory"
    );
    let e = ebpf_operation_error("load eBPF programs", &k);
    assert!(e.message.starts_with("load eBPF programs: the BPF_PROG_LOAD syscall failed."), "{e}");
    assert!(!e.message.contains("os error"), "{e}");
    // a bare io error is its Go text
    assert_eq!(kernel_error(&io(libc::ENOSPC)).message, "no space left on device");
}

fn privileged() -> bool {
    if std::env::var("KITE_EBPF_PRIV").as_deref() == Ok("1") {
        return true;
    }
    eprintln!("skipped: set KITE_EBPF_PRIV=1 (needs CAP_BPF / root)");
    false
}

/// A bpffs mount for the replacement pins, removed on drop.
struct BpfFs(PathBuf);

impl BpfFs {
    fn mount() -> Self {
        let dir = std::env::temp_dir().join(format!("kite-tc-aya-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let c = std::ffi::CString::new(dir.to_str().unwrap()).unwrap();
        let t = std::ffi::CString::new("bpf").unwrap();
        // SAFETY: valid C strings, no data argument.
        let rc = unsafe { libc::mount(t.as_ptr(), c.as_ptr(), t.as_ptr(), 0, std::ptr::null()) };
        assert_eq!(rc, 0, "mount bpffs: {}", std::io::Error::last_os_error());
        Self(dir)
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

fn map_id(fd: BorrowedFd<'_>) -> u32 {
    MapData::from_fd(fd.try_clone_to_owned().unwrap()).unwrap().info().unwrap().id()
}

/// A5, A6, A8 — the whole `loadTCResources` over the fixture: maps once, the programs with every
/// attempt map (the external self-bypass map included) as replacement, then the split.
#[test]
#[ignore]
fn a5_a6_a8_fixture_loads_with_external_self_map() {
    if !privileged() {
        return;
    }
    let fs = BpfFs::mount();
    // the shared owner's map, as self_bypass.go creates it (u64 => u32 hash)
    let own = MapFd::create(BPF_MAP_TYPE_HASH, 8, 4, 64, 1).expect("self-bypass map");
    // SAFETY: `own` outlives every use of the borrow below.
    let own_fd = unsafe { BorrowedFd::borrow_raw(own.raw()) };
    let mut i = inputs();
    i.shared_self_bypass = true;
    let mut loader = AyaTcLoader {
        object: TC,
        storage_object: None,
        map_inputs: i,
        netns_cookie: 0,
        self_bypass_map: Some(own_fd),
        self_bypass_storage: None,
        pin_dir: fs.0.clone(),
        probe_redirect_peer: Box::new(|| false),
        later_loads: None,
    };
    let load_inputs = TcLoadInputs {
        programs: programs(),
        force_legacy_tcp: false,
        self_bypass_map: true,
        self_bypass_storage: false,
    };
    let mut rejected = Vec::new();
    let outcome = load_tc_resources(&load_inputs, &mut loader, |r, e| rejected.push((r, e.map(|e| e.to_string()))))
        .unwrap_or_else(|e| panic!("load: {e}"));
    assert_eq!(outcome.attempt, attempt(false, false, true));
    let maps = &outcome.maps;
    // A5: the program set loaded with the attempt's maps; the optional sk_lookup after it
    let mut want: Vec<&str> = tc_program_selections(&programs(), false, true).iter().map(|s| s.kernel_name).collect();
    want.extend(tc_optional_sk_lookup(&programs(), true).map(|s| s.kernel_name));
    if !rejected.is_empty() {
        want.pop(); // a kernel without sk_lookup rejects only the optional program
    }
    assert_eq!(maps.program_names(), want, "rejected: {rejected:?}");
    // A4/A5: tc_self_sockets is the owner's map
    assert_eq!(maps.external_names(), [SELF_SOCKETS]);
    let dup = maps.map_fd(SELF_SOCKETS).unwrap().unwrap();
    // SAFETY: `dup` lives across the call.
    assert_eq!(map_id(unsafe { BorrowedFd::borrow_raw(dup.raw()) }), map_id(own_fd));
    // A8: the split keeps every backend map
    let parts = outcome.into_loaded(&load_inputs, |m| m.split().expect("split"));
    assert!(parts.claim.is_some() && parts.returns.is_some() && parts.return_fragments.is_some());
    // A6: closing leaves the owner's map usable, and no pin behind
    let mut objects = parts.objects;
    objects.close(true, false).unwrap();
    assert!(map_id(own_fd) > 0, "the owner's map is still open");
    assert_eq!(std::fs::read_dir(&fs.0).unwrap().count(), 0);
}

/// D1 in the kernel — tc.go:496-501 with tc.go:861-866, selection.go:34-37: the SOCKMAP-less
/// attempt (`sockmap, legacy = false, true`) loads its maps and the direct-lookup programs, and `tc_listener_sockets` is not among the attempt's maps
/// (Go deleted it from the overrides, so `loadObjectMaps` never returned it).
#[test]
#[ignore]
fn d1_sockmapless_attempt_has_no_listener_map() {
    if !privileged() {
        return;
    }
    let fs = BpfFs::mount();
    let mut loader = AyaTcLoader {
        object: TC,
        storage_object: None,
        map_inputs: inputs(),
        netns_cookie: 0,
        self_bypass_map: None,
        self_bypass_storage: None,
        pin_dir: fs.0.clone(),
        probe_redirect_peer: Box::new(|| false),
        later_loads: None,
    };
    let a = attempt(true, false, false);
    let mut maps = loader.load_maps(a).unwrap_or_else(|e| panic!("maps: {e}"));
    assert!(maps.map_fd(LISTENER_SOCKETS).is_none());
    assert!(!maps.names().any(|n| n == LISTENER_SOCKETS));
    assert_eq!(maps.names().count(), attempt_map_names(&inputs(), a).len());
    let selected = tc_program_selections(&programs(), a.legacy_tcp, a.sockmap);
    loader.load_programs(&mut maps, a, &selected).unwrap_or_else(|e| panic!("programs: {e}"));
    assert_eq!(maps.program_names(), selected.iter().map(|s| s.kernel_name).collect::<Vec<_>>());
    loader.close_maps(maps).unwrap();
    assert_eq!(std::fs::read_dir(&fs.0).unwrap().count(), 0);
}
