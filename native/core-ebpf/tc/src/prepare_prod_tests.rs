use std::cell::RefCell;
use std::path::Path;

use super::*;
use crate::tc_start::{tc_start_config, TcStartInputs};

#[derive(Default)]
struct Bypass {
    map: Option<i32>,
    storage: Option<i32>,
    log: RefCell<Vec<String>>,
}

impl SelfBypassTc for Bypass {
    fn prepared_map_fd(&self) -> std::io::Result<i32> {
        self.log.borrow_mut().push("prepared map".into());
        self.map.ok_or_else(|| std::io::Error::other("self-bypass map is closed"))
    }
    fn begin_storage_selection(&self) -> Option<i32> {
        self.log.borrow_mut().push("begin storage".into());
        self.storage
    }
    fn activate_storage(&self) {
        self.log.borrow_mut().push("activate".into());
    }
    fn set_storage_fallback(&self, reason: &'static str) {
        self.log.borrow_mut().push(format!("fallback '{reason}'"));
    }
}

fn config(local: bool) -> TcStartConfig {
    tc_start_config(&TcStartInputs {
        listener_port: 1,
        local_enabled: local,
        shared_enabled: !local,
        enable_tcp: true,
        ..Default::default()
    })
}

// W1: access.go:59-78 — map, storage (local only), then activate or fallback.
#[test]
fn w1_self_bypass_storage_selection() {
    let b = Bypass { map: Some(5), storage: Some(6), ..Default::default() };
    let got = prepare_tc_with_self_bypass(&config(true), Some(&b), |_, m, s| {
        assert_eq!((m, s), (Some(5), Some(6)));
        Ok((1, StorageUse { uses_storage: true, fallback: None }))
    })
    .unwrap();
    assert_eq!(got, 1);
    assert_eq!(*b.log.borrow(), ["prepared map", "begin storage", "activate"]);

    let b = Bypass { map: Some(5), storage: Some(6), ..Default::default() };
    prepare_tc_with_self_bypass(&config(false), Some(&b), |_, m, s| {
        assert_eq!((m, s), (Some(5), None));
        Ok((1, StorageUse { uses_storage: false, fallback: Some("tc_storage_object_load_failed") }))
    })
    .unwrap();
    assert_eq!(*b.log.borrow(), ["prepared map", "fallback 'tc_storage_object_load_failed'"]);
}

// W1: a failed PreparedMap is returned as is; a failed prepare touches no storage state; no
// self-bypass passes no fds.
#[test]
fn w1_errors_and_no_bypass() {
    let b = Bypass::default();
    let e = prepare_tc_with_self_bypass(&config(true), Some(&b), |_, _, _| -> Result<(u8, StorageUse), TcError> {
        unreachable!()
    })
    .unwrap_err();
    assert_eq!(e.message, "self-bypass map is closed");
    let b = Bypass { map: Some(1), ..Default::default() };
    let e = prepare_tc_with_self_bypass(&config(true), Some(&b), |_, _, _| -> Result<(u8, StorageUse), TcError> {
        Err(TcError::kernel("load failed"))
    })
    .unwrap_err();
    assert_eq!(e.message, "load failed");
    assert_eq!(*b.log.borrow(), ["prepared map", "begin storage"]);
    let got = prepare_tc_with_self_bypass(&config(true), None, |_, m, s| {
        assert_eq!((m, s), (None, None));
        Ok((9, StorageUse::default()))
    })
    .unwrap();
    assert_eq!(got, 9);
}

fn scratch() -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("kite-w2-{}-{:?}", std::process::id(), std::thread::current().id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn bpffs(_: &Path) -> std::io::Result<i64> {
    Ok(crate::pin_dir::BPF_FS_MAGIC)
}

// W2: loader.go:423-447 / pin_dir P1-P4 — each load gets a fresh directory that exists while it
// runs and is gone after, on success and on failure; a failed create is the load's error.
#[test]
fn w2_each_load_holds_its_own_pin_dir() {
    let root = scratch();
    let create = || ReplacementPinDir::create_in(&root, bpffs, |_| true);
    let mut seen = Vec::new();
    for fail in [false, true] {
        let r = with_replacement_pin_dir(create, |p| {
            assert!(p.is_dir());
            seen.push(p.to_path_buf());
            if fail {
                Err(TcError::kernel("load failed"))
            } else {
                Ok(())
            }
        });
        assert_eq!(r.is_err(), fail);
    }
    assert_ne!(seen[0], seen[1]);
    assert!(seen.iter().all(|p| !p.exists()));
    let e = with_replacement_pin_dir(
        || ReplacementPinDir::create_in(&root, |_| Ok(0xef53), |_| true),
        |_| -> Result<(), TcError> { unreachable!() },
    )
    .unwrap_err();
    assert!(e.message.starts_with("replacement eBPF map pins need bpffs at"), "{}", e.message);
    let _ = std::fs::remove_dir_all(&root);
}

fn env_ok<'a>(pin: &'a dyn Fn() -> Result<ReplacementPinDir, TcError>) -> PrepareEnv<'a> {
    PrepareEnv { probe_netns_cookie: &|| Ok(()), probe_redirect_peer: &|| true, lpm: &|_, _| Ok(()), pin_dir: pin }
}

// N2 / N3: refused after the config checks, before any directory or load: no TC objects, or
// `reply` in a build without the ICMP echo-reply object (decision; upstream always has it).
#[test]
fn n2_n3_refusals() {
    let pin = || -> Result<ReplacementPinDir, TcError> { panic!("no load expected") };
    let no_icmp = TcObjectBytes { tc: b"tc", tc_storage: None, private_lookup: None, icmp_echo_reply: None };
    let mut c = config(true);
    c.icmp_echo_reply = true;
    let e = prepare_tc_backend(&c, Some(no_icmp), None, None, &env_ok(&pin)).err().unwrap();
    assert_eq!(e.message, ICMP_ECHO_REPLY_UNAVAILABLE);
    let e = prepare_tc_backend(&c, None, None, None, &env_ok(&pin)).err().unwrap();
    assert_eq!(e.message, TC_OBJECTS_UNAVAILABLE);
    let e = prepare_tc_backend(&config(true), None, None, None, &env_ok(&pin)).err().unwrap();
    assert_eq!(e.message, TC_OBJECTS_UNAVAILABLE);
    // the config checks still come first (tc.go:250)
    let mut c = config(true);
    c.tc.listener_port = 0;
    c.icmp_echo_reply = true;
    let e = prepare_tc_backend(&c, None, None, None, &env_ok(&pin)).err().unwrap();
    assert_eq!(e.message, "invalid TC eBPF listener port");
}

const TC: &[u8] = include_bytes!("../../loader/tests/fixtures/tc.o");

// W2 over the kernel: a full prepare from the committed object on a real bpffs, backend usable
// and the pin directory gone afterwards (privileged CI job).
#[test]
#[ignore]
fn w2_prepare_tc_backend_over_the_kernel() {
    if std::env::var("KITE_EBPF_PRIV").as_deref() != Ok("1") {
        eprintln!("skipped: set KITE_EBPF_PRIV=1 (needs root)");
        return;
    }
    let made = RefCell::new(Vec::new());
    let pin = || {
        let d = ReplacementPinDir::create()?;
        made.borrow_mut().push(d.path().to_path_buf());
        Ok(d)
    };
    let env = PrepareEnv {
        probe_netns_cookie: &probe_netns_cookie,
        probe_redirect_peer: &probe_redirect_peer,
        lpm: &crate::process_lpm_check,
        pin_dir: &pin,
    };
    let mut c = config(true);
    c.tc.path.enable_udp = true;
    let objects = TcObjectBytes { tc: TC, tc_storage: None, private_lookup: None, icmp_echo_reply: None };
    let (backend, used) = prepare_tc_backend(&c, Some(objects), None, None, &env).unwrap();
    assert!(!used.uses_storage);
    assert!(!backend.is_closed());
    assert!(made.borrow().iter().all(|p| !p.exists()));
    backend.close().unwrap();
}

/// B7K K1/K2 (tc.go:1385-1401 `LoadPrivateLookup`): the prepare hands the loader the built-in
/// private lookup object and the bpffs root for the later loads' pin directories.
#[test]
fn k2_later_loads_carry_the_private_lookup_object() {
    let with = later_loads(&TcObjectBytes {
        tc: b"tc",
        tc_storage: None,
        private_lookup: Some(b"lkup"),
        icmp_echo_reply: None,
    });
    assert_eq!(with.private_lookup_object.as_deref(), Some(&b"lkup"[..]));
    assert_eq!(with.pin_root, Path::new(crate::pin_dir::BPFFS_ROOT));
    let without =
        later_loads(&TcObjectBytes { tc: b"tc", tc_storage: None, private_lookup: None, icmp_echo_reply: None });
    assert!(without.private_lookup_object.is_none());
}

#[path = "../build_gen.rs"]
mod build_gen;

/// N3 (NetProxy embeds sing-ebpf's objects through bpf2go, `BPFGen.LoadTC`): a build without
/// `CORE_EBPF_TC_OBJ_DIR` generates `None`, so PrepareTC keeps failing with
/// [`TC_OBJECTS_UNAVAILABLE`] (n2_n3_refusals).
#[test]
fn n3_generated_source_without_objects_is_none() {
    let src = build_gen::tc_objects_source(false);
    assert!(src.contains("None") && !src.contains("include_bytes!"), "{src}");
}

/// N3: with objects, all three are embedded from `$OUT_DIR` by their CI file names, 8-byte
/// aligned, and the private lookup reaches the later loads (K2's production source).
#[test]
fn n3_generated_source_embeds_the_three_objects_aligned() {
    assert_eq!(build_gen::TC_OBJECT_FILES, ["tc.o", "tc_storage.o", "private_lookup.o"]);
    let src = build_gen::tc_objects_source(true);
    for file in build_gen::TC_OBJECT_FILES {
        assert!(src.contains(&format!("\"/{file}\")))")), "{file}: {src}");
    }
    assert!(src.contains("#[repr(C, align(8))]"));
    assert!(src.contains("tc_storage: Some(&TC_STORAGE.0), private_lookup: Some(&PRIVATE_LOOKUP.0)"), "{src}");
}

/// N3: what this binary embeds follows the build's `CORE_EBPF_TC_OBJ_DIR`; embedded objects are
/// aligned little-endian eBPF ELF objects (EM_BPF 247), the private lookup one with its
/// `sk_lookup` section, and `later_loads` hands it on.
#[test]
fn n3_built_in_objects_follow_the_build() {
    let dir = option_env!("CORE_EBPF_TC_OBJ_DIR").filter(|d| !d.is_empty());
    let Some(objects) = built_in_tc_objects() else {
        assert!(dir.is_none(), "CORE_EBPF_TC_OBJ_DIR={dir:?} but nothing embedded");
        return;
    };
    assert!(dir.is_some());
    let storage = objects.tc_storage.expect("tc_storage embedded");
    let lookup = objects.private_lookup.expect("private_lookup embedded");
    for bytes in [objects.tc, storage, lookup] {
        assert_eq!(bytes.as_ptr() as usize % 8, 0);
        assert_eq!(&bytes[..4], b"\x7fELF");
        assert_eq!(bytes[5], 1, "little endian");
        assert_eq!(u16::from_le_bytes([bytes[18], bytes[19]]), 247, "EM_BPF");
    }
    assert!(lookup.windows(b"sk_lookup".len()).any(|w| w == b"sk_lookup"));
    assert_eq!(later_loads(&objects).private_lookup_object.as_deref(), Some(lookup));
}

/// A3 CO1: without the cgroup objects every variant is `None`, so PrepareCgroup fails with
/// `missing eBPF object <variant>` (cgroup_program.go:94-104 over `BPFGen.LoadCgroup*`).
#[test]
fn co1_generated_cgroup_source_without_objects_is_none() {
    let src = build_gen::cgroup_objects_source(false);
    assert!(src.contains("None") && !src.contains("include_bytes!"), "{src}");
}

/// A3 CO2: the eight tgid x storage x coarse variants, named as `cgroup_object_variant` names
/// them (cgroup_program.go:73-92 `cgroupObjectVariants`), each embedded aligned by its file.
#[test]
fn co2_generated_cgroup_source_embeds_the_eight_variants() {
    let src = build_gen::cgroup_objects_source(true);
    let mut names = Vec::new();
    for tgid in [false, true] {
        for storage in [false, true] {
            for coarse in [false, true] {
                names.push(core_ebpf_loader::plan::cgroup_object_variant(tgid, false, storage, coarse));
            }
        }
    }
    let mut files: Vec<_> =
        build_gen::CGROUP_OBJECT_FILES.iter().map(|f| f.trim_end_matches(".o").to_owned()).collect();
    names.sort();
    files.sort();
    assert_eq!(names, files);
    for file in build_gen::CGROUP_OBJECT_FILES {
        let stem = file.trim_end_matches(".o");
        assert!(src.contains(&format!("\"{stem}\" =>")), "{stem}");
        assert!(src.contains(&format!("\"/{file}\")))")), "{file}");
    }
    assert!(src.contains("#[repr(C, align(8))]") && src.contains("_ => None"));
}

/// A3 CO3: what this binary embeds follows the build (all eight in `CORE_EBPF_TC_OBJ_DIR` or
/// none); embedded variants are aligned eBPF ELF objects and a mark variant never is.
#[test]
fn co3_built_in_cgroup_objects_follow_the_build() {
    let dir = option_env!("CORE_EBPF_TC_OBJ_DIR").filter(|d| !d.is_empty());
    let all =
        dir.is_some_and(|d| build_gen::CGROUP_OBJECT_FILES.iter().all(|f| std::path::Path::new(d).join(f).is_file()));
    assert!(built_in_cgroup_object("cgroup_mark").is_none());
    for file in build_gen::CGROUP_OBJECT_FILES {
        let got = built_in_cgroup_object(file.trim_end_matches(".o"));
        assert_eq!(got.is_some(), all, "{file}");
        if let Some(bytes) = got {
            assert_eq!(bytes.as_ptr() as usize % 8, 0);
            assert_eq!(&bytes[..4], b"\x7fELF");
            assert_eq!(u16::from_le_bytes([bytes[18], bytes[19]]), 247, "EM_BPF");
        }
    }
}

/// N2: the ICMP echo-reply object is embedded from `$OUT_DIR` under its CI file name, 8-byte
/// aligned, only when the build has it; the generated TC objects leave it to that source.
#[test]
fn n2_generated_icmp_echo_reply_source() {
    assert_eq!(build_gen::ICMP_ECHO_REPLY_OBJECT_FILE, "icmp_echo_reply.o");
    let none = build_gen::icmp_echo_reply_object_source(false);
    assert!(none.contains("None") && !none.contains("include_bytes!"), "{none}");
    let some = build_gen::icmp_echo_reply_object_source(true);
    assert!(some.contains("\"/icmp_echo_reply.o\")))") && some.contains("#[repr(C, align(8))]"), "{some}");
    assert!(build_gen::tc_objects_source(true).contains("icmp_echo_reply: None"));
}

/// N2: what this binary embeds follows the build (`icmp_echo_reply.o` in `CORE_EBPF_TC_OBJ_DIR`);
/// an embedded object is an aligned eBPF ELF object with the four reply classifiers, and the
/// built-in TC objects carry it.
#[test]
fn n2_built_in_icmp_echo_reply_follows_the_build() {
    let dir = option_env!("CORE_EBPF_TC_OBJ_DIR").filter(|d| !d.is_empty());
    let has = dir.is_some_and(|d| Path::new(d).join(build_gen::ICMP_ECHO_REPLY_OBJECT_FILE).is_file());
    let got = built_in_icmp_echo_reply_object();
    assert_eq!(got.is_some(), has);
    if let Some(bytes) = got {
        assert_eq!(bytes.as_ptr() as usize % 8, 0);
        assert_eq!(&bytes[..4], b"\x7fELF");
        assert_eq!(u16::from_le_bytes([bytes[18], bytes[19]]), 247, "EM_BPF");
        let section = b"classifier/icmp_echo_reply_local_reply_ethernet";
        assert!(bytes.windows(section.len()).any(|w| w == section));
    }
    if let Some(objects) = built_in_tc_objects() {
        assert_eq!(objects.icmp_echo_reply.map(<[u8]>::as_ptr), got.map(<[u8]>::as_ptr));
    }
}

// N2 over the kernel (tc_icmp_echo_reply_test.go:37-67, 69-92): `reply` with a force prefix
// loads the responder, the backend reports it enabled with the four reply programs and merges its
// resources, Close closes it; without a prefix the prepare fails with the refusal and leaves no
// pin directory (privileged CI job; the object comes from CORE_EBPF_TC_OBJ_DIR).
#[test]
#[ignore]
fn n2_prepare_tc_backend_with_icmp_echo_reply_over_the_kernel() {
    if std::env::var("KITE_EBPF_PRIV").as_deref() != Ok("1") {
        eprintln!("skipped: set KITE_EBPF_PRIV=1 (needs root)");
        return;
    }
    let Some(icmp) = built_in_icmp_echo_reply_object() else {
        assert!(
            option_env!("CORE_EBPF_TC_OBJ_DIR").filter(|d| !d.is_empty()).is_none(),
            "object dir without icmp_echo_reply.o"
        );
        eprintln!("skipped: no icmp_echo_reply.o in this build");
        return;
    };
    let made = RefCell::new(Vec::new());
    let pin = || {
        let d = ReplacementPinDir::create()?;
        made.borrow_mut().push(d.path().to_path_buf());
        Ok(d)
    };
    let env = PrepareEnv {
        probe_netns_cookie: &probe_netns_cookie,
        probe_redirect_peer: &probe_redirect_peer,
        lpm: &crate::process_lpm_check,
        pin_dir: &pin,
    };
    let objects = TcObjectBytes { tc: TC, tc_storage: None, private_lookup: None, icmp_echo_reply: Some(icmp) };
    let mut c = config(true);
    c.tc.path.enable_ipv4 = true;
    c.icmp_echo_reply = true;
    let prefix: core_ebpf_config::Prefix = "198.18.0.0/15".parse().unwrap();
    c.tc.policy.local_force.ipv4.push(prefix);
    let (backend, _) = prepare_tc_backend(&c, Some(objects), None, None, &env).unwrap();
    assert!(backend.icmp_echo_reply_enabled());
    use crate::icmp_echo_reply::LinkFraming as F;
    for framing in [F::Ethernet, F::RawIp] {
        assert!(backend.icmp_echo_local_reply_program_fd(framing) >= 0, "{framing:?}");
        assert!(backend.icmp_echo_shared_reply_program_fd(framing) >= 0, "{framing:?}");
    }
    assert_eq!(backend.icmp_echo_stat(core_ebpf_abi::icmp::STAT_REPLY), Ok(0));
    let names: Vec<String> = backend.runtime_resources().programs.into_iter().map(|p| p.name).collect();
    assert!(names.iter().filter(|n| n.starts_with("sb_icmp")).count() == 4, "{names:?}");
    assert!(
        made.borrow().len() == 2 && made.borrow().iter().all(|p| !p.exists()),
        "TC and ICMP loads each hold a pin dir"
    );
    backend.close().unwrap();
    assert!(!backend.icmp_echo_reply_enabled());

    // no prefix: PrepareICMPEchoReply refuses after the TC load; the backend is closed
    let mut c = config(true);
    c.tc.path.enable_ipv4 = true;
    c.icmp_echo_reply = true;
    let e = prepare_tc_backend(&c, Some(objects), None, None, &env).err().unwrap();
    assert_eq!(e.message, crate::icmp_echo_reply::ICMP_ECHO_REPLY_NO_PREFIX);
    assert!(made.borrow().iter().all(|p| !p.exists()));
}
