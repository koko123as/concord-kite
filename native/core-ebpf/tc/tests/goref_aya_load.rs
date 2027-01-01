//! Differential test (B2a): the whole `loadTCResources` over aya ([`AyaTcLoader`] driven by
//! [`load_tc_resources`]) against sing-ebpf @57b271b `prepareTC` (tc.go:246-470, the version
//! NetProxy pins), both in the kernel.
//!
//! For every config of a fixed grid (assignment capacity around the `tc_return_frag` cap of 1024
//! and the defaults, every data path / protocol combination prepareTC accepts) the Go driver runs
//! the real `prepareTC` on an empty policy (no self-bypass map or storage, IPv4 only, port 7895)
//! and reports every map of the loaded runtime (C name, kernel name, type, max entries, flags,
//! read back from the kernel) and the kernel names of the programs it loaded. The Rust side loads
//! the repository's TC object (`loader/tests/fixtures/tc.o`, built from `ebpf-progs`) through the
//! same attempt selection and must end with the same map set (same C names; per map the same
//! kernel name, type, capacity and flags, read back with `BPF_OBJ_GET_INFO_BY_FD`) and the same
//! program names. `bpf_redirect_peer` is taken as available on both sides (Go probes it; the
//! runner kernels have it, Linux 5.10+).
//!
//! The Go side is a test-only driver (`goref-prepare-tc.test`, `CKDIFF=aya`) built outside this
//! repository from a sing-ebpf 57b271b checkout (the repository contains no Go code). Root only:
//! run the test binary with `sudo -E env KITE_EBPF_PRIV=1 CK_GOREF_BIN=<dir> <binary>`. Without
//! `CK_GOREF_BIN` or `KITE_EBPF_PRIV=1` the test skips; `CK_GOREF_REQUIRED=1` turns a missing
//! driver into a failure.
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::os::fd::RawFd;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use core_ebpf_loader::plan::TcMapInputs;
use core_ebpf_tc::aya_load::AyaTcLoader;
use core_ebpf_tc::load::{load_tc_resources, TcLoadInputs};
use core_ebpf_tc::prepare::TcProgramInputs;

const TC: &[u8] = include_bytes!("../../loader/tests/fixtures/tc.o");

/// (kernel name, type, max entries, flags)
type Row = (String, u32, u32, u32);

#[derive(Clone, Copy, Debug)]
struct Case {
    cap: u32,
    local: bool,
    shared: bool,
    tcp: bool,
    udp: bool,
}

fn encode(c: &Case) -> String {
    let b = |v: bool| u8::from(v);
    format!("0 7895 1 0 0 {} {} {} {} 0 {} 0 0 0", b(c.tcp), b(c.udp), b(c.local), b(c.shared), c.cap)
}

fn parse(answer: &str) -> (BTreeMap<String, Row>, Vec<String>) {
    let mut parts = answer.split(" | ");
    let head = parts.next().unwrap();
    assert!(head.starts_with("OK "), "Go prepareTC did not load: {answer}");
    let mut maps = BTreeMap::new();
    let mut progs = Vec::new();
    for p in parts {
        if let Some(names) = p.strip_prefix("P") {
            progs = names.split_whitespace().map(str::to_owned).collect();
            continue;
        }
        let f: Vec<&str> = p.split_whitespace().collect();
        assert_eq!(f.len(), 9, "{p}");
        maps.insert(
            f[0].to_owned(),
            (f[1].to_owned(), f[2].parse().unwrap(), f[3].parse().unwrap(), f[4].parse().unwrap()),
        );
    }
    (maps, progs)
}

/// `BPF_OBJ_GET_INFO_BY_FD` on a map: `struct bpf_map_info` type, max_entries, map_flags, name.
fn map_info(fd: RawFd) -> Row {
    let mut info = [0u8; 128];
    let mut attr = [0u8; 16];
    attr[0..4].copy_from_slice(&(fd as u32).to_ne_bytes());
    attr[4..8].copy_from_slice(&(info.len() as u32).to_ne_bytes());
    attr[8..16].copy_from_slice(&(info.as_mut_ptr() as u64).to_ne_bytes());
    // SAFETY: attr / info outlive the call; BPF_OBJ_GET_INFO_BY_FD = 15 writes at most info_len bytes.
    let rc = unsafe { libc::syscall(libc::SYS_bpf, 15, attr.as_mut_ptr(), attr.len()) };
    assert_eq!(rc, 0, "BPF_OBJ_GET_INFO_BY_FD: {}", std::io::Error::last_os_error());
    let u = |o: usize| u32::from_ne_bytes(info[o..o + 4].try_into().unwrap());
    let name = &info[24..40];
    let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
    (String::from_utf8_lossy(&name[..end]).into_owned(), u(0), u(16), u(20))
}

/// A bpffs mount for the loader's replacement pins, removed on drop.
struct BpfFs(PathBuf);

impl BpfFs {
    fn mount() -> Self {
        let dir = std::env::temp_dir().join(format!("kite-goref-aya-{}", std::process::id()));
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

#[test]
fn aya_load_matches_go_prepare_tc() {
    let Ok(dir) = std::env::var("CK_GOREF_BIN") else {
        assert!(
            std::env::var("CK_GOREF_REQUIRED").as_deref() != Ok("1"),
            "CK_GOREF_REQUIRED=1 but CK_GOREF_BIN is unset"
        );
        return;
    };
    if std::env::var("KITE_EBPF_PRIV").as_deref() != Ok("1") {
        eprintln!("skipped: set KITE_EBPF_PRIV=1 (needs root)");
        return;
    }
    let fs = BpfFs::mount();
    let mut child = Command::new(format!("{dir}/goref-prepare-tc.test"))
        .env("CKDIFF", "aya")
        .args(["-test.run", "TestCkDiffPrepareTC"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("start goref-prepare-tc");
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut n = 0;
    for cap in [1u32, 2, 1023, 1024, 1025, 4096, 32768, 65536] {
        for (local, shared) in [(true, false), (false, true), (true, true)] {
            for (tcp, udp) in [(true, false), (false, true), (true, true)] {
                let c = Case { cap, local, shared, tcp, udp };
                writeln!(stdin, "{}", encode(&c)).unwrap();
                stdin.flush().unwrap();
                let mut answer = String::new();
                stdout.read_line(&mut answer).unwrap();
                let (go_maps, go_progs) = parse(answer.trim_end());

                let mut loader = AyaTcLoader {
                    object: TC,
                    storage_object: None,
                    map_inputs: TcMapInputs {
                        assignment_capacity: cap,
                        enable_local: local,
                        enable_udp: udp,
                        ..Default::default()
                    },
                    netns_cookie: 0,
                    self_bypass_map: None,
                    self_bypass_storage: None,
                    pin_dir: fs.0.clone(),
                    probe_redirect_peer: Box::new(|| true),
                    later_loads: None,
                };
                let inputs = TcLoadInputs {
                    programs: TcProgramInputs {
                        enable_local: local,
                        enable_shared: shared,
                        track_process: false,
                        enable_tcp: tcp,
                        enable_udp: udp,
                    },
                    force_legacy_tcp: false,
                    self_bypass_map: false,
                    self_bypass_storage: false,
                };
                let mut rejected = Vec::new();
                let outcome = load_tc_resources(&inputs, &mut loader, |r, e| {
                    rejected.push(format!("{r:?}: {}", e.map(|e| e.to_string()).unwrap_or_default()))
                })
                .unwrap_or_else(|e| panic!("{c:?}: Rust load failed: {e}"));
                let maps = &outcome.maps;
                let names: Vec<String> = maps.names().map(str::to_owned).collect();
                let rust_maps: BTreeMap<String, Row> = names
                    .iter()
                    .map(|name| {
                        let fd = maps.map_fd(name).unwrap().unwrap();
                        (name.clone(), map_info(fd.raw()))
                    })
                    .collect();
                assert_eq!(
                    rust_maps.keys().collect::<Vec<_>>(),
                    go_maps.keys().collect::<Vec<_>>(),
                    "{c:?}: map sets differ (Rust attempt {:?}, rejected {rejected:?})",
                    outcome.attempt
                );
                for (name, want) in &go_maps {
                    assert_eq!(&rust_maps[name], want, "{c:?}: {name} (Rust attempt {:?})", outcome.attempt);
                }
                let mut progs: Vec<String> = maps.program_names().iter().map(|s| s.to_string()).collect();
                progs.sort();
                assert_eq!(
                    progs, go_progs,
                    "{c:?}: programs (Rust attempt {:?}, rejected {rejected:?})",
                    outcome.attempt
                );
                n += 1;
            }
        }
    }
    drop(stdin);
    let _ = child.wait();
    assert_eq!(std::fs::read_dir(&fs.0).unwrap().count(), 0, "replacement pins left behind");
    eprintln!("goref aya_load: {n} configs compared");
}
