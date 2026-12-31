//! Differential test (V-B2b): the kernel contents of the TC policy maps after
//! [`populate_compiled_policy_maps`] over [`AyaTcLoader`]'s maps ([`FdPolicyMaps`], B2b) against
//! sing-ebpf @57b271b `prepareTC` (tc.go:246-479, `populateCompiledPolicyMaps` with the
//! `policyMapTargets` of :460-479, the version NetProxy pins), both in the kernel.
//!
//! Random valid action policies (UID ranges, shared source CIDRs / MACs, destination CIDRs with
//! echo reply, destination ports with `AfterSelectors`, both scopes) are compiled by both sides
//! (`goref_compile.rs` already holds the compiled values equal). The Go driver runs the real
//! `prepareTC` with the policy (local and shared, IPv4 and IPv6, TCP and UDP, capacity 1024) and
//! dumps every key / value of the 17 policy targets that exist in its object; the Rust side loads
//! the repository's TC object (`loader/tests/fixtures/tc.o`) with the plan's capacities for the
//! same policy, populates it through `FdPolicyMaps` and dumps the same maps with
//! `BPF_MAP_GET_NEXT_KEY` / `BPF_MAP_LOOKUP_ELEM`. Per C name the sorted (key, value) pairs must
//! be byte-equal, and both sides must have the same set of policy targets.
//!
//! The Go side is a test-only driver (`goref-prepare-tc.test`, `CKDIFF=compile`, request
//! `"load":true`) built outside this repository from a sing-ebpf 57b271b checkout (the repository
//! contains no Go code). Root only: run the test binary with
//! `sudo -E env KITE_EBPF_PRIV=1 CK_GOREF_BIN=<dir> <binary>`. Without `CK_GOREF_BIN` or
//! `KITE_EBPF_PRIV=1` the test skips; `CK_GOREF_REQUIRED=1` turns a missing driver into a failure.
//! `CK_POPULATE_CASES` (default 512) and `CK_POPULATE_SEED` set the run.
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::os::fd::RawFd;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use core_ebpf_config::policy::{
    compile_action_policy, ActionPolicy, ActionScope, CidrDecision, CompiledPolicy, Decision, MacDecision,
    PortDecision, UidDecision,
};
use core_ebpf_loader::plan::TcMapInputs;
use core_ebpf_tc::aya_load::AyaTcLoader;
use core_ebpf_tc::load::{load_tc_resources, TcLoadInputs};
use core_ebpf_tc::populate::{populate_compiled_policy_maps, TC_POLICY_SCOPE};
use core_ebpf_tc::prepare::TcProgramInputs;
use proptest::prelude::*;
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use serde_json::{json, Value};

const TC: &[u8] = include_bytes!("../../loader/tests/fixtures/tc.o");

/// tc.go:460-479, the C names of `policyMapTargets`.
const TARGETS: [&str; 17] = [
    "tc_local_force4",
    "tc_local_force6",
    "tc_shared_force4",
    "tc_shared_force6",
    "tc_uid_policy",
    "tc_local_bypass_port",
    "tc_shared_bypass_port",
    "tc_local_bypass_ipv4",
    "tc_local_bypass_ipv6",
    "tc_shared_bypass_ipv4",
    "tc_shared_bypass_ipv6",
    "tc_include_source_ipv4",
    "tc_include_source_ipv6",
    "tc_exclude_source_ipv4",
    "tc_exclude_source_ipv6",
    "tc_include_source_mac",
    "tc_exclude_source_mac",
];

const PREFIXES: [&str; 14] = [
    "10.0.0.0/8",
    "10.1.0.0/16",
    "10.1.2.0/24",
    "192.168.1.0/24",
    "1.1.1.1/32",
    "0.0.0.0/0",
    "fd00::/8",
    "2001:db8::/32",
    "2001:db8:1::/48",
    "::/0",
    "fe80::1/128",
    "100.64.0.0/10",
    "10.1.2.3/24",
    "2001:db8::1/32",
];
const MACS: [[u8; 6]; 4] =
    [[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff], [0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2], [0, 0, 0, 0, 0, 0]];

fn decision() -> impl Strategy<Value = Decision> {
    prop_oneof![Just(Decision::PASS), Just(Decision::INTERCEPT)]
}

fn uid() -> impl Strategy<Value = UidDecision> {
    let bound =
        prop_oneof![4 => 0u32..20, 4 => 990u32..1010, 2 => 10_000u32..10_100, 1 => Just(u32::MAX), 1 => any::<u32>()];
    (bound.clone(), bound, decision()).prop_map(|(a, b, action)| UidDecision { start: a.min(b), end: a.max(b), action })
}

fn cidr(echo: bool) -> impl Strategy<Value = CidrDecision> {
    (0..PREFIXES.len(), decision(), prop::bool::weighted(0.3)).prop_map(move |(i, action, e)| CidrDecision {
        prefix: PREFIXES[i].parse().unwrap(),
        action,
        echo_reply: echo && e && action == Decision::INTERCEPT,
    })
}

fn mac() -> impl Strategy<Value = MacDecision> {
    (0..MACS.len(), decision()).prop_map(|(i, action)| MacDecision { address: MACS[i], action })
}

fn port() -> impl Strategy<Value = PortDecision> {
    let number = prop_oneof![4 => Just(53u16), 4 => Just(443u16), 2 => 1u16..4, 1 => 1u16..=u16::MAX];
    (prop_oneof![Just(6u8), Just(17u8)], number, decision(), any::<bool>()).prop_map(
        |(protocol, port, action, after_selectors)| PortDecision {
            protocol,
            port,
            action,
            after_selectors,
            drop_if_selected: false,
        },
    )
}

/// A scope `compileActionScope` accepts: local without source selectors, shared without UIDs,
/// one action per (protocol, port).
fn scope(shared: bool) -> impl Strategy<Value = ActionScope> {
    let src = move |w: usize| if shared { 0..w } else { 0..1 };
    let uids = if shared { 0..1 } else { 0..6 };
    (
        decision(),
        prop::collection::vec(uid(), uids),
        prop::collection::vec(cidr(false), src(5)),
        prop::collection::vec(mac(), src(4)),
        prop::collection::vec(cidr(true), 0..8),
        prop::collection::vec(port(), 0..6),
    )
        .prop_map(|(default, uid, source_cidr, source_mac, destination_cidr, mut destination_port)| {
            let mut seen = BTreeMap::new();
            destination_port.retain(|p| {
                *seen.entry((p.protocol, p.port)).or_insert((p.action, p.after_selectors))
                    == (p.action, p.after_selectors)
            });
            ActionScope { default, uid, source_cidr, source_mac, destination_cidr, destination_port }
        })
}

fn mac_str(m: &[u8; 6]) -> String {
    m.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

fn scope_json(s: &ActionScope) -> Value {
    json!({
        "default": s.default.0,
        "uid": s.uid.iter().map(|u| json!([u.start, u.end, u.action.0])).collect::<Vec<_>>(),
        "source_cidr": s.source_cidr.iter().map(|c| json!([c.prefix.to_string(), c.action.0, c.echo_reply])).collect::<Vec<_>>(),
        "source_mac": s.source_mac.iter().map(|m| json!([mac_str(&m.address), m.action.0])).collect::<Vec<_>>(),
        "destination_cidr": s.destination_cidr.iter().map(|c| json!([c.prefix.to_string(), c.action.0, c.echo_reply])).collect::<Vec<_>>(),
        "destination_port": s.destination_port.iter().map(|p| json!([p.protocol, p.port, p.action.0, p.after_selectors])).collect::<Vec<_>>(),
    })
}

/// The plan's inputs for the driver's prepareTC config (local + shared, UDP, capacity 1024), as
/// in `goref_compile.rs`.
fn map_inputs(p: &CompiledPolicy) -> TcMapInputs {
    TcMapInputs {
        assignment_capacity: 1024,
        uid_entries: p.uid_entries.len(),
        include_source_ipv4: p.include_source.ipv4.len(),
        include_source_ipv6: p.include_source.ipv6.len(),
        exclude_source_ipv4: p.exclude_source.ipv4.len(),
        exclude_source_ipv6: p.exclude_source.ipv6.len(),
        include_source_mac: p.include_source_mac.len(),
        exclude_source_mac: p.exclude_source_mac.len(),
        local_bypass_ports: p.local_bypass_port_entries.len(),
        shared_bypass_ports: p.shared_bypass_port_entries.len(),
        local_force_ipv4: p.local_force.ipv4.len(),
        local_force_ipv6: p.local_force.ipv6.len(),
        shared_force_ipv4: p.shared_force.ipv4.len(),
        shared_force_ipv6: p.shared_force.ipv6.len(),
        enable_local: true,
        enable_udp: true,
        ..Default::default()
    }
}

fn bpf(cmd: libc::c_long, attr: &mut [u8]) -> Result<(), std::io::Error> {
    // SAFETY: attr outlives the call and is at least as large as the command's attribute.
    let rc = unsafe { libc::syscall(libc::SYS_bpf, cmd, attr.as_mut_ptr(), attr.len()) };
    if rc < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// (key size, value size) from `BPF_OBJ_GET_INFO_BY_FD`.
fn sizes(fd: RawFd) -> (usize, usize) {
    let mut info = [0u8; 128];
    let mut attr = [0u8; 16];
    attr[0..4].copy_from_slice(&(fd as u32).to_ne_bytes());
    attr[4..8].copy_from_slice(&(info.len() as u32).to_ne_bytes());
    attr[8..16].copy_from_slice(&(info.as_mut_ptr() as u64).to_ne_bytes());
    bpf(15, &mut attr).expect("BPF_OBJ_GET_INFO_BY_FD");
    let u = |o: usize| u32::from_ne_bytes(info[o..o + 4].try_into().unwrap()) as usize;
    (u(8), u(12))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Every (key, value) of a map, hex, sorted by key: GET_NEXT_KEY from no key, LOOKUP_ELEM each.
fn dump(fd: RawFd) -> Vec<(String, String)> {
    let (ks, vs) = sizes(fd);
    let mut out = Vec::new();
    let mut key: Option<Vec<u8>> = None;
    loop {
        let mut next = vec![0u8; ks];
        let mut attr = [0u8; 32];
        attr[0..4].copy_from_slice(&(fd as u32).to_ne_bytes());
        let kp = key.as_ref().map_or(0u64, |k| k.as_ptr() as u64);
        attr[8..16].copy_from_slice(&kp.to_ne_bytes());
        attr[16..24].copy_from_slice(&(next.as_mut_ptr() as u64).to_ne_bytes());
        match bpf(4, &mut attr) {
            Ok(()) => {}
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => break,
            Err(e) => panic!("BPF_MAP_GET_NEXT_KEY: {e}"),
        }
        let mut value = vec![0u8; vs];
        let mut attr = [0u8; 32];
        attr[0..4].copy_from_slice(&(fd as u32).to_ne_bytes());
        attr[8..16].copy_from_slice(&(next.as_ptr() as u64).to_ne_bytes());
        attr[16..24].copy_from_slice(&(value.as_mut_ptr() as u64).to_ne_bytes());
        bpf(1, &mut attr).expect("BPF_MAP_LOOKUP_ELEM");
        out.push((hex(&next), hex(&value)));
        key = Some(next);
    }
    out.sort();
    out
}

/// A bpffs mount for the loader's replacement pins, removed on drop.
struct BpfFs(PathBuf);

impl BpfFs {
    fn mount() -> Self {
        let dir = std::env::temp_dir().join(format!("kite-goref-populate-{}", std::process::id()));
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

fn ok_lpm(_: &str, _: usize) -> Result<(), String> {
    Ok(())
}

/// The Rust contents of the policy targets after populate, by C name.
fn rust_contents(fs: &BpfFs, compiled: &CompiledPolicy) -> BTreeMap<String, Vec<(String, String)>> {
    let mut loader = AyaTcLoader {
        object: TC,
        storage_object: None,
        map_inputs: map_inputs(compiled),
        netns_cookie: 0,
        self_bypass_map: None,
        self_bypass_storage: None,
        pin_dir: fs.0.clone(),
        probe_redirect_peer: Box::new(|| true),
        later_loads: None,
    };
    let inputs = TcLoadInputs {
        programs: TcProgramInputs {
            enable_local: true,
            enable_shared: true,
            track_process: false,
            enable_tcp: true,
            enable_udp: true,
        },
        force_legacy_tcp: false,
        self_bypass_map: false,
        self_bypass_storage: false,
    };
    let outcome = load_tc_resources(&inputs, &mut loader, |_, _| {}).unwrap_or_else(|e| panic!("Rust load: {e}"));
    let mut targets = outcome.maps.policy_maps().unwrap_or_else(|e| panic!("policy_maps: {e}"));
    populate_compiled_policy_maps(&mut targets, TC_POLICY_SCOPE, compiled, &ok_lpm)
        .unwrap_or_else(|e| panic!("Rust populate: {e}"));
    TARGETS
        .iter()
        .filter_map(|name| {
            let fd = outcome.maps.map_fd(name)?.unwrap();
            Some((name.to_string(), dump(fd.raw())))
        })
        .collect()
}

fn go_contents(answer: &Value) -> BTreeMap<String, Vec<(String, String)>> {
    answer["contents"]
        .as_object()
        .unwrap_or_else(|| panic!("no contents in {answer}"))
        .iter()
        .map(|(name, rows)| {
            let rows = rows
                .as_array()
                .unwrap()
                .iter()
                .map(|r| (r[0].as_str().unwrap().to_owned(), r[1].as_str().unwrap().to_owned()))
                .collect();
            (name.clone(), rows)
        })
        .collect()
}

#[test]
fn populated_policy_maps_match_go() {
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
    let cases: u32 = std::env::var("CK_POPULATE_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(512);
    let seed: u64 = std::env::var("CK_POPULATE_SEED").ok().and_then(|v| v.parse().ok()).unwrap_or(0x5eed_b2b0);
    let fs = BpfFs::mount();
    let mut child = Command::new(format!("{dir}/goref-prepare-tc.test"))
        .env("CKDIFF", "compile")
        .args(["-test.run", "TestCkDiffCompile"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("start goref compile driver");
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut seed_bytes = [0u8; 32];
    seed_bytes[..8].copy_from_slice(&seed.to_le_bytes());
    let mut runner = TestRunner::new_with_rng(Config::default(), TestRng::from_seed(RngAlgorithm::ChaCha, &seed_bytes));
    let strategy = (scope(false), scope(true)).prop_map(|(local, shared)| ActionPolicy { local, shared });
    let (mut compared, mut entries, mut refused) = (0u32, 0usize, 0u32);
    for case in 0..cases {
        let p = strategy.new_tree(&mut runner).unwrap().current();
        let req = json!({"local": scope_json(&p.local), "shared": scope_json(&p.shared), "load": true});
        writeln!(stdin, "{req}").unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        assert!(!line.is_empty(), "goref compile driver closed its output");
        let answer: Value = serde_json::from_str(&line).unwrap();
        let rust = compile_action_policy(&p);
        if let Some(msg) = answer.get("err") {
            // a refusal is goref_compile.rs's subject; here it only has to agree
            let e = rust.expect_err(&format!("case {case}: Go refused with {msg}, Rust accepted {p:?}"));
            assert_eq!(json!(e.to_string()), msg.clone(), "case {case}: {p:?}");
            refused += 1;
            continue;
        }
        let compiled = rust.unwrap_or_else(|e| panic!("case {case}: Go accepted, Rust refused with {e} for {p:?}"));
        assert!(answer.get("load_err").is_none(), "case {case}: Go prepareTC failed: {} for {p:?}", answer["load_err"]);
        let go = go_contents(&answer);
        let rs = rust_contents(&fs, &compiled);
        assert_eq!(
            rs.keys().collect::<Vec<_>>(),
            go.keys().collect::<Vec<_>>(),
            "case {case} (seed {seed}): policy target sets differ for {p:?}"
        );
        for (name, want) in &go {
            assert_eq!(&rs[name], want, "case {case} (seed {seed}): {name} contents for {p:?}");
            entries += want.len();
        }
        compared += 1;
    }
    drop(stdin);
    let _ = child.wait();
    assert_eq!(std::fs::read_dir(&fs.0).unwrap().count(), 0, "replacement pins left behind");
    eprintln!(
        "goref populate: {compared} policies compared ({entries} entries), {refused} refused by both, seed {seed}"
    );
    assert!(compared > 0, "no policy reached the kernel");
}
