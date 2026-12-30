//! Differential test: [`prepare_tc`] against sing-ebpf @57b271b `internal/core/tc.go::prepareTC`
//! (the version NetProxy pins). Random TC configs (proptest) go to both sides:
//!
//! * the checks and defaults of tc.go:247-279 (delivery peer bit, listener port, address family,
//!   protocol, data path, routing-mark and assignment-capacity defaults and limit, bypass-mark
//!   normalization `cgroup_mark.go:13-36`, the local-only options) must agree: the same error
//!   message, or both accept;
//! * when the Go side gets past the object load (the driver runs as root), the values it
//!   publishes must equal what `prepare_tc` returns: `tcControl` flags, delivery index, routing
//!   mark, listener port, initial network generation (tc.go:372-375), `enabled` 0, the
//!   `tc_assignment` map capacity and the `tcBypassPolicy` marks in order.
//!
//! The netns probe and cookie read are stubbed the same way on both sides (`stub_netns`).
//! The policy stays empty, so the LPM gate (scope and count are unit-tested in `config.rs`) never
//! probes the kernel. A Go load failure that is not one of the checks above (no root, or a kernel
//! without `bpf_get_netns_cookie` for classifiers when `filter_netns` is set) counts as "past the
//! checks": the Rust side must then accept, and the values are not compared for that case.
//!
//! The Go side is a test-only driver built from an external sing-ebpf checkout (Go reference
//! drivers are maintained outside this repository; the repository contains no Go code). It reads
//! one config per line and answers `ERR <message>` or `OK <values>`. Without `CK_GOREF_BIN` the
//! test skips; `CK_GOREF_REQUIRED=1` turns a missing driver into a failure; `CK_GOREF_SUDO=1` runs
//! the driver through `sudo -n` so the load succeeds and the values are compared.
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Mutex;

use core_ebpf_config::policy::MarkMatch;
use core_ebpf_config::tc_flags::TcPathConfig;
use core_ebpf_tc::config::{prepare_tc, TcConfig};
use proptest::prelude::*;

struct Oracle {
    _child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Oracle {
    fn call(&mut self, line: &str) -> String {
        writeln!(self.stdin, "{line}").unwrap();
        self.stdin.flush().unwrap();
        let mut answer = String::new();
        self.stdout.read_line(&mut answer).unwrap();
        assert!(!answer.is_empty(), "goref-prepare-tc closed its output");
        answer.trim_end().to_owned()
    }
}

fn oracle() -> Option<&'static Mutex<Oracle>> {
    static ORACLE: std::sync::OnceLock<Option<Mutex<Oracle>>> = std::sync::OnceLock::new();
    ORACLE
        .get_or_init(|| {
            let Ok(dir) = std::env::var("CK_GOREF_BIN") else {
                assert!(
                    std::env::var("CK_GOREF_REQUIRED").as_deref() != Ok("1"),
                    "CK_GOREF_REQUIRED=1 but CK_GOREF_BIN is unset"
                );
                return None;
            };
            let bin = format!("{dir}/goref-prepare-tc.test");
            let mut cmd = if std::env::var("CK_GOREF_SUDO").as_deref() == Ok("1") {
                let mut c = Command::new("sudo");
                c.args(["-n", "env", "CKDIFF=prepare", &bin]);
                c
            } else {
                let mut c = Command::new(&bin);
                c.env("CKDIFF", "prepare");
                c
            };
            let mut child = cmd
                .args(["-test.run", "TestCkDiffPrepareTC"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("start goref-prepare-tc");
            let stdin = child.stdin.take().unwrap();
            let stdout = BufReader::new(child.stdout.take().unwrap());
            Some(Mutex::new(Oracle { _child: child, stdin, stdout }))
        })
        .as_ref()
}

/// The error messages tc.go:247-279 and normalizeBypassMarks can return, verbatim. Any other Go
/// error comes from a later step (netns probe, object load).
fn is_check_error(msg: &str) -> bool {
    const EXACT: [&str; 9] = [
        "invalid TC delivery interface index",
        "invalid TC eBPF listener port",
        "TC eBPF backend has no enabled address family",
        "TC eBPF backend has no enabled protocol",
        "TC eBPF backend has no enabled data path",
        "invalid eBPF bypass mark: mask must be non-zero",
        "invalid eBPF bypass mark: mark has bits outside mask",
        "TC eBPF bypass marks require the local data plane",
        "TC eBPF network namespace filtering requires the local data plane",
    ];
    EXACT.contains(&msg)
        || msg.starts_with("invalid TC eBPF assignment map capacity: ")
        || msg.starts_with("eBPF bypass mark policy exceeds maximum entries: ")
}

fn b(v: bool) -> u8 {
    u8::from(v)
}

fn encode(c: &TcConfig) -> String {
    let p = &c.path;
    let mut s = format!(
        "{} {} {} {} {} {} {} {} {} {} {} {} {} {}",
        c.delivery_interface,
        c.listener_port,
        b(p.enable_ipv4),
        b(p.enable_local_ipv6),
        b(p.enable_shared_ipv6),
        b(p.enable_tcp),
        b(p.enable_udp),
        b(c.enable_local),
        b(c.enable_shared),
        c.routing_mark,
        c.assignment_capacity,
        c.network_generation,
        b(c.filter_netns),
        c.bypass_marks.len()
    );
    for m in &c.bypass_marks {
        s.push_str(&format!(" {} {}", m.mark, m.mask));
    }
    s
}

fn mark_match() -> impl Strategy<Value = MarkMatch> {
    prop_oneof![
        // valid: mask non-zero, mark inside the mask (small domain so duplicates occur)
        8 => (1u32..64, any::<u32>()).prop_map(|(mask, m)| MarkMatch { mark: m & mask, mask }),
        1 => (0u32..8).prop_map(|mark| MarkMatch { mark, mask: 0 }),
        1 => (1u32..8).prop_map(|mask| MarkMatch { mark: !mask & 0xff, mask }),
        1 => any::<u32>().prop_map(|mask| MarkMatch { mark: 0, mask: mask | 1 }),
    ]
}

fn config() -> impl Strategy<Value = TcConfig> {
    let dlv = prop_oneof![4 => Just(0u32), 4 => 1u32..64, 1 => (0u32..64).prop_map(|i| i | 1 << 31)];
    let port = prop_oneof![1 => Just(0u16), 12 => any::<u16>()];
    let flag = || prop::bool::weighted(0.7);
    let mark = prop_oneof![
        3 => Just(0u32),
        3 => any::<u32>(),
        // around the first-generation rule and the mask the later updates apply
        1 => prop_oneof![Just(0x8000_0000u32), Just(0x8000_0001), Just(u32::MAX), Just(0x7fff_ffff)],
    ];
    let cap = prop_oneof![
        4 => Just(0u32),
        4 => 1u32..4096,
        2 => ((1u32 << 20) - 2)..=((1u32 << 20) + 2),
        1 => any::<u32>(),
    ];
    let marks = prop_oneof![
        6 => prop::collection::vec(mark_match(), 0..5),
        1 => prop::collection::vec(mark_match(), 14..22),
    ];
    (
        (dlv, port, [flag(), flag(), flag(), flag(), flag()], flag(), flag()),
        (mark.clone(), cap, mark, prop::bool::weighted(0.1), marks),
    )
        .prop_map(|((dlv, port, f, local, shared), (rmark, cap, gen, netns, marks))| TcConfig {
            enable_local: local,
            enable_shared: shared,
            path: TcPathConfig {
                enable_ipv4: f[0],
                enable_local_ipv6: f[1],
                enable_shared_ipv6: f[2],
                enable_tcp: f[3],
                enable_udp: f[4],
            },
            bypass_marks: marks,
            filter_netns: netns,
            assignment_capacity: cap,
            delivery_interface: dlv,
            routing_mark: rmark,
            listener_port: port,
            network_generation: gen,
            ..Default::default()
        })
}

fn ok_lpm(_: &str, _: usize) -> Result<(), String> {
    Ok(())
}

/// What the Go driver stubs in for the kernel: `probeTCNetnsCookie` succeeds and
/// `readTCNetnsCookie` returns 77, so `prepareTCNetnsFilter` (tc_netns.go:19-37) yields 0 when off
/// and 77 when on (the config's own cookie is always 0 here).
fn stub_netns(enabled: bool, cookie: u64) -> Result<u64, core_ebpf_tc::TcError> {
    Ok(match (enabled, cookie) {
        (false, _) => 0,
        (true, 0) => 77,
        (true, c) => c,
    })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    #[test]
    fn prepare_tc_matches_go(c in config()) {
        let Some(oracle) = oracle() else { return Ok(()) };
        let go = oracle.lock().unwrap().call(&encode(&c));
        let rust = prepare_tc(&c, &stub_netns, &ok_lpm);
        if let Some(msg) = go.strip_prefix("ERR ") {
            if is_check_error(msg) {
                let e = rust.expect_err(&format!("Go refused with {msg:?}, Rust accepted {c:?}"));
                prop_assert_eq!(e.message.as_str(), msg, "{:?}", c);
            } else {
                prop_assert!(rust.is_ok(), "Go got past the checks ({msg}), Rust refused: {:?} for {c:?}", rust.err());
            }
        } else {
            let fields: Vec<u64> = go.strip_prefix("OK ").expect("OK or ERR").split(' ').map(|v| v.parse().unwrap()).collect();
            let p = rust.unwrap_or_else(|e| panic!("Go accepted, Rust refused with {e:?} for {c:?}"));
            let mut want = vec![
                u64::from(p.control.flags),
                u64::from(p.control.delivery_ifindex),
                u64::from(p.control.routing_mark),
                u64::from(p.control.listener_port),
                u64::from(p.control.network_generation),
                u64::from(p.control.enabled),
                u64::from(p.assignment_capacity),
                u64::from(p.bypass_policy.count),
            ];
            for m in &p.bypass_policy.marks[..p.bypass_policy.count as usize] {
                want.extend([u64::from(m.mark), u64::from(m.mask)]);
            }
            prop_assert_eq!(fields, want, "{:?}", c);
            prop_assert_eq!(p.routing_mark, p.control.routing_mark);
        }
    }
}
