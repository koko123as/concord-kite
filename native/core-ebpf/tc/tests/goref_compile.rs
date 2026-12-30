//! Differential test (non-empty policies): [`compile_action_policy`] and the TC map capacities
//! [`tc_maps`] plans for its result against sing-ebpf @57b271b `CompileActionPolicy`
//! (`policy_compiler.go`) and the maps `prepareTC` creates for it (tc.go:296-354, the version
//! NetProxy pins).
//!
//! Random action policies (proptest: UID ranges, source CIDRs / MACs, destination CIDRs with echo
//! reply, destination ports with `AfterSelectors`, valid and invalid decisions, both scopes) go
//! to both sides:
//!
//! * a policy Go refuses must be refused with the same message;
//! * otherwise every field of the compiled policy must agree (UID LPM keys, defaults, force / echo
//!   reply / source / initial bypass prefixes per family, MACs, port entries with their action);
//! * with `CK_GOREF_SUDO=1` the Go driver also runs `prepareTC` with the policy as root (local and
//!   shared, IPv4 and IPv6, TCP and UDP, capacity 1024) and every map it created must match the
//!   plan (`tc_maps` over the compiled policy's entry counts): kernel name, type, max entries and
//!   flags, read back from the kernel, and the same set of C names.
//!
//! The Go side is a test-only driver (`goref-prepare-tc.test`, `CKDIFF=compile`) built outside
//! this repository from a sing-ebpf 57b271b checkout (the repository contains no Go code).
//! Without `CK_GOREF_BIN` the test skips; `CK_GOREF_REQUIRED=1` turns a missing driver into a
//! failure.
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Mutex;

use core_ebpf_config::policy::{
    compile_action_policy, ActionPolicy, ActionScope, CidrDecision, CompiledPolicy, Decision, DualStackCidrPrefixes,
    MacDecision, PortDecision, UidDecision,
};
use core_ebpf_config::Prefix;
use core_ebpf_loader::plan::{tc_maps, TcMapInputs};
use proptest::prelude::*;
use serde_json::{json, Value};

struct Oracle {
    _child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    load: bool,
}

impl Oracle {
    fn call(&mut self, req: &Value) -> Value {
        writeln!(self.stdin, "{req}").unwrap();
        self.stdin.flush().unwrap();
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        assert!(!line.is_empty(), "goref compile driver closed its output");
        serde_json::from_str(&line).unwrap_or_else(|e| panic!("oracle answer {line:?}: {e}"))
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
            let load = std::env::var("CK_GOREF_SUDO").as_deref() == Ok("1");
            let mut cmd = if load {
                let mut c = Command::new("sudo");
                c.args(["-n", "env", "CKDIFF=compile", &bin]);
                c
            } else {
                let mut c = Command::new(&bin);
                c.env("CKDIFF", "compile");
                c
            };
            let mut child = cmd
                .args(["-test.run", "TestCkDiffCompile"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("start goref compile driver");
            let stdin = child.stdin.take().unwrap();
            let stdout = BufReader::new(child.stdout.take().unwrap());
            Some(Mutex::new(Oracle { _child: child, stdin, stdout, load }))
        })
        .as_ref()
}

const PREFIXES: [&str; 12] = [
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
];
const MACS: [[u8; 6]; 4] =
    [[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff], [0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2], [0, 0, 0, 0, 0, 0]];

fn decision() -> impl Strategy<Value = Decision> {
    prop_oneof![10 => Just(Decision::PASS), 10 => Just(Decision::INTERCEPT), 1 => Just(Decision(2))]
}

fn uid() -> impl Strategy<Value = UidDecision> {
    let bound = prop_oneof![
        4 => 0u32..20,
        4 => 990u32..1010,
        2 => 10_000u32..10_100,
        1 => Just(u32::MAX),
        1 => any::<u32>(),
    ];
    (bound.clone(), bound, decision()).prop_map(|(a, b, action)| UidDecision { start: a, end: b, action })
}

fn cidr() -> impl Strategy<Value = CidrDecision> {
    (0..PREFIXES.len(), decision(), prop::bool::weighted(0.3)).prop_map(|(i, action, echo_reply)| CidrDecision {
        prefix: PREFIXES[i].parse().unwrap(),
        action,
        echo_reply,
    })
}

fn mac() -> impl Strategy<Value = MacDecision> {
    (0..MACS.len(), decision()).prop_map(|(i, action)| MacDecision { address: MACS[i], action })
}

fn port() -> impl Strategy<Value = PortDecision> {
    let proto = prop_oneof![4 => Just(6u8), 4 => Just(17u8), 1 => Just(0u8), 1 => Just(1u8)];
    let number = prop_oneof![4 => Just(53u16), 4 => Just(443u16), 2 => 0u16..4, 1 => any::<u16>()];
    (proto, number, decision(), any::<bool>()).prop_map(|(protocol, port, action, after_selectors)| PortDecision {
        protocol,
        port,
        action,
        after_selectors,
        drop_if_selected: false,
    })
}

fn scope(selectors: bool) -> impl Strategy<Value = ActionScope> {
    let n = move |w: usize| if selectors { 0..w } else { 0..1 };
    (
        decision(),
        prop::collection::vec(uid(), 0..5),
        prop::collection::vec(cidr(), n(4)),
        prop::collection::vec(mac(), n(4)),
        prop::collection::vec(cidr(), 0..6),
        prop::collection::vec(port(), 0..6),
    )
        .prop_map(|(default, uid, source_cidr, source_mac, destination_cidr, destination_port)| ActionScope {
            default,
            uid,
            source_cidr,
            source_mac,
            destination_cidr,
            destination_port,
        })
}

/// Makes a scope valid for `compileActionScope`: valid decisions, start <= end, echo reply only
/// on intercept destinations, TCP / UDP with a non-zero port, no conflicting port actions.
fn sanitize(s: &mut ActionScope) {
    let fix = |d: &mut Decision| {
        if !d.valid() {
            *d = Decision::INTERCEPT
        }
    };
    fix(&mut s.default);
    for u in &mut s.uid {
        fix(&mut u.action);
        if u.start > u.end {
            std::mem::swap(&mut u.start, &mut u.end);
        }
    }
    for c in &mut s.source_cidr {
        fix(&mut c.action);
        c.echo_reply = false;
    }
    for m in &mut s.source_mac {
        fix(&mut m.action);
    }
    for c in &mut s.destination_cidr {
        fix(&mut c.action);
        c.echo_reply &= c.action == Decision::INTERCEPT;
    }
    let mut seen = BTreeMap::new();
    s.destination_port.retain_mut(|p| {
        fix(&mut p.action);
        if p.protocol != 6 && p.protocol != 17 {
            p.protocol = 6;
        }
        p.port = p.port.max(1);
        *seen.entry((p.protocol, p.port)).or_insert((p.action, p.after_selectors)) == (p.action, p.after_selectors)
    });
}

fn policy() -> impl Strategy<Value = ActionPolicy> {
    // mostly valid and of the supported shape (no local source selectors, no shared UID);
    // sometimes whatever the generators gave (the error paths)
    (scope(false), scope(true), prop::bool::weighted(0.8), prop::bool::weighted(0.95)).prop_map(
        |(mut local, mut shared, valid, supported)| {
            if valid {
                sanitize(&mut local);
                sanitize(&mut shared);
            }
            if supported {
                shared.uid.clear();
            } else {
                std::mem::swap(&mut local.source_cidr, &mut shared.source_cidr);
            }
            ActionPolicy { local, shared }
        },
    )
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

fn dual(d: &DualStackCidrPrefixes) -> Value {
    let f = |p: &[Prefix]| p.iter().map(|p| p.to_string()).collect::<Vec<_>>();
    json!([f(&d.ipv4), f(&d.ipv6)])
}

fn compiled_json(p: &CompiledPolicy) -> Value {
    let ports = |e: &[core_ebpf_config::policy::CompiledPortDecision]| {
        e.iter().map(|x| json!([x.key.protocol, x.key.reserved, x.key.port, x.action])).collect::<Vec<_>>()
    };
    json!({
        "uid_entries": p.uid_entries.iter().map(|k| json!([k.prefix_length, u32::from_be_bytes(k.uid)])).collect::<Vec<_>>(),
        "uid_default_bypass": p.uid_default_bypass, "shared_default_bypass": p.shared_default_bypass,
        "local_force": dual(&p.local_force), "shared_force": dual(&p.shared_force),
        "local_echo_reply": dual(&p.local_echo_reply), "shared_echo_reply": dual(&p.shared_echo_reply),
        "include_source": dual(&p.include_source), "exclude_source": dual(&p.exclude_source),
        "include_source_mac": p.include_source_mac.iter().map(mac_str).collect::<Vec<_>>(),
        "exclude_source_mac": p.exclude_source_mac.iter().map(mac_str).collect::<Vec<_>>(),
        "local_ports": ports(&p.local_bypass_port_entries), "shared_ports": ports(&p.shared_bypass_port_entries),
        "local_initial_bypass": dual(&p.local_initial_bypass), "shared_initial_bypass": dual(&p.shared_initial_bypass),
    })
}

/// The plan's inputs for prepareTC's config in the driver (local + shared, UDP, capacity 1024).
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

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    #[test]
    fn compile_and_capacities_match_go(p in policy()) {
        let Some(oracle) = oracle() else { return Ok(()) };
        let mut go = oracle.lock().unwrap_or_else(|e| e.into_inner());
        let load = go.load;
        let answer = go.call(&json!({"local": scope_json(&p.local), "shared": scope_json(&p.shared), "load": load}));
        let rust = compile_action_policy(&p);
        if let Some(msg) = answer.get("err") {
            let e = rust.expect_err(&format!("Go refused with {msg}, Rust accepted {p:?}"));
            prop_assert_eq!(json!(e.to_string()), msg.clone(), "{:?}", p);
            return Ok(());
        }
        let compiled = rust.unwrap_or_else(|e| panic!("Go accepted, Rust refused with {e} for {p:?}"));
        prop_assert_eq!(&compiled_json(&compiled), &answer["policy"], "{:?}", p);
        if let Some(maps) = answer.get("maps") {
            let plan = tc_maps(&map_inputs(&compiled), false, false, true);
            let want: BTreeMap<String, Value> = plan
                .iter()
                .map(|(n, o)| (n.clone(), json!([o.name, o.map_type, o.max_entries, o.flags])))
                .collect();
            let got: BTreeMap<String, Value> =
                maps.as_object().unwrap().iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            prop_assert_eq!(got, want, "{:?}", p);
        } else if load {
            // prepareTC refused a policy the compiler accepted (an LPM gate or a map limit)
            prop_assert!(false, "Go prepareTC failed: {} for {:?}", answer["load_err"], p);
        }
    }
}
