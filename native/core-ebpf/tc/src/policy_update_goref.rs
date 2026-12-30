//! Differential test: [`update_tc_policy`] (with `core_ebpf_config::policy::compile_action_policy`)
//! against the real sing-ebpf @ c897f17c110c `(*TCBackend).UpdatePolicy` and `CompileActionPolicy`,
//! driven through its `policyMapOps` seam by the test-only Go driver
//! `tcpolicy/zz_goref_driver_test.go` (Go reference drivers are maintained outside this repository;
//! the repository contains no Go code; built by their `build.sh`). proptest generates a load-time
//! policy and scope, then a run of updates with injected faults (a failing forward CIDR map write,
//! optionally breaking every later write so the rollback fails too; a failing control write; an LPM
//! refusal). After each update both sides must agree on the outcome class, whether the backend is
//! still usable, the control flags and `enabled`, and the contents of all sixteen policy maps.
//!
//! The in-memory store rules are the driver's (see its header); port and MAC maps here replace
//! their contents wholesale because the Rust port of `replacePortPolicyMap` /
//! `replaceMACPolicyMap` comes with the map implementation (b.1), so their partial rollback is
//! not compared (port-review-tc.md T6). Skips without `CK_GOREF_BIN`; `CK_GOREF_REQUIRED=1` makes
//! a missing driver fail.
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::rc::Rc;
use std::sync::Mutex;

use core_ebpf_abi::tc::{TcBypassPolicy, TcControl};
use core_ebpf_config::policy::{
    compile_action_policy, ActionPolicy, ActionScope, CidrDecision, CompiledPortDecision, Decision, MacAddress,
    MacDecision, PortDecision, UidDecision,
};
use core_ebpf_config::prefix::Prefix;
use core_ebpf_config::ruleset::{PolicyUpdateError, PrefixMapError, PrefixSetMap};
use proptest::prelude::*;
use serde_json::{json, Value};

use super::*;
use crate::control::tests::FakeWriter;
use crate::control::TcControlState;

struct Oracle {
    _child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Oracle {
    fn call(&mut self, op: &Value) -> Value {
        writeln!(self.stdin, "{op}").unwrap();
        self.stdin.flush().unwrap();
        loop {
            let mut line = String::new();
            assert!(self.stdout.read_line(&mut line).unwrap() > 0, "goref-tc-policy exited");
            if let Some(answer) = line.strip_prefix("GOREF ") {
                return serde_json::from_str(answer).unwrap();
            }
        }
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
            let mut child = Command::new(format!("{dir}/goref-tc-policy"))
                .args(["-test.run", "^TestGorefTCPolicyDriver$"])
                .env("GOREF_DRIVER", "1")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .expect("start goref-tc-policy");
            let stdin = child.stdin.take().unwrap();
            let stdout = BufReader::new(child.stdout.take().unwrap());
            Some(Mutex::new(Oracle { _child: child, stdin, stdout }))
        })
        .as_ref()
}

// ---------------------------------------------------------------------------------------------
// inputs
// ---------------------------------------------------------------------------------------------

const V4: [&str; 4] = ["10.0.0.0/8", "192.0.2.0/24", "198.18.0.0/15", "203.0.113.0/24"];
const V6: [&str; 2] = ["fc00::/18", "2001:db8::/32"];
const MACS: [&str; 3] = ["02:00:00:00:00:aa", "02:00:00:00:00:bb", "02:00:00:00:00:cc"];
const UIDS: [(u32, u32, u8); 2] = [(1000, 1000, 0), (2000, 2999, 1)];

#[derive(Clone, Debug)]
struct Scope {
    default: u8,
    uid: Vec<usize>,
    source_cidr: Vec<(usize, u8)>,
    source_mac: Vec<(usize, u8)>,
    destination_cidr: Vec<(usize, u8, bool)>,
    destination_port: Vec<(u8, u16, u8, bool, bool)>,
}

fn prefix_str(i: usize) -> &'static str {
    let all: Vec<&str> = V4.iter().chain(V6.iter()).copied().collect();
    all[i % all.len()]
}

fn mac(s: &str) -> MacAddress {
    let mut m = [0u8; 6];
    for (i, b) in s.split(':').enumerate() {
        m[i] = u8::from_str_radix(b, 16).unwrap();
    }
    m
}

impl Scope {
    fn json(&self) -> Value {
        json!({
            "default": self.default,
            "uid": self.uid.iter().map(|&i| { let (s, e, a) = UIDS[i]; json!({"start": s, "end": e, "action": a}) }).collect::<Vec<_>>(),
            "source_cidr": self.source_cidr.iter().map(|&(p, a)| json!({"prefix": prefix_str(p), "action": a})).collect::<Vec<_>>(),
            "source_mac": self.source_mac.iter().map(|&(m, a)| json!({"mac": MACS[m], "action": a})).collect::<Vec<_>>(),
            "destination_cidr": self.destination_cidr.iter().map(|&(p, a, e)| json!({"prefix": prefix_str(p), "action": a, "echo": e})).collect::<Vec<_>>(),
            "destination_port": self.destination_port.iter().map(|&(pr, po, a, af, d)| json!({"protocol": pr, "port": po, "action": a, "after": af, "drop": d})).collect::<Vec<_>>(),
        })
    }

    fn rust(&self) -> ActionScope {
        let cidr = |p: usize, a: u8, e: bool| CidrDecision {
            prefix: prefix_str(p).parse::<Prefix>().unwrap(),
            action: Decision(a),
            echo_reply: e,
        };
        ActionScope {
            default: Decision(self.default),
            uid: self
                .uid
                .iter()
                .map(|&i| UidDecision { start: UIDS[i].0, end: UIDS[i].1, action: Decision(UIDS[i].2) })
                .collect(),
            source_cidr: self.source_cidr.iter().map(|&(p, a)| cidr(p, a, false)).collect(),
            source_mac: self
                .source_mac
                .iter()
                .map(|&(m, a)| MacDecision { address: mac(MACS[m]), action: Decision(a) })
                .collect(),
            destination_cidr: self.destination_cidr.iter().map(|&(p, a, e)| cidr(p, a, e)).collect(),
            destination_port: self
                .destination_port
                .iter()
                .map(|&(protocol, port, a, after_selectors, drop_if_selected)| PortDecision {
                    protocol,
                    port,
                    action: Decision(a),
                    after_selectors,
                    drop_if_selected,
                })
                .collect(),
        }
    }
}

#[derive(Clone, Debug)]
struct Policy {
    local: Scope,
    shared: Scope,
}

impl Policy {
    fn json(&self) -> Value {
        json!({"local": self.local.json(), "shared": self.shared.json()})
    }
    fn rust(&self) -> ActionPolicy {
        ActionPolicy { local: self.local.rust(), shared: self.shared.rust() }
    }
}

fn scope(shared: bool) -> impl Strategy<Value = Scope> {
    // distinct keys per list (a repeated prefix / port / UID range is a compile error on both
    // sides and would hide the update path); local source selectors and shared UIDs are a
    // compile error too ("unsupported eBPF policy selector scope"), so neither is generated
    let sel = if shared { 2 } else { 0 };
    let ports: Vec<(u8, u16)> = [6u8, 17].iter().flat_map(|&p| [53u16, 443, 8443].map(|q| (p, q))).collect();
    (
        0u8..2,
        prop::sample::subsequence(vec![0usize, 1], 0..=usize::from(!shared)),
        prop::sample::subsequence((0usize..6).collect::<Vec<_>>(), 0..=sel).prop_flat_map(|v| {
            let n = v.len();
            (Just(v), prop::collection::vec(0u8..2, n))
        }),
        prop::sample::subsequence(vec![0usize, 1, 2], 0..=sel).prop_flat_map(|v| {
            let n = v.len();
            (Just(v), prop::collection::vec(0u8..2, n))
        }),
        prop::sample::subsequence((0usize..6).collect::<Vec<_>>(), 0..=4).prop_flat_map(|v| {
            let n = v.len();
            (Just(v), prop::collection::vec((0u8..2, prop::bool::weighted(0.15)), n))
        }),
        prop::sample::subsequence(ports, 0..=3).prop_flat_map(|v| {
            let n = v.len();
            (Just(v), prop::collection::vec((0u8..2, prop::bool::weighted(0.15), prop::bool::weighted(0.15)), n))
        }),
    )
        .prop_map(|(default, uid, (sc, sca), (sm, sma), (dc, dca), (dp, dpa))| Scope {
            default,
            uid,
            source_cidr: sc.into_iter().zip(sca).collect(),
            source_mac: sm.into_iter().zip(sma).collect(),
            // echo reply needs intercept; a selected-port drop needs intercept and no
            // after-selectors (policy_compiler.go:149-152): invalid combinations stay rare
            destination_cidr: dc.into_iter().zip(dca).map(|(p, (a, e))| (p, a, e && (a == 1 || p == 5))).collect(),
            destination_port: dp
                .into_iter()
                .zip(dpa)
                .map(|((pr, po), (a, af, d))| (pr, po, a, af, d && (a == 1 && !af || po == 53 && pr == 6)))
                .collect(),
        })
}

fn policy() -> impl Strategy<Value = Policy> {
    (scope(false), scope(true)).prop_map(|(local, shared)| Policy { local, shared })
}

const LABELS: [(&str, TcCidrMap); 12] = [
    ("TC IPv6 local force CIDR map", TcCidrMap::LocalForce6),
    ("TC IPv4 local force CIDR map", TcCidrMap::LocalForce4),
    ("TC IPv6 shared force CIDR map", TcCidrMap::SharedForce6),
    ("TC IPv4 shared force CIDR map", TcCidrMap::SharedForce4),
    ("TC IPv6 include source CIDR map", TcCidrMap::IncludeSource6),
    ("TC IPv4 include source CIDR map", TcCidrMap::IncludeSource4),
    ("TC IPv6 exclude source CIDR map", TcCidrMap::ExcludeSource6),
    ("TC IPv4 exclude source CIDR map", TcCidrMap::ExcludeSource4),
    ("TC IPv6 local bypass CIDR map", TcCidrMap::LocalBypass6),
    ("TC IPv4 local bypass CIDR map", TcCidrMap::LocalBypass4),
    ("TC IPv6 shared bypass CIDR map", TcCidrMap::SharedBypass6),
    ("TC IPv4 shared bypass CIDR map", TcCidrMap::SharedBypass4),
];

#[derive(Clone, Debug)]
struct Update {
    policy: Policy,
    /// keep the load-time UID policy and default decisions (mostly: immutable fields)
    keep_fixed: bool,
    fail_label: Option<usize>,
    fail_rollback: bool,
    fail_control: bool,
    fail_lpm: bool,
}

fn update() -> impl Strategy<Value = Update> {
    (
        policy(),
        prop::bool::weighted(0.85),
        prop::option::weighted(0.25, 0usize..12),
        prop::bool::weighted(0.5),
        prop::bool::weighted(0.1),
        prop::bool::weighted(0.08),
    )
        .prop_map(|(policy, keep_fixed, fail_label, fail_rollback, fail_control, fail_lpm)| Update {
            policy,
            keep_fixed,
            fail_label,
            fail_rollback,
            fail_control,
            fail_lpm,
        })
}

#[derive(Clone, Debug)]
struct Case {
    initial: Policy,
    enable_local: bool,
    enable_shared: bool,
    icmp: bool,
    caps: [u32; 4],
    flags: u32,
    updates: Vec<Update>,
}

fn case() -> impl Strategy<Value = Case> {
    let cap = prop_oneof![7 => Just(0u32), 3 => 1u32..4];
    (
        policy(),
        any::<bool>(),
        any::<bool>(),
        prop::bool::weighted(0.3),
        [cap.clone(), cap.clone(), cap.clone(), cap],
        any::<u32>(),
        prop::collection::vec(update(), 1..6),
    )
        .prop_map(|(initial, enable_local, enable_shared, icmp, caps, flags, updates)| Case {
            initial,
            enable_local,
            enable_shared,
            icmp,
            caps,
            flags,
            updates,
        })
}

// ---------------------------------------------------------------------------------------------
// the Rust side's store (the driver's rules)
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct Faults {
    broken: Cell<bool>,
    fail_rollback: Cell<bool>,
}

struct Trie {
    set: BTreeSet<Prefix>,
    faults: Rc<Faults>,
    fail_next: bool,
}

impl Trie {
    fn write(&mut self) -> Result<(), PrefixMapError> {
        if self.faults.broken.get() {
            return Err(PrefixMapError::Other("injected failure".into()));
        }
        if self.fail_next {
            self.fail_next = false;
            self.faults.broken.set(self.faults.fail_rollback.get());
            return Err(PrefixMapError::Other("injected failure".into()));
        }
        Ok(())
    }
}

impl PrefixSetMap for Trie {
    fn capacity(&self) -> u32 {
        0
    }
    fn insert(&mut self, p: &Prefix, no_exist: bool) -> Result<(), PrefixMapError> {
        self.write()?;
        if !self.set.insert(*p) && no_exist {
            return Err(PrefixMapError::Exist);
        }
        Ok(())
    }
    fn delete(&mut self, p: &Prefix) -> Result<(), PrefixMapError> {
        self.write()?;
        if self.set.remove(p) {
            Ok(())
        } else {
            Err(PrefixMapError::NotExist)
        }
    }
}

struct Store {
    tries: BTreeMap<&'static str, Trie>,
    ports: BTreeMap<&'static str, BTreeMap<(u8, u16), u8>>,
    macs: BTreeMap<&'static str, BTreeSet<MacAddress>>,
    faults: Rc<Faults>,
}

fn cidr_name(m: TcCidrMap) -> &'static str {
    use TcCidrMap::*;
    match m {
        LocalForce4 => "tc_local_force4",
        LocalForce6 => "tc_local_force6",
        SharedForce4 => "tc_shared_force4",
        SharedForce6 => "tc_shared_force6",
        IncludeSource4 => "tc_include_source_ipv4",
        IncludeSource6 => "tc_include_source_ipv6",
        ExcludeSource4 => "tc_exclude_source_ipv4",
        ExcludeSource6 => "tc_exclude_source_ipv6",
        LocalBypass4 => "tc_local_bypass_ipv4",
        LocalBypass6 => "tc_local_bypass_ipv6",
        SharedBypass4 => "tc_shared_bypass_ipv4",
        SharedBypass6 => "tc_shared_bypass_ipv6",
    }
}

fn port_name(m: TcPortMap) -> &'static str {
    match m {
        TcPortMap::Local => "tc_local_bypass_port",
        TcPortMap::Shared => "tc_shared_bypass_port",
    }
}

fn mac_name(m: TcMacMap) -> &'static str {
    match m {
        TcMacMap::Include => "tc_include_source_mac",
        TcMacMap::Exclude => "tc_exclude_source_mac",
    }
}

impl Store {
    fn new(p: &CompiledPolicy) -> Self {
        let faults = Rc::new(Faults::default());
        let mut s = Store { tries: BTreeMap::new(), ports: BTreeMap::new(), macs: BTreeMap::new(), faults };
        use TcCidrMap::*;
        let fill: [(TcCidrMap, &[Prefix]); 12] = [
            (LocalForce4, &p.local_force.ipv4),
            (LocalForce6, &p.local_force.ipv6),
            (SharedForce4, &p.shared_force.ipv4),
            (SharedForce6, &p.shared_force.ipv6),
            (IncludeSource4, &p.include_source.ipv4),
            (IncludeSource6, &p.include_source.ipv6),
            (ExcludeSource4, &p.exclude_source.ipv4),
            (ExcludeSource6, &p.exclude_source.ipv6),
            (LocalBypass4, &p.local_initial_bypass.ipv4),
            (LocalBypass6, &p.local_initial_bypass.ipv6),
            (SharedBypass4, &p.shared_initial_bypass.ipv4),
            (SharedBypass6, &p.shared_initial_bypass.ipv6),
        ];
        for (m, prefixes) in fill {
            s.tries.insert(
                cidr_name(m),
                Trie { set: prefixes.iter().copied().collect(), faults: s.faults.clone(), fail_next: false },
            );
        }
        let ports = |e: &[CompiledPortDecision]| e.iter().map(|d| ((d.key.protocol, d.key.port), d.action)).collect();
        s.ports.insert("tc_local_bypass_port", ports(&p.local_bypass_port_entries));
        s.ports.insert("tc_shared_bypass_port", ports(&p.shared_bypass_port_entries));
        s.macs.insert("tc_include_source_mac", p.include_source_mac.iter().copied().collect());
        s.macs.insert("tc_exclude_source_mac", p.exclude_source_mac.iter().copied().collect());
        s
    }

    fn dump(&self) -> Value {
        let mut out = serde_json::Map::new();
        for (n, t) in &self.tries {
            let mut l: Vec<String> = t.set.iter().map(|p| p.to_string()).collect();
            l.sort();
            out.insert(n.to_string(), json!(l));
        }
        for (n, m) in &self.ports {
            let mut l: Vec<String> = m.iter().map(|((pr, po), a)| format!("{pr}/{po}={a}")).collect();
            l.sort();
            out.insert(n.to_string(), json!(l));
        }
        for (n, m) in &self.macs {
            let mut l: Vec<String> =
                m.iter().map(|a| a.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")).collect();
            l.sort();
            out.insert(n.to_string(), json!(l));
        }
        Value::Object(out)
    }

    fn broken_error(&self) -> Option<PolicyUpdateError> {
        self.faults
            .broken
            .get()
            .then(|| PolicyUpdateError { message: "injected failure".into(), rollback_failed: false })
    }
}

impl TcPolicyMaps for Store {
    fn cidr(&mut self, map: TcCidrMap) -> &mut dyn PrefixSetMap {
        self.tries.get_mut(cidr_name(map)).unwrap()
    }
    fn replace_ports(
        &mut self,
        map: TcPortMap,
        _: &[CompiledPortDecision],
        next: &[CompiledPortDecision],
        _: u32,
    ) -> Result<(), PolicyUpdateError> {
        if let Some(e) = self.broken_error() {
            return Err(e);
        }
        *self.ports.get_mut(port_name(map)).unwrap() =
            next.iter().map(|d| ((d.key.protocol, d.key.port), d.action)).collect();
        Ok(())
    }
    fn replace_macs(
        &mut self,
        map: TcMacMap,
        _: &[MacAddress],
        next: &[MacAddress],
        _: u32,
    ) -> Result<(), PolicyUpdateError> {
        if let Some(e) = self.broken_error() {
            return Err(e);
        }
        *self.macs.get_mut(mac_name(map)).unwrap() = next.iter().copied().collect();
        Ok(())
    }
}

fn run(c: &Case) -> Result<(), TestCaseError> {
    let Some(oracle) = oracle() else { return Ok(()) };
    let mut go = oracle.lock().unwrap_or_else(|e| e.into_inner());
    let theirs = go.call(&json!({
        "op": "init", "policy": c.initial.json(), "enable_local": c.enable_local,
        "enable_shared": c.enable_shared, "icmp": c.icmp, "caps": c.caps, "flags": c.flags,
    }));
    let initial = compile_action_policy(&c.initial.rust());
    prop_assert_eq!(initial.is_err(), theirs["compile_err"].as_bool().unwrap(), "initial compile {:?}", c.initial);
    let Ok(initial) = initial else { return Ok(()) };

    let mut store = Store::new(&initial);
    let mut record = TcPolicyRecord::loaded(initial);
    let mut state = TcControlState::new(
        TcControl { enabled: 1, flags: c.flags, ..Default::default() },
        TcBypassPolicy::default(),
        false,
    );
    let scope = TcPolicyScope {
        enable_local: c.enable_local,
        enable_shared: c.enable_shared,
        icmp_echo_reply: c.icmp,
        local_port_cap: c.caps[0],
        shared_port_cap: c.caps[1],
        source_cidr_cap: c.caps[2],
        source_mac_cap: c.caps[3],
    };

    for (step, u) in c.updates.iter().enumerate() {
        let mut p = u.policy.clone();
        if u.keep_fixed {
            p.local.default = c.initial.local.default;
            p.local.uid = c.initial.local.uid.clone();
            p.shared.default = c.initial.shared.default;
        }
        let fail_label = u.fail_label.map(|i| LABELS[i]);
        let theirs = go.call(&json!({
            "op": "update", "policy": p.json(), "fail_label": fail_label.map_or("", |l| l.0),
            "fail_rollback": u.fail_rollback, "fail_control": u.fail_control, "fail_lpm": u.fail_lpm,
        }));
        let ctx = format!("step {step} of {c:#?}");
        let next = compile_action_policy(&p.rust());
        prop_assert_eq!(next.is_err(), theirs["compile_err"].as_bool().unwrap(), "compile at {}", ctx);
        let Ok(next) = next else { continue };

        store.faults.broken.set(false);
        store.faults.fail_rollback.set(u.fail_rollback);
        for t in store.tries.values_mut() {
            t.fail_next = false;
        }
        if let Some((_, m)) = fail_label {
            store.tries.get_mut(cidr_name(m)).unwrap().fail_next = true;
        }
        let mut writer = FakeWriter { fail_control: usize::from(u.fail_control), ..Default::default() };
        let lpm_fail = u.fail_lpm;
        let lpm = move |_: &str, _: usize| if lpm_fail { Err("injected LPM refusal".to_string()) } else { Ok(()) };
        let r = update_tc_policy(&mut state, &mut writer, &mut store, &mut record, scope, &next, &lpm);
        let kind = match &r {
            Ok(_) => "",
            Err(e) => match e.kind {
                TcErrorKind::Immutable => "immutable",
                TcErrorKind::Capacity => "capacity",
                TcErrorKind::LpmRefused => "lpm",
                _ => "other",
            },
        };
        prop_assert_eq!(json!(kind), theirs["kind"].clone(), "kind ({:?}) at {}", r, ctx);
        if let Ok(changed) = r {
            prop_assert_eq!(json!(changed), theirs["changed"].clone(), "changed at {}", ctx);
        }
        prop_assert_eq!(json!(state.require_usable().is_ok()), theirs["usable"].clone(), "usable at {}", ctx);
        prop_assert_eq!(json!(state.flags()), theirs["flags"].clone(), "flags at {}", ctx);
        prop_assert_eq!(json!(state.control().enabled), theirs["enabled"].clone(), "enabled at {}", ctx);
        prop_assert_eq!(store.dump(), theirs["maps"].clone(), "maps at {}", ctx);
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 384, failure_persistence: None, ..ProptestConfig::default() })]
    #[test]
    fn update_policy_matches_sing_ebpf(c in case()) {
        run(&c)?;
    }
}
