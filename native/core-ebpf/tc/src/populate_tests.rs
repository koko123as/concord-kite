//! P1-P7 of [`super`] (sing-ebpf @57b271b `internal/core/policy_runtime.go`).

use super::*;
use core_ebpf_config::policy::{DualStackCidrPrefixes, TcPortKey};
use core_ebpf_config::ruleset::PrefixMapError;
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::rc::Rc;

type Log = Rc<RefCell<Vec<String>>>;

struct Trie {
    name: &'static str,
    log: Log,
    set: BTreeSet<String>,
    fail: bool,
}

impl PrefixSetMap for Trie {
    fn capacity(&self) -> u32 {
        0
    }
    fn insert(&mut self, p: &Prefix, no_exist: bool) -> Result<(), PrefixMapError> {
        self.log.borrow_mut().push(format!("{} insert {p} noexist={no_exist}", self.name));
        if self.fail {
            return Err(PrefixMapError::Other("insert failed".into()));
        }
        self.set.insert(p.to_string());
        Ok(())
    }
    fn delete(&mut self, p: &Prefix) -> Result<(), PrefixMapError> {
        self.log.borrow_mut().push(format!("{} delete {p}", self.name));
        self.set.remove(&p.to_string());
        Ok(())
    }
}

struct Maps {
    log: Log,
    tries: Vec<(TcCidrMap, Trie)>,
    present: bool,
    fail: Option<&'static str>,
}

const ALL: [(TcCidrMap, &str); 12] = [
    (TcCidrMap::LocalForce4, "lf4"),
    (TcCidrMap::LocalForce6, "lf6"),
    (TcCidrMap::SharedForce4, "sf4"),
    (TcCidrMap::SharedForce6, "sf6"),
    (TcCidrMap::LocalBypass4, "lb4"),
    (TcCidrMap::LocalBypass6, "lb6"),
    (TcCidrMap::SharedBypass4, "sb4"),
    (TcCidrMap::SharedBypass6, "sb6"),
    (TcCidrMap::IncludeSource4, "is4"),
    (TcCidrMap::IncludeSource6, "is6"),
    (TcCidrMap::ExcludeSource4, "es4"),
    (TcCidrMap::ExcludeSource6, "es6"),
];

impl Maps {
    fn new(present: bool) -> Self {
        let log: Log = Rc::default();
        let tries = ALL
            .iter()
            .map(|(m, n)| (*m, Trie { name: n, log: log.clone(), set: BTreeSet::new(), fail: false }))
            .collect();
        Maps { log, tries, present, fail: None }
    }
    fn result(&self, what: &str) -> Option<Result<(), String>> {
        self.log.borrow_mut().push(what.to_owned());
        if !self.present {
            return None;
        }
        Some(if self.fail == Some(what) { Err(format!("{what} failed")) } else { Ok(()) })
    }
    fn lines(&self) -> Vec<String> {
        self.log.borrow().clone()
    }
}

impl PolicyPopulateMaps for Maps {
    fn uid(&mut self, entries: &[UidLpmKey]) -> Option<Result<(), String>> {
        self.result(&format!("uid {}", entries.len()))
    }
    fn ports(&mut self, map: TcPortMap, entries: &[CompiledPortDecision]) -> Option<Result<(), String>> {
        self.result(&format!("ports {map:?} {}", entries.len()))
    }
    fn cidr(&mut self, map: TcCidrMap) -> Option<&mut dyn PrefixSetMap> {
        if !self.present {
            return None;
        }
        self.tries.iter_mut().find(|(m, _)| *m == map).map(|(_, t)| t as &mut dyn PrefixSetMap)
    }
    fn macs(&mut self, map: TcMacMap, addresses: &[MacAddress]) -> Option<Result<(), String>> {
        self.result(&format!("macs {map:?} {}", addresses.len()))
    }
}

fn p(s: &str) -> Prefix {
    Prefix::must(s)
}

fn both(v4: &str, v6: &str) -> DualStackCidrPrefixes {
    DualStackCidrPrefixes { ipv4: vec![p(v4)], ipv6: vec![p(v6)] }
}

fn full() -> CompiledPolicy {
    let port = CompiledPortDecision { key: TcPortKey { protocol: 6, reserved: 0, port: 53 }, action: 1 };
    CompiledPolicy {
        uid_entries: vec![UidLpmKey { prefix_length: 32, uid: [0, 0, 0x27, 0x10] }],
        local_bypass_port_entries: vec![port],
        shared_bypass_port_entries: vec![port, port],
        local_force: both("10.0.0.0/8", "fd00::/8"),
        shared_force: both("10.1.0.0/16", "fd01::/16"),
        local_initial_bypass: both("192.168.0.0/16", "fe80::/10"),
        shared_initial_bypass: both("172.16.0.0/12", "fc00::/7"),
        include_source: both("10.2.0.0/16", "fd02::/16"),
        exclude_source: both("10.3.0.0/16", "fd03::/16"),
        include_source_mac: vec![[2, 0, 0, 0, 0, 1]],
        exclude_source_mac: vec![[2, 0, 0, 0, 0, 2], [2, 0, 0, 0, 0, 3]],
        ..CompiledPolicy::default()
    }
}

fn ok(_: &str, _: usize) -> Result<(), String> {
    Ok(())
}

/// P1: policy_runtime.go:82-145, the write order; P6: each CIDR write is an insert with
/// BPF_NOEXIST over an empty current set (replaceCIDRPolicyMap(m, nil, prefixes), :126).
#[test]
fn p1_p6_order_and_cidr_writes() {
    let mut m = Maps::new(true);
    let gates = RefCell::new(Vec::new());
    let lpm = |s: &str, n: usize| {
        gates.borrow_mut().push(format!("{s} {n}"));
        Ok(())
    };
    populate_compiled_policy_maps(&mut m, TC_POLICY_SCOPE, &full(), &lpm).unwrap();
    let mut want = vec!["uid 1".to_string(), "ports Local 1".into(), "ports Shared 2".into()];
    let cidr_text = [
        "10.0.0.0/8",
        "fd00::/8",
        "10.1.0.0/16",
        "fd01::/16",
        "192.168.0.0/16",
        "fe80::/10",
        "172.16.0.0/12",
        "fc00::/7",
        "10.2.0.0/16",
        "fd02::/16",
        "10.3.0.0/16",
        "fd03::/16",
    ];
    for ((_, n), c) in ALL.iter().zip(cidr_text) {
        want.push(format!("{n} insert {c} noexist=true"));
    }
    want.push("macs Include 1".into());
    want.push("macs Exclude 2".into());
    assert_eq!(m.lines(), want);
    assert_eq!(gates.borrow()[0], "TC eBPF local force IPv4 1");
    assert_eq!(gates.borrow()[11], "TC eBPF exclude source IPv6 1");
    assert_eq!(gates.borrow().len(), 12);
}

/// P2: :78-81 an empty scope is "eBPF".
#[test]
fn p2_empty_scope() {
    let mut m = Maps::new(true);
    m.fail = Some("uid 1");
    let e = populate_compiled_policy_maps(&mut m, "", &full(), &ok).unwrap_err();
    assert_eq!(e.message, "populate eBPF UID policy: uid 1 failed");
}

/// P3: :82-86 (41-44): the UID error text; an empty UID list writes nothing.
#[test]
fn p3_uid() {
    let mut m = Maps::new(true);
    m.fail = Some("uid 1");
    let e = populate_compiled_policy_maps(&mut m, TC_POLICY_SCOPE, &full(), &ok).unwrap_err();
    assert_eq!(e.message, "populate TC eBPF UID policy: uid 1 failed");
    assert_eq!(m.lines(), ["uid 1"], "the first error stops");
    let mut m = Maps::new(true);
    populate_compiled_policy_maps(&mut m, TC_POLICY_SCOPE, &CompiledPolicy::default(), &ok).unwrap();
    assert!(m.lines().is_empty());
}

/// P4: :95, :120, :138 a nil map or an empty list is skipped; no LPM gate for them.
#[test]
fn p4_missing_maps_and_empty_lists_are_skipped() {
    let mut m = Maps::new(false);
    let gates = RefCell::new(0);
    let lpm = |_: &str, _: usize| {
        *gates.borrow_mut() += 1;
        Ok(())
    };
    populate_compiled_policy_maps(&mut m, TC_POLICY_SCOPE, &full(), &lpm).unwrap();
    assert_eq!(*gates.borrow(), 0, "no CIDR map, no gate (:120 before :123)");
    let mut policy = full();
    policy.local_force = DualStackCidrPrefixes::default();
    policy.shared_bypass_port_entries.clear();
    policy.include_source_mac.clear();
    let mut m = Maps::new(true);
    populate_compiled_policy_maps(&mut m, TC_POLICY_SCOPE, &policy, &ok).unwrap();
    let lines = m.lines();
    assert!(!lines.iter().any(|l| l.starts_with("lf") || l.starts_with("ports Shared") || l == "macs Include 1"));
    assert!(lines.contains(&"ports Local 1".to_string()) && lines.contains(&"macs Exclude 2".to_string()));
}

/// P5: :123-125 the LPM gate's error is returned as is, before that map is written.
#[test]
fn p5_lpm_gate() {
    let mut m = Maps::new(true);
    let lpm = |s: &str, _: usize| if s.ends_with("shared force IPv4") { Err("lpm refused".into()) } else { Ok(()) };
    let e = populate_compiled_policy_maps(&mut m, TC_POLICY_SCOPE, &full(), &lpm).unwrap_err();
    assert_eq!(e.message, "lpm refused");
    assert_eq!(e.kind, crate::TcErrorKind::LpmRefused);
    assert!(!m.lines().iter().any(|l| l.starts_with("sf4")));
    assert!(m.lines().iter().any(|l| l.starts_with("lf6")));
}

/// P6: :126-128 the CIDR write error is `populate <scope> <name> policy: <err>` (rolled back).
#[test]
fn p6_cidr_error() {
    let mut m = Maps::new(true);
    m.tries[4].1.fail = true; // local bypass IPv4
    let e = populate_compiled_policy_maps(&mut m, TC_POLICY_SCOPE, &full(), &ok).unwrap_err();
    assert_eq!(e.message, "populate TC eBPF local bypass IPv4 policy: insert failed");
    assert!(!m.lines().iter().any(|l| l.starts_with("lb6")), "the first error stops");
}

/// P7: :98-100 port and :141-143 MAC error texts.
#[test]
fn p7_port_and_mac_errors() {
    let mut m = Maps::new(true);
    m.fail = Some("ports Shared 2");
    let e = populate_compiled_policy_maps(&mut m, TC_POLICY_SCOPE, &full(), &ok).unwrap_err();
    assert_eq!(e.message, "populate TC eBPF shared port bypass policy: ports Shared 2 failed");
    let mut m = Maps::new(true);
    m.fail = Some("macs Exclude 2");
    let e = populate_compiled_policy_maps(&mut m, TC_POLICY_SCOPE, &full(), &ok).unwrap_err();
    assert_eq!(e.message, "populate TC eBPF exclude source MAC policy: macs Exclude 2 failed");
}
