//! Q1-Q12 of [`super`] (sing-ebpf @57b271b `runtime/tc_routing.go` line numbers unless named),
//! over a fake kernel that answers rule dumps the way Linux does (FRA_PROTOCOL and the all-ones
//! suppress attributes on every rule).

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::rc::Rc;

use super::*;
use crate::routing_netlink::{parse_listed_rule, rule_request};

#[derive(Default)]
struct Kernel {
    routes: Vec<PolicyRoute>,
    /// RTM_NEWRULE payloads
    rules: Vec<Vec<u8>>,
    slots: BTreeSet<usize>,
    /// op name → errno to fail with (e.g. "route_add" → EEXIST)
    fail: Vec<(&'static str, i32)>,
    log: Vec<String>,
}

type K = Rc<RefCell<Kernel>>;

fn attr(t: u16, d: &[u8]) -> Vec<u8> {
    let mut v = ((4 + d.len()) as u16).to_ne_bytes().to_vec();
    v.extend_from_slice(&t.to_ne_bytes());
    v.extend_from_slice(d);
    v.resize((v.len() + 3) & !3, 0);
    v
}

/// What the kernel dumps for a rule added with `rule_request`.
fn dumped(rule: &PolicyRule) -> Vec<u8> {
    let (h, attrs) = rule_request(rule);
    let mut p = h.to_vec();
    p.extend(attr(FRA_PROTOCOL, &[3]));
    for (t, d) in attrs {
        p.extend(attr(t, &d));
    }
    p.extend(attr(FRA_SUPPRESS_PREFIXLEN, &u32::MAX.to_ne_bytes()));
    p.extend(attr(FRA_SUPPRESS_IFGROUP, &u32::MAX.to_ne_bytes()));
    p
}

struct Slot(usize, K);

impl HeldSlot for Slot {
    fn index(&self) -> usize {
        self.0
    }
    fn close(&mut self) {
        self.1.borrow_mut().slots.remove(&self.0);
    }
}

struct Fake(K);

/// The allocation mutex; its release is logged.
struct Mutex(K);

impl Drop for Mutex {
    fn drop(&mut self) {
        self.0.borrow_mut().log.push("mutex released".into());
    }
}

impl Fake {
    fn fail(&self, op: &str) -> Result<(), NlError> {
        let k = self.0.borrow();
        match k.fail.iter().find(|(o, _)| *o == op) {
            Some((_, errno)) => Err(NlError { errno: Some(*errno), message: format!("{op} errno {errno}") }),
            None => Ok(()),
        }
    }
    fn log(&self, line: String) {
        self.0.borrow_mut().log.push(line);
    }
}

impl RoutingNetlink for Fake {
    type Slot = Slot;
    type Mutex = Mutex;
    fn acquire_routing_slot(&mut self) -> Result<Slot, SlotError> {
        let mut k = self.0.borrow_mut();
        let slot = (0..MAX_INSTANCE_SLOTS).find(|s| !k.slots.contains(s)).ok_or(SlotError::Exhausted)?;
        k.slots.insert(slot);
        Ok(Slot(slot, self.0.clone()))
    }
    fn acquire_allocation_mutex(&mut self) -> Result<Mutex, String> {
        self.fail("mutex").map_err(|e| e.message)?;
        Ok(Mutex(self.0.clone()))
    }
    fn loopback_index(&mut self) -> Result<i32, NlError> {
        self.fail("lo")?;
        Ok(1)
    }
    fn route_list(&mut self, family: u8, table: u32) -> Result<Vec<PolicyRoute>, NlError> {
        self.fail(if family == AF_INET6 { "route_list6" } else { "route_list" })?;
        let k = self.0.borrow();
        Ok(k.routes.iter().filter(|r| r.family == family && (table == 0 || r.table == table)).cloned().collect())
    }
    fn rule_list(&mut self, family: u8) -> Result<Vec<ListedRule>, NlError> {
        Ok(self.rule_dump(family)?.iter().filter_map(|p| parse_listed_rule(p)).collect())
    }
    fn rule_dump(&mut self, family: u8) -> Result<Vec<Vec<u8>>, NlError> {
        self.fail(if family == AF_INET6 { "rule_dump6" } else { "rule_dump" })?;
        Ok(self.0.borrow().rules.iter().filter(|p| p[0] == family).cloned().collect())
    }
    fn route_add(&mut self, route: &PolicyRoute) -> Result<(), NlError> {
        self.log(format!("route add {:?} {:?}", route.family, route.dst));
        self.fail("route_add")?;
        self.0.borrow_mut().routes.push(route.clone());
        Ok(())
    }
    fn route_del(&mut self, route: &PolicyRoute) -> Result<(), NlError> {
        self.log(format!("route del {:?} {:?}", route.family, route.dst));
        self.fail("route_del")?;
        let mut k = self.0.borrow_mut();
        let before = k.routes.len();
        k.routes.retain(|r| r != route);
        if k.routes.len() == before {
            return Err(NlError { errno: Some(libc::ESRCH), message: "no such process".into() });
        }
        Ok(())
    }
    fn rule_add(&mut self, rule: &PolicyRule) -> Result<(), NlError> {
        self.log(format!("rule add {} {}", rule.family, rule.table));
        self.fail("rule_add")?;
        self.0.borrow_mut().rules.push(dumped(rule));
        Ok(())
    }
    fn rule_del(&mut self, rule: &PolicyRule) -> Result<(), NlError> {
        self.log(format!("rule del {} {}", rule.family, rule.table));
        self.fail("rule_del")?;
        let mut k = self.0.borrow_mut();
        let want = dumped(rule);
        let before = k.rules.len();
        k.rules.retain(|p| *p != want);
        if k.rules.len() == before {
            return Err(NlError { errno: Some(libc::ENOENT), message: "no such file or directory".into() });
        }
        Ok(())
    }
}

fn kernel() -> K {
    K::default()
}

fn log(k: &K) -> Vec<String> {
    k.borrow().log.clone()
}

const PREF0: PolicyIdentifiers = PolicyIdentifiers { mark: 1 << 29, table: 2027, priority: 8999 };

/// Q1 (:252-293)
#[test]
fn q1_routes_and_rule_shape() {
    let v4 = tc_policy_routes_for_table(1, AF_INET, 2027);
    assert_eq!(v4.len(), 2);
    assert_eq!(v4[0].dst, Some((IpAddr::V4(Ipv4Addr::UNSPECIFIED), 1)));
    assert_eq!(v4[1].dst, Some((IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)), 1)));
    assert!(v4.iter().all(|r| r.scope == RT_SCOPE_HOST
        && r.route_type == RTN_LOCAL
        && r.protocol == RTPROT_STATIC
        && r.link_index == 1
        && r.table == 2027));
    let v6 = tc_policy_routes_for_table(1, AF_INET6, 2027);
    assert_eq!(v6[1].dst, Some((IpAddr::V6(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0)), 1)));
    assert!(v6.iter().all(|r| r.scope == RT_SCOPE_UNIVERSE));
    assert_eq!(
        tc_policy_rule_for(AF_INET, PREF0),
        PolicyRule { family: AF_INET, mark: 1 << 29, table: 2027, priority: 8999 }
    );
}

/// Q2 (:301-307)
#[test]
fn q2_preferred_identifiers() {
    assert_eq!(tc_preferred_policy_identifiers(0), PREF0);
    assert_eq!(tc_preferred_policy_identifiers(3), PolicyIdentifiers { mark: 1 << 26, table: 2030, priority: 9002 });
    assert_eq!(TC_DYNAMIC_POLICY_TABLE_MIN, 2043);
}

/// Q3 (:318-406, 438-452)
#[test]
fn q3_allocation() {
    // free: the preferred ones
    let k = kernel();
    assert_eq!(allocate_tc_policy_identifiers(&mut Fake(k.clone()), 1, &[AF_INET], 0).unwrap(), PREF0);

    // the preferred table used by someone else: dynamic picks
    let k = kernel();
    k.borrow_mut().routes.push(PolicyRoute {
        table: 2027,
        route_type: 1,
        ..tc_policy_routes_for_table(5, AF_INET, 2027)[0].clone()
    });
    k.borrow_mut().rules.push(dumped(&PolicyRule { family: AF_INET, mark: 1 << 30, table: 2043, priority: 8999 }));
    let ids = allocate_tc_policy_identifiers(&mut Fake(k.clone()), 1, &[AF_INET], 0).unwrap();
    assert_eq!(ids, PolicyIdentifiers { mark: 1 << 29, table: 2044, priority: 9000 });

    // IPv6 unsupported is skipped; another error is caused
    let k = kernel();
    k.borrow_mut().fail.push(("route_list6", libc::EAFNOSUPPORT));
    assert!(allocate_tc_policy_identifiers(&mut Fake(k.clone()), 1, &[AF_INET], 0).is_ok());
    let k = kernel();
    k.borrow_mut().fail.push(("route_list", libc::EPERM));
    let e = allocate_tc_policy_identifiers(&mut Fake(k.clone()), 1, &[AF_INET], 0).unwrap_err();
    assert_eq!(e.message, "inspect TC eBPF routes: route_list errno 1");
    let k = kernel();
    k.borrow_mut().fail.push(("rule_dump", libc::EPERM));
    let e = allocate_tc_policy_identifiers(&mut Fake(k.clone()), 1, &[AF_INET], 0).unwrap_err();
    assert_eq!(e.message, "inspect TC eBPF policy rules: rule_dump errno 1");

    // exhaustion of each
    assert_eq!(select_tc_policy_mark(0), 1 << 30);
    assert_eq!(select_tc_policy_mark((1 << 31) - 1 - 1), 1);
    assert_eq!(select_tc_policy_mark(u32::MAX >> 1), 0);
    let k = kernel();
    k.borrow_mut().rules.push(dumped(&PolicyRule { family: AF_INET, mark: u32::MAX >> 1, table: 3000, priority: 1 }));
    let e = allocate_tc_policy_identifiers(&mut Fake(k.clone()), 1, &[AF_INET], 0).unwrap_err();
    assert_eq!(e.message, "no unused TC eBPF routing mark is available (reserved mark bits 0x7fffffff)");
    let used: BTreeSet<u32> = (TC_POLICY_PRIORITY_MIN..=TC_POLICY_PRIORITY_MAX).collect();
    assert_eq!(first_unused_tc_policy_priority(&used), 0);
    let used: BTreeSet<u32> = (TC_POLICY_ROUTING_PRIORITY..=TC_POLICY_PRIORITY_MAX).collect();
    assert_eq!(first_unused_tc_policy_priority(&used), TC_POLICY_PRIORITY_MIN, "then from 8000");
}

/// Q3: the dynamic table range falls back below 2027
#[test]
fn q3_table_fallback() {
    let k = kernel();
    let mut kk = k.borrow_mut();
    kk.rules.push(dumped(&PolicyRule { family: AF_INET, mark: 1 << 29, table: 2027, priority: 100 }));
    for table in TC_DYNAMIC_POLICY_TABLE_MIN..=TC_POLICY_TABLE_MAX {
        kk.routes.push(PolicyRoute { table, ..tc_policy_routes_for_table(9, AF_INET, table)[0].clone() });
    }
    drop(kk);
    // the rule at 2027 is foreign (priority 100), so no reclaim
    let ids = allocate_tc_policy_identifiers(&mut Fake(k.clone()), 1, &[AF_INET], 0).unwrap();
    assert_eq!(ids.table, TC_POLICY_TABLE_MIN);
}

/// Q4 (:454-464)
#[test]
fn q4_mark_bits() {
    let r = |mark, mask| ListedRule { table: 1, priority: 1, mark, mask };
    assert_eq!(tc_policy_rule_mark_bits(&r(Some(0xff), Some(0x0f))), 0x0f);
    assert_eq!(tc_policy_rule_mark_bits(&r(Some(0xff), None)), u32::MAX);
    assert_eq!(tc_policy_rule_mark_bits(&r(None, None)), 0);
    assert_eq!(tc_policy_rule_mark_bits(&r(None, Some(0x10))), 0x10);
}

/// Q5 (:408-436): this package's own leftovers are reclaimed, anything else is not
#[test]
fn q5_preferred_state_found() {
    let k = kernel();
    assert!(!preferred_tc_policy_state_found(&mut Fake(k.clone()), 1, &[AF_INET], PREF0).unwrap(), "nothing");
    k.borrow_mut().routes.extend(tc_policy_routes_for_table(1, AF_INET, 2027));
    assert!(preferred_tc_policy_state_found(&mut Fake(k.clone()), 1, &[AF_INET], PREF0).unwrap(), "routes only");
    k.borrow_mut().rules.push(dumped(&tc_policy_rule_for(AF_INET, PREF0)));
    assert!(preferred_tc_policy_state_found(&mut Fake(k.clone()), 1, &[AF_INET], PREF0).unwrap());
    // reclaimed by allocation even though the table, priority and mark are "used"
    assert_eq!(allocate_tc_policy_identifiers(&mut Fake(k.clone()), 1, &[AF_INET], 0).unwrap(), PREF0);
    // a foreign route in the table
    let mut foreign = tc_policy_routes_for_table(1, AF_INET, 2027)[0].clone();
    foreign.route_type = 1;
    k.borrow_mut().routes.push(foreign);
    assert!(!preferred_tc_policy_state_found(&mut Fake(k.clone()), 1, &[AF_INET], PREF0).unwrap());
    // a foreign rule on the table
    let k = kernel();
    k.borrow_mut().rules.push(dumped(&PolicyRule { family: AF_INET, mark: 1, table: 2027, priority: 8999 }));
    assert!(!preferred_tc_policy_state_found(&mut Fake(k.clone()), 1, &[AF_INET], PREF0).unwrap());
}

/// Q6 (:466-494)
#[test]
fn q6_route_match() {
    let want = tc_policy_routes_for_table(1, AF_INET, 2027);
    for field in 0..6 {
        let mut r = want[0].clone();
        match field {
            0 => r.link_index = 2,
            1 => r.family = AF_INET6,
            2 => r.table = 2028,
            3 => r.route_type = 1,
            4 => r.scope = 0,
            _ => r.dst = Some((IpAddr::V4(Ipv4Addr::new(64, 0, 0, 0)), 2)),
        }
        assert!(!matches_tc_policy_route(&r, &want), "field {field}");
    }
    let mut r = want[1].clone();
    r.protocol = 3;
    assert!(matches_tc_policy_route(&r, &want), "the protocol is not compared");
}

/// Q7 (:507-631)
#[test]
fn q7_rule_ownership() {
    let rule = tc_policy_rule_for(AF_INET, PREF0);
    let own = dumped(&rule);
    let e = parse_tc_policy_rule_message(&own, &rule).unwrap().unwrap();
    assert_eq!(e, RuleEntry { priority: 8999, table: 2027, owned: true });
    assert_eq!(parse_tc_policy_rule_message(&own[..11], &rule).unwrap(), None, "short");

    let check = |p: Vec<u8>| parse_tc_policy_rule_message(&p, &rule).unwrap().unwrap().owned;
    let mut p = own.clone();
    p[7] = 6; // blackhole action
    assert!(!check(p));
    let mut p = own.clone();
    p[8] = FIB_RULE_INVERT as u8;
    assert!(!check(p));
    let mut p = own.clone();
    p[3] = 4; // tos
    assert!(!check(p));
    let mut p = own.clone();
    p.extend(attr(3, b"wlan0\0")); // FRA_IIFNAME: a condition someone else attached
    assert!(!check(p));
    let mut p = own.clone();
    p.extend(attr(FRA_SUPPRESS_PREFIXLEN, &0u32.to_ne_bytes()));
    assert!(!check(p), "a real suppression setting");
    let mut p = own.clone();
    p.extend(attr(FRA_FWMASK, &[1, 2])); // short word
    assert!(!check(p));
    let other = tc_policy_rule_for(AF_INET, PolicyIdentifiers { priority: 9000, ..PREF0 });
    assert!(!check(dumped(&other)), "another priority");
    assert!(!parse_tc_policy_rule_message(&own, &tc_policy_rule_for(AF_INET6, PREF0)).unwrap().unwrap().owned);
    let mut bad = own.clone();
    bad.extend([200, 0, 1, 0]); // attribute longer than what is left
    assert_eq!(parse_tc_policy_rule_message(&bad, &rule).unwrap_err().message, "invalid argument");
}

fn started(k: &K, ipv6: bool) -> TcPolicyRouting<Fake> {
    let (r, res) = start_tc_policy_routing(Fake(k.clone()), ipv6);
    res.unwrap();
    r.unwrap()
}

/// Q8 (:49-123)
#[test]
fn q8_start() {
    let k = kernel();
    let r = started(&k, true);
    assert_eq!((r.slot, r.ids), (0, PREF0));
    assert_eq!(r.routes.len(), 4);
    assert_eq!(r.rules.len(), 2);
    let l = log(&k);
    assert_eq!(l.len(), 7, "{l:?}");
    assert!(
        l[..4].iter().all(|x| x.starts_with("route add")) && l[4..6].iter().all(|x| x.starts_with("rule add")),
        "{l:?}"
    );
    assert_eq!(l[6], "mutex released", "held to the end of start");

    // a second runtime takes slot 1 and its own identifiers
    let r2 = started(&k, false);
    assert_eq!((r2.slot, r2.ids), (1, tc_preferred_policy_identifiers(1)));

    // slots exhausted
    let k = kernel();
    k.borrow_mut().slots.extend(0..MAX_INSTANCE_SLOTS);
    let (r, res) = start_tc_policy_routing(Fake(k.clone()), false);
    assert!(r.is_none());
    assert_eq!(res.unwrap_err().message, "TC eBPF policy routing is already managed by 16 sing-ebpf runtimes");

    // loopback, mutex
    let k = kernel();
    k.borrow_mut().fail.push(("lo", libc::ENODEV));
    let (r, res) = start_tc_policy_routing(Fake(k.clone()), false);
    assert!(r.is_none());
    assert_eq!(res.unwrap_err().message, "find loopback interface for TC eBPF policy routing: lo errno 19");
    assert!(k.borrow().slots.is_empty(), "the slot is released");
    let k = kernel();
    k.borrow_mut().fail.push(("mutex", libc::EBUSY));
    assert_eq!(start_tc_policy_routing(Fake(k.clone()), false).1.unwrap_err().message, "mutex errno 16");

    // a failed rule add removes the routes; a route that does not delete is handed back
    let k = kernel();
    k.borrow_mut().fail.push(("rule_add", libc::EPERM));
    let (r, res) = start_tc_policy_routing(Fake(k.clone()), false);
    assert!(r.is_none());
    assert_eq!(res.unwrap_err().message, "add TC eBPF policy rule: rule_add errno 1");
    assert!(k.borrow().routes.is_empty());
    // the allocation mutex is released only after the cleanup (Go defer, :84-88; review §62)
    let l = log(&k);
    assert_eq!(l.last().unwrap(), "mutex released", "{l:?}");
    assert!(l.iter().filter(|x| x.starts_with("route del")).count() == 2);
    let k = kernel();
    k.borrow_mut().fail.extend([("rule_add", libc::EPERM), ("route_del", libc::EBUSY)]);
    let (r, res) = start_tc_policy_routing(Fake(k.clone()), false);
    let r = r.expect("what did not close is handed back");
    assert_eq!(r.routes.len(), 2);
    assert!(r.lock.is_some(), "the slot stays while routes are left");
    assert_eq!(
        res.unwrap_err().message,
        "(add TC eBPF policy rule: rule_add errno 1 | route_del errno 16)",
        "the same delete error is reported once"
    );
    // a failed route add names the destination
    let k = kernel();
    k.borrow_mut().fail.push(("route_add", libc::EEXIST));
    assert_eq!(
        start_tc_policy_routing(Fake(k.clone()), false).1.unwrap_err().message,
        "add TC eBPF local route 0.0.0.0/1: route_add errno 17"
    );
}

/// Q9 (:184-240, 633-635): leftovers of the slot are removed (rule first, routes reversed)
/// before anything is added; foreign state refuses the table
#[test]
fn q9_inspect_and_remove_stale() {
    let k = kernel();
    k.borrow_mut().routes.extend(tc_policy_routes_for_table(1, AF_INET, 2027));
    k.borrow_mut().rules.push(dumped(&tc_policy_rule_for(AF_INET, PREF0)));
    let r = started(&k, false);
    assert_eq!(r.ids, PREF0);
    let l = log(&k);
    assert_eq!(
        l[..3],
        [
            "rule del 2 2027".to_string(),
            "route del 2 Some((128.0.0.0, 1))".to_string(),
            "route del 2 Some((0.0.0.0, 1))".to_string()
        ]
    );

    let mut nl = Fake(kernel());
    let mut foreign = tc_policy_routes_for_table(1, AF_INET, 2027)[0].clone();
    foreign.link_index = 3;
    nl.0.borrow_mut().routes.push(foreign);
    assert_eq!(
        inspect_tc_policy_routing_family(&mut nl, 1, AF_INET, PREF0).unwrap_err().message,
        "TC eBPF routing table 2027 is already in use"
    );
    let mut nl = Fake(kernel());
    nl.0.borrow_mut().rules.push(dumped(&PolicyRule { family: AF_INET, mark: 4, table: 2027, priority: 1 }));
    assert_eq!(
        inspect_tc_policy_routing_family(&mut nl, 1, AF_INET, PREF0).unwrap_err().message,
        "TC eBPF routing table 2027 is referenced by another policy rule"
    );
    // ENOENT / ESRCH deletes are ignored, others caused
    let mut nl = Fake(kernel());
    let stale = StalePolicyRouting {
        routes: tc_policy_routes_for_table(1, AF_INET, 2027),
        rule: Some(tc_policy_rule_for(AF_INET, PREF0)),
    };
    remove_stale_tc_policy_routing(&mut nl, &stale).unwrap();
    nl.0.borrow_mut().fail.push(("rule_del", libc::EPERM));
    assert_eq!(
        remove_stale_tc_policy_routing(&mut nl, &stale).unwrap_err().message,
        "remove stale TC eBPF policy rule: rule_del errno 1"
    );
    nl.0.borrow_mut().fail = vec![("route_del", libc::EPERM)];
    assert_eq!(
        remove_stale_tc_policy_routing(&mut nl, &stale).unwrap_err().message,
        "remove stale TC eBPF local route: route_del errno 1"
    );
}

/// Q10 (:125-182)
#[test]
fn q10_ensure() {
    let k = kernel();
    let mut r = started(&k, true);
    assert!(!r.ensure().unwrap(), "nothing missing");
    k.borrow_mut().routes.remove(1);
    k.borrow_mut().rules.clear();
    assert!(r.ensure().unwrap());
    assert_eq!(k.borrow().routes.len(), 4);
    assert_eq!(k.borrow().rules.len(), 2);
    assert!(r.healthy().unwrap());

    let mut foreign = r.routes[0].clone();
    foreign.scope = 0;
    k.borrow_mut().routes.push(foreign);
    assert_eq!(r.ensure().unwrap_err().message, "TC eBPF routing table 2027 is already in use");
    k.borrow_mut().routes.pop();
    k.borrow_mut().rules.push(dumped(&PolicyRule { family: AF_INET, mark: 4, table: 2027, priority: 1 }));
    assert_eq!(r.ensure().unwrap_err().message, "TC eBPF routing table 2027 is referenced by another policy rule");
    k.borrow_mut().rules.pop();
    k.borrow_mut().routes.clear();
    k.borrow_mut().fail.push(("route_add", libc::EPERM));
    assert_eq!(r.ensure().unwrap_err().message, "restore TC eBPF local route 0.0.0.0/1: route_add errno 1");
    k.borrow_mut().fail = vec![("route_list", libc::EPERM)];
    assert_eq!(r.ensure().unwrap_err().message, "inspect TC eBPF routing table: route_list errno 1");
    k.borrow_mut().fail = vec![("rule_dump", libc::EPERM)];
    k.borrow_mut().routes.extend(r.routes.clone());
    assert_eq!(r.ensure().unwrap_err().message, "inspect TC eBPF policy rules: rule_dump errno 1");
    k.borrow_mut().fail = vec![("rule_add", libc::EPERM)];
    k.borrow_mut().rules.clear();
    assert_eq!(r.ensure().unwrap_err().message, "restore TC eBPF policy rule: rule_add errno 1");
}

/// Q11 (tc_health.go:69-120)
#[test]
fn q11_healthy() {
    let k = kernel();
    let mut r = started(&k, false);
    assert!(r.healthy().unwrap());
    let before = log(&k).len();
    k.borrow_mut().routes.pop();
    assert!(!r.healthy().unwrap(), "a missing route");
    assert_eq!(log(&k).len(), before, "read-only");
    k.borrow_mut().routes.extend(r.routes[1..].to_vec());
    assert!(r.healthy().unwrap());
    let mut extra = r.routes[0].clone();
    extra.link_index = 7;
    k.borrow_mut().routes.push(extra);
    assert!(!r.healthy().unwrap(), "a foreign route");
    k.borrow_mut().routes.pop();
    k.borrow_mut().rules.push(dumped(&PolicyRule { family: AF_INET, mark: 4, table: 2027, priority: 1 }));
    assert!(!r.healthy().unwrap(), "a foreign rule on the table is unhealthy, not an error");
    k.borrow_mut().rules.clear();
    assert!(!r.healthy().unwrap(), "the rule is gone");
    k.borrow_mut().fail.push(("route_list", libc::EPERM));
    assert_eq!(r.healthy().unwrap_err().message, "route_list errno 1", "uncaused");
}

/// Q12 (:637-677)
#[test]
fn q12_close() {
    let k = kernel();
    let mut r = started(&k, true);
    k.borrow_mut().log.clear();
    r.close().unwrap();
    assert!(r.is_closed() && k.borrow().slots.is_empty());
    assert_eq!(
        log(&k),
        vec![
            "rule del 10 2027",
            "rule del 2 2027",
            "route del 10 Some((8000::, 1))",
            "route del 10 Some((::, 1))",
            "route del 2 Some((128.0.0.0, 1))",
            "route del 2 Some((0.0.0.0, 1))",
        ]
    );
    // already gone is fine
    let k = kernel();
    let mut r = started(&k, false);
    k.borrow_mut().rules.clear();
    k.borrow_mut().routes.clear();
    r.close().unwrap();
    assert!(r.is_closed());
    // a rule that does not delete keeps the routes and the slot
    let k = kernel();
    let mut r = started(&k, false);
    k.borrow_mut().fail.push(("rule_del", libc::EBUSY));
    assert_eq!(r.close().unwrap_err().message, "rule_del errno 16");
    assert_eq!((r.rules.len(), r.routes.len()), (1, 2));
    assert!(r.lock.is_some() && !r.is_closed());
    k.borrow_mut().fail.clear();
    r.close().unwrap();
    assert!(r.is_closed());
}
