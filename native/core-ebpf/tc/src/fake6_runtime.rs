//! kite `local.fake6` runtime (docs/ebpf-config.md §5): the dummy link `concord6` with the fake
//! address `<fake6>/128` (nodad), a `default dev concord6 src <fake6> metric 4096` in the dedicated
//! table [`FAKE6_TABLE`], and one IPv6 rule `not fwmark <core mark>/<core mark> lookup FAKE6_TABLE`
//! placed after every netd rule (right before netd's catch-all `unreachable`, priority 32000 on
//! Android 13: 31999; without that rule after main / default: 32768). A lookup only reaches the
//! rule when no network table had an IPv6 route, so apps see an IPv6-capable network exactly where
//! there is no real IPv6, while the core's own marked sockets skip it and get the kernel's
//! ENETUNREACH like without fake6 (fix/fake6-core-route; NetProxy dfa0788 has no fake6, the core's
//! egress follows the kernel routes there). Real interfaces and netd's tables are never touched.
//! Built at listener start, torn down at close (rule, routes, link), re-planned on each coordinated
//! network change.
//!
//! No upstream counterpart (NetProxy dfa0788 has no fake6; it is kite's one intended extension, Q6).
//! The planning rules started as the ones the r9 kited library ran (`native/core-ebpf/src/fake6.rs`
//! before 4790485: `FAKE6_IFNAME`, `FAKE6_METRIC`, `is_real_global6`, `wanted_tables`,
//! `present_tables`, `stale_addrs`, `cleanup_plan`), moved here when the core owns the data plane.
//! Differences from kited, all recorded:
//! - (fix/fake6-core-route) the fake default route no longer goes into the per-network tables: the
//!   core's outbound sockets carry only its routing mark (netId 0 → netd's default-network rule), so
//!   a fake route in the default network's table caught the core's own IPv6 (an IPv6 node was
//!   "reachable" through a dummy that drops); `wanted_tables` is kept as the report of which
//!   networks lack real IPv6 and no longer decides any route. concord6 default routes left in other
//!   tables (an older run) are removed;
//! - the uplinks are the interfaces that carry an IPv4 default route (kited used its own steered
//!   interface list, which no longer exists);
//! - "Android" (skip the main table) is decided from the routes themselves: when any IPv4 default
//!   route sits in a table other than main / local / default, only those per-network tables count
//!   (netd's layout), otherwise the main table does (plain Linux). kited looked for netd's rule;
//! - a `concord6` left by a crashed run is adopted and removed at close (kited's `orphan_record`);
//! - the core's own TC delivery interfaces (`sbt…`) are never uplinks.
//!
//! Behaviour list (one test each, `fake6_runtime_tests.rs`):
//!
//! | # | behaviour |
//! |---|---|
//! | F1 | a real global IPv6 address is in 2000::/3, not the fake address, not in 2001:db8::/32 |
//! | F2 | wanted tables (report only): per-network tables of up uplinks with an IPv4 default route, main only without per-network tables; none whose network has a real global IPv6 address (a clat `v4-X` also looks at `X`) or a non-concord6 IPv6 default route; concord6, loopback and `sbt…` are no uplinks |
//! | F2b | rule priority: one below the highest-priority-number `unreachable` rule not of fake6 (netd's catch-all 32000 → 31999, after netd's default network 31000 and every VPN / explicit / local / tethering rule), else [`FAKE6_RULE_PRIORITY_PLAIN`] (after main 32766 and default 32767) |
//! | F3 | ensure: an existing concord6 is adopted, else a dummy is created; it is set up; stale addresses (not the fake one, not link-local) are removed; the fake /128 nodad is added (EEXIST is fine) |
//! | F4 | reconcile: the fake route in FAKE6_TABLE is added when missing (EEXIST is fine), concord6 default routes of any other table are removed (ENOENT / ESRCH are fine); fake6 rules not equal to the wanted one are removed and the wanted one added (EEXIST / ENOENT fine); errors are joined, the rest still runs |
//! | F5 | the route request: IPv6, no destination, table, src = fake, priority 4096, oif concord6, protocol static, scope universe, type unicast |
//! | F5b | the rule request: IPv6 fib_rule_hdr, action to-table, FIB_RULE_INVERT with FRA_FWMARK = FRA_FWMASK = the core mark (no invert, no mark without one), FRA_PRIORITY, FRA_TABLE; a dumped rule decodes back to it |
//! | F6 | close: fake6's own rules go first (even with the link already gone; only the rule its last reconcile put in place and the wanted one for its core mark, problem 7), then concord6's default routes, then the link, both only while concord6 has the recorded ifindex; a failure keeps the state for the next close; a gone or re-created link is done |
//! | F6b | the RTM_GETRULE dump request carries a 12-byte fib_rule_hdr with only the family (problem 13) |
//! | F9 | reconcile first checks concord6: missing, another ifindex, not up, or without the fake address → `ensure` again (adopt / create, up, address) before the route and the rule (ck33 DP-5); a closed runtime (no index) does nothing |
//! | F7 | creating the dummy fails permanently on EOPNOTSUPP (no CONFIG_DUMMY) / EPERM / EACCES: `local.fake6: create dummy link concord6: …` |

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv6Addr};

use crate::redirect_route::RouteView;
use crate::redirect_route_set::NlError;

/// The dummy link's name.
pub const FAKE6_IFNAME: &str = "concord6";
/// Metric of the fake default routes: below any real default route netd adds.
pub const FAKE6_METRIC: u32 = 4096;
/// The dedicated table of the fake default route (0xc0c6): above netd's per-interface tables
/// (ifindex + 1000), outside the TC policy tables (`TC_POLICY_TABLE_MIN`..`MAX`, 2000-32766) and
/// below netd's local tables (1 000 000 000 + ifindex).
pub const FAKE6_TABLE: u32 = 0xc0c6;
/// netd's catch-all `unreachable` (Android 13 `RouteController.h` RULE_PRIORITY_UNREACHABLE); its
/// default network rule is 31000 (RULE_PRIORITY_DEFAULT_NETWORK), every VPN / explicit / local /
/// tethering rule is below that.
pub const NETD_UNREACHABLE_PRIORITY: u32 = 32000;
/// The rule priority without netd's catch-all: after main (32766) and default (32767).
pub const FAKE6_RULE_PRIORITY_PLAIN: u32 = 32768;

const RT_TABLE_UNSPEC: u32 = 0;
const RT_TABLE_DEFAULT: u32 = 253;
const RT_TABLE_MAIN: u32 = 254;
const RT_TABLE_LOCAL: u32 = 255;
const RTN_UNICAST: u8 = 1;
const RTPROT_STATIC: u8 = 4;
const RT_SCOPE_UNIVERSE: u8 = 0;
const AF_INET6: u8 = libc::AF_INET6 as u8;
const AF_INET: u8 = libc::AF_INET as u8;
const FR_ACT_UNREACHABLE: u8 = 7;

/// One interface of the link dump.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fake6Link {
    pub index: i32,
    pub name: String,
    pub up: bool,
    pub loopback: bool,
}

/// F1: a real global IPv6 address (2000::/3, not `fake`, not 2001:db8::/32).
pub fn is_real_global6(a: &Ipv6Addr, fake: &Ipv6Addr) -> bool {
    let s = a.segments();
    a != fake && (s[0] & 0xe000) == 0x2000 && !(s[0] == 0x2001 && s[1] == 0x0db8)
}

fn is_default(route: &RouteView) -> bool {
    route.dst.map_or(true, |(_, bits)| bits == 0) && route.route_type == RTN_UNICAST
}

/// The interface behind a clat (464XLAT) interface: `v4-rmnet_data0` -> `rmnet_data0`.
fn base_iface(name: &str) -> &str {
    name.strip_prefix("v4-").unwrap_or(name)
}

fn is_uplink(link: &Fake6Link) -> bool {
    link.up
        && !link.loopback
        && link.name != FAKE6_IFNAME
        && !core_ebpf_probe::default_iface::is_tc_delivery_interface(&link.name)
}

/// F2: the tables that should carry the fake default route.
pub fn wanted_tables(
    links: &[Fake6Link],
    routes4: &[RouteView],
    routes6: &[RouteView],
    addrs6: &[(i32, Ipv6Addr)],
    fake_index: i32,
    fake: &Ipv6Addr,
) -> BTreeSet<u32> {
    let per_network =
        |table: u32| !matches!(table, RT_TABLE_UNSPEC | RT_TABLE_DEFAULT | RT_TABLE_MAIN | RT_TABLE_LOCAL);
    let uplink = |index: i32| links.iter().find(|l| l.index == index && is_uplink(l));
    let defaults4: Vec<&RouteView> =
        routes4.iter().filter(|r| r.family == AF_INET && is_default(r) && uplink(r.link_index).is_some()).collect();
    let android = defaults4.iter().any(|r| per_network(r.table));
    let mut nets: BTreeMap<u32, BTreeSet<&str>> = BTreeMap::new();
    for r in defaults4 {
        if (android && !per_network(r.table)) || (!android && r.table != RT_TABLE_MAIN) {
            continue;
        }
        if let Some(l) = uplink(r.link_index) {
            nets.entry(r.table).or_default().insert(l.name.as_str());
        }
    }
    let mut out = BTreeSet::new();
    for (table, names) in nets {
        let indices: BTreeSet<i32> = links
            .iter()
            .filter(|l| names.iter().any(|n| l.name == *n || l.name == base_iface(n)))
            .map(|l| l.index)
            .collect();
        let real_addr = addrs6.iter().any(|(i, a)| indices.contains(i) && is_real_global6(a, fake));
        let real_route = routes6.iter().any(|r| {
            r.family == AF_INET6 && r.table == table && is_default(r) && r.link_index > 0 && r.link_index != fake_index
        });
        if !real_addr && !real_route {
            out.insert(table);
        }
    }
    out
}

/// Tables that already hold a default route through concord6.
pub fn present_tables(routes6: &[RouteView], fake_index: i32) -> BTreeSet<u32> {
    routes6
        .iter()
        .filter(|r| r.family == AF_INET6 && is_default(r) && r.link_index == fake_index)
        .map(|r| r.table)
        .collect()
}

/// Addresses on concord6 other than the fake one and link-local ones.
pub fn stale_addrs(addrs6: &[(i32, Ipv6Addr)], index: i32, fake: &Ipv6Addr) -> Vec<Ipv6Addr> {
    addrs6
        .iter()
        .filter(|(i, a)| *i == index && a != fake && (a.segments()[0] & 0xffc0) != 0xfe80)
        .map(|(_, a)| *a)
        .collect()
}

/// F9 (ck33 DP-5): whether concord6 must be ensured again before a reconcile: it is gone, has
/// another ifindex than `index`, is down, or lacks the fake address (a down link loses its IPv6
/// addresses and routes, keep_addr_on_down=0).
pub fn link_needs_ensure(links: &[Fake6Link], addrs6: &[(i32, Ipv6Addr)], index: i32, fake: &Ipv6Addr) -> bool {
    match links.iter().find(|l| l.name == FAKE6_IFNAME) {
        None => true,
        Some(l) => l.index != index || !l.up || !addrs6.iter().any(|(i, a)| *i == index && a == fake),
    }
}

/// F5: the fake default route in `table`.
pub fn fake6_route(index: i32, table: u32, fake: Ipv6Addr) -> RouteView {
    RouteView {
        family: AF_INET6,
        link_index: index,
        dst: None,
        scope: RT_SCOPE_UNIVERSE,
        table,
        route_type: RTN_UNICAST,
        protocol: RTPROT_STATIC,
        src: Some(IpAddr::V6(fake)),
        priority: FAKE6_METRIC,
        has_next_hop: false,
    }
}

/// F7: a dummy-link failure that retrying will not cure.
pub fn permanent_link_error(errno: Option<i32>) -> bool {
    matches!(errno, Some(libc::EOPNOTSUPP) | Some(libc::EPERM) | Some(libc::EACCES))
}

/// One IPv6 rule of the rule dump, the fields fake6 reads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fake6ListedRule {
    /// `None` without FRA_PRIORITY
    pub priority: Option<u32>,
    pub table: u32,
    pub action: u8,
    /// FIB_RULE_INVERT
    pub invert: bool,
    pub mark: Option<u32>,
    pub mask: Option<u32>,
}

/// A fake6 rule: `[not fwmark mark/mask] lookup FAKE6_TABLE` at `priority`; `mark` 0 = no fwmark
/// selector and no invert (no core mark configured: everyone, the core too, reaches the table).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fake6Rule {
    pub priority: u32,
    pub mark: u32,
    pub mask: u32,
}

impl Fake6Rule {
    /// The wanted rule for the core's mark (its sockets' routing mark, `local.fake6-core-mark`).
    pub fn wanted(priority: u32, core_mark: u32) -> Self {
        Fake6Rule { priority, mark: core_mark, mask: core_mark }
    }

    /// The rule a dumped fake6 rule is deleted by.
    pub fn of(listed: &Fake6ListedRule) -> Self {
        Fake6Rule {
            priority: listed.priority.unwrap_or(0),
            mark: listed.mark.unwrap_or(0),
            mask: listed.mask.unwrap_or(0),
        }
    }

    /// Whether a dumped rule is this one.
    pub fn matches(&self, l: &Fake6ListedRule) -> bool {
        let selector = if self.mark == 0 {
            !l.invert && l.mark.unwrap_or(0) == 0
        } else {
            l.invert && l.mark == Some(self.mark) && l.mask == Some(self.mask)
        };
        l.table == FAKE6_TABLE
            && l.action == crate::routing::FR_ACT_TO_TBL
            && l.priority == Some(self.priority)
            && selector
    }

    fn describe(&self) -> String {
        if self.mark == 0 {
            format!("priority {} lookup {FAKE6_TABLE}", self.priority)
        } else {
            format!("priority {} not fwmark 0x{:x}/0x{:x} lookup {FAKE6_TABLE}", self.priority, self.mark, self.mask)
        }
    }
}

/// F2b: right before the last `unreachable` rule that is not fake6's (netd's catch-all 32000 →
/// 31999), else [`FAKE6_RULE_PRIORITY_PLAIN`].
pub fn fake6_rule_priority(rules: &[Fake6ListedRule]) -> u32 {
    rules
        .iter()
        .filter(|r| r.action == FR_ACT_UNREACHABLE && r.table != FAKE6_TABLE)
        .filter_map(|r| r.priority)
        .max()
        .map_or(FAKE6_RULE_PRIORITY_PLAIN, |p| p.saturating_sub(1))
}

/// The kernel operations of the runtime (system: [`SysFake6Kernel`]).
pub trait Fake6Kernel {
    fn link_index(&mut self, name: &str) -> Result<Option<i32>, NlError>;
    fn add_dummy(&mut self, name: &str) -> Result<(), NlError>;
    fn set_up(&mut self, index: i32) -> Result<(), NlError>;
    fn del_link(&mut self, index: i32) -> Result<(), NlError>;
    fn links(&mut self) -> Result<Vec<Fake6Link>, String>;
    fn addresses6(&mut self) -> Result<Vec<(i32, Ipv6Addr)>, String>;
    fn addr_add(&mut self, index: i32, addr: Ipv6Addr) -> Result<(), NlError>;
    fn addr_del(&mut self, index: i32, addr: Ipv6Addr) -> Result<(), NlError>;
    fn routes(&mut self, family: u8) -> Result<Vec<RouteView>, String>;
    fn route_add(&mut self, route: &RouteView) -> Result<(), NlError>;
    fn route_del(&mut self, route: &RouteView) -> Result<(), NlError>;
    /// the IPv6 rule dump
    fn rules6(&mut self) -> Result<Vec<Fake6ListedRule>, String>;
    fn rule_add(&mut self, rule: &Fake6Rule) -> Result<(), NlError>;
    fn rule_del(&mut self, rule: &Fake6Rule) -> Result<(), NlError>;
}

fn text(e: &NlError) -> &str {
    &e.text
}

fn join(errors: Vec<String>) -> Result<(), String> {
    match errors.len() {
        0 => Ok(()),
        1 => Err(errors.into_iter().next().unwrap_or_default()),
        _ => Err(format!("({})", errors.join(" | "))),
    }
}

/// The runtime state of one listener's fake6.
#[derive(Debug)]
pub struct Fake6 {
    pub addr: Ipv6Addr,
    /// the core's socket routing mark (`local.fake6-core-mark`); 0 = none configured
    pub core_mark: u32,
    /// concord6's index while it exists
    pub index: Option<i32>,
    /// Problem 7 (bughunt 2027-01-02): the rule the last reconcile put in place (or found in
    /// place), the one close removes besides the wanted rule of the moment.
    pub rule: Option<Fake6Rule>,
}

impl Fake6 {
    pub fn new(addr: Ipv6Addr, core_mark: u32) -> Self {
        Fake6 { addr, core_mark, index: None, rule: None }
    }

    /// F3 + F4: the link with its address, then the routes.
    pub fn start<K: Fake6Kernel>(&mut self, kernel: &mut K) -> Result<(), String> {
        self.ensure_link(kernel)?;
        self.reconcile(kernel).map(|_| ())
    }

    /// F3
    pub fn ensure_link<K: Fake6Kernel>(&mut self, kernel: &mut K) -> Result<(), String> {
        let lookup = |k: &mut K| {
            k.link_index(FAKE6_IFNAME).map_err(|e| format!("local.fake6: find {FAKE6_IFNAME}: {}", text(&e)))
        };
        let index = match lookup(&mut *kernel)? {
            Some(index) => index,
            None => {
                kernel
                    .add_dummy(FAKE6_IFNAME)
                    .map_err(|e| format!("local.fake6: create dummy link {FAKE6_IFNAME}: {}", text(&e)))?;
                lookup(&mut *kernel)?.ok_or_else(|| format!("local.fake6: {FAKE6_IFNAME} missing after creation"))?
            }
        };
        self.index = Some(index);
        kernel.set_up(index).map_err(|e| format!("local.fake6: set {FAKE6_IFNAME} up: {}", text(&e)))?;
        let addrs = kernel.addresses6().map_err(|e| format!("local.fake6: list addresses: {e}"))?;
        for stale in stale_addrs(&addrs, index, &self.addr) {
            match kernel.addr_del(index, stale) {
                Ok(()) => {}
                Err(e) if matches!(e.errno, Some(libc::EADDRNOTAVAIL) | Some(libc::ENOENT)) => {}
                Err(e) => return Err(format!("local.fake6: remove stale address {stale}: {}", text(&e))),
            }
        }
        match kernel.addr_add(index, self.addr) {
            Ok(()) => Ok(()),
            Err(e) if e.errno == Some(libc::EEXIST) => Ok(()),
            Err(e) => Err(format!("local.fake6: add address {}/128: {}", self.addr, text(&e))),
        }
    }

    /// F9 + F4: whether the link, a route or the rule changed.
    pub fn reconcile<K: Fake6Kernel>(&mut self, kernel: &mut K) -> Result<bool, String> {
        let Some(known) = self.index else { return Ok(false) };
        let links = kernel.links().map_err(|e| format!("local.fake6: list interfaces: {e}"))?;
        let addrs6 = kernel.addresses6().map_err(|e| format!("local.fake6: list addresses: {e}"))?;
        let mut changed = false;
        if link_needs_ensure(&links, &addrs6, known, &self.addr) {
            self.ensure_link(kernel)?;
            changed = true;
        }
        let Some(index) = self.index else { return Ok(changed) };
        let routes6 = kernel.routes(AF_INET6).map_err(|e| format!("local.fake6: list IPv6 routes: {e}"))?;
        let rules = kernel.rules6().map_err(|e| format!("local.fake6: list IPv6 rules: {e}"))?;
        let present = present_tables(&routes6, index);
        let mut errors = Vec::new();
        // an older run's per-network routes (and any other table's) go
        for &table in present.iter().filter(|t| **t != FAKE6_TABLE) {
            match kernel.route_del(&fake6_route(index, table, self.addr)) {
                Ok(()) => changed = true,
                Err(e) if matches!(e.errno, Some(libc::ENOENT) | Some(libc::ESRCH)) => {}
                Err(e) => errors.push(format!("local.fake6: remove default route from table {table}: {}", text(&e))),
            }
        }
        if !present.contains(&FAKE6_TABLE) {
            match kernel.route_add(&fake6_route(index, FAKE6_TABLE, self.addr)) {
                Ok(()) => changed = true,
                Err(e) if e.errno == Some(libc::EEXIST) => {}
                Err(e) => errors.push(format!("local.fake6: add default route to table {FAKE6_TABLE}: {}", text(&e))),
            }
        }
        let wanted = Fake6Rule::wanted(fake6_rule_priority(&rules), self.core_mark);
        for stale in rules.iter().filter(|r| r.table == FAKE6_TABLE && !wanted.matches(r)) {
            let stale = Fake6Rule::of(stale);
            match kernel.rule_del(&stale) {
                Ok(()) => changed = true,
                Err(e) if matches!(e.errno, Some(libc::ENOENT) | Some(libc::ESRCH)) => {}
                Err(e) => errors.push(format!("local.fake6: remove rule {}: {}", stale.describe(), text(&e))),
            }
        }
        if !rules.iter().any(|r| wanted.matches(r)) {
            match kernel.rule_add(&wanted) {
                Ok(()) => {
                    changed = true;
                    self.rule = Some(wanted);
                }
                Err(e) if e.errno == Some(libc::EEXIST) => self.rule = Some(wanted),
                Err(e) => errors.push(format!("local.fake6: add rule {}: {}", wanted.describe(), text(&e))),
            }
        } else {
            self.rule = Some(wanted);
        }
        join(errors).map(|_| changed)
    }

    /// F6. Problem 7 (bughunt 2027-01-02): only what this runtime owns goes. Decision: a rule is
    /// removed only when it is exactly this runtime's (the rule its last reconcile put in place,
    /// or `Fake6Rule::wanted` for the current dump and this runtime's core mark), never every rule
    /// of FAKE6_TABLE; concord6's routes and the link are removed only when `concord6` still has
    /// the ifindex this runtime recorded (`self.index`). Reason: a listener that starts before
    /// the previous one closed (a reload) puts its own rule (another core mark) and may have
    /// re-created concord6 (F9, a new ifindex); the old close removed both by table / by name.
    /// Reference: NetProxy dfa0788 src/netproxyd/internal/host/google_firewall.go:232-275
    /// (`repairGoogleFirewall` lists the rules and deletes only those `isGoogleFirewallRule`
    /// matches exactly: "unfamiliar rule shapes must remain untouched"). A rule equal to another
    /// runtime's (same priority and core mark) is one kernel rule and still goes; that runtime's
    /// next reconcile (F4) puts it back (inferred, no overlap test on a device).
    pub fn close<K: Fake6Kernel>(&mut self, kernel: &mut K) -> Result<(), String> {
        let mut errors = Vec::new();
        // the rules first: they outlive the link
        match kernel.rules6() {
            Ok(rules) => {
                let wanted = Fake6Rule::wanted(fake6_rule_priority(&rules), self.core_mark);
                let ours = |r: &Fake6ListedRule| wanted.matches(r) || self.rule.is_some_and(|own| own.matches(r));
                for r in rules.iter().filter(|r| ours(r)) {
                    let r = Fake6Rule::of(r);
                    match kernel.rule_del(&r) {
                        Ok(()) => {}
                        Err(e) if matches!(e.errno, Some(libc::ENOENT) | Some(libc::ESRCH)) => {}
                        Err(e) => errors.push(format!("local.fake6: remove rule {}: {}", r.describe(), text(&e))),
                    }
                }
            }
            Err(e) => errors.push(format!("local.fake6: list IPv6 rules: {e}")),
        }
        let done = |this: &mut Self, errors: Vec<String>| {
            join(errors)?;
            this.index = None;
            this.rule = None;
            Ok(())
        };
        let Some(own) = self.index else {
            // nothing of ours left (never created, or closed already)
            return done(self, errors);
        };
        let index = match kernel.link_index(FAKE6_IFNAME) {
            Ok(Some(index)) if index == own => index,
            // gone, or another concord6 (re-created by another runtime): ours went with its link
            Ok(_) => return done(self, errors),
            Err(e) => {
                errors.push(format!("local.fake6: find {FAKE6_IFNAME}: {}", text(&e)));
                return join(errors);
            }
        };
        match kernel.routes(AF_INET6) {
            Ok(routes6) => {
                for table in present_tables(&routes6, index) {
                    match kernel.route_del(&fake6_route(index, table, self.addr)) {
                        Ok(()) => {}
                        Err(e) if matches!(e.errno, Some(libc::ENOENT) | Some(libc::ESRCH)) => {}
                        Err(e) => {
                            errors.push(format!("local.fake6: remove default route from table {table}: {}", text(&e)))
                        }
                    }
                }
            }
            Err(e) => errors.push(format!("local.fake6: list IPv6 routes: {e}")),
        }
        if errors.is_empty() {
            match kernel.del_link(index) {
                Ok(()) => {}
                Err(e) if e.errno == Some(libc::ENODEV) => {}
                Err(e) => errors.push(format!("local.fake6: delete {FAKE6_IFNAME}: {}", text(&e))),
            }
        }
        done(self, errors)
    }
}

/// The system [`Fake6Kernel`] (rtnetlink in the calling thread's namespace).
#[derive(Debug, Default)]
pub struct SysFake6Kernel;

const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const IFLA_IFNAME: u16 = 3;
const IFLA_LINKINFO: u16 = 18;
const IFLA_INFO_KIND: u16 = 1;
const IFINFOMSG_LEN: usize = 16;
const RTM_NEWRULE: u16 = 32;
const RTM_DELRULE: u16 = 33;
const RTM_GETRULE: u16 = 34;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;
const NLM_F_DUMP: u16 = 0x300;

fn kernel_err(e: crate::error::KernelError) -> NlError {
    NlError::new(e.errno, e.message)
}

/// The IFLA_LINKINFO { IFLA_INFO_KIND "dummy" } attribute data.
pub fn dummy_link_info() -> Vec<u8> {
    let kind = b"dummy";
    let len = 4 + kind.len();
    let mut data = Vec::with_capacity(12);
    data.extend_from_slice(&(len as u16).to_ne_bytes());
    data.extend_from_slice(&IFLA_INFO_KIND.to_ne_bytes());
    data.extend_from_slice(kind);
    while data.len() % 4 != 0 {
        data.push(0);
    }
    data
}

/// One RTM_NEWLINK payload as a [`Fake6Link`].
pub fn parse_fake6_link(payload: &[u8]) -> Option<Fake6Link> {
    if payload.len() < IFINFOMSG_LEN {
        return None;
    }
    let index = i32::from_ne_bytes(payload[4..8].try_into().ok()?);
    let flags = u32::from_ne_bytes(payload[8..12].try_into().ok()?);
    let mut name = String::new();
    crate::redirect_route_netlink::each_attribute(&payload[IFINFOMSG_LEN..], |t, v| {
        if t == IFLA_IFNAME {
            let end = v.iter().position(|b| *b == 0).unwrap_or(v.len());
            name = String::from_utf8_lossy(&v[..end]).into_owned();
        }
    });
    Some(Fake6Link {
        index,
        name,
        up: flags & libc::IFF_UP as u32 != 0,
        loopback: flags & libc::IFF_LOOPBACK as u32 != 0,
    })
}

/// F5b: the fib_rule_hdr and attributes of a fake6 rule add / del.
pub fn fake6_rule_request(rule: &Fake6Rule) -> ([u8; crate::routing::FIB_RULE_HDR_LEN], Vec<(u16, Vec<u8>)>) {
    use crate::routing::{FIB_RULE_INVERT, FRA_FWMARK, FRA_FWMASK, FRA_PRIORITY, FRA_TABLE, FR_ACT_TO_TBL};
    let mut h = [0u8; crate::routing::FIB_RULE_HDR_LEN];
    h[0] = AF_INET6;
    // FAKE6_TABLE is above 255: RT_TABLE_UNSPEC in the header, the table in FRA_TABLE
    h[7] = FR_ACT_TO_TBL;
    let mut attrs = vec![(FRA_PRIORITY, rule.priority.to_ne_bytes().to_vec())];
    if rule.mark != 0 {
        h[8..12].copy_from_slice(&FIB_RULE_INVERT.to_ne_bytes());
        attrs.push((FRA_FWMARK, rule.mark.to_ne_bytes().to_vec()));
        attrs.push((FRA_FWMASK, rule.mask.to_ne_bytes().to_vec()));
    }
    attrs.push((FRA_TABLE, FAKE6_TABLE.to_ne_bytes().to_vec()));
    (h, attrs)
}

/// F5b: one RTM_NEWRULE payload as a [`Fake6ListedRule`]; `None` for a short one or one whose
/// attributes do not parse.
pub fn parse_fake6_rule(payload: &[u8]) -> Option<Fake6ListedRule> {
    use crate::routing::{FIB_RULE_HDR_LEN, FIB_RULE_INVERT, FRA_FWMARK, FRA_FWMASK, FRA_PRIORITY, FRA_TABLE};
    if payload.len() < FIB_RULE_HDR_LEN {
        return None;
    }
    let flags = u32::from_ne_bytes(payload[8..12].try_into().ok()?);
    let mut rule = Fake6ListedRule {
        priority: None,
        table: u32::from(payload[4]),
        action: payload[7],
        invert: flags & FIB_RULE_INVERT != 0,
        mark: None,
        mask: None,
    };
    for (t, data) in crate::routing::parse_route_attrs(&payload[FIB_RULE_HDR_LEN..]).ok()? {
        let Some(word) = data.get(..4).map(|w| u32::from_ne_bytes([w[0], w[1], w[2], w[3]])) else { continue };
        match t {
            FRA_TABLE => rule.table = word,
            FRA_PRIORITY => rule.priority = Some(word),
            FRA_FWMARK => rule.mark = Some(word),
            FRA_FWMASK => rule.mask = Some(word),
            _ => {}
        }
    }
    Some(rule)
}

/// Problem 13 (bughunt 2027-01-02): the RTM_GETRULE dump request's fixed header, a
/// `fib_rule_hdr` (12 bytes, FIB_RULE_HDR_LEN) with only the family set, not an `ifinfomsg` (16).
/// Decision: the kernel reads a rule request as `struct fib_rule_hdr` (uapi fib_rules.h); on a
/// NETLINK_GET_STRICT_CHK socket `fib_valid_dumprule_req` rejects the 4 extra bytes as "invalid
/// data after header", on a plain one they are ignored. This file's own rule add / del already
/// sends a fib_rule_hdr (`fake6_rule_request`). NetProxy dfa0788 has no fake6; its rule dump
/// (src/netproxyd/internal/worker/network_route_unix.go:36 `handle.RuleList`) goes through
/// sagernet/netlink `RuleListFiltered`, which sends an ifinfomsg on a non-strict socket, so it
/// is not followed here (the TC policy dump in routing_netlink.rs keeps the upstream shape).
pub fn fake6_rule_dump_header() -> [u8; crate::routing::FIB_RULE_HDR_LEN] {
    let mut h = [0u8; crate::routing::FIB_RULE_HDR_LEN];
    h[0] = AF_INET6;
    h
}

fn fake6_rule_send(msg_type: u16, flags: u16, rule: &Fake6Rule) -> Result<(), NlError> {
    let (h, attrs) = fake6_rule_request(rule);
    let borrowed: Vec<(u16, &[u8])> = attrs.iter().map(|(t, d)| (*t, d.as_slice())).collect();
    core_ebpf_probe::default_iface::execute(msg_type, flags, &h, &borrowed, 0)
        .map(|_| ())
        .map_err(|e| NlError::new(e.errno, e.message))
}

impl Fake6Kernel for SysFake6Kernel {
    fn link_index(&mut self, name: &str) -> Result<Option<i32>, NlError> {
        match core_ebpf_probe::netlink::link_by_name(name) {
            Ok((index, _)) => Ok(Some(index)),
            Err(e) if matches!(e.errno, Some(libc::ENODEV) | Some(libc::ENOENT)) => Ok(None),
            Err(e) => Err(NlError::new(e.errno, e.message)),
        }
    }

    fn add_dummy(&mut self, name: &str) -> Result<(), NlError> {
        let mut ifname = name.as_bytes().to_vec();
        ifname.push(0);
        let info = dummy_link_info();
        let flags = (libc::NLM_F_REQUEST | libc::NLM_F_ACK | libc::NLM_F_CREATE | libc::NLM_F_EXCL) as u16;
        core_ebpf_probe::default_iface::execute(
            RTM_NEWLINK,
            flags,
            &[0u8; IFINFOMSG_LEN],
            &[(IFLA_IFNAME, &ifname), (IFLA_LINKINFO, &info)],
            0,
        )
        .map(|_| ())
        .map_err(|e| NlError::new(e.errno, e.message))
    }

    fn set_up(&mut self, index: i32) -> Result<(), NlError> {
        crate::delivery_kernel::execute_link_request(&crate::delivery_kernel::link_set_up_request(index))
            .map_err(kernel_err)
    }

    fn del_link(&mut self, index: i32) -> Result<(), NlError> {
        crate::delivery_kernel::execute_link_request(&crate::delivery_kernel::link_del_request(index))
            .map_err(kernel_err)
    }

    fn links(&mut self) -> Result<Vec<Fake6Link>, String> {
        let collected = std::cell::RefCell::new(Vec::new());
        crate::delivery_netlink::netlink_dump::netlink_dump(
            RTM_GETLINK,
            &[0u8; IFINFOMSG_LEN],
            &[],
            || collected.borrow_mut().clear(),
            |payload| {
                collected.borrow_mut().extend(parse_fake6_link(payload));
                true
            },
        )
        .map_err(|e| e.message)?;
        Ok(collected.into_inner())
    }

    fn addresses6(&mut self) -> Result<Vec<(i32, Ipv6Addr)>, String> {
        use crate::redirect_route_interface::InterfaceRouteOps;
        let mut set = crate::redirect_route_netlink::NetlinkRouteSet;
        Ok(set
            .interface_addresses(AF_INET6)?
            .into_iter()
            .filter_map(|a| match a.local {
                IpAddr::V6(v6) => Some((a.link_index, v6)),
                IpAddr::V4(_) => None,
            })
            .collect())
    }

    fn addr_add(&mut self, index: i32, addr: Ipv6Addr) -> Result<(), NlError> {
        let address = crate::delivery::LinkAddress { addr: IpAddr::V6(addr), bits: 128, nodad: true };
        crate::delivery_netlink::addr_change(index, address, true).map_err(kernel_err)
    }

    fn addr_del(&mut self, index: i32, addr: Ipv6Addr) -> Result<(), NlError> {
        let address = crate::delivery::LinkAddress { addr: IpAddr::V6(addr), bits: 128, nodad: false };
        crate::delivery_netlink::addr_change(index, address, false).map_err(kernel_err)
    }

    fn routes(&mut self, family: u8) -> Result<Vec<RouteView>, String> {
        use crate::redirect_route_set::RouteSetOps;
        crate::redirect_route_netlink::NetlinkRouteSet.routes(family, None, None)
    }

    fn route_add(&mut self, route: &RouteView) -> Result<(), NlError> {
        use crate::redirect_route_set::RouteSetOps;
        crate::redirect_route_netlink::NetlinkRouteSet.route_add(route)
    }

    fn route_del(&mut self, route: &RouteView) -> Result<(), NlError> {
        use crate::redirect_route_set::RouteSetOps;
        crate::redirect_route_netlink::NetlinkRouteSet.route_del(route)
    }

    fn rules6(&mut self) -> Result<Vec<Fake6ListedRule>, String> {
        let messages = core_ebpf_probe::default_iface::execute(
            RTM_GETRULE,
            NLM_F_REQUEST | NLM_F_DUMP,
            &fake6_rule_dump_header(),
            &[],
            RTM_NEWRULE,
        )
        .map_err(|e| e.message)?;
        Ok(messages.iter().filter_map(|(_, p)| parse_fake6_rule(p)).collect())
    }

    fn rule_add(&mut self, rule: &Fake6Rule) -> Result<(), NlError> {
        fake6_rule_send(RTM_NEWRULE, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, rule)
    }

    fn rule_del(&mut self, rule: &Fake6Rule) -> Result<(), NlError> {
        fake6_rule_send(RTM_DELRULE, NLM_F_REQUEST | NLM_F_ACK, rule)
    }
}

#[cfg(test)]
#[path = "fake6_runtime_tests.rs"]
mod tests;
