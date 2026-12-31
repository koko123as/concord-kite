//! The TC data plane's policy routing (b.2 B2c-2): the fwmark rule and the `local` routes on the
//! loopback that deliver marked packets to the listener, the per-runtime mark / table / priority
//! selection against the live policy database, the reclaim of what an interrupted holder of the
//! same slot left, `ensure` (repair) and `healthy` (read-only watchdog stage), and `Close`.
//!
//! sing-ebpf @57b271b `runtime/tc_routing.go` (all of it) and `runtime/tc_health.go::
//! tcPolicyRouting.healthy` (69-120). The kernel side is [`RoutingNetlink`]; its rtnetlink
//! implementation is [`crate::routing_netlink`]. Line numbers below are tc_routing.go unless named.
//!
//! Behaviour list (one test each, in `routing_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | Q1 | routes: `0.0.0.0/1` + `128.0.0.0/1` (scope host) / `::/1` + `8000::/1` (scope universe), type local, proto static, on the loopback in the table; the rule: fwmark = mask = mark → table at priority | :252-293 |
//! | Q2 | preferred identifiers of slot n: mark `1<<29 >> n`, table 2027+n, priority 8999+n | :301-307 |
//! | Q3 | allocation: tables / priorities / mark bits in use from every route and rule of both families (IPv6 unsupported is skipped); the preferred ones when free or when only this package's state sits under them; otherwise a free mark bit (30 down to 0), table (2043..=32766, then 2000..2027), priority (8999..=32000, then 8000..8999); each exhausted is an error | :318-393, 395-406, 438-452 |
//! | Q4 | mark bits of a rule: its mask when set, all bits for a mark without mask, none otherwise | :454-464 |
//! | Q5 | preferred state found: only routes of the expected shape in the table and only an owned rule on it, and at least one of them | :408-436 |
//! | Q6 | route match: link, family, table, type, scope and the masked destination | :466-494 |
//! | Q7 | rule ownership (`parseTCPolicyRuleMessage`): family, action to-table, no invert / tos / src / dst, only protocol / table / priority / fwmark / fwmask / suppress (all-ones) attributes, a short word disowns, and priority / table / mark / mask equal; a malformed attribute block is an error | :507-631 |
//! | Q8 | start: routing slot (`already managed by 16 sing-ebpf runtimes` / `lock TC eBPF policy routing`), loopback, allocation under the instance mutex, inspect every family before removing stale state, add routes then rules; a failed step closes what was added and hands back what did not close | :49-123 |
//! | Q9 | inspect: a foreign route in the table / a foreign rule on the table is `already in use` / `referenced by another policy rule`; the stale rule is removed before the stale routes (reverse), ENOENT / ESRCH ignored | :184-240, 633-635 |
//! | Q10 | ensure: missing routes / rule re-added (changed), foreign ones refused, errors caused | :125-182 |
//! | Q11 | healthy: the same checks read-only, any drift is unhealthy | tc_health.go:69-120 |
//! | Q12 | Close: rules then routes in reverse, each delete failure kept and joined, routes only once no rule is left, the slot last; `IsClosed` | :637-677 |
//!
//! Decision (inferred): the instance mutex is held from before the allocation to the end of start
//! (Go `defer allocation.Close()`), also across a failed start's cleanup.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use core_ebpf_probe::netlink::NlError;
use core_ebpf_runtime_core::ownership::{SlotError, MAX_INSTANCE_SLOTS};

use crate::config::DEFAULT_TC_ROUTING_MARK;
use crate::error::join;
use crate::TcError;

pub const AF_INET: u8 = libc::AF_INET as u8;
pub const AF_INET6: u8 = libc::AF_INET6 as u8;
pub const RT_SCOPE_UNIVERSE: u8 = 0;
pub const RT_SCOPE_HOST: u8 = 254;
pub const RTN_LOCAL: u8 = 2;
pub const RTPROT_STATIC: u8 = 4;
pub const FR_ACT_TO_TBL: u8 = 1;
pub const FIB_RULE_INVERT: u32 = 0x2;
pub const FRA_SUPPRESS_IFGROUP: u16 = 13;
pub const FRA_SUPPRESS_PREFIXLEN: u16 = 14;
pub const FRA_TABLE: u16 = 15;
pub const FRA_PRIORITY: u16 = 6;
pub const FRA_FWMARK: u16 = 10;
pub const FRA_FWMASK: u16 = 16;
/// FRA_PROTOCOL (tcPolicyRuleAttributeProtocol)
pub const FRA_PROTOCOL: u16 = 21;
pub const FIB_RULE_HDR_LEN: usize = 12;

pub const TC_POLICY_ROUTING_TABLE: u32 = 2027;
pub const TC_POLICY_ROUTING_PRIORITY: u32 = 8999;
pub const TC_POLICY_TABLE_MIN: u32 = 2000;
pub const TC_POLICY_TABLE_MAX: u32 = 32766;
pub const TC_POLICY_PRIORITY_MIN: u32 = 8000;
pub const TC_POLICY_PRIORITY_MAX: u32 = 32000;
/// tcDynamicPolicyTableMin
pub const TC_DYNAMIC_POLICY_TABLE_MIN: u32 = TC_POLICY_ROUTING_TABLE + MAX_INSTANCE_SLOTS as u32;

/// A route of the policy table (`netlink.Route`, the fields compared and installed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRoute {
    pub family: u8,
    pub link_index: i32,
    /// The masked destination; `None` for no destination (or one that does not parse, Go's
    /// `netip.Prefix{}` in `routeDestination`).
    pub dst: Option<(IpAddr, u8)>,
    pub scope: u8,
    pub table: u32,
    pub route_type: u8,
    pub protocol: u8,
}

/// The policy rule (`tcPolicyRuleFor`: fwmark = mask = mark).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyRule {
    pub family: u8,
    pub mark: u32,
    pub table: u32,
    pub priority: u32,
}

/// A rule as `netlink.RuleList` decodes it, the fields the allocation reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ListedRule {
    pub table: u32,
    /// `-1` when the rule has no FRA_PRIORITY
    pub priority: i64,
    pub mark: Option<u32>,
    pub mask: Option<u32>,
}

/// `tcPolicyRuleEntry`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleEntry {
    pub priority: i64,
    pub table: u32,
    pub owned: bool,
}

/// `tcPolicyIdentifiers`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyIdentifiers {
    pub mark: u32,
    pub table: u32,
    pub priority: u32,
}

/// The held routing slot (`ownership.InstanceSlot`).
pub trait HeldSlot {
    fn index(&self) -> usize;
    fn close(&mut self);
}

impl HeldSlot for core_ebpf_runtime_core::ownership::InstanceSlot {
    fn index(&self) -> usize {
        core_ebpf_runtime_core::ownership::InstanceSlot::index(self)
    }
    fn close(&mut self) {
        core_ebpf_runtime_core::ownership::InstanceSlot::close(self)
    }
}

/// The kernel side of the policy routing.
pub trait RoutingNetlink {
    type Slot: HeldSlot;
    type Mutex;
    /// `AcquireInstanceSlot("@sing-ebpf-tc-routing", slot)`
    fn acquire_routing_slot(&mut self) -> Result<Self::Slot, SlotError>;
    /// `AcquireInstanceMutex("tc-routing", DefaultInstanceMutexTimeout)`
    fn acquire_allocation_mutex(&mut self) -> Result<Self::Mutex, String>;
    /// `LinkByName("lo").Attrs().Index`
    fn loopback_index(&mut self) -> Result<i32, NlError>;
    /// `RouteListFiltered(family, {Table: table}, RT_FILTER_TABLE)`: cloned routes left out;
    /// `table == 0` (RT_TABLE_UNSPEC) is every table.
    fn route_list(&mut self, family: u8, table: u32) -> Result<Vec<PolicyRoute>, NlError>;
    /// `RuleList(family)`
    fn rule_list(&mut self, family: u8) -> Result<Vec<ListedRule>, NlError>;
    /// The RTM_GETRULE dump of `listTCPolicyRules`, one payload (after the nlmsghdr) each.
    fn rule_dump(&mut self, family: u8) -> Result<Vec<Vec<u8>>, NlError>;
    fn route_add(&mut self, route: &PolicyRoute) -> Result<(), NlError>;
    fn route_del(&mut self, route: &PolicyRoute) -> Result<(), NlError>;
    fn rule_add(&mut self, rule: &PolicyRule) -> Result<(), NlError>;
    fn rule_del(&mut self, rule: &PolicyRule) -> Result<(), NlError>;
}

fn kerr(e: NlError) -> TcError {
    TcError::kernel(e.message)
}

fn errno_in(e: &NlError, codes: &[i32]) -> bool {
    e.errno.is_some_and(|c| codes.contains(&c))
}

/// Q1: `tcPolicyRoutesForTable`.
pub fn tc_policy_routes_for_table(loopback_index: i32, family: u8, table: u32) -> Vec<PolicyRoute> {
    let (prefixes, scope): ([(IpAddr, u8); 2], u8) = if family == AF_INET6 {
        (
            [(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 1), (IpAddr::V6(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0)), 1)],
            RT_SCOPE_UNIVERSE,
        )
    } else {
        ([(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 1), (IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)), 1)], RT_SCOPE_HOST)
    };
    prefixes
        .into_iter()
        .map(|dst| PolicyRoute {
            family,
            link_index: loopback_index,
            dst: Some(dst),
            scope,
            table,
            route_type: RTN_LOCAL,
            protocol: RTPROT_STATIC,
        })
        .collect()
}

/// Q1: `tcPolicyRuleFor`.
pub fn tc_policy_rule_for(family: u8, ids: PolicyIdentifiers) -> PolicyRule {
    PolicyRule { family, mark: ids.mark, table: ids.table, priority: ids.priority }
}

/// Q2: `tcPreferredPolicyIdentifiers`.
pub fn tc_preferred_policy_identifiers(slot: usize) -> PolicyIdentifiers {
    PolicyIdentifiers {
        mark: DEFAULT_TC_ROUTING_MARK.checked_shr(slot as u32).unwrap_or(0),
        table: TC_POLICY_ROUTING_TABLE + slot as u32,
        priority: TC_POLICY_ROUTING_PRIORITY + slot as u32,
    }
}

/// Q4: `tcPolicyRuleMarkBits`.
pub fn tc_policy_rule_mark_bits(rule: &ListedRule) -> u32 {
    match (rule.mask, rule.mark) {
        (Some(mask), _) => mask,
        (None, Some(_)) => u32::MAX,
        (None, None) => 0,
    }
}

/// Q3: `selectTCPolicyMark`.
pub fn select_tc_policy_mark(used_mark_bits: u32) -> u32 {
    (0..=30).rev().map(|bit| 1u32 << bit).find(|c| used_mark_bits & c == 0).unwrap_or(0)
}

/// Q3: `firstUnusedTCPolicyPriority`.
pub fn first_unused_tc_policy_priority(used: &std::collections::BTreeSet<u32>) -> u32 {
    (TC_POLICY_ROUTING_PRIORITY..=TC_POLICY_PRIORITY_MAX)
        .chain(TC_POLICY_PRIORITY_MIN..TC_POLICY_ROUTING_PRIORITY)
        .find(|p| !used.contains(p))
        .unwrap_or(0)
}

/// Q6: `matchesTCPolicyRoute`.
pub fn matches_tc_policy_route(route: &PolicyRoute, expected: &[PolicyRoute]) -> bool {
    expected.iter().any(|c| {
        route.link_index == c.link_index
            && route.family == c.family
            && route.table == c.table
            && route.route_type == c.route_type
            && route.scope == c.scope
            && route.dst == c.dst
    })
}

/// Q6: `routeDestination` for raw RTA_DST bytes and the prefix length: the masked prefix, `None`
/// when the address does not fit the family (an IPv4-mapped IPv6 address unmaps to a 32-bit one,
/// which no longer matches a 128-bit mask, as in Go).
pub fn route_destination(addr: &[u8], bits: u8) -> Option<(IpAddr, u8)> {
    let ip = match addr.len() {
        4 => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(addr).ok()?)),
        16 => {
            let v6 = Ipv6Addr::from(<[u8; 16]>::try_from(addr).ok()?);
            if v6.to_ipv4_mapped().is_some() {
                return None;
            }
            IpAddr::V6(v6)
        }
        _ => return None,
    };
    let width = if ip.is_ipv4() { 32 } else { 128 };
    if bits > width {
        return None;
    }
    Some((mask(ip, bits), bits))
}

fn mask(ip: IpAddr, bits: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let m = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
            IpAddr::V4(Ipv4Addr::from(u32::from(v4) & m))
        }
        IpAddr::V6(v6) => {
            let m = if bits == 0 { 0 } else { u128::MAX << (128 - bits) };
            IpAddr::V6(Ipv6Addr::from(u128::from(v6) & m))
        }
    }
}

/// `nl.ParseRouteAttr`: an attribute shorter than its header or longer than what is left is
/// EINVAL ("invalid argument").
pub fn parse_route_attrs(mut b: &[u8]) -> Result<Vec<(u16, &[u8])>, NlError> {
    let mut out = Vec::new();
    while b.len() >= 4 {
        let len = u16::from_ne_bytes([b[0], b[1]]) as usize;
        let ty = u16::from_ne_bytes([b[2], b[3]]);
        if len < 4 || len > b.len() {
            return Err(NlError { errno: Some(libc::EINVAL), message: "invalid argument".into() });
        }
        out.push((ty, &b[4..len]));
        let aligned = (len + 3) & !3;
        b = &b[aligned.min(b.len())..];
    }
    Ok(out)
}

/// Q7: `parseTCPolicyRuleMessage`. `Ok(None)` for a message too short to be a rule.
pub fn parse_tc_policy_rule_message(message: &[u8], expected: &PolicyRule) -> Result<Option<RuleEntry>, NlError> {
    if message.len() < FIB_RULE_HDR_LEN {
        return Ok(None);
    }
    let (family, dst_len, src_len, tos, table, action) =
        (message[0], message[1], message[2], message[3], message[4], message[7]);
    let flags = u32::from_ne_bytes(message[8..12].try_into().expect("12 bytes"));
    let attrs = parse_route_attrs(&message[FIB_RULE_HDR_LEN..])?;
    let mut entry = RuleEntry { priority: -1, table: u32::from(table), owned: false };
    let mut owned = family == expected.family
        && action == FR_ACT_TO_TBL
        && flags & FIB_RULE_INVERT == 0
        && tos == 0
        && src_len == 0
        && dst_len == 0;
    let (mut mark, mut fwmask): (i64, i64) = (-1, -1);
    let word = |v: &[u8], owned: &mut bool| -> Option<u32> {
        if v.len() < 4 {
            *owned = false;
            return None;
        }
        Some(u32::from_ne_bytes(v[..4].try_into().expect("4 bytes")))
    };
    for (ty, value) in attrs {
        match ty {
            FRA_PROTOCOL => {}
            FRA_TABLE => {
                if let Some(t) = word(value, &mut owned) {
                    entry.table = t;
                }
            }
            FRA_PRIORITY => {
                if let Some(p) = word(value, &mut owned) {
                    entry.priority = i64::from(p);
                }
            }
            FRA_FWMARK => {
                if let Some(m) = word(value, &mut owned) {
                    mark = i64::from(m);
                }
            }
            FRA_FWMASK => {
                if let Some(m) = word(value, &mut owned) {
                    fwmask = i64::from(m);
                }
            }
            FRA_SUPPRESS_PREFIXLEN | FRA_SUPPRESS_IFGROUP => {
                if word(value, &mut owned).is_some_and(|s| s != u32::MAX) {
                    owned = false;
                }
            }
            _ => owned = false,
        }
    }
    entry.owned = owned
        && entry.priority == i64::from(expected.priority)
        && entry.table == expected.table
        && mark == i64::from(expected.mark)
        && fwmask == i64::from(expected.mark);
    Ok(Some(entry))
}

/// Q7: `listTCPolicyRules`.
pub fn list_tc_policy_rules<N: RoutingNetlink + ?Sized>(
    nl: &mut N,
    family: u8,
    expected: &PolicyRule,
) -> Result<Vec<RuleEntry>, NlError> {
    let mut entries = Vec::new();
    for message in nl.rule_dump(family)? {
        if let Some(entry) = parse_tc_policy_rule_message(&message, expected)? {
            entries.push(entry);
        }
    }
    Ok(entries)
}

/// Q5: `preferredTCPolicyStateFound`.
pub fn preferred_tc_policy_state_found<N: RoutingNetlink + ?Sized>(
    nl: &mut N,
    loopback_index: i32,
    families: &[u8],
    preferred: PolicyIdentifiers,
) -> Result<bool, TcError> {
    let cause = |e: NlError| kerr(e).cause("inspect TC eBPF policy state");
    let mut managed = true;
    let mut found = false;
    for &family in families {
        let routes = nl.route_list(family, preferred.table).map_err(cause)?;
        let expected = tc_policy_routes_for_table(loopback_index, family, preferred.table);
        for route in &routes {
            if !matches_tc_policy_route(route, &expected) {
                managed = false;
                break;
            }
            found = true;
        }
        let entries = list_tc_policy_rules(nl, family, &tc_policy_rule_for(family, preferred)).map_err(cause)?;
        if let Some(rule) = entries.iter().find(|r| r.table == preferred.table) {
            if rule.owned {
                found = true;
            } else {
                managed = false;
            }
        }
    }
    Ok(managed && found)
}

/// Q3: `allocateTCPolicyIdentifiers`.
pub fn allocate_tc_policy_identifiers<N: RoutingNetlink + ?Sized>(
    nl: &mut N,
    loopback_index: i32,
    families: &[u8],
    slot: usize,
) -> Result<PolicyIdentifiers, TcError> {
    let mut used_tables = std::collections::BTreeSet::new();
    let mut used_priorities = std::collections::BTreeSet::new();
    let mut used_mark_bits = 0u32;
    let skippable =
        |family: u8, e: &NlError| family == AF_INET6 && errno_in(e, &[libc::EAFNOSUPPORT, libc::EOPNOTSUPP]);
    'families: for family in [AF_INET, AF_INET6] {
        let routes = match nl.route_list(family, 0) {
            Ok(r) => r,
            Err(e) if skippable(family, &e) => continue 'families,
            Err(e) => return Err(kerr(e).cause("inspect TC eBPF routes")),
        };
        used_tables.extend(routes.iter().map(|r| r.table).filter(|&t| t > 0));
        let rules = match nl.rule_list(family) {
            Ok(r) => r,
            Err(e) if skippable(family, &e) => continue 'families,
            Err(e) => return Err(kerr(e).cause("inspect TC eBPF policy rules")),
        };
        for rule in &rules {
            if rule.table > 0 {
                used_tables.insert(rule.table);
            }
            if rule.priority > 0 {
                used_priorities.insert(rule.priority as u32);
            }
            used_mark_bits |= tc_policy_rule_mark_bits(rule);
        }
    }
    let preferred = tc_preferred_policy_identifiers(slot);
    let reclaim = preferred_tc_policy_state_found(nl, loopback_index, families, preferred)?;
    if reclaim
        || (!used_tables.contains(&preferred.table)
            && !used_priorities.contains(&preferred.priority)
            && used_mark_bits & preferred.mark == 0)
    {
        return Ok(preferred);
    }
    let mark = select_tc_policy_mark(used_mark_bits);
    if mark == 0 {
        return Err(TcError::kernel(format!(
            "no unused TC eBPF routing mark is available (reserved mark bits 0x{used_mark_bits:x})"
        )));
    }
    let table = (TC_DYNAMIC_POLICY_TABLE_MIN..=TC_POLICY_TABLE_MAX)
        .chain(TC_POLICY_TABLE_MIN..TC_POLICY_ROUTING_TABLE)
        .find(|t| !used_tables.contains(t))
        .ok_or_else(|| TcError::kernel("no unused TC eBPF routing table is available"))?;
    let priority = first_unused_tc_policy_priority(&used_priorities);
    if priority == 0 {
        return Err(TcError::kernel("no unused TC eBPF policy priority is available"));
    }
    Ok(PolicyIdentifiers { mark, table, priority })
}

/// `tcStalePolicyRouting`
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StalePolicyRouting {
    pub routes: Vec<PolicyRoute>,
    pub rule: Option<PolicyRule>,
}

fn table_in_use(table: u32) -> TcError {
    TcError::kernel(format!("TC eBPF routing table {table} is already in use"))
}

fn table_referenced(table: u32) -> TcError {
    TcError::kernel(format!("TC eBPF routing table {table} is referenced by another policy rule"))
}

/// The rule entries of `family`: whether the owned rule is there, or the error of a foreign rule
/// on the table.
fn owned_rule_present(entries: &[RuleEntry], table: u32) -> Result<bool, TcError> {
    let mut present = false;
    for rule in entries {
        if rule.owned {
            present = true;
            continue;
        }
        if rule.table == table {
            return Err(table_referenced(table));
        }
    }
    Ok(present)
}

/// Q9: `inspectTCPolicyRoutingFamily`.
pub fn inspect_tc_policy_routing_family<N: RoutingNetlink + ?Sized>(
    nl: &mut N,
    loopback_index: i32,
    family: u8,
    ids: PolicyIdentifiers,
) -> Result<StalePolicyRouting, TcError> {
    let expected = tc_policy_routes_for_table(loopback_index, family, ids.table);
    let routes = nl.route_list(family, ids.table).map_err(|e| kerr(e).cause("inspect TC eBPF routing table"))?;
    if routes.iter().any(|r| !matches_tc_policy_route(r, &expected)) {
        return Err(table_in_use(ids.table));
    }
    let rule = tc_policy_rule_for(family, ids);
    let entries = list_tc_policy_rules(nl, family, &rule).map_err(|e| kerr(e).cause("inspect TC eBPF policy rules"))?;
    let stale_rule = owned_rule_present(&entries, ids.table)?;
    Ok(StalePolicyRouting { routes, rule: stale_rule.then_some(rule) })
}

/// Q9/Q12: `tcPolicyDeleteIgnored`.
pub fn tc_policy_delete_ignored(result: &Result<(), NlError>) -> bool {
    match result {
        Ok(()) => true,
        Err(e) => errno_in(e, &[libc::ENOENT, libc::ESRCH]),
    }
}

/// Q9: `removeStaleTCPolicyRouting`.
pub fn remove_stale_tc_policy_routing<N: RoutingNetlink + ?Sized>(
    nl: &mut N,
    stale: &StalePolicyRouting,
) -> Result<(), TcError> {
    if let Some(rule) = &stale.rule {
        let r = nl.rule_del(rule);
        if !tc_policy_delete_ignored(&r) {
            return Err(kerr(r.unwrap_err()).cause("remove stale TC eBPF policy rule"));
        }
    }
    for route in stale.routes.iter().rev() {
        let r = nl.route_del(route);
        if !tc_policy_delete_ignored(&r) {
            return Err(kerr(r.unwrap_err()).cause("remove stale TC eBPF local route"));
        }
    }
    Ok(())
}

fn dst_text(route: &PolicyRoute) -> String {
    match route.dst {
        Some((ip, bits)) => format!("{ip}/{bits}"),
        None => "<nil>".into(),
    }
}

/// `tcPolicyRouting`: what this runtime installed and holds.
pub struct TcPolicyRouting<N: RoutingNetlink> {
    pub nl: N,
    pub lock: Option<N::Slot>,
    pub slot: usize,
    pub ids: PolicyIdentifiers,
    pub families: Vec<u8>,
    pub routes: Vec<PolicyRoute>,
    pub rules: Vec<PolicyRule>,
}

impl<N: RoutingNetlink> TcPolicyRouting<N> {
    /// Q12: `IsClosed`
    pub fn is_closed(&self) -> bool {
        self.rules.is_empty() && self.routes.is_empty() && self.lock.is_none()
    }

    /// Q12: `Close`
    pub fn close(&mut self) -> Result<(), TcError> {
        let mut errs = Vec::new();
        let mut i = self.rules.len();
        while i > 0 {
            i -= 1;
            let r = self.nl.rule_del(&self.rules[i]);
            if tc_policy_delete_ignored(&r) {
                self.rules.remove(i);
            } else {
                errs.push(r.err().map(kerr));
            }
        }
        if !self.rules.is_empty() {
            return join(errs).map_or(Ok(()), Err);
        }
        let mut i = self.routes.len();
        while i > 0 {
            i -= 1;
            let r = self.nl.route_del(&self.routes[i]);
            if tc_policy_delete_ignored(&r) {
                self.routes.remove(i);
            } else {
                errs.push(r.err().map(kerr));
            }
        }
        if !self.routes.is_empty() {
            return join(errs).map_or(Ok(()), Err);
        }
        // closeOwned: InstanceSlot.Close cannot fail
        if let Some(mut lock) = self.lock.take() {
            lock.close();
        }
        join(errs).map_or(Ok(()), Err)
    }

    fn expected_routes(&self, family: u8) -> Vec<PolicyRoute> {
        self.routes.iter().filter(|r| r.family == family).cloned().collect()
    }

    /// Q10: `ensure`: whether anything was re-added.
    pub fn ensure(&mut self) -> Result<bool, TcError> {
        let mut changed = false;
        for family in self.families.clone() {
            let expected = self.expected_routes(family);
            let routes = match self.nl.route_list(family, self.ids.table) {
                Ok(r) => r,
                Err(e) => return Err(kerr(e).cause("inspect TC eBPF routing table")),
            };
            if routes.iter().any(|r| !matches_tc_policy_route(r, &expected)) {
                return Err(table_in_use(self.ids.table));
            }
            for want in &expected {
                if routes.iter().any(|r| matches_tc_policy_route(r, std::slice::from_ref(want))) {
                    continue;
                }
                self.nl
                    .route_add(want)
                    .map_err(|e| kerr(e).cause(format!("restore TC eBPF local route {}", dst_text(want))))?;
                changed = true;
            }
            let rule = tc_policy_rule_for(family, self.ids);
            let entries = list_tc_policy_rules(&mut self.nl, family, &rule)
                .map_err(|e| kerr(e).cause("inspect TC eBPF policy rules"))?;
            if !owned_rule_present(&entries, self.ids.table)? {
                self.nl.rule_add(&rule).map_err(|e| kerr(e).cause("restore TC eBPF policy rule"))?;
                changed = true;
            }
        }
        Ok(changed)
    }

    /// Q11: tc_health.go `healthy`: read-only; any drift is `Ok(false)`, list errors uncaused.
    pub fn healthy(&mut self) -> Result<bool, TcError> {
        for family in self.families.clone() {
            let expected = self.expected_routes(family);
            let routes = self.nl.route_list(family, self.ids.table).map_err(kerr)?;
            if routes.iter().any(|r| !matches_tc_policy_route(r, &expected)) {
                return Ok(false);
            }
            if !expected
                .iter()
                .all(|want| routes.iter().any(|r| matches_tc_policy_route(r, std::slice::from_ref(want))))
            {
                return Ok(false);
            }
            let rule = tc_policy_rule_for(family, self.ids);
            let entries = list_tc_policy_rules(&mut self.nl, family, &rule).map_err(kerr)?;
            match owned_rule_present(&entries, self.ids.table) {
                Ok(true) => {}
                _ => return Ok(false),
            }
        }
        Ok(true)
    }
}

/// Q8: `startTCPolicyRouting`: the routing, or on failure what could not be closed.
pub fn start_tc_policy_routing<N: RoutingNetlink>(
    mut nl: N,
    enable_ipv6: bool,
) -> (Option<TcPolicyRouting<N>>, Result<(), TcError>) {
    let lock = match nl.acquire_routing_slot() {
        Ok(lock) => lock,
        Err(SlotError::Exhausted) => {
            return (
                None,
                Err(TcError::kernel(format!(
                    "TC eBPF policy routing is already managed by {MAX_INSTANCE_SLOTS} sing-ebpf runtimes"
                ))),
            )
        }
        Err(e) => return (None, Err(TcError::kernel(e.to_string()).cause("lock TC eBPF policy routing"))),
    };
    let slot = lock.index();
    let mut routing = TcPolicyRouting {
        nl,
        lock: Some(lock),
        slot,
        ids: PolicyIdentifiers { mark: 0, table: 0, priority: 0 },
        families: Vec::new(),
        routes: Vec::new(),
        rules: Vec::new(),
    };
    // `defer allocation.Close()` (:84-88): held until start returns, so across a failed start's
    // cleanup too (review §62)
    let mut allocation: Option<N::Mutex> = None;
    let result = start_steps(&mut routing, enable_ipv6, &mut allocation);
    let outcome = match result {
        Ok(()) => (Some(routing), Ok(())),
        Err(start) => {
            let close = routing.close().err();
            let err = join([Some(start), close]).expect("present");
            if routing.is_closed() {
                (None, Err(err))
            } else {
                (Some(routing), Err(err))
            }
        }
    };
    drop(allocation);
    outcome
}

fn start_steps<N: RoutingNetlink>(
    routing: &mut TcPolicyRouting<N>,
    enable_ipv6: bool,
    allocation: &mut Option<N::Mutex>,
) -> Result<(), TcError> {
    let lo =
        routing.nl.loopback_index().map_err(|e| kerr(e).cause("find loopback interface for TC eBPF policy routing"))?;
    routing.families = if enable_ipv6 { vec![AF_INET, AF_INET6] } else { vec![AF_INET] };
    *allocation = Some(routing.nl.acquire_allocation_mutex().map_err(TcError::kernel)?);
    let families = routing.families.clone();
    routing.ids = allocate_tc_policy_identifiers(&mut routing.nl, lo, &families, routing.slot)?;
    let mut stale = Vec::with_capacity(families.len());
    for &family in &families {
        stale.push(inspect_tc_policy_routing_family(&mut routing.nl, lo, family, routing.ids)?);
    }
    for s in &stale {
        remove_stale_tc_policy_routing(&mut routing.nl, s)?;
    }
    for &family in &families {
        for route in tc_policy_routes_for_table(lo, family, routing.ids.table) {
            routing
                .nl
                .route_add(&route)
                .map_err(|e| kerr(e).cause(format!("add TC eBPF local route {}", dst_text(&route))))?;
            routing.routes.push(route);
        }
    }
    for &family in &families {
        let rule = tc_policy_rule_for(family, routing.ids);
        routing.nl.rule_add(&rule).map_err(|e| kerr(e).cause("add TC eBPF policy rule"))?;
        routing.rules.push(rule);
    }
    Ok(())
}

impl<N: RoutingNetlink> crate::dataplane_close::Closable for TcPolicyRouting<N> {
    fn close(&mut self) -> Result<(), TcError> {
        TcPolicyRouting::close(self)
    }
    fn is_closed(&self) -> bool {
        TcPolicyRouting::is_closed(self)
    }
}

/// `tcPolicyRouting.healthy` as the plane's health check reads it (tc_health.go:69-77).
impl<N: RoutingNetlink> crate::dataplane_health::RoutingHealth for TcPolicyRouting<N> {
    fn healthy(&mut self) -> Result<bool, TcError> {
        TcPolicyRouting::healthy(self)
    }
}

impl<N: RoutingNetlink> crate::dataplane_reconcile::RoutingOps for TcPolicyRouting<N> {
    fn ensure(&mut self) -> Result<bool, TcError> {
        TcPolicyRouting::ensure(self)
    }
}

#[cfg(test)]
#[path = "routing_tests.rs"]
mod tests;
