//! The rtnetlink implementation of [`RoutingNetlink`]: the policy routes and rule as
//! sagernet/netlink @b006b90 `RouteAdd` / `RouteDel` / `RouteListFiltered` / `RuleAdd` / `RuleDel` /
//! `RuleList` send and decode them, and the raw RTM_GETRULE dump `listTCPolicyRules` parses
//! (sing-ebpf @57b271b `runtime/tc_routing.go:507-523`). Requests go through
//! `core-ebpf-probe::default_iface::execute` in the calling process's network namespace (the
//! caller enters the listener namespace, `inNamespace`).
//!
//! Behaviour list (tests below):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | NL1 | route add / del: rtmsg (family, dst_len, table byte or RT_TABLE_UNSPEC from 256, protocol, scope, type) with RTA_DST, RTA_TABLE (table ≥ 256), RTA_OIF; add is CREATE \| EXCL \| ACK, del ACK | netlink route_linux.go:727-1000 (`prepareRouteReq`) |
//! | NL2 | route dump: cloned routes left out, RTA_TABLE over the header's table, a table filter of 0 is every table | route_linux.go:1049-1109 |
//! | NL3 | rule add / del: fib_rule_hdr (family, table byte below 256, protocol boot, action to-table) with FRA_PRIORITY, FRA_FWMARK, FRA_FWMASK, FRA_TABLE | rule_linux.go `ruleHandle` |
//! | NL4 | rule dump / list: RTM_GETRULE with an ifinfomsg of the family; `RuleList`'s fields (FRA_TABLE over the header, priority -1 without FRA_PRIORITY, mark / mask only when present) | tc_routing.go:507-523, rule_linux.go `RuleListFiltered` |
//!
//! | NL5 | a rule whose attribute block does not parse fails the whole rule list (review §62.2) | rule_linux.go:213-216 |
//! | NL6 | requests and dumps go through N5f's `default_iface::execute` (`NetlinkRequest.Execute`: socket timeouts, Seq / portid checks; a dump collects only its reply type) (review §62.4) | nl/nl_linux.go:482-610 |
//!
//! Inferred: the dump request carries only the family (Go's adds RTA_TABLE for a table ≥ 256,
//! which a kernel without strict checking ignores); the result is filtered here as in Go.

use core_ebpf_probe::default_iface::execute;
use core_ebpf_probe::netlink::{link_by_name, NlError};
use core_ebpf_runtime_core::ownership::{
    acquire_instance_mutex, acquire_instance_slot, instance_slot_name, InstanceMutex, InstanceSlot, SlotError,
    DEFAULT_INSTANCE_MUTEX_TIMEOUT,
};

use crate::routing::{
    parse_route_attrs, route_destination, ListedRule, PolicyRoute, PolicyRule, RoutingNetlink, FIB_RULE_HDR_LEN,
    FRA_FWMARK, FRA_FWMASK, FRA_PRIORITY, FRA_TABLE, FR_ACT_TO_TBL,
};

const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;
const NLM_F_DUMP: u16 = 0x300;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;
const RTM_NEWRULE: u16 = 32;
const RTM_DELRULE: u16 = 33;
const RTM_GETRULE: u16 = 34;
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_TABLE: u16 = 15;
const RTM_F_CLONED: u32 = 0x200;
const RTPROT_BOOT: u8 = 3;
const RTMSG_LEN: usize = 12;
const IFINFOMSG_LEN: usize = 16;

/// The routing lock name (tc_routing.go:55-57).
pub const ROUTING_SLOT_BASE: &str = "@sing-ebpf-tc-routing";

/// NL1: the rtmsg and attributes of a route add / del.
pub fn route_request(route: &PolicyRoute) -> ([u8; RTMSG_LEN], Vec<(u16, Vec<u8>)>) {
    let mut m = [0u8; RTMSG_LEN];
    m[0] = route.family;
    let mut attrs = Vec::new();
    if let Some((ip, bits)) = route.dst {
        m[1] = bits;
        let data = match ip {
            std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
            std::net::IpAddr::V6(v6) => v6.octets().to_vec(),
        };
        attrs.push((RTA_DST, data));
    }
    if route.table > 0 {
        if route.table >= 256 {
            m[4] = 0;
            attrs.push((RTA_TABLE, route.table.to_ne_bytes().to_vec()));
        } else {
            m[4] = route.table as u8;
        }
    }
    m[5] = route.protocol;
    m[6] = route.scope;
    m[7] = route.route_type;
    if route.link_index > 0 {
        attrs.push((RTA_OIF, (route.link_index as u32).to_ne_bytes().to_vec()));
    }
    (m, attrs)
}

/// NL2: one RTM_NEWROUTE payload; `None` for a short or cloned one.
pub fn parse_policy_route(payload: &[u8]) -> Option<PolicyRoute> {
    if payload.len() < RTMSG_LEN {
        return None;
    }
    let flags = u32::from_ne_bytes(payload[8..12].try_into().ok()?);
    if flags & RTM_F_CLONED != 0 {
        return None;
    }
    let mut route = PolicyRoute {
        family: payload[0],
        link_index: 0,
        dst: None,
        scope: payload[6],
        table: u32::from(payload[4]),
        route_type: payload[7],
        protocol: payload[5],
    };
    let dst_len = payload[1];
    for (t, data) in parse_route_attrs(&payload[RTMSG_LEN..]).ok()? {
        match t {
            RTA_DST => route.dst = route_destination(data, dst_len),
            RTA_OIF if data.len() >= 4 => route.link_index = u32::from_ne_bytes(data[..4].try_into().ok()?) as i32,
            RTA_TABLE if data.len() >= 4 => route.table = u32::from_ne_bytes(data[..4].try_into().ok()?),
            _ => {}
        }
    }
    Some(route)
}

/// NL2: `RouteListFiltered(family, {Table: table}, RT_FILTER_TABLE)` over decoded routes: with
/// the table filter set no table is skipped, and a table of 0 (RT_TABLE_UNSPEC) keeps every one.
pub fn filter_routes(routes: Vec<PolicyRoute>, table: u32) -> Vec<PolicyRoute> {
    routes.into_iter().filter(|r| table == 0 || r.table == table).collect()
}

/// NL3: the fib_rule_hdr and attributes of a rule add / del.
pub fn rule_request(rule: &PolicyRule) -> ([u8; FIB_RULE_HDR_LEN], Vec<(u16, Vec<u8>)>) {
    let mut h = [0u8; FIB_RULE_HDR_LEN];
    h[0] = rule.family;
    if rule.table < 256 {
        h[4] = rule.table as u8;
    }
    h[5] = RTPROT_BOOT;
    h[7] = FR_ACT_TO_TBL;
    let attrs = vec![
        (FRA_PRIORITY, rule.priority.to_ne_bytes().to_vec()),
        (FRA_FWMARK, rule.mark.to_ne_bytes().to_vec()),
        (FRA_FWMASK, rule.mark.to_ne_bytes().to_vec()),
        (FRA_TABLE, rule.table.to_ne_bytes().to_vec()),
    ];
    (h, attrs)
}

/// NL4: `RuleList`'s decode of one RTM_NEWRULE payload. An attribute block that does not parse
/// is `ParseRouteAttr`'s error, which fails the whole list (NL5, rule_linux.go:213-216);
/// `Ok(None)` for a payload shorter than the header or a value shorter than its word, which Go
/// would not survive either (it reads them unchecked).
pub fn parse_listed_rule(payload: &[u8]) -> Result<Option<ListedRule>, NlError> {
    if payload.len() < FIB_RULE_HDR_LEN {
        return Ok(None);
    }
    let mut rule = ListedRule { table: u32::from(payload[4]), priority: -1, mark: None, mask: None };
    let word = |d: &[u8]| d.get(..4).map(|w| u32::from_ne_bytes(w.try_into().expect("4 bytes")));
    for (t, data) in parse_route_attrs(&payload[FIB_RULE_HDR_LEN..])? {
        let Some(value) = (match t {
            FRA_TABLE | FRA_PRIORITY | FRA_FWMARK | FRA_FWMASK => word(data),
            _ => Some(0),
        }) else {
            return Ok(None);
        };
        match t {
            FRA_TABLE => rule.table = value,
            FRA_PRIORITY => rule.priority = i64::from(value),
            FRA_FWMARK => rule.mark = Some(value),
            FRA_FWMASK => rule.mask = Some(value),
            _ => {}
        }
    }
    Ok(Some(rule))
}

/// NL5: `RuleListFiltered` over a dump: the first payload whose attributes do not parse fails
/// the list (rule_linux.go:213-216).
pub fn listed_rules(payloads: &[Vec<u8>]) -> Result<Vec<ListedRule>, NlError> {
    let mut rules = Vec::new();
    for p in payloads {
        if let Some(rule) = parse_listed_rule(p)? {
            rules.push(rule);
        }
    }
    Ok(rules)
}

/// NL6: `req.Execute(NETLINK_ROUTE, 0)` (nl_linux.go:482-610) through N5f's
/// [`execute`]: Go's socket timeouts, framing, Seq / portid checks and NLMSG_ERROR handling.
fn send(msg_type: u16, flags: u16, fixed: &[u8], attrs: &[(u16, Vec<u8>)]) -> Result<Vec<Vec<u8>>, NlError> {
    let borrowed: Vec<(u16, &[u8])> = attrs.iter().map(|(t, d)| (*t, d.as_slice())).collect();
    Ok(execute(msg_type, flags, fixed, &borrowed, 0)?.into_iter().map(|(_, p)| p).collect())
}

/// NL6: a dump as `req.Execute(NETLINK_ROUTE, reply)`: only messages of the reply type are
/// collected.
fn dump(msg_type: u16, reply: u16, fixed: &[u8]) -> Result<Vec<Vec<u8>>, NlError> {
    Ok(execute(msg_type, NLM_F_REQUEST | NLM_F_DUMP, fixed, &[], reply)?.into_iter().map(|(_, p)| p).collect())
}

/// rtnetlink in the calling process's network namespace.
#[derive(Debug, Default)]
pub struct NetlinkRouting;

impl RoutingNetlink for NetlinkRouting {
    type Slot = InstanceSlot;
    type Mutex = InstanceMutex;

    fn acquire_routing_slot(&mut self) -> Result<InstanceSlot, SlotError> {
        acquire_instance_slot(&|slot| instance_slot_name(ROUTING_SLOT_BASE, slot))
    }

    fn acquire_allocation_mutex(&mut self) -> Result<InstanceMutex, String> {
        acquire_instance_mutex("tc-routing", DEFAULT_INSTANCE_MUTEX_TIMEOUT)
    }

    fn loopback_index(&mut self) -> Result<i32, NlError> {
        link_by_name("lo").map(|(index, _)| index)
    }

    fn route_list(&mut self, family: u8, table: u32) -> Result<Vec<PolicyRoute>, NlError> {
        let mut fixed = [0u8; RTMSG_LEN];
        fixed[0] = family;
        let routes = dump(RTM_GETROUTE, RTM_NEWROUTE, &fixed)?.iter().filter_map(|p| parse_policy_route(p)).collect();
        Ok(filter_routes(routes, table))
    }

    fn rule_list(&mut self, family: u8) -> Result<Vec<ListedRule>, NlError> {
        listed_rules(&self.rule_dump(family)?)
    }

    fn rule_dump(&mut self, family: u8) -> Result<Vec<Vec<u8>>, NlError> {
        let mut fixed = [0u8; IFINFOMSG_LEN];
        fixed[0] = family;
        dump(RTM_GETRULE, RTM_NEWRULE, &fixed)
    }

    fn route_add(&mut self, route: &PolicyRoute) -> Result<(), NlError> {
        let (m, attrs) = route_request(route);
        send(RTM_NEWROUTE, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, &m, &attrs).map(|_| ())
    }

    fn route_del(&mut self, route: &PolicyRoute) -> Result<(), NlError> {
        let (m, attrs) = route_request(route);
        send(RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK, &m, &attrs).map(|_| ())
    }

    fn rule_add(&mut self, rule: &PolicyRule) -> Result<(), NlError> {
        let (h, attrs) = rule_request(rule);
        send(RTM_NEWRULE, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, &h, &attrs).map(|_| ())
    }

    fn rule_del(&mut self, rule: &PolicyRule) -> Result<(), NlError> {
        let (h, attrs) = rule_request(rule);
        send(RTM_DELRULE, NLM_F_REQUEST | NLM_F_ACK, &h, &attrs).map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::*;
    use crate::routing::{tc_policy_routes_for_table, AF_INET, AF_INET6, RTN_LOCAL, RTPROT_STATIC, RT_SCOPE_HOST};

    fn attr(t: u16, d: &[u8]) -> Vec<u8> {
        let mut v = ((4 + d.len()) as u16).to_ne_bytes().to_vec();
        v.extend_from_slice(&t.to_ne_bytes());
        v.extend_from_slice(d);
        v.resize((v.len() + 3) & !3, 0);
        v
    }

    /// NL1 (route_linux.go prepareRouteReq)
    #[test]
    fn route_request_layout() {
        let r = &tc_policy_routes_for_table(1, AF_INET, 2027)[1];
        let (m, attrs) = route_request(r);
        assert_eq!(m, [AF_INET, 1, 0, 0, 0, RTPROT_STATIC, RT_SCOPE_HOST, RTN_LOCAL, 0, 0, 0, 0]);
        assert_eq!(
            attrs,
            vec![
                (RTA_DST, vec![128, 0, 0, 0]),
                (RTA_TABLE, 2027u32.to_ne_bytes().to_vec()),
                (RTA_OIF, 1u32.to_ne_bytes().to_vec())
            ]
        );
        let mut small = r.clone();
        small.table = 100;
        let (m, attrs) = route_request(&small);
        assert_eq!(m[4], 100);
        assert!(!attrs.iter().any(|(t, _)| *t == RTA_TABLE));
        let r6 = &tc_policy_routes_for_table(1, AF_INET6, 2027)[1];
        let (m, attrs) = route_request(r6);
        assert_eq!((m[0], m[1], m[6]), (AF_INET6, 1, 0));
        assert_eq!(attrs[0].1, Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0).octets().to_vec());
    }

    /// NL2 (route_linux.go:1049-1109): decode, cloned dropped, RTA_TABLE wins, filter
    #[test]
    fn route_dump_decode_and_filter() {
        let mut p = vec![AF_INET, 1, 0, 0, 0, RTPROT_STATIC, RT_SCOPE_HOST, RTN_LOCAL, 0, 0, 0, 0];
        p.extend(attr(RTA_DST, &[128, 0, 0, 1]));
        p.extend(attr(RTA_TABLE, &2027u32.to_ne_bytes()));
        p.extend(attr(RTA_OIF, &1u32.to_ne_bytes()));
        let r = parse_policy_route(&p).unwrap();
        assert_eq!(r, tc_policy_routes_for_table(1, AF_INET, 2027)[1], "the destination is masked");
        let mut cloned = p.clone();
        cloned[8..12].copy_from_slice(&RTM_F_CLONED.to_ne_bytes());
        assert!(parse_policy_route(&cloned).is_none());
        let other = PolicyRoute { table: 254, ..r.clone() };
        assert_eq!(filter_routes(vec![r.clone(), other.clone()], 2027), vec![r.clone()]);
        assert_eq!(filter_routes(vec![r.clone(), other.clone()], 0).len(), 2);
        // a mapped address in an IPv6 route has no destination (routeDestination)
        assert_eq!(route_destination(&Ipv4Addr::new(10, 0, 0, 1).to_ipv6_mapped().octets(), 128), None);
        assert_eq!(route_destination(&[10, 1, 2, 3], 8), Some((IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8)));
    }

    /// NL3 (rule_linux.go ruleHandle)
    #[test]
    fn rule_request_layout() {
        let rule = PolicyRule { family: AF_INET, mark: 1 << 29, table: 2027, priority: 8999 };
        let (h, attrs) = rule_request(&rule);
        assert_eq!(h, [AF_INET, 0, 0, 0, 0, RTPROT_BOOT, 0, FR_ACT_TO_TBL, 0, 0, 0, 0]);
        let types: Vec<u16> = attrs.iter().map(|(t, _)| *t).collect();
        assert_eq!(types, vec![FRA_PRIORITY, FRA_FWMARK, FRA_FWMASK, FRA_TABLE]);
        assert_eq!(attrs[1].1, (1u32 << 29).to_ne_bytes().to_vec());
        assert_eq!(attrs[2].1, attrs[1].1, "mask = mark");
        let (h, _) = rule_request(&PolicyRule { table: 200, ..rule });
        assert_eq!(h[4], 200);
    }

    /// NL4 (RuleListFiltered)
    #[test]
    fn listed_rule_decode() {
        let mut p = vec![AF_INET, 0, 0, 0, 254, 0, 0, FR_ACT_TO_TBL, 0, 0, 0, 0];
        assert_eq!(parse_listed_rule(&p), Ok(Some(ListedRule { table: 254, priority: -1, mark: None, mask: None })));
        p.extend(attr(FRA_PRIORITY, &32766u32.to_ne_bytes()));
        p.extend(attr(FRA_FWMARK, &0x10u32.to_ne_bytes()));
        p.extend(attr(FRA_TABLE, &3000u32.to_ne_bytes()));
        assert_eq!(
            parse_listed_rule(&p),
            Ok(Some(ListedRule { table: 3000, priority: 32766, mark: Some(0x10), mask: None }))
        );
        assert_eq!(parse_listed_rule(&p[..8]), Ok(None));
    }

    /// NL6 (nl/nl_linux.go:482-610): the rule and route dumps run through `Execute` against this
    /// host's kernel and collect only their reply type (`--ignored`, as the N5f link test).
    #[test]
    #[ignore]
    fn dumps_through_execute() {
        let mut nl = NetlinkRouting;
        let rules = nl.rule_dump(AF_INET).unwrap();
        assert!(!rules.is_empty(), "the kernel always has the local / main / default rules");
        let listed = listed_rules(&rules).unwrap();
        assert!(listed.iter().any(|r| r.table == 255), "the local table rule");
        let routes = nl.route_list(AF_INET, 255).unwrap();
        assert!(!routes.is_empty(), "the local table has the loopback routes");
    }

    /// NL5 (rule_linux.go:213-216): a malformed attribute block fails the whole list
    #[test]
    fn listed_rules_fail_on_a_malformed_attribute_block() {
        let good = vec![AF_INET, 0, 0, 0, 254, 0, 0, FR_ACT_TO_TBL, 0, 0, 0, 0];
        let mut bad = good.clone();
        // an attribute claiming more bytes than the message has
        bad.extend([12u8, 0, FRA_TABLE as u8, 0, 1, 0, 0, 0]);
        assert_eq!(listed_rules(&[good.clone(), good.clone()]).unwrap().len(), 2);
        assert_eq!(listed_rules(&[good.clone(), bad.clone(), good]).unwrap_err().errno, Some(libc::EINVAL));
        // a length below the header is malformed as well
        let mut short = vec![AF_INET, 0, 0, 0, 254, 0, 0, FR_ACT_TO_TBL, 0, 0, 0, 0];
        short.extend([2u8, 0, 0, 0]);
        assert!(parse_listed_rule(&short).is_err());
    }
}
