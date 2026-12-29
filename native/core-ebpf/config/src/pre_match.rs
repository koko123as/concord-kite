//! Route-rule pre-match: sing-box `protocol/ebpf/pre_match.go` (`compilePacketPolicy`,
//! `packetPolicy.addPorts`, `packetPolicy.apply`) and `route/rule/static_packet.go`
//! (`StaticPacketConditions`).
//!
//! Upstream compiles only an ordered prefix of the route rules: rules made of static packet conditions
//! only, stopping at the first rule that cannot be decided statically. The algorithm is ported as pure
//! functions over an abstract rule description ([`PreMatchRule`]), so it is independent of the rule
//! language.
//!
//! kite / concord (user decision 2026-12-30, "as NetProxy"): concord's outbound mode (rule / global /
//! direct) plays the part of NetProxy's fixed first route rule `clash_mode: Direct → direct`, which is
//! not a static packet condition, so the pre-match stops at it. Applied to concord the prefix is
//! therefore always empty ([`concord_route_rules`] / [`compile_concord_packet_policy`]); early bypass
//! comes only from the inbound's own options (private addresses, bypass rule-sets, bypass ports). Mode
//! changes need no recompilation.
use std::collections::HashSet;

use crate::config::parse_shared_mac_addresses;
use crate::consts::{PROTOCOL_TCP, PROTOCOL_UDP, TC_POLICY_PORT_CAPACITY};
use crate::policy::{ActionScope, CidrDecision, Decision, MacAddress, MacDecision, PortDecision};
use crate::prefix::{is_public_addr, Prefix};

/// sing-box `route/rule/static_packet.go::StaticPacketMatch`
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct StaticPacketMatch {
    pub tcp: bool,
    pub udp: bool,
    pub ports: Vec<(u16, u16)>,
    pub destination: Vec<Prefix>,
    pub private: bool,
    pub source: Vec<Prefix>,
    pub source_mac: Vec<String>,
    pub rule_sets: Vec<String>,
}

/// One item of a compiled default rule (the sing-box rule item types `StaticPacketConditions` knows;
/// everything else is `Other`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum RuleItem {
    /// `InboundItem`
    Inbound(Vec<String>),
    /// `NetworkItem`: "tcp" / "udp"
    Network(Vec<String>),
    /// `PortItem`
    Port { source: bool, ports: Vec<u16> },
    /// `PortRangeItem`
    PortRange { source: bool, ranges: Vec<(u16, u16)> },
    /// `IPCIDRItem` (prefixes = its IP set's canonical prefixes)
    IpCidr { source: bool, prefixes: Vec<Prefix> },
    /// `IPIsPrivateItem`
    IpIsPrivate { source: bool },
    /// `SourceMACAddressItem`
    SourceMac(Vec<String>),
    /// `RuleSetItem`
    RuleSet { ip_cidr_match_source: bool, sets: Vec<String> },
    /// any other condition (domain, process, uid, sniff result, …)
    Other,
}

/// The shape of a route rule as far as the pre-match is concerned.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum RuleShape {
    /// `*DefaultRule`
    Default { invert: bool, items: Vec<RuleItem> },
    /// logical rules and anything else
    Other,
}

/// sing-box `route/rule/static_packet.go::StaticPacketConditions`: (match, known). `known == false`
/// means the rule may match and needs normal routing; a known match with neither network cannot affect
/// TCP or UDP on this inbound.
pub fn static_packet_conditions(rule: &RuleShape, inbound: &str) -> (StaticPacketMatch, bool) {
    let RuleShape::Default { invert: false, items } = rule else {
        return (StaticPacketMatch::default(), false);
    };
    let mut m = StaticPacketMatch { tcp: true, udp: true, ..Default::default() };
    for item in items {
        match item {
            RuleItem::Inbound(list) => {
                if !list.iter().any(|i| i == inbound) {
                    return (StaticPacketMatch::default(), true);
                }
            }
            RuleItem::Network(list) => {
                m.tcp = list.iter().any(|n| n == "tcp");
                m.udp = list.iter().any(|n| n == "udp");
            }
            _ => {}
        }
    }
    if !m.tcp && !m.udp {
        return (m, true);
    }
    for item in items {
        match item {
            RuleItem::Inbound(_) | RuleItem::Network(_) => {}
            RuleItem::Port { source, ports } => {
                if *source {
                    return (m, false);
                }
                m.ports.extend(ports.iter().map(|&p| (p, p)));
            }
            RuleItem::PortRange { source, ranges } => {
                if *source {
                    return (m, false);
                }
                m.ports.extend_from_slice(ranges);
            }
            RuleItem::IpCidr { source, prefixes } => {
                if *source {
                    m.source = prefixes.clone();
                } else {
                    m.destination = prefixes.clone();
                }
            }
            RuleItem::IpIsPrivate { source } => {
                if *source {
                    return (m, false);
                }
                m.private = true;
            }
            RuleItem::SourceMac(a) => m.source_mac = a.clone(),
            RuleItem::RuleSet { ip_cidr_match_source, sets } => {
                if *ip_cidr_match_source || sets.is_empty() {
                    return (m, false);
                }
                m.rule_sets = sets.clone();
            }
            RuleItem::Other => return (m, false),
        }
    }
    let groups = [
        !m.ports.is_empty(),
        !m.source.is_empty(),
        !m.source_mac.is_empty(),
        !m.destination.is_empty() || m.private,
        !m.rule_sets.is_empty(),
    ]
    .iter()
    .filter(|x| **x)
    .count();
    let known = groups == 1;
    (m, known)
}

/// The rule action as far as the pre-match is concerned.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum RuleAction {
    /// sing-box `RuleActionBypass` (with whether it names an outbound or overrides address / port)
    Bypass { outbound: bool, override_address: bool, override_port: bool },
    /// sing-box `RuleActionReject` (whether `method` is `drop`)
    Reject { drop: bool },
    /// any other action (route, sniff, hijack-dns, …)
    Other,
}

/// One route rule for the pre-match.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PreMatchRule {
    pub disabled: bool,
    pub shape: RuleShape,
    pub action: RuleAction,
}

impl PreMatchRule {
    /// A rule that is never a static packet condition: the pre-match stops at it.
    pub fn barrier() -> Self {
        PreMatchRule { disabled: false, shape: RuleShape::Other, action: RuleAction::Other }
    }
}

/// sing-box `protocol/ebpf/pre_match.go::packetPolicy`
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct PacketPolicy {
    pub ports: Vec<PortDecision>,
    pub port_ends: Vec<usize>,
    pub destinations: Vec<Prefix>,
    pub sources: Vec<Prefix>,
    pub source_mac: Vec<MacAddress>,
    /// referenced rule-set names
    pub sets: Vec<String>,
}

/// sing-box `protocol/ebpf/action_policy.go::eBPFPrivateDestinationPrefixes`
pub const EBPF_PRIVATE_DESTINATION_PREFIXES: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "::/128",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

/// sing-box `protocol/ebpf/pre_match.go::compilePacketPolicy`
pub fn compile_packet_policy(rules: &[PreMatchRule], tag: &str, tcp: bool, udp: bool) -> PacketPolicy {
    let mut p = PacketPolicy::default();
    let mut has_drop = false;
    for rule in rules {
        if rule.disabled {
            continue;
        }
        let (m, ok) = static_packet_conditions(&rule.shape, tag);
        if !ok {
            break;
        }
        if !(tcp && m.tcp || udp && m.udp) {
            continue;
        }
        let mut drop = false;
        match rule.action {
            RuleAction::Bypass { outbound, override_address, override_port } => {
                if outbound || override_address || override_port {
                    return p;
                }
            }
            RuleAction::Reject { drop: method_drop } => {
                // Only an explicit silent drop equals TC_ACT_SHOT; source conditions and mutable sets
                // may not be representable on every active path.
                if !method_drop || m.ports.is_empty() || p.sets.len() + p.sources.len() + p.source_mac.len() != 0 {
                    return p;
                }
                drop = true;
                has_drop = true;
            }
            RuleAction::Other => return p,
        }
        if !m.ports.is_empty() {
            if !p.add_ports(&m, tcp, udp, drop) {
                break;
            }
            continue;
        }
        // Destination pass prefixes precede selected port drops in the kernel.
        if has_drop {
            break;
        }
        // The prefix maps have no protocol dimension.
        if tcp && !m.tcp || udp && !m.udp {
            break;
        }
        p.destinations.extend_from_slice(&m.destination);
        if m.private {
            // the inbound's private list is broader than ip_is_private
            for s in EBPF_PRIVATE_DESTINATION_PREFIXES {
                let prefix = Prefix::must(s);
                let a = prefix.addr();
                if !is_public_addr(&a) && a != std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED) {
                    p.destinations.push(prefix);
                }
            }
        }
        p.sources.extend_from_slice(&m.source);
        if !m.source_mac.is_empty() {
            match parse_shared_mac_addresses("source-mac-address", &m.source_mac) {
                Ok(a) => p.source_mac.extend(a),
                Err(_) => break,
            }
        }
        p.sets.extend(m.rule_sets.iter().cloned());
    }
    p
}

impl PacketPolicy {
    /// sing-box `protocol/ebpf/pre_match.go::packetPolicy.addPorts`
    fn add_ports(&mut self, m: &StaticPacketMatch, tcp: bool, udp: bool, drop: bool) -> bool {
        let start = self.ports.len();
        let action = if drop { Decision::INTERCEPT } else { Decision::PASS };
        for &(lo, hi) in &m.ports {
            let mut n = lo.max(1) as u32;
            while n <= hi as u32 {
                // inbound DNS policy owns port 53 on both transports
                if n != 53 {
                    let d = |protocol| PortDecision {
                        protocol,
                        port: n as u16,
                        action,
                        after_selectors: false,
                        drop_if_selected: drop,
                    };
                    if tcp && m.tcp {
                        self.ports.push(d(PROTOCOL_TCP));
                    }
                    if udp && m.udp {
                        self.ports.push(d(PROTOCOL_UDP));
                    }
                    if self.ports.len() > TC_POLICY_PORT_CAPACITY {
                        self.ports.truncate(start);
                        return false;
                    }
                }
                n += 1;
            }
        }
        if self.ports.len() != start {
            self.port_ends.push(self.ports.len());
        }
        true
    }

    /// sing-box `protocol/ebpf/pre_match.go::packetPolicy.apply`
    pub fn apply(&self, scope: &mut ActionScope, shared: bool, tc: bool) {
        for prefix in &self.destinations {
            scope.destination_cidr.push(CidrDecision::new(*prefix, Decision::PASS));
        }
        if shared {
            for mac in &self.source_mac {
                scope.source_mac.push(MacDecision { address: *mac, action: Decision::PASS });
            }
            for prefix in &self.sources {
                scope.source_cidr.push(CidrDecision::new(*prefix, Decision::PASS));
            }
        }
        if self.ports.is_empty() {
            return;
        }
        let mut seen: HashSet<(u8, u16)> = scope.destination_port.iter().map(|e| (e.protocol, e.port)).collect();
        let mut start = 0;
        for &end in &self.port_ends {
            let before = scope.destination_port.len();
            for entry in &self.ports[start..end] {
                let k = (entry.protocol, entry.port);
                if seen.contains(&k) {
                    continue;
                }
                // a skipped drop on cgroup must still shadow later bypasses
                seen.insert(k);
                if !tc && entry.drop_if_selected {
                    continue;
                }
                // keep earlier rules intact; never split a range or a TCP/UDP pair
                if scope.destination_port.len() >= TC_POLICY_PORT_CAPACITY {
                    scope.destination_port.truncate(before);
                    return;
                }
                scope.destination_port.push(*entry);
            }
            start = end;
        }
    }
}

/// kite: concord's route rules as the pre-match sees them. The outbound mode comes first and is a
/// barrier (see the module documentation), so nothing after it is ever examined.
pub fn concord_route_rules() -> Vec<PreMatchRule> {
    vec![PreMatchRule::barrier()]
}

/// kite: the pre-match compiled for concord, always the empty prefix.
pub fn compile_concord_packet_policy(tcp: bool, udp: bool) -> PacketPolicy {
    compile_packet_policy(&concord_route_rules(), crate::consts::LISTENER_NAME, tcp, udp)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn p(s: &str) -> Prefix {
        Prefix::must(s)
    }
    fn rule(items: Vec<RuleItem>, action: RuleAction) -> PreMatchRule {
        PreMatchRule { disabled: false, shape: RuleShape::Default { invert: false, items }, action }
    }
    pub fn bypass() -> RuleAction {
        RuleAction::Bypass { outbound: false, override_address: false, override_port: false }
    }
    fn drop() -> RuleAction {
        RuleAction::Reject { drop: true }
    }
    fn port(ports: &[u16]) -> RuleItem {
        RuleItem::Port { source: false, ports: ports.to_vec() }
    }
    fn net(n: &str) -> RuleItem {
        RuleItem::Network(vec![n.into()])
    }
    fn cidr(s: &str) -> RuleItem {
        RuleItem::IpCidr { source: false, prefixes: vec![p(s)] }
    }

    /// The upstream test's rules: `{"inbound":"another","action":"reject"}`,
    /// `{"inbound":"in","ip_cidr":"203.0.113.0/24","action":"bypass"}`,
    /// `{"network":"udp","port":[53,443],"port_range":"65534:65535","action":"bypass"}`,
    /// `{"source_ip_cidr":"192.0.2.0/24","action":"bypass"}`, `{"action":"sniff"}`,
    /// `{"port":123,"action":"bypass"}`.
    pub fn static_packet_bypass_rules() -> Vec<PreMatchRule> {
        vec![
            rule(vec![RuleItem::Inbound(vec!["another".into()])], RuleAction::Reject { drop: false }),
            rule(vec![RuleItem::Inbound(vec!["in".into()]), cidr("203.0.113.0/24")], bypass()),
            rule(
                vec![net("udp"), port(&[53, 443]), RuleItem::PortRange { source: false, ranges: vec![(65534, 65535)] }],
                bypass(),
            ),
            rule(vec![RuleItem::IpCidr { source: true, prefixes: vec![p("192.0.2.0/24")] }], bypass()),
            rule(vec![], RuleAction::Other),
            rule(vec![port(&[123])], bypass()),
        ]
    }

    // sing-box protocol/ebpf/pre_match_test.go::TestStaticPacketBypass (the LPM / FakeIP part is in
    // action_policy.rs::test_static_packet_bypass_needs_lpm)
    #[test]
    fn test_static_packet_bypass() {
        let pp = compile_packet_policy(&static_packet_bypass_rules(), "in", true, true);
        assert_eq!(pp.destinations, vec![p("203.0.113.0/24")]);
        assert_eq!(pp.ports.len(), 3);
        for port in &pp.ports {
            assert_eq!(port.protocol, PROTOCOL_UDP);
            assert_eq!(port.action, Decision::PASS);
            assert!([443, 65534, 65535].contains(&port.port));
        }
        let (mut local, mut shared) = (ActionScope::default(), ActionScope::default());
        pp.apply(&mut local, false, false);
        pp.apply(&mut shared, true, true);
        assert!(local.source_cidr.is_empty());
        assert_eq!(shared.source_cidr.len(), 1);
    }

    // sing-box protocol/ebpf/pre_match_test.go::TestStaticPacketBarrier
    #[test]
    fn test_static_packet_barrier() {
        let firsts = vec![
            // domain_suffix → route
            rule(vec![RuleItem::Other], RuleAction::Other),
            // ip_cidr + port: two groups
            rule(vec![cidr("192.0.2.0/24"), port(&[443])], bypass()),
            // ip_cidr on udp only: the prefix maps have no protocol dimension
            rule(vec![cidr("192.0.2.0/24"), net("udp")], bypass()),
            // invert
            PreMatchRule {
                disabled: false,
                shape: RuleShape::Default { invert: true, items: vec![port(&[80])] },
                action: bypass(),
            },
            // override_port
            rule(
                vec![port(&[80])],
                RuleAction::Bypass { outbound: false, override_address: false, override_port: true },
            ),
            // outbound
            rule(
                vec![port(&[80])],
                RuleAction::Bypass { outbound: true, override_address: false, override_port: false },
            ),
            // the whole port range exceeds the port capacity
            rule(vec![RuleItem::PortRange { source: false, ranges: vec![(1, 65535)] }], bypass()),
            // sniff
            rule(vec![], RuleAction::Other),
            // logical rule
            PreMatchRule { disabled: false, shape: RuleShape::Other, action: bypass() },
        ];
        for first in firsts {
            let rules = vec![first.clone(), rule(vec![port(&[443])], bypass())];
            let pp = compile_packet_policy(&rules, "in", true, true);
            assert!(pp.ports.is_empty(), "{first:?}");
            assert!(pp.destinations.is_empty(), "{first:?}");
        }
    }

    // sing-box protocol/ebpf/pre_match_test.go::TestStaticPacketRuleSet (the compile part: the rule-set
    // reference is collected; StaticDestinationPrefixes on the set contents belongs to B1g)
    #[test]
    fn test_static_packet_rule_set() {
        let rules =
            vec![rule(vec![RuleItem::RuleSet { ip_cidr_match_source: false, sets: vec!["geo".into()] }], bypass())];
        let pp = compile_packet_policy(&rules, "in", true, true);
        assert_eq!(pp.sets, ["geo"]);
        let rules =
            vec![rule(vec![RuleItem::RuleSet { ip_cidr_match_source: true, sets: vec!["geo".into()] }], bypass())];
        assert!(compile_packet_policy(&rules, "in", true, true).sets.is_empty());
    }

    // sing-box protocol/ebpf/pre_match_test.go::TestStaticPacketPortOrder
    #[test]
    fn test_static_packet_port_order() {
        let drop_rule = rule(vec![net("udp"), port(&[443])], drop());
        let pass_rule = rule(vec![port(&[443])], bypass());
        for (first, second, want_drop) in [(drop_rule.clone(), pass_rule.clone(), true), (pass_rule, drop_rule, false)]
        {
            let pp =
                compile_packet_policy(&[first, second, rule(vec![cidr("203.0.113.0/24")], bypass())], "in", true, true);
            assert!(pp.destinations.is_empty());
            // planes: cgroup (local, no TC), socket_assign (local, TC), packet_rewrite (shared, TC)
            for (shared, tc, cgroup) in [(false, false, true), (false, true, false), (true, true, false)] {
                let mut scope = ActionScope::default();
                pp.apply(&mut scope, shared, tc);
                let (mut tcp, mut udp) = (0, 0);
                for port in &scope.destination_port {
                    if port.protocol == PROTOCOL_TCP {
                        tcp += 1;
                        assert!(!port.drop_if_selected);
                    } else {
                        udp += 1;
                        assert_eq!(port.drop_if_selected, want_drop);
                    }
                }
                assert_eq!(tcp, 1);
                if cgroup && want_drop {
                    assert_eq!(udp, 0);
                } else {
                    assert_eq!(udp, 1);
                }
            }
        }
    }

    // sing-box protocol/ebpf/pre_match_test.go::TestStaticPacketDropBoundaries
    #[test]
    fn test_static_packet_drop_boundaries() {
        for r in [
            rule(vec![port(&[443])], RuleAction::Reject { drop: false }),
            // no_drop (default reject method)
            rule(vec![port(&[443])], RuleAction::Reject { drop: false }),
            // port + domain
            rule(vec![port(&[443]), RuleItem::Other], drop()),
            // port 53 only: owned by the DNS policy
            rule(vec![port(&[53])], drop()),
        ] {
            assert!(compile_packet_policy(&[r.clone()], "in", true, true).ports.is_empty(), "{r:?}");
        }
        let pp = compile_packet_policy(&[rule(vec![port(&[443])], drop())], "in", true, true);
        let mut scope = ActionScope {
            destination_port: vec![PortDecision {
                protocol: PROTOCOL_TCP,
                port: 443,
                action: Decision::PASS,
                ..Default::default()
            }],
            ..Default::default()
        };
        pp.apply(&mut scope, false, true);
        assert_eq!(scope.destination_port.len(), 2);
        assert!(!scope.destination_port[0].drop_if_selected);
        assert!(scope.destination_port[1].drop_if_selected);
    }

    // sing-box protocol/ebpf/pre_match_test.go::TestStaticPacketCapacityKeepsWholeRules
    #[test]
    fn test_static_packet_capacity_keeps_whole_rules() {
        let pp = compile_packet_policy(
            &[
                rule(vec![net("tcp"), port(&[80])], bypass()),
                rule(vec![RuleItem::PortRange { source: false, ranges: vec![(443, 444)] }], drop()),
                rule(vec![port(&[8080])], bypass()),
            ],
            "in",
            true,
            true,
        );
        let mut scope = ActionScope::default();
        for n in 0..(TC_POLICY_PORT_CAPACITY - 4) {
            scope.destination_port.push(PortDecision {
                protocol: PROTOCOL_UDP,
                port: (10000 + n) as u16,
                action: Decision::PASS,
                ..Default::default()
            });
        }
        pp.apply(&mut scope, false, true);
        assert_eq!(scope.destination_port.len(), TC_POLICY_PORT_CAPACITY - 3);
        assert_eq!(scope.destination_port.last().unwrap().port, 80);
    }

    #[test]
    fn disabled_rules_are_skipped_and_private_expands() {
        let mut first = PreMatchRule::barrier();
        first.disabled = true;
        let pp = compile_packet_policy(
            &[first, rule(vec![RuleItem::IpIsPrivate { source: false }], bypass())],
            "in",
            true,
            true,
        );
        let got: Vec<String> = pp.destinations.iter().map(|p| p.to_string()).collect();
        // 0.0.0.0/8 and the public 100.64.0.0/10 are left out (upstream N.IsPublicAddr filter)
        assert_eq!(
            got,
            [
                "10.0.0.0/8",
                "127.0.0.0/8",
                "169.254.0.0/16",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "224.0.0.0/4",
                "::/128",
                "::1/128",
                "fc00::/7",
                "fe80::/10",
                "ff00::/8"
            ]
        );
    }

    // kite: applied to concord the prefix is always empty (decision 2026-12-30)
    #[test]
    fn concord_pre_match_is_empty() {
        for (tcp, udp) in [(true, true), (true, false), (false, true)] {
            assert_eq!(compile_concord_packet_policy(tcp, udp), PacketPolicy::default());
        }
        // whatever static rules follow the mode barrier are never reached
        let mut rules = concord_route_rules();
        rules.extend(static_packet_bypass_rules());
        assert_eq!(compile_packet_policy(&rules, "in", true, true), PacketPolicy::default());
    }
}
