//! sing-box `protocol/ebpf/action_policy.go`: turns the inbound's include/exclude, private-address,
//! FakeIP, bypass-exclude, DNS-mode and port semantics into final sing-ebpf actions
//! (`policy::ActionPolicy`), then `policy::compile_action_policy`. Plus the pure
//! `lifecycle_start.go::needsLPMPolicy` and the data-plane selectors of `inbound.go`.
use crate::config::{
    DataPlaneKind, DataPlanePlan, LocalUidPolicy, PortRange, DNS_MODE_HIJACK, DNS_MODE_OFF, DNS_MODE_RESPECT_POLICY,
};
use crate::consts::{PROTOCOL_TCP, PROTOCOL_UDP};
use crate::policy::{
    compile_action_policy, subtract_uid_ranges, ActionPolicy, ActionScope, CidrDecision, CompiledPolicy, Decision,
    MacAddress, MacDecision, PortDecision, UidDecision,
};
use crate::prefix::{IpSetBuilder, Prefix};
use crate::{Error, Result};

/// e04d310 `action_policy.go:99-116` `eBPFPrivateDestinationPrefixes`: the data-plane safety/private
/// ranges as final pass decisions.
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

/// The `Inbound` fields the policy compiler reads (sing-box `protocol/ebpf/inbound.go::Inbound`).
#[derive(Clone, Debug, Default)]
pub struct PolicyInputs {
    pub data_planes: DataPlanePlan,
    pub enable_tcp: bool,
    pub enable_udp: bool,
    pub local_dns_mode: String,
    pub shared_dns_mode: String,
    pub local_ipv6: bool,
    pub shared_ipv6: bool,
    pub local_policy: LocalUidPolicy,
    pub shared_bypass_private: bool,
    pub local_bypass_port: Vec<PortRange>,
    pub shared_bypass_port: Vec<PortRange>,
    pub local_bypass_exclude: Vec<Prefix>,
    pub shared_bypass_exclude: Vec<Prefix>,
    pub shared_include_source_cidr: Vec<Prefix>,
    pub shared_exclude_source_cidr: Vec<Prefix>,
    pub shared_include_mac: Vec<MacAddress>,
    pub shared_exclude_mac: Vec<MacAddress>,
    pub fakeip_v4: Option<Prefix>,
    pub fakeip_v6: Option<Prefix>,
    pub fakeip_icmp_reply: bool,
    pub local_has_rule_sets: bool,
    pub shared_has_rule_sets: bool,
}

/// e04d310 `action_policy.go:118-171` `compileActionPolicy`'s results: the compiled policy it
/// returns and the two scopes' initial destinations it stores on the inbound
/// (`i.localInitialDestinations` / `i.sharedInitialDestinations`, :168-169), which the bypass rule
/// sets start from (inbound_policy.go:71-76).
#[derive(Clone, Debug, Default)]
pub struct CompiledActionPolicy {
    pub compiled: CompiledPolicy,
    pub local_initial_destinations: Vec<CidrDecision>,
    pub shared_initial_destinations: Vec<CidrDecision>,
}

impl PolicyInputs {
    /// sing-box `inbound.go::Inbound.localSocketAssignEnabled`
    pub fn local_socket_assign_enabled(&self) -> bool {
        self.data_planes.local == DataPlaneKind::SocketAssign
    }
    /// sing-box `inbound.go::Inbound.localCgroupEnabled`
    pub fn local_cgroup_enabled(&self) -> bool {
        self.data_planes.local == DataPlaneKind::Cgroup
    }
    /// sing-box `inbound.go::Inbound.sharedSocketAssignEnabled`
    pub fn shared_socket_assign_enabled(&self) -> bool {
        self.data_planes.shared == DataPlaneKind::SocketAssign
    }
    /// sing-box `inbound.go::Inbound.sharedRewriteEnabled`
    pub fn shared_rewrite_enabled(&self) -> bool {
        self.data_planes.shared == DataPlaneKind::PacketRewrite
    }
    /// sing-box `inbound.go::Inbound.socketAssignIPv6Enabled`
    pub fn socket_assign_ipv6_enabled(&self) -> bool {
        self.local_socket_assign_enabled() && self.local_ipv6 || self.shared_socket_assign_enabled() && self.shared_ipv6
    }

    /// sing-box `action_policy.go::Inbound.compileProcessUIDPolicy`
    pub fn compile_process_uid_policy(&self) -> (Vec<UidDecision>, Decision) {
        if self.local_policy.include_uid_configured {
            let inc = subtract_uid_ranges(&self.local_policy.include_uid, &self.local_policy.exclude_uid);
            let d =
                inc.iter().map(|u| UidDecision { start: u.start, end: u.end, action: Decision::INTERCEPT }).collect();
            return (d, Decision::PASS);
        }
        let d = self
            .local_policy
            .exclude_uid
            .iter()
            .map(|u| UidDecision { start: u.start, end: u.end, action: Decision::PASS })
            .collect();
        (d, Decision::INTERCEPT)
    }

    /// e04d310 `action_policy.go:118-171` `compileActionPolicy`: the scopes from the inbound's own
    /// options only (no pre-match, B4); the initial destinations are the scopes' pass CIDRs
    /// (`destinationPassDecisions`, :168-169), taken before `CompileActionPolicy` (:170).
    pub fn compile_action_policy(&self) -> Result<CompiledActionPolicy> {
        let mut policy = ActionPolicy {
            local: ActionScope { default: Decision::INTERCEPT, ..Default::default() },
            shared: ActionScope { default: Decision::INTERCEPT, ..Default::default() },
        };
        if self.local_policy.include_uid_configured {
            policy.local.default = Decision::PASS;
            for u in &self.local_policy.include_uid {
                policy.local.uid.push(UidDecision { start: u.start, end: u.end, action: Decision::INTERCEPT });
            }
        }
        for u in &self.local_policy.exclude_uid {
            policy.local.uid.push(UidDecision { start: u.start, end: u.end, action: Decision::PASS });
        }
        let (l4, l6) = self.fake_ip_prefixes_for_scope(false);
        append_destination_policy(
            &mut policy.local,
            self.local_policy.bypass_private_address,
            &self.local_bypass_port,
            &self.local_dns_mode,
            l4,
            l6,
            &self.local_bypass_exclude,
            self.enable_tcp,
            self.enable_udp,
        );
        policy.shared.default =
            shared_source_default(self.shared_include_source_cidr.len(), self.shared_include_mac.len());
        for p in &self.shared_include_source_cidr {
            policy.shared.source_cidr.push(CidrDecision::new(*p, Decision::INTERCEPT));
        }
        for p in &self.shared_exclude_source_cidr {
            policy.shared.source_cidr.push(CidrDecision::new(*p, Decision::PASS));
        }
        for a in &self.shared_include_mac {
            policy.shared.source_mac.push(MacDecision { address: *a, action: Decision::INTERCEPT });
        }
        for a in &self.shared_exclude_mac {
            policy.shared.source_mac.push(MacDecision { address: *a, action: Decision::PASS });
        }
        let (s4, s6) = self.fake_ip_prefixes_for_scope(true);
        append_destination_policy(
            &mut policy.shared,
            self.shared_bypass_private,
            &self.shared_bypass_port,
            &self.shared_dns_mode,
            s4,
            s6,
            &self.shared_bypass_exclude,
            self.enable_tcp,
            self.enable_udp,
        );
        let local_initial_destinations = destination_pass_decisions(&policy.local.destination_cidr);
        let shared_initial_destinations = destination_pass_decisions(&policy.shared.destination_cidr);
        Ok(CompiledActionPolicy {
            compiled: compile_action_policy(&policy)?,
            local_initial_destinations,
            shared_initial_destinations,
        })
    }

    /// e04d310 `action_policy.go:173-185` `fakeIPPrefixesForScope`
    pub fn fake_ip_prefixes_for_scope(&self, shared: bool) -> (Option<Prefix>, Option<Prefix>) {
        let enabled = if shared { self.data_planes.shared_enabled() } else { self.data_planes.local_enabled() };
        if !enabled
            || (self.fakeip_v4.is_none() && self.fakeip_v6.is_none())
            || !self.fake_ip_force_intercept_required(shared)
        {
            return (None, None);
        }
        (self.fakeip_v4, self.fakeip_v6)
    }

    /// e04d310 `action_policy.go:187-210` `fakeIPForceInterceptRequired` (`len(ruleSets) > 0` is the
    /// scope's `*_has_rule_sets`)
    pub fn fake_ip_force_intercept_required(&self, shared: bool) -> bool {
        let has_rule_sets = if shared { self.shared_has_rule_sets } else { self.local_has_rule_sets };
        if self.fakeip_v4.is_none() && self.fakeip_v6.is_none() {
            return false;
        }
        if self.fakeip_icmp_reply {
            return true;
        }
        if shared {
            return self.shared_bypass_private
                || !self.shared_include_source_cidr.is_empty()
                || !self.shared_exclude_source_cidr.is_empty()
                || !self.shared_include_mac.is_empty()
                || !self.shared_exclude_mac.is_empty()
                || !self.shared_bypass_port.is_empty()
                || self.shared_dns_mode == DNS_MODE_OFF
                || has_rule_sets;
        }
        self.local_policy.bypass_private_address
            || self.local_policy.include_uid_configured
            || !self.local_policy.exclude_uid.is_empty()
            || !self.local_bypass_port.is_empty()
            || self.local_dns_mode == DNS_MODE_OFF
            || has_rule_sets
    }

    /// sing-box `lifecycle_start.go::Inbound.needsLPMPolicy`
    pub fn needs_lpm_policy(&self) -> bool {
        let (le, se) = (self.data_planes.local_enabled(), self.data_planes.shared_enabled());
        if (le && (!self.local_bypass_exclude.is_empty() || self.local_policy.bypass_private_address))
            || (se && (!self.shared_bypass_exclude.is_empty() || self.shared_bypass_private))
        {
            return true;
        }
        if (le && self.fake_ip_force_intercept_required(false)) || (se && self.fake_ip_force_intercept_required(true)) {
            return true;
        }
        if (self.local_socket_assign_enabled() || self.local_cgroup_enabled())
            && (!self.local_policy.include_uid.is_empty() || !self.local_policy.exclude_uid.is_empty())
        {
            return true;
        }
        if (self.shared_socket_assign_enabled() || self.shared_rewrite_enabled())
            && (!self.shared_include_source_cidr.is_empty() || !self.shared_exclude_source_cidr.is_empty())
        {
            return true;
        }
        self.local_has_rule_sets || self.shared_has_rule_sets
    }
}

/// sing-box `action_policy.go::sharedSourceDefault`
pub fn shared_source_default(include_cidrs: usize, include_macs: usize) -> Decision {
    if include_cidrs > 0 || include_macs > 0 {
        Decision::PASS
    } else {
        Decision::INTERCEPT
    }
}

/// sing-box `action_policy.go::destinationPassDecisions`
pub fn destination_pass_decisions(d: &[CidrDecision]) -> Vec<CidrDecision> {
    d.iter().filter(|x| x.action == Decision::PASS).copied().collect()
}

/// sing-box `inbound_policy.go::Inbound.compileBypassCIDRDecisions`
pub fn compile_bypass_cidr_decisions(prefixes: &[Prefix]) -> Vec<CidrDecision> {
    let mut b = IpSetBuilder::new();
    for p in prefixes {
        b.add_prefix(p.masked());
    }
    b.prefixes().into_iter().map(|p| CidrDecision::new(p, Decision::PASS)).collect()
}

/// sing-box `inbound_policy.go::Inbound.combineDestinationDecisions`
pub fn combine_destination_decisions(stat: &[CidrDecision], dynamic: &[CidrDecision]) -> Result<Vec<CidrDecision>> {
    let mut prefixes = Vec::with_capacity(stat.len() + dynamic.len());
    for d in stat.iter().chain(dynamic) {
        if d.action != Decision::PASS {
            return Err(Error::new("invalid eBPF destination pass decision"));
        }
        prefixes.push(d.prefix);
    }
    Ok(compile_bypass_cidr_decisions(&prefixes))
}

/// sing-box `action_policy.go::appendDestinationPolicy` (shared by local and shared scopes)
#[allow(clippy::too_many_arguments)]
pub fn append_destination_policy(
    scope: &mut ActionScope,
    bypass_private: bool,
    bypass_ports: &[PortRange],
    dns_mode: &str,
    fake_v4: Option<Prefix>,
    fake_v6: Option<Prefix>,
    bypass_exclude: &[Prefix],
    tcp: bool,
    udp: bool,
) {
    if bypass_private {
        for s in EBPF_PRIVATE_DESTINATION_PREFIXES {
            scope.destination_cidr.push(CidrDecision::new(Prefix::must(s), Decision::PASS));
        }
    }
    for p in bypass_exclude {
        scope.destination_cidr.push(CidrDecision::new(*p, Decision::INTERCEPT));
    }
    for p in [fake_v4, fake_v6].into_iter().flatten() {
        scope.destination_cidr.push(CidrDecision::new(p, Decision::INTERCEPT));
    }
    append_port_decisions(scope, bypass_ports, dns_mode, tcp, udp);
}

/// sing-box `action_policy.go::appendPortDecisions`
pub fn append_port_decisions(scope: &mut ActionScope, bypass: &[PortRange], dns_mode: &str, tcp: bool, udp: bool) {
    let d = |protocol, port, action, after| PortDecision {
        protocol,
        port,
        action,
        after_selectors: after,
        drop_if_selected: false,
    };
    for r in bypass {
        for port in r.start..=r.end {
            if port == 53 && dns_mode != DNS_MODE_OFF {
                continue;
            }
            if tcp {
                scope.destination_port.push(d(PROTOCOL_TCP, port, Decision::PASS, false));
            }
            if udp {
                scope.destination_port.push(d(PROTOCOL_UDP, port, Decision::PASS, false));
            }
        }
    }
    if dns_mode == DNS_MODE_HIJACK || dns_mode == DNS_MODE_RESPECT_POLICY {
        let after = dns_mode == DNS_MODE_RESPECT_POLICY;
        if tcp {
            scope.destination_port.push(d(PROTOCOL_TCP, 53, Decision::INTERCEPT, after));
        }
        if udp {
            scope.destination_port.push(d(PROTOCOL_UDP, 53, Decision::INTERCEPT, after));
        }
    } else if dns_mode == DNS_MODE_OFF {
        if tcp {
            scope.destination_port.push(d(PROTOCOL_TCP, 53, Decision::PASS, false));
        }
        if udp {
            scope.destination_port.push(d(PROTOCOL_UDP, 53, Decision::PASS, false));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::new_data_plane_plan;
    use crate::policy::UidRange;

    fn p(s: &str) -> Prefix {
        Prefix::must(s)
    }

    // sing-box protocol/ebpf/action_policy_test.go::TestCompileActionPolicyKeepsDestinationSemanticsInSync
    #[test]
    fn test_compile_action_policy_keeps_destination_semantics_in_sync() {
        let (mut l, mut s) = (ActionScope::default(), ActionScope::default());
        let ports = [PortRange { start: 443, end: 443 }];
        let (f4, f6) = (Some(p("198.18.0.0/15")), Some(p("fd00:eb0f::/48")));
        append_destination_policy(&mut l, true, &ports, DNS_MODE_RESPECT_POLICY, f4, f6, &[], true, true);
        append_destination_policy(&mut s, true, &ports, DNS_MODE_RESPECT_POLICY, f4, f6, &[], true, true);
        assert_eq!(l, s);
    }

    // sing-box protocol/ebpf/action_policy_test.go::TestSharedSourceDefaultPreservesIncludePolicy
    #[test]
    fn test_shared_source_default_preserves_include_policy() {
        assert_eq!(shared_source_default(0, 0), Decision::INTERCEPT);
        assert_eq!(shared_source_default(1, 0), Decision::PASS);
        assert_eq!(shared_source_default(0, 1), Decision::PASS);
        assert_eq!(shared_source_default(1, 1), Decision::PASS);
    }

    // sing-box protocol/ebpf/action_policy_test.go::TestPrivateBypassOptionsRemainIndependent
    #[test]
    fn test_private_bypass_options_remain_independent() {
        for local in [false, true] {
            for shared in [false, true] {
                let mut i = PolicyInputs {
                    shared_bypass_private: shared,
                    enable_tcp: true,
                    enable_udp: true,
                    ..Default::default()
                };
                i.local_policy.bypass_private_address = local;
                let c = i.compile_action_policy().unwrap();
                for (enabled, d) in [(local, &c.local_initial_destinations), (shared, &c.shared_initial_destinations)] {
                    if !enabled {
                        assert!(d.is_empty());
                        continue;
                    }
                    assert_eq!(d.len(), EBPF_PRIVATE_DESTINATION_PREFIXES.len());
                    for (k, s) in EBPF_PRIVATE_DESTINATION_PREFIXES.iter().enumerate() {
                        assert_eq!(d[k], CidrDecision::new(p(s), Decision::PASS));
                    }
                }
            }
        }
    }

    // sing-box protocol/ebpf/action_policy_test.go::TestCompileProcessUIDPolicySubtractsExcludedRanges
    #[test]
    fn test_compile_process_uid_policy_subtracts_excluded_ranges() {
        let mut i = PolicyInputs::default();
        i.local_policy = LocalUidPolicy {
            include_uid_configured: true,
            include_uid: vec![UidRange { start: 1000, end: 1999 }],
            exclude_uid: vec![UidRange { start: 1400, end: 1499 }],
            ..Default::default()
        };
        let (d, def) = i.compile_process_uid_policy();
        assert_eq!(def, Decision::PASS);
        assert_eq!(
            d,
            vec![
                UidDecision { start: 1000, end: 1399, action: Decision::INTERCEPT },
                UidDecision { start: 1500, end: 1999, action: Decision::INTERCEPT }
            ]
        );
    }

    // sing-box protocol/ebpf/action_policy_test.go::TestCompileProcessUIDPolicyUsesExcludeActionsByDefault
    #[test]
    fn test_compile_process_uid_policy_uses_exclude_actions_by_default() {
        let mut i = PolicyInputs::default();
        i.local_policy.exclude_uid = vec![UidRange { start: 10000, end: 10010 }];
        let (d, def) = i.compile_process_uid_policy();
        assert_eq!(def, Decision::INTERCEPT);
        assert!(d.len() == 1 && d[0].action == Decision::PASS);
    }

    // sing-box protocol/ebpf/action_policy_test.go::TestCombineDestinationDecisionsRetainsStaticPasses
    #[test]
    fn test_combine_destination_decisions_retains_static_passes() {
        let c = combine_destination_decisions(
            &[CidrDecision::new(p("192.168.0.0/16"), Decision::PASS)],
            &[CidrDecision::new(p("203.0.113.0/24"), Decision::PASS)],
        )
        .unwrap();
        assert_eq!(c.len(), 2);
    }

    // sing-box protocol/ebpf/action_policy_test.go::TestAppendDestinationPolicyForcesBypassExclude
    #[test]
    fn test_append_destination_policy_forces_bypass_exclude() {
        let mut s = ActionScope::default();
        append_destination_policy(
            &mut s,
            true,
            &[],
            DNS_MODE_RESPECT_POLICY,
            None,
            None,
            &[p("100.64.0.0/10")],
            true,
            true,
        );
        assert!(s.destination_cidr.contains(&CidrDecision::new(p("100.64.0.0/10"), Decision::INTERCEPT)));
    }

    // sing-box protocol/ebpf/action_policy_test.go::TestIndependentForcePrefixesWithFakeIP
    #[test]
    fn test_independent_force_prefixes_with_fakeip() {
        let i = PolicyInputs {
            enable_tcp: true,
            enable_udp: true,
            local_dns_mode: DNS_MODE_RESPECT_POLICY.into(),
            shared_dns_mode: DNS_MODE_RESPECT_POLICY.into(),
            local_bypass_exclude: vec![p("100.64.0.0/10"), p("10.0.0.0/8")],
            shared_bypass_exclude: vec![p("192.168.0.0/16")],
            fakeip_v4: Some(p("198.18.0.0/15")),
            fakeip_v6: Some(p("fd00::/48")),
            ..Default::default()
        };
        i.compile_action_policy().unwrap();
    }

    // sing-box protocol/ebpf/action_policy_test.go::TestPortActionsExplicitlyEncodeDNSStage
    #[test]
    fn test_port_actions_explicitly_encode_dns_stage() {
        for mode in [DNS_MODE_HIJACK, DNS_MODE_RESPECT_POLICY, DNS_MODE_OFF] {
            let mut s = ActionScope::default();
            append_port_decisions(&mut s, &[], mode, true, true);
            assert_eq!(s.destination_port.len(), 2);
            for r in &s.destination_port {
                assert!(r.port == 53 && r.after_selectors == (mode == DNS_MODE_RESPECT_POLICY));
                assert_eq!(r.action == Decision::PASS, mode == DNS_MODE_OFF);
            }
        }
    }

    // B4 (N4): e04d310 action_policy.go:187-210 `fakeIPForceInterceptRequired` has no pre-match
    // terms: without a FakeIP prefix it is false (:188-190, even with the ICMP reply), the ICMP reply
    // alone forces it (:191-193), then exactly the scope's own pass-capable options (:194-209).
    #[test]
    fn b4_fake_ip_force_intercept_required_terms() {
        let none = PolicyInputs { fakeip_icmp_reply: true, ..Default::default() };
        assert!(!none.fake_ip_force_intercept_required(false) && !none.fake_ip_force_intercept_required(true));
        let base = PolicyInputs {
            fakeip_v6: Some(p("fd00:eb0f::/48")),
            local_dns_mode: DNS_MODE_HIJACK.into(),
            shared_dns_mode: DNS_MODE_HIJACK.into(),
            ..Default::default()
        };
        assert!(!base.fake_ip_force_intercept_required(false) && !base.fake_ip_force_intercept_required(true));
        let icmp = PolicyInputs { fakeip_icmp_reply: true, ..base.clone() };
        assert!(icmp.fake_ip_force_intercept_required(false) && icmp.fake_ip_force_intercept_required(true));
        let port = vec![PortRange { start: 443, end: 443 }];
        let shared: Vec<PolicyInputs> = vec![
            PolicyInputs { shared_bypass_private: true, ..base.clone() },
            PolicyInputs { shared_include_source_cidr: vec![p("10.0.0.0/8")], ..base.clone() },
            PolicyInputs { shared_exclude_source_cidr: vec![p("10.0.0.0/8")], ..base.clone() },
            PolicyInputs { shared_include_mac: vec![MacAddress::default()], ..base.clone() },
            PolicyInputs { shared_exclude_mac: vec![MacAddress::default()], ..base.clone() },
            PolicyInputs { shared_bypass_port: port.clone(), ..base.clone() },
            PolicyInputs { shared_dns_mode: DNS_MODE_OFF.into(), ..base.clone() },
            PolicyInputs { shared_has_rule_sets: true, ..base.clone() },
        ];
        for i in &shared {
            assert!(i.fake_ip_force_intercept_required(true) && !i.fake_ip_force_intercept_required(false), "{i:?}");
        }
        let uid = vec![UidRange { start: 1, end: 1 }];
        let local: Vec<PolicyInputs> = vec![
            PolicyInputs {
                local_policy: LocalUidPolicy { bypass_private_address: true, ..Default::default() },
                ..base.clone()
            },
            PolicyInputs {
                local_policy: LocalUidPolicy { include_uid_configured: true, ..Default::default() },
                ..base.clone()
            },
            PolicyInputs { local_policy: LocalUidPolicy { exclude_uid: uid, ..Default::default() }, ..base.clone() },
            PolicyInputs { local_bypass_port: port, ..base.clone() },
            PolicyInputs { local_dns_mode: DNS_MODE_OFF.into(), ..base.clone() },
            PolicyInputs { local_has_rule_sets: true, ..base.clone() },
        ];
        for i in &local {
            assert!(i.fake_ip_force_intercept_required(false) && !i.fake_ip_force_intercept_required(true), "{i:?}");
        }
    }

    // B4 (N4): e04d310 lifecycle_start.go:564-587 `needsLPMPolicy` has no pre-match clause; each
    // remaining clause, gated by the scope's plane.
    #[test]
    fn b4_needs_lpm_policy_clauses() {
        let plane = |le, se| {
            new_data_plane_plan(
                le,
                crate::config::LOCAL_DATA_PLANE_CGROUP,
                se,
                crate::config::SHARED_DATA_PLANE_PACKET_REWRITE,
            )
        };
        let both = PolicyInputs {
            data_planes: plane(true, true),
            local_dns_mode: DNS_MODE_HIJACK.into(),
            shared_dns_mode: DNS_MODE_HIJACK.into(),
            ..Default::default()
        };
        assert!(!both.needs_lpm_policy(), "nothing configured needs no LPM");
        // :565-568 bypass exclude / private, per enabled plane
        let ex = PolicyInputs { local_bypass_exclude: vec![p("1.1.1.1/32")], ..both.clone() };
        assert!(ex.needs_lpm_policy());
        assert!(!PolicyInputs { data_planes: plane(false, true), ..ex }.needs_lpm_policy());
        let sp = PolicyInputs { shared_bypass_private: true, ..both.clone() };
        assert!(sp.needs_lpm_policy());
        assert!(!PolicyInputs { data_planes: plane(true, false), ..sp }.needs_lpm_policy());
        // :569-572 FakeIP force intercept
        let f = PolicyInputs { fakeip_v4: Some(p("198.18.0.0/15")), fakeip_icmp_reply: true, ..both.clone() };
        assert!(f.needs_lpm_policy());
        assert!(!PolicyInputs { data_planes: plane(false, false), ..f }.needs_lpm_policy());
        // :573-576 local UID entries on cgroup / socket_assign
        let u = PolicyInputs {
            local_policy: LocalUidPolicy { exclude_uid: vec![UidRange { start: 1, end: 1 }], ..Default::default() },
            ..both.clone()
        };
        assert!(u.needs_lpm_policy());
        // :577-580 shared source CIDRs on socket_assign / packet_rewrite
        assert!(PolicyInputs { shared_exclude_source_cidr: vec![p("10.0.0.0/8")], ..both.clone() }.needs_lpm_policy());
        // :581-585 a configured (even empty) rule set, either scope, regardless of plane
        let rs = PolicyInputs { data_planes: plane(false, false), shared_has_rule_sets: true, ..both.clone() };
        assert!(rs.needs_lpm_policy());
    }

    // B4 (N4): e04d310 action_policy.go:118-171 `compileActionPolicy` builds only from the inbound's
    // options; the initial destinations are the scopes' pass CIDRs (:168-169), private ranges first
    // (appendDestinationPolicy order), then the bypass excludes as force-intercept (not initial).
    #[test]
    fn b4_compile_action_policy_initial_destinations() {
        let i = PolicyInputs {
            data_planes: new_data_plane_plan(true, crate::config::LOCAL_DATA_PLANE_CGROUP, false, ""),
            enable_tcp: true,
            enable_udp: true,
            local_dns_mode: DNS_MODE_HIJACK.into(),
            shared_dns_mode: DNS_MODE_HIJACK.into(),
            local_policy: LocalUidPolicy { bypass_private_address: true, ..Default::default() },
            ..Default::default()
        };
        let c = i.compile_action_policy().unwrap();
        let want: Vec<_> =
            EBPF_PRIVATE_DESTINATION_PREFIXES.iter().map(|s| CidrDecision::new(p(s), Decision::PASS)).collect();
        assert_eq!(c.local_initial_destinations, want);
        assert!(c.shared_initial_destinations.is_empty());
    }

    // sing-box protocol/ebpf/selection_test.go::TestSocketAssignmentIPv6Selection
    #[test]
    fn test_socket_assignment_ipv6_selection() {
        for local in ["cgroup", "socket_assign"] {
            for shared in ["packet_rewrite", "socket_assign"] {
                for le in [false, true] {
                    for se in [false, true] {
                        for l6 in [false, true] {
                            for s6 in [false, true] {
                                let i = PolicyInputs {
                                    data_planes: new_data_plane_plan(le, local, se, shared),
                                    local_ipv6: l6,
                                    shared_ipv6: s6,
                                    ..Default::default()
                                };
                                let want =
                                    le && local == "socket_assign" && l6 || se && shared == "socket_assign" && s6;
                                assert_eq!(i.socket_assign_ipv6_enabled(), want);
                            }
                        }
                    }
                }
            }
        }
    }

    // e04d310 action_policy.go:173-185 (`fakeIPPrefixesForScope`, its comment :173-177): the FakeIP
    // force-intercept entries are kept only while a pass policy could otherwise let FakeIP through;
    // a configured (even empty) rule-set counts. The compiled policy follows the same rule.
    #[test]
    fn fakeip_prefixes_follow_force_intercept_required() {
        let base = PolicyInputs {
            data_planes: new_data_plane_plan(true, crate::config::LOCAL_DATA_PLANE_SOCKET_ASSIGN, false, ""),
            enable_tcp: true,
            enable_udp: true,
            local_dns_mode: DNS_MODE_HIJACK.into(),
            shared_dns_mode: DNS_MODE_RESPECT_POLICY.into(),
            fakeip_v4: Some(p("198.18.0.0/15")),
            ..Default::default()
        };
        assert_eq!(base.fake_ip_prefixes_for_scope(false), (None, None));
        let with_port = PolicyInputs { local_bypass_port: vec![PortRange { start: 443, end: 443 }], ..base.clone() };
        assert_eq!(with_port.fake_ip_prefixes_for_scope(false), (Some(p("198.18.0.0/15")), None));
        let with_rule_set = PolicyInputs { local_has_rule_sets: true, ..base.clone() };
        assert_eq!(with_rule_set.fake_ip_prefixes_for_scope(false), (Some(p("198.18.0.0/15")), None));
        // the shared data plane is off: never for the shared scope (action_policy.go:179)
        let shared_rs = PolicyInputs { shared_has_rule_sets: true, ..base.clone() };
        assert_eq!(shared_rs.fake_ip_prefixes_for_scope(true), (None, None));
        let without = base.compile_action_policy().unwrap().compiled;
        let with = with_rule_set.compile_action_policy().unwrap().compiled;
        assert_ne!(without, with, "the FakeIP force-intercept entry is compiled in only when required");
    }
}
