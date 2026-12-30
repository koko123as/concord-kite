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

/// sing-box `protocol/ebpf/action_policy.go::compiledPolicyCandidate`
#[derive(Clone, Debug, Default)]
pub struct CompiledPolicyCandidate {
    pub compiled: CompiledPolicy,
    pub local_initial_destinations: Vec<CidrDecision>,
    pub shared_initial_destinations: Vec<CidrDecision>,
    pub local_destinations: Vec<CidrDecision>,
    pub shared_destinations: Vec<CidrDecision>,
    pub local_fingerprint: ScopePolicyFingerprint,
    pub shared_fingerprint: ScopePolicyFingerprint,
}

/// sing-box `protocol/ebpf/action_policy.go::scopePolicyFingerprint`: what a scope's compiled policy
/// is made of, in canonical form, so that two candidates compare equal exactly when they would write
/// the same kernel state (the policy version only moves when this changes, docs/ebpf-config.md §7).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScopePolicyFingerprint {
    pub destinations: Vec<CidrDecision>,
    pub force: Vec<Prefix>,
    pub ports: Vec<PortDecision>,
    pub include_source: Vec<Prefix>,
    pub exclude_source: Vec<Prefix>,
    pub include_mac: Vec<MacAddress>,
    pub exclude_mac: Vec<MacAddress>,
}

/// sing-box `protocol/ebpf/action_policy.go::buildScopePolicyFingerprint`. CIDR sets are reduced to
/// their minimal prefix list (`netipx.IPSetBuilder` → `IPSet().Prefixes()`), MACs sorted and
/// deduplicated, port decisions sorted by protocol, port, action, `DropIfSelected`, `AfterSelectors`
/// (false first) and deduplicated.
pub fn build_scope_policy_fingerprint(
    scope: &ActionScope,
    canonical_destinations: &[CidrDecision],
) -> ScopePolicyFingerprint {
    let canonical_prefixes = |decisions: &[CidrDecision], action: Decision| -> Vec<Prefix> {
        let mut b = IpSetBuilder::new();
        for d in decisions.iter().filter(|d| d.action == action) {
            b.add_prefix(d.prefix.masked());
        }
        b.prefixes()
    };
    let canonical_macs = |decisions: &[MacDecision], action: Decision| -> Vec<MacAddress> {
        let mut r: Vec<MacAddress> = decisions.iter().filter(|d| d.action == action).map(|d| d.address).collect();
        r.sort();
        r.dedup();
        r
    };
    let mut ports = scope.destination_port.clone();
    ports.sort_by(|a, b| {
        a.protocol
            .cmp(&b.protocol)
            .then(a.port.cmp(&b.port))
            .then(a.action.cmp(&b.action))
            .then(a.drop_if_selected.cmp(&b.drop_if_selected))
            .then(a.after_selectors.cmp(&b.after_selectors))
    });
    ports.dedup();
    ScopePolicyFingerprint {
        destinations: canonical_destinations.to_vec(),
        force: canonical_prefixes(&scope.destination_cidr, Decision::INTERCEPT),
        ports,
        include_source: canonical_prefixes(&scope.source_cidr, Decision::INTERCEPT),
        exclude_source: canonical_prefixes(&scope.source_cidr, Decision::PASS),
        include_mac: canonical_macs(&scope.source_mac, Decision::INTERCEPT),
        exclude_mac: canonical_macs(&scope.source_mac, Decision::PASS),
    }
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
    /// options only (no pre-match, B4), the initial destinations = the scopes' pass CIDRs
    /// (`destinationPassDecisions`, :168-169), then `CompileActionPolicy`.
    pub fn compile_action_policy(&self) -> Result<CompiledPolicyCandidate> {
        self.build_candidate_policy(&[], &[], self.local_has_rule_sets, self.shared_has_rule_sets)
    }

    /// 8fcc403 `action_policy.go::Inbound.buildCandidatePolicy` without its pre-match (B4): the old
    /// PolicyUpdater's candidate (dynamic CIDRs + fingerprints). That updater is retired (N1c/B3);
    /// the only caller left is [`Self::compile_action_policy`] with no dynamic CIDRs, whose policy and
    /// initial destinations are e04d310 `compileActionPolicy`'s (folding it in is a follow-up).
    pub fn build_candidate_policy(
        &self,
        local_dynamic: &[CidrDecision],
        shared_dynamic: &[CidrDecision],
        local_has_rule_sets: bool,
        shared_has_rule_sets: bool,
    ) -> Result<CompiledPolicyCandidate> {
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
        let (l4, l6) = self.fake_ip_prefixes_for_scope_candidate(false, local_has_rule_sets);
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
        let (s4, s6) = self.fake_ip_prefixes_for_scope_candidate(true, shared_has_rule_sets);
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
        let local_initial = destination_pass_decisions(&policy.local.destination_cidr);
        let shared_initial = destination_pass_decisions(&policy.shared.destination_cidr);
        let local_combined = combine_destination_decisions(&local_initial, local_dynamic)?;
        let shared_combined = combine_destination_decisions(&shared_initial, shared_dynamic)?;
        policy.local.destination_cidr.extend_from_slice(local_dynamic);
        policy.shared.destination_cidr.extend_from_slice(shared_dynamic);
        let compiled = compile_action_policy(&policy)?;
        let local_fingerprint = build_scope_policy_fingerprint(&policy.local, &local_combined);
        let shared_fingerprint = build_scope_policy_fingerprint(&policy.shared, &shared_combined);
        Ok(CompiledPolicyCandidate {
            compiled,
            local_initial_destinations: local_initial,
            shared_initial_destinations: shared_initial,
            local_destinations: local_combined,
            shared_destinations: shared_combined,
            local_fingerprint,
            shared_fingerprint,
        })
    }

    /// e04d310 `action_policy.go:178-185` `fakeIPPrefixesForScope`, with the scope's rule-set
    /// presence passed in (`len(ruleSets) > 0`).
    pub fn fake_ip_prefixes_for_scope_candidate(
        &self,
        shared: bool,
        has_rule_sets: bool,
    ) -> (Option<Prefix>, Option<Prefix>) {
        let enabled = if shared { self.data_planes.shared_enabled() } else { self.data_planes.local_enabled() };
        if !enabled
            || (self.fakeip_v4.is_none() && self.fakeip_v6.is_none())
            || !self.fake_ip_force_intercept_required_for(shared, has_rule_sets)
        {
            return (None, None);
        }
        (self.fakeip_v4, self.fakeip_v6)
    }

    /// e04d310 `action_policy.go:187-210` `fakeIPForceInterceptRequired`
    pub fn fake_ip_force_intercept_required(&self, shared: bool) -> bool {
        let has = if shared { self.shared_has_rule_sets } else { self.local_has_rule_sets };
        self.fake_ip_force_intercept_required_for(shared, has)
    }

    /// e04d310 `action_policy.go:187-210` with the scope's `len(ruleSets) > 0` passed in.
    pub fn fake_ip_force_intercept_required_for(&self, shared: bool, has_rule_sets: bool) -> bool {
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
        assert_eq!(c.local_destinations, combine_destination_decisions(&want, &[]).unwrap());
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

    // sing-box protocol/ebpf/dynamic_policy_test.go::TestStaticPacketFakeIPAfterInitiallyDisabledRule
    // (the fingerprint part): FakeIP force-intercept shows in the fingerprint only while a pass policy
    // could otherwise let FakeIP through.
    #[test]
    fn test_fingerprint_force_follows_fakeip_force_intercept() {
        let base = PolicyInputs {
            data_planes: new_data_plane_plan(true, crate::config::LOCAL_DATA_PLANE_SOCKET_ASSIGN, false, ""),
            enable_tcp: true,
            enable_udp: true,
            local_dns_mode: DNS_MODE_HIJACK.into(),
            shared_dns_mode: DNS_MODE_RESPECT_POLICY.into(),
            fakeip_v4: Some(p("198.18.0.0/15")),
            ..Default::default()
        };
        let c = base.compile_action_policy().unwrap();
        assert!(c.local_fingerprint.force.is_empty());
        let with_port = PolicyInputs { local_bypass_port: vec![PortRange { start: 443, end: 443 }], ..base.clone() };
        let c = with_port.compile_action_policy().unwrap();
        assert_eq!(c.local_fingerprint.force, vec![p("198.18.0.0/15")]);
        // a configured (even empty) rule-set keeps the force entry too
        let c = PolicyInputs { local_has_rule_sets: true, ..base }.compile_action_policy().unwrap();
        assert_eq!(c.local_fingerprint.force, vec![p("198.18.0.0/15")]);
    }

    #[test]
    fn test_fingerprint_is_canonical() {
        let i = PolicyInputs {
            data_planes: new_data_plane_plan(true, crate::config::LOCAL_DATA_PLANE_SOCKET_ASSIGN, false, ""),
            enable_tcp: true,
            enable_udp: true,
            local_dns_mode: DNS_MODE_RESPECT_POLICY.into(),
            shared_dns_mode: DNS_MODE_RESPECT_POLICY.into(),
            ..Default::default()
        };
        // dynamic rule-set CIDRs that cover the same addresses give the same fingerprint
        let split = compile_bypass_cidr_decisions(&[p("10.0.0.0/9"), p("10.128.0.0/9")]);
        let whole = compile_bypass_cidr_decisions(&[p("10.0.0.0/8")]);
        let a = i.build_candidate_policy(&split, &[], true, false).unwrap();
        let b = i.build_candidate_policy(&whole, &[], true, false).unwrap();
        assert_eq!(a.local_fingerprint, b.local_fingerprint);
        assert_eq!(a.local_fingerprint.destinations, vec![CidrDecision::new(p("10.0.0.0/8"), Decision::PASS)]);
        let c = i.build_candidate_policy(&compile_bypass_cidr_decisions(&[p("10.0.0.0/9")]), &[], true, false).unwrap();
        assert_ne!(a.local_fingerprint, c.local_fingerprint);

        // sources merged to their minimal prefix list, MACs sorted and deduplicated, ports sorted
        let pd = |port: u16, drop: bool, after: bool| PortDecision {
            protocol: PROTOCOL_TCP,
            port,
            action: Decision::PASS,
            after_selectors: after,
            drop_if_selected: drop,
        };
        let scope = ActionScope {
            source_cidr: vec![
                CidrDecision::new(p("192.168.1.0/25"), Decision::INTERCEPT),
                CidrDecision::new(p("192.168.1.128/25"), Decision::INTERCEPT),
                CidrDecision::new(p("10.1.0.0/16"), Decision::PASS),
            ],
            source_mac: vec![
                MacDecision { address: [2, 0, 0, 0, 0, 2], action: Decision::PASS },
                MacDecision { address: [2, 0, 0, 0, 0, 1], action: Decision::PASS },
                MacDecision { address: [2, 0, 0, 0, 0, 2], action: Decision::PASS },
            ],
            destination_port: vec![pd(80, true, false), pd(80, false, true), pd(53, false, false), pd(80, false, true)],
            ..Default::default()
        };
        let f = build_scope_policy_fingerprint(&scope, &[]);
        assert_eq!(f.include_source, vec![p("192.168.1.0/24")]);
        assert_eq!(f.exclude_source, vec![p("10.1.0.0/16")]);
        assert_eq!(f.exclude_mac, vec![[2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]]);
        assert!(f.include_mac.is_empty());
        // DropIfSelected is compared before AfterSelectors (false first)
        assert_eq!(f.ports, vec![pd(53, false, false), pd(80, false, true), pd(80, true, false)]);
    }
}
