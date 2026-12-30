//! The application-neutral policy model of sing-ebpf and its compiler into kernel map keys / values.
//!
//! sing-ebpf `internal/policy/model.go` (values), `internal/core/policy_compiler.go`
//! (`CompileActionPolicy` → `CompiledPolicy`), `internal/core/policy.go` (UID LPM keys, CIDR
//! canonicalisation, deltas), `internal/core/decision.go`, `internal/core/host_policy.go`,
//! `internal/core/cgroup_mark.go::normalizeBypassMarks`. The library side knows no DNS, FakeIP,
//! include/exclude or rule-set semantics: callers hand it final actions (`action_policy.rs`).
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::IpAddr;

use crate::consts::{
    MAX_BYPASS_MARKS, MAX_DESTINATION_CIDR_POLICY_ENTRIES, MAX_UID_POLICY_ENTRIES, PROTOCOL_TCP, PROTOCOL_UDP,
};
use crate::prefix::{IpSetBuilder, Prefix};
use crate::{Error, Result};

/// sing-ebpf `internal/policy/model.go::Decision` (a byte, so unknown values stay representable for
/// `Valid`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, Default)]
pub struct Decision(pub u8);

impl Decision {
    pub const PASS: Decision = Decision(0);
    pub const INTERCEPT: Decision = Decision(1);
    /// sing-ebpf `internal/policy/model.go::Decision.Valid`
    pub fn valid(self) -> bool {
        self == Self::PASS || self == Self::INTERCEPT
    }
}

/// sing-ebpf `internal/policy/model.go::CIDRDecision`
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct CidrDecision {
    pub prefix: Prefix,
    pub action: Decision,
    /// ICMP echo reply limited to intercept destination prefixes that set it.
    pub echo_reply: bool,
}

impl CidrDecision {
    pub fn new(prefix: Prefix, action: Decision) -> Self {
        CidrDecision { prefix, action, echo_reply: false }
    }
}

/// sing-ebpf `internal/policy/model.go::PortDecision`
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, Default)]
pub struct PortDecision {
    pub protocol: u8,
    pub port: u16,
    pub action: Decision,
    /// apply after UID / source selection
    pub after_selectors: bool,
    /// TC only: drop a selected packet before delivery (cgroup rejects it)
    pub drop_if_selected: bool,
}

/// sing-ebpf `internal/policy/model.go::UIDDecision`
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct UidDecision {
    pub start: u32,
    pub end: u32,
    pub action: Decision,
}

/// sing-ebpf `internal/policy/model.go::UIDRange` (also sing-box `policy_types.go::uidRange`)
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct UidRange {
    pub start: u32,
    pub end: u32,
}

/// sing-ebpf `internal/policy/model.go::MACAddress`
pub type MacAddress = [u8; 6];

/// sing-ebpf `internal/policy/model.go::MACDecision`
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct MacDecision {
    pub address: MacAddress,
    pub action: Decision,
}

/// sing-ebpf `internal/policy/model.go::ActionScope`
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct ActionScope {
    pub default: Decision,
    pub uid: Vec<UidDecision>,
    pub source_cidr: Vec<CidrDecision>,
    pub source_mac: Vec<MacDecision>,
    pub destination_cidr: Vec<CidrDecision>,
    pub destination_port: Vec<PortDecision>,
}

/// sing-ebpf `internal/policy/model.go::ActionPolicy`
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct ActionPolicy {
    pub local: ActionScope,
    pub shared: ActionScope,
}

/// sing-ebpf `internal/core/cgroup_abi.go::MarkMatch`
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct MarkMatch {
    pub mark: u32,
    pub mask: u32,
}

/// sing-ebpf `internal/core/policy.go::uidLPMKey` (`struct sb_ebpf_uid_lpm_key`): prefix length in host
/// order, UID big-endian.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct UidLpmKey {
    pub prefix_length: u32,
    pub uid: [u8; 4],
}

impl UidLpmKey {
    /// the 8-byte map key (host-endian prefix length; kite builds bpfel only)
    pub fn to_ne_bytes(&self) -> [u8; 8] {
        let mut b = [0u8; 8];
        b[..4].copy_from_slice(&self.prefix_length.to_ne_bytes());
        b[4..].copy_from_slice(&self.uid);
        b
    }
    /// whether `uid` falls in this LPM entry
    pub fn matches(&self, uid: u32) -> bool {
        if self.prefix_length == 0 {
            return true;
        }
        let mask = u32::MAX << (32 - self.prefix_length);
        uid & mask == u32::from_be_bytes(self.uid) & mask
    }
}

/// sing-ebpf `internal/core/tc.go::tcPortKey` (`struct sb_ebpf_port_key` / `sb_shared_port_key`):
/// protocol, reserved, port in host order.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct TcPortKey {
    pub protocol: u8,
    pub reserved: u8,
    pub port: u16,
}

impl TcPortKey {
    pub fn to_ne_bytes(&self) -> [u8; 4] {
        let p = self.port.to_ne_bytes();
        [self.protocol, self.reserved, p[0], p[1]]
    }
}

/// sing-ebpf `internal/core/policy_runtime.go::ipv4CIDRLPMKey` / `ipv6CIDRLPMKey` bytes:
/// host-order prefix length followed by the address in network order.
pub fn cidr_lpm_key(prefix: &Prefix) -> Vec<u8> {
    let mut b = (prefix.bits() as u32).to_ne_bytes().to_vec();
    match prefix.addr() {
        IpAddr::V4(a) => b.extend_from_slice(&a.octets()),
        IpAddr::V6(a) => b.extend_from_slice(&a.octets()),
    }
    b
}

/// sing-ebpf `internal/core/policy_compiler.go` port action values
pub const PORT_ACTION_PASS: u8 = 1;
pub const PORT_ACTION_INTERCEPT: u8 = 2;
pub const PORT_ACTION_DROP_SELECTED: u8 = 3;
pub const PORT_ACTION_AFTER_SELECTORS: u8 = 4;

/// sing-ebpf `internal/core/policy_compiler.go::compiledPortDecision`
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct CompiledPortDecision {
    pub key: TcPortKey,
    pub action: u8,
}

/// sing-ebpf `internal/core/policy_runtime.go::dualStackCIDRPrefixes`
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct DualStackCidrPrefixes {
    pub ipv4: Vec<Prefix>,
    pub ipv6: Vec<Prefix>,
}

/// sing-ebpf `internal/core/policy_compiler.go::CompiledPolicy`: an immutable, independently scoped
/// snapshot of map contents. Fields are the map payloads the backends write.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct CompiledPolicy {
    pub uid_entries: Vec<UidLpmKey>,
    pub uid_default_bypass: bool,
    pub shared_default_bypass: bool,
    pub local_force: DualStackCidrPrefixes,
    pub shared_force: DualStackCidrPrefixes,
    pub local_echo_reply: DualStackCidrPrefixes,
    pub shared_echo_reply: DualStackCidrPrefixes,
    pub include_source: DualStackCidrPrefixes,
    pub exclude_source: DualStackCidrPrefixes,
    pub include_source_mac: Vec<MacAddress>,
    pub exclude_source_mac: Vec<MacAddress>,
    pub local_bypass_port_entries: Vec<CompiledPortDecision>,
    pub shared_bypass_port_entries: Vec<CompiledPortDecision>,
    pub local_initial_bypass: DualStackCidrPrefixes,
    pub shared_initial_bypass: DualStackCidrPrefixes,
}

#[derive(Default)]
struct CompiledActionScope {
    uid_entries: Vec<UidLpmKey>,
    uid_default_bypass: bool,
    include_source: DualStackCidrPrefixes,
    exclude_source: DualStackCidrPrefixes,
    include_source_mac: Vec<MacAddress>,
    exclude_source_mac: Vec<MacAddress>,
    force: DualStackCidrPrefixes,
    bypass: DualStackCidrPrefixes,
    echo_reply: DualStackCidrPrefixes,
    ports: Vec<CompiledPortDecision>,
}

/// sing-ebpf `internal/core/policy_compiler.go::CompileActionPolicy`
pub fn compile_action_policy(config: &ActionPolicy) -> Result<CompiledPolicy> {
    if config.local.source_cidr.len() + config.local.source_mac.len() != 0 || !config.shared.uid.is_empty() {
        return Err(Error::new("unsupported eBPF policy selector scope"));
    }
    let local = compile_action_scope(&config.local, "local")?;
    let shared = compile_action_scope(&config.shared, "shared")?;
    Ok(CompiledPolicy {
        uid_entries: local.uid_entries,
        uid_default_bypass: local.uid_default_bypass,
        shared_default_bypass: config.shared.default == Decision::PASS,
        local_force: local.force,
        shared_force: shared.force,
        local_echo_reply: local.echo_reply,
        shared_echo_reply: shared.echo_reply,
        include_source: shared.include_source,
        exclude_source: shared.exclude_source,
        include_source_mac: shared.include_source_mac,
        exclude_source_mac: shared.exclude_source_mac,
        local_bypass_port_entries: local.ports,
        shared_bypass_port_entries: shared.ports,
        local_initial_bypass: local.bypass,
        shared_initial_bypass: shared.bypass,
    })
}

/// sing-ebpf `internal/core/policy_compiler.go::compileActionScope`
fn compile_action_scope(scope: &ActionScope, name: &str) -> Result<CompiledActionScope> {
    let mut result = CompiledActionScope::default();
    if !scope.default.valid() {
        return Err(Error::new(format!("invalid {name} default decision")));
    }
    let (entries, default_bypass) =
        compile_uid_action_policy(&scope.uid, scope.default).map_err(|e| e.cause(format!("{name} UID policy")))?;
    result.uid_entries = entries;
    result.uid_default_bypass = default_bypass;
    let compile_prefixes =
        |rules: &[CidrDecision], action: Decision, echo_only: bool| -> Result<DualStackCidrPrefixes> {
            let mut prefixes = Vec::new();
            for rule in rules {
                if !rule.action.valid() {
                    return Err(Error::new(format!("invalid {name} CIDR decision")));
                }
                if rule.action == action && (!echo_only || rule.echo_reply) {
                    prefixes.push(rule.prefix);
                }
            }
            let (ipv4, ipv6) = compile_cidr_prefixes(&prefixes);
            if ipv4.len() > MAX_DESTINATION_CIDR_POLICY_ENTRIES || ipv6.len() > MAX_DESTINATION_CIDR_POLICY_ENTRIES {
                return Err(Error::new(format!("{name} CIDR policy exceeds map capacity")));
            }
            Ok(DualStackCidrPrefixes { ipv4, ipv6 })
        };
    result.include_source = compile_prefixes(&scope.source_cidr, Decision::INTERCEPT, false)?;
    result.exclude_source = compile_prefixes(&scope.source_cidr, Decision::PASS, false)?;
    result.force = compile_prefixes(&scope.destination_cidr, Decision::INTERCEPT, false)?;
    result.bypass = compile_prefixes(&scope.destination_cidr, Decision::PASS, false)?;
    if scope.source_cidr.iter().any(|r| r.echo_reply) {
        return Err(Error::new(format!("invalid {name} source CIDR decision: echo reply applies to destinations")));
    }
    if scope.destination_cidr.iter().any(|r| r.echo_reply && r.action != Decision::INTERCEPT) {
        return Err(Error::new(format!("invalid {name} destination CIDR decision: echo reply requires intercept")));
    }
    result.echo_reply = compile_prefixes(&scope.destination_cidr, Decision::INTERCEPT, true)?;
    for rule in &scope.source_mac {
        if !rule.action.valid() {
            return Err(Error::new(format!("invalid {name} source MAC decision")));
        }
        if rule.action == Decision::PASS {
            result.exclude_source_mac.push(rule.address);
        } else {
            result.include_source_mac.push(rule.address);
        }
    }
    // B8 (docs/port-baseline-diff.md): CHIZI-0618/sing-ebpf @57b271b policy_compiler.go:128-137 keeps the
    // MAC lists in rule order with duplicates (no canonicalizeMACAddresses; the map is sized by the
    // raw length, policy_runtime.go:335-340).
    let mut ports: BTreeMap<TcPortKey, u8> = BTreeMap::new();
    for rule in &scope.destination_port {
        if rule.port == 0 || !rule.action.valid() || (rule.protocol != PROTOCOL_TCP && rule.protocol != PROTOCOL_UDP) {
            return Err(Error::new(format!("invalid {name} destination port decision")));
        }
        let key = TcPortKey { protocol: rule.protocol, reserved: 0, port: rule.port };
        let mut action = rule.action.0 + 1;
        if rule.drop_if_selected {
            if rule.action != Decision::INTERCEPT || rule.after_selectors {
                return Err(Error::new(format!("invalid {name} selected port drop")));
            }
            action = PORT_ACTION_DROP_SELECTED;
        } else if rule.after_selectors {
            action |= PORT_ACTION_AFTER_SELECTORS;
        }
        if let Some(previous) = ports.get(&key) {
            if *previous != action {
                return Err(Error::new(format!("conflicting {name} port decisions")));
            }
        }
        ports.insert(key, action);
    }
    // BTreeMap order = (protocol, reserved=0, port): the upstream sort
    result.ports = ports.into_iter().map(|(key, action)| CompiledPortDecision { key, action }).collect();
    Ok(result)
}

/// sing-ebpf `internal/core/policy.go::compileUIDActionPolicy`: (LPM keys of the exceptions to the
/// default, default is bypass).
pub fn compile_uid_action_policy(
    decisions: &[UidDecision],
    default_action: Decision,
) -> Result<(Vec<UidLpmKey>, bool)> {
    if !default_action.valid() {
        return Err(Error::new("invalid eBPF UID default action"));
    }
    let mut pass = Vec::new();
    let mut intercept = Vec::new();
    for d in decisions {
        if d.start > d.end || !d.action.valid() {
            return Err(Error::new("invalid eBPF UID decision"));
        }
        let r = UidRange { start: d.start, end: d.end };
        if d.action == Decision::PASS {
            pass.push(r)
        } else {
            intercept.push(r)
        }
    }
    let mut uid_ranges = normalize_uid_ranges(&pass);
    if default_action == Decision::PASS {
        // A pass decision is not redundant when it overlaps an intercept decision.
        uid_ranges = subtract_uid_ranges(&intercept, &pass);
    }
    let entries = compile_uid_ranges(&normalize_uid_ranges(&uid_ranges));
    if entries.len() > MAX_UID_POLICY_ENTRIES {
        return Err(Error::new(format!(
            "UID policy compiles to too many eBPF map entries: {} > {}",
            entries.len(),
            MAX_UID_POLICY_ENTRIES
        )));
    }
    Ok((entries, default_action == Decision::PASS))
}

/// sing-ebpf `internal/core/policy.go::compileUIDRanges`: aligned power-of-two blocks, sorted by
/// (prefix length, uid).
pub fn compile_uid_ranges(uid_ranges: &[UidRange]) -> Vec<UidLpmKey> {
    let mut entries: HashSet<(u32, u32)> = HashSet::new();
    for r in uid_ranges {
        let mut start = r.start as u64;
        let end = r.end as u64;
        while start <= end {
            let mut block: u64 = if start == 0 { 1u64 << 32 } else { 1u64 << start.trailing_zeros() };
            let remaining = end - start + 1;
            while block > remaining {
                block >>= 1;
            }
            entries.insert((32 - block.trailing_zeros(), start as u32));
            start += block;
        }
    }
    let mut v: Vec<(u32, u32)> = entries.into_iter().collect();
    v.sort();
    v.into_iter().map(|(len, uid)| UidLpmKey { prefix_length: len, uid: uid.to_be_bytes() }).collect()
}

/// sing-ebpf `internal/core/policy.go::normalizeUIDRanges` (same as sing-box
/// `action_policy.go::normalizeUIDRanges`): sort, merge overlapping and adjacent.
pub fn normalize_uid_ranges(ranges: &[UidRange]) -> Vec<UidRange> {
    let mut v = ranges.to_vec();
    v.sort();
    let mut merged: Vec<UidRange> = Vec::with_capacity(v.len());
    for cur in v {
        if let Some(last) = merged.last_mut() {
            if cur.start <= last.end || (last.end != u32::MAX && cur.start == last.end + 1) {
                last.end = last.end.max(cur.end);
                continue;
            }
        }
        merged.push(cur);
    }
    merged
}

/// sing-ebpf `internal/core/policy.go::subtractUIDRanges` (same as sing-box
/// `action_policy.go::subtractUIDRanges`)
pub fn subtract_uid_ranges(include: &[UidRange], exclude: &[UidRange]) -> Vec<UidRange> {
    if include.is_empty() {
        return Vec::new();
    }
    let include = normalize_uid_ranges(include);
    let exclude = normalize_uid_ranges(exclude);
    let mut result = Vec::with_capacity(include.len());
    let mut ex_i = 0;
    for cur in include {
        let (mut start, end) = (cur.start as u64, cur.end as u64);
        while ex_i < exclude.len() && (exclude[ex_i].end as u64) < start {
            ex_i += 1;
        }
        for blocked in &exclude[ex_i..] {
            if blocked.start as u64 > end {
                break;
            }
            if blocked.start as u64 > start {
                result.push(UidRange { start: start as u32, end: blocked.start - 1 });
            }
            if blocked.end as u64 >= end {
                start = end + 1;
                break;
            }
            start = blocked.end as u64 + 1;
        }
        if start <= end {
            result.push(UidRange { start: start as u32, end: end as u32 });
        }
    }
    result
}

/// sing-ebpf `internal/core/policy.go::compileCIDRPrefixes`: mask, unmap 4in6 (/≥96), split by family,
/// canonical union per family.
pub fn compile_cidr_prefixes(prefixes: &[Prefix]) -> (Vec<Prefix>, Vec<Prefix>) {
    let mut v4 = IpSetBuilder::new();
    let mut v6 = IpSetBuilder::new();
    for p in prefixes {
        let mut p = p.masked();
        if let Some(u) = p.unmap_4in6() {
            p = u.masked();
        }
        if p.is_4() {
            v4.add_prefix(p)
        } else {
            v6.add_prefix(p)
        }
    }
    (v4.prefixes(), v6.prefixes())
}

/// sing-ebpf `internal/core/policy.go::destinationCIDRPolicyDelta`: (additions, removals) in input order.
pub fn destination_cidr_policy_delta(current: &[Prefix], next: &[Prefix]) -> (Vec<Prefix>, Vec<Prefix>) {
    let cur: HashSet<&Prefix> = current.iter().collect();
    let nxt: HashSet<&Prefix> = next.iter().collect();
    let additions = next.iter().filter(|p| !cur.contains(p)).copied().collect();
    let removals = current.iter().filter(|p| !nxt.contains(p)).copied().collect();
    (additions, removals)
}

/// sing-ebpf `internal/core/decision.go::compileDestinationPassDecisions`
pub fn compile_destination_pass_decisions(decisions: &[CidrDecision]) -> Result<DualStackCidrPrefixes> {
    let mut prefixes = Vec::with_capacity(decisions.len());
    for d in decisions {
        if !d.action.valid() {
            return Err(Error::new("invalid eBPF destination decision"));
        }
        if d.action != Decision::PASS {
            return Err(Error::new("destination decision updates require pass actions"));
        }
        prefixes.push(d.prefix);
    }
    let (ipv4, ipv6) = compile_cidr_prefixes(&prefixes);
    Ok(DualStackCidrPrefixes { ipv4, ipv6 })
}

/// sing-ebpf `internal/core/host_policy.go::compileHostAddresses`: unmapped, deduplicated, sorted.
pub fn compile_host_addresses(addresses: &[IpAddr]) -> (Vec<[u8; 4]>, Vec<[u8; 16]>) {
    let mut v4 = BTreeSet::new();
    let mut v6 = BTreeSet::new();
    for a in addresses {
        match a {
            IpAddr::V4(a) => {
                v4.insert(a.octets());
            }
            IpAddr::V6(a) => match a.to_ipv4_mapped() {
                Some(m) => {
                    v4.insert(m.octets());
                }
                None => {
                    v6.insert(a.octets());
                }
            },
        }
    }
    (v4.into_iter().collect(), v6.into_iter().collect())
}

/// sing-ebpf `internal/core/cgroup_mark.go::normalizeBypassMarks` (library-side check; the inbound
/// runs its own with option-named errors first, `config.rs::normalize_bypass_marks`).
pub fn normalize_library_bypass_marks(rules: &[MarkMatch]) -> Result<Vec<MarkMatch>> {
    let mut out: Vec<MarkMatch> = Vec::with_capacity(rules.len());
    let mut seen = HashSet::new();
    for r in rules {
        if r.mask == 0 {
            return Err(Error::new("invalid eBPF bypass mark: mask must be non-zero"));
        }
        if r.mark & !r.mask != 0 {
            return Err(Error::new("invalid eBPF bypass mark: mark has bits outside mask"));
        }
        if seen.insert(*r) {
            out.push(*r);
        }
    }
    if out.len() > MAX_BYPASS_MARKS {
        return Err(Error::new(format!(
            "eBPF bypass mark policy exceeds maximum entries: {} > {}",
            out.len(),
            MAX_BYPASS_MARKS
        )));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Prefix {
        Prefix::must(s)
    }
    fn uid_matches(uid: u32, entries: &[UidLpmKey]) -> bool {
        entries.iter().any(|e| e.matches(uid))
    }
    const T: u8 = PROTOCOL_TCP;
    const U: u8 = PROTOCOL_UDP;

    // sing-ebpf internal/core/policy_test.go::TestCompileHostAddresses
    #[test]
    fn test_compile_host_addresses() {
        let addrs: Vec<IpAddr> = ["2001:db8::2", "192.0.2.2", "::ffff:192.0.2.1", "2001:db8::1", "192.0.2.2"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        let (v4, v6) = compile_host_addresses(&addrs);
        assert_eq!(v4, vec![[192, 0, 2, 1], [192, 0, 2, 2]]);
        let a1: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        let a2: std::net::Ipv6Addr = "2001:db8::2".parse().unwrap();
        assert_eq!(v6, vec![a1.octets(), a2.octets()]);
    }

    // sing-ebpf internal/core/policy_test.go::TestCompileUIDRanges
    #[test]
    fn test_compile_uid_ranges() {
        assert_eq!(UidLpmKey { prefix_length: 0, uid: [0; 4] }.to_ne_bytes().len(), 8);
        let e = compile_uid_ranges(&[UidRange { start: 0, end: 0 }, UidRange { start: 1000, end: 99999 }]);
        for uid in [0, 1000, 50000, 99999] {
            assert!(uid_matches(uid, &e), "{uid}");
        }
        for uid in [1, 999, 100000] {
            assert!(!uid_matches(uid, &e), "{uid}");
        }
    }

    // sing-ebpf internal/core/policy_test.go::TestCompileFullUIDRange
    #[test]
    fn test_compile_full_uid_range() {
        let e = compile_uid_ranges(&[UidRange { start: 0, end: u32::MAX }]);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].prefix_length, 0);
    }

    // sing-ebpf internal/core/policy_test.go::TestCompileUIDPolicyPrecedence
    #[test]
    fn test_compile_uid_policy_precedence() {
        let (e, bypass) = compile_uid_action_policy(
            &[
                UidDecision { start: 1000, end: 1199, action: Decision::INTERCEPT },
                UidDecision { start: 1300, end: 1999, action: Decision::INTERCEPT },
            ],
            Decision::PASS,
        )
        .unwrap();
        assert!(bypass);
        for uid in [1000, 1199, 1300, 1999] {
            assert!(uid_matches(uid, &e));
        }
        for uid in [999, 1200, 1299, 2000] {
            assert!(!uid_matches(uid, &e));
        }
    }

    // sing-ebpf internal/core/policy_test.go::TestCompileEmptyConfiguredUIDPolicy
    #[test]
    fn test_compile_empty_configured_uid_policy() {
        let (e, bypass) = compile_uid_action_policy(&[], Decision::PASS).unwrap();
        assert!(bypass && e.is_empty());
    }

    // sing-ebpf internal/core/policy_test.go::TestCompileExcludeOnlyUIDPolicy
    #[test]
    fn test_compile_exclude_only_uid_policy() {
        let (e, bypass) = compile_uid_action_policy(
            &[UidDecision { start: 1000, end: 1999, action: Decision::PASS }],
            Decision::INTERCEPT,
        )
        .unwrap();
        assert!(!bypass && uid_matches(1500, &e) && !uid_matches(2000, &e));
    }

    // sing-ebpf internal/core/policy_test.go::TestCompileUID1052UsesConfiguredPolicy
    #[test]
    fn test_compile_uid1052_uses_configured_policy() {
        let (e, bypass) = compile_uid_action_policy(
            &[UidDecision { start: 1052, end: 1052, action: Decision::PASS }],
            Decision::INTERCEPT,
        )
        .unwrap();
        assert!(!bypass && uid_matches(1052, &e));
        let (e, bypass) = compile_uid_action_policy(
            &[UidDecision { start: 1052, end: 1052, action: Decision::INTERCEPT }],
            Decision::PASS,
        )
        .unwrap();
        assert!(bypass && uid_matches(1052, &e));
    }

    // sing-ebpf internal/core/policy_test.go::TestCompileCIDRPrefixes
    #[test]
    fn test_compile_cidr_prefixes() {
        let (v4, v6) = compile_cidr_prefixes(&[
            p("10.0.0.0/9"),
            p("10.128.0.0/9"),
            p("10.0.0.0/8"),
            p("::ffff:192.0.2.0/120"),
            p("2001:db8::/33"),
            p("2001:db8:8000::/33"),
        ]);
        assert_eq!(v4, vec![p("10.0.0.0/8"), p("192.0.2.0/24")]);
        assert_eq!(v6, vec![p("2001:db8::/32")]);
    }

    // sing-ebpf internal/core/policy_test.go::TestCompileActionPolicySnapshot
    #[test]
    fn test_compile_action_policy_snapshot() {
        let mut include_uid = vec![UidDecision { start: 1000, end: 1002, action: Decision::INTERCEPT }];
        let policy = compile_action_policy(&ActionPolicy {
            local: ActionScope {
                default: Decision::PASS,
                uid: include_uid.clone(),
                destination_cidr: vec![CidrDecision::new(p("198.18.1.1/15"), Decision::INTERCEPT)],
                destination_port: vec![
                    PortDecision { protocol: T, port: 443, action: Decision::PASS, ..Default::default() },
                    PortDecision { protocol: U, port: 443, action: Decision::PASS, ..Default::default() },
                ],
                ..Default::default()
            },
            shared: ActionScope {
                default: Decision::INTERCEPT,
                source_cidr: vec![CidrDecision::new(p("192.0.2.0/24"), Decision::INTERCEPT)],
                source_mac: vec![MacDecision { address: [2, 0, 0, 0, 0, 1], action: Decision::INTERCEPT }],
                ..Default::default()
            },
        })
        .unwrap();
        assert!(!policy.uid_entries.is_empty() && policy.uid_default_bypass);
        assert_eq!(policy.include_source.ipv4.len(), 1);
        assert_eq!(policy.include_source_mac.len(), 1);
        assert_eq!(policy.local_bypass_port_entries.len(), 2);
        assert_eq!(policy.local_force.ipv4[0], p("198.18.0.0/15"));
        // the compiled snapshot owns its data (Rust: inputs are borrowed, mutation cannot leak)
        include_uid[0].start = 2000;
        assert!(policy.uid_default_bypass && policy.include_source.ipv4[0] == p("192.0.2.0/24"));
    }

    // B8 — sing-ebpf @57b271b internal/core/policy_compiler.go:128-137: source MACs are appended in
    // rule order, neither sorted nor deduplicated.
    #[test]
    fn b8_source_macs_keep_rule_order_and_duplicates() {
        let m = |last: u8, action| MacDecision { address: [2, 0, 0, 0, 0, last], action };
        let policy = compile_action_policy(&ActionPolicy {
            local: ActionScope { default: Decision::PASS, ..Default::default() },
            shared: ActionScope {
                default: Decision::INTERCEPT,
                source_mac: vec![
                    m(9, Decision::INTERCEPT),
                    m(1, Decision::INTERCEPT),
                    m(9, Decision::INTERCEPT),
                    m(5, Decision::PASS),
                    m(5, Decision::PASS),
                ],
                ..Default::default()
            },
        })
        .unwrap();
        assert_eq!(policy.include_source_mac, vec![[2, 0, 0, 0, 0, 9], [2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 9]]);
        assert_eq!(policy.exclude_source_mac, vec![[2, 0, 0, 0, 0, 5], [2, 0, 0, 0, 0, 5]]);
    }

    // sing-ebpf internal/core/policy_test.go::TestCompileActionPolicyAllowsGlobalDNSHijackWithUIDPassDefault
    #[test]
    fn test_compile_action_policy_allows_global_dns_hijack_with_uid_pass_default() {
        let policy = compile_action_policy(&ActionPolicy {
            local: ActionScope {
                default: Decision::PASS,
                uid: vec![UidDecision { start: 1000, end: 1000, action: Decision::INTERCEPT }],
                destination_port: vec![
                    PortDecision { protocol: T, port: 53, action: Decision::INTERCEPT, ..Default::default() },
                    PortDecision { protocol: U, port: 53, action: Decision::INTERCEPT, ..Default::default() },
                ],
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
        assert_eq!(policy.local_bypass_port_entries.len(), 2);
        assert_eq!(policy.local_bypass_port_entries[0].action, PORT_ACTION_INTERCEPT);
        assert!(policy.uid_default_bypass);
    }

    // sing-ebpf internal/core/policy_test.go::TestCompileActionPolicyAllowsGenericPortInterceptWithUIDPassDefault
    #[test]
    fn test_compile_action_policy_allows_generic_port_intercept_with_uid_pass_default() {
        compile_action_policy(&ActionPolicy {
            local: ActionScope {
                default: Decision::PASS,
                destination_port: vec![PortDecision {
                    protocol: T,
                    port: 443,
                    action: Decision::INTERCEPT,
                    ..Default::default()
                }],
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    }

    // sing-ebpf internal/core/policy_test.go::TestDestinationCIDRPolicyDelta
    #[test]
    fn test_destination_cidr_policy_delta() {
        let current = [p("10.0.0.0/8"), p("192.0.2.0/24")];
        let next = [p("10.0.0.0/8"), p("198.51.100.0/24")];
        let (add, rm) = destination_cidr_policy_delta(&current, &next);
        assert_eq!(add, next[1..]);
        assert_eq!(rm, current[1..]);
    }

    // sing-ebpf internal/core/decision_test.go::TestDecisionValues
    #[test]
    fn test_decision_values() {
        assert!(Decision::PASS.valid() && Decision::INTERCEPT.valid());
        assert!(!Decision(2).valid());
    }

    // sing-ebpf internal/core/decision_test.go::TestSharedDefaultIsExplicit
    #[test]
    fn test_shared_default_is_explicit() {
        for with_selectors in [false, true] {
            let mut compiled = Vec::new();
            for action in [Decision::PASS, Decision::INTERCEPT] {
                let mut scope = ActionScope { default: action, ..Default::default() };
                if with_selectors {
                    scope.source_cidr = vec![CidrDecision::new(p("192.0.2.0/24"), Decision::INTERCEPT)];
                    scope.source_mac = vec![MacDecision { address: [2, 0, 0, 0, 0, 1], action: Decision::PASS }];
                }
                let c = compile_action_policy(&ActionPolicy { shared: scope, ..Default::default() }).unwrap();
                assert_eq!(c.shared_default_bypass, action == Decision::PASS);
                compiled.push(c);
            }
            assert_ne!(compiled[0], compiled[1]);
        }
    }

    // sing-ebpf internal/core/decision_test.go::TestUIDPassOverridesOverlappingIntercept
    #[test]
    fn test_uid_pass_overrides_overlapping_intercept() {
        let rules = [
            UidDecision { start: 1000, end: 2000, action: Decision::INTERCEPT },
            UidDecision { start: 1500, end: 1600, action: Decision::PASS },
            UidDecision { start: u32::MAX - 1, end: u32::MAX, action: Decision::INTERCEPT },
            UidDecision { start: u32::MAX, end: u32::MAX, action: Decision::PASS },
        ];
        for default in [Decision::PASS, Decision::INTERCEPT] {
            let (entries, default_bypass) = compile_uid_action_policy(&rules, default).unwrap();
            for uid in [0, 999, 1000, 1499, 1500, 1550, 1600, 1601, 2000, 2001, u32::MAX - 1, u32::MAX] {
                let mut want = default;
                for r in &rules {
                    if uid >= r.start && uid <= r.end && r.action == Decision::INTERCEPT {
                        want = Decision::INTERCEPT;
                    }
                }
                for r in &rules {
                    if uid >= r.start && uid <= r.end && r.action == Decision::PASS {
                        want = Decision::PASS;
                    }
                }
                let bypass = if uid_matches(uid, &entries) { !default_bypass } else { default_bypass };
                assert_eq!(bypass, want == Decision::PASS, "default={default:?} uid={uid}");
            }
        }
    }

    // sing-ebpf internal/core/decision_test.go::TestCompileActionPolicyUsesFinalActions
    #[test]
    fn test_compile_action_policy_uses_final_actions() {
        let policy = compile_action_policy(&ActionPolicy {
            local: ActionScope {
                default: Decision::INTERCEPT,
                uid: vec![UidDecision { start: 10000, end: 10010, action: Decision::PASS }],
                destination_cidr: vec![CidrDecision::new(p("192.168.0.0/16"), Decision::PASS)],
                ..Default::default()
            },
            shared: ActionScope {
                default: Decision::INTERCEPT,
                source_cidr: vec![CidrDecision::new(p("192.0.2.0/24"), Decision::INTERCEPT)],
                source_mac: vec![MacDecision { address: [2, 0, 0, 0, 0, 1], action: Decision::PASS }],
                ..Default::default()
            },
        })
        .unwrap();
        assert!(!policy.uid_entries.is_empty() && !policy.uid_default_bypass);
        assert_eq!(policy.local_initial_bypass.ipv4.len(), 1);
        assert_eq!(policy.include_source.ipv4.len(), 1);
        assert_eq!(policy.exclude_source_mac.len(), 1);
    }

    // sing-ebpf internal/core/decision_test.go::TestCompileActionPolicyPortStages
    #[test]
    fn test_compile_action_policy_port_stages() {
        for port in [53u16, 443, 5353] {
            for action in [Decision::PASS, Decision::INTERCEPT] {
                for after in [false, true] {
                    let scope = ActionScope {
                        default: Decision::PASS,
                        destination_port: vec![PortDecision {
                            protocol: U,
                            port,
                            action,
                            after_selectors: after,
                            drop_if_selected: false,
                        }],
                        ..Default::default()
                    };
                    let policy = compile_action_policy(&ActionPolicy { local: scope.clone(), shared: scope }).unwrap();
                    let mut want = action.0 + 1;
                    if after {
                        want |= PORT_ACTION_AFTER_SELECTORS;
                    }
                    assert_eq!(policy.local_bypass_port_entries.len(), 1);
                    assert_eq!(policy.local_bypass_port_entries[0].action, want);
                    assert_eq!(policy.shared_bypass_port_entries[0].action, want);
                }
            }
        }
        let policy = compile_action_policy(&ActionPolicy::default()).unwrap();
        assert!(policy.local_bypass_port_entries.is_empty() && policy.shared_bypass_port_entries.is_empty());
    }

    // sing-ebpf internal/core/decision_test.go::TestCompileActionPolicyIndependentPrefixSets
    #[test]
    fn test_compile_action_policy_independent_prefix_sets() {
        let local = vec![
            CidrDecision::new(p("100.64.0.0/10"), Decision::INTERCEPT),
            CidrDecision::new(p("198.18.0.0/15"), Decision::INTERCEPT),
            CidrDecision::new(p("fd00::/8"), Decision::INTERCEPT),
        ];
        let shared = vec![CidrDecision::new(p("10.0.0.0/8"), Decision::INTERCEPT)];
        let policy = compile_action_policy(&ActionPolicy {
            local: ActionScope { destination_cidr: local, ..Default::default() },
            shared: ActionScope { destination_cidr: shared.clone(), ..Default::default() },
        })
        .unwrap();
        assert_eq!(policy.local_force.ipv4.len(), 2);
        assert_eq!(policy.local_force.ipv6.len(), 1);
        assert_eq!(policy.shared_force.ipv4.len(), 1);
        assert!(policy.shared_force.ipv6.is_empty());
        assert_eq!(policy.shared_force.ipv4[0], shared[0].prefix);
    }

    // sing-ebpf internal/core/decision_test.go::TestSelectedPortDrop (the compile part; the cgroup
    // rejection "selected port drop requires a TC local data plane" belongs to PrepareCgroup, B1c)
    #[test]
    fn test_selected_port_drop() {
        let mut port = PortDecision {
            protocol: U,
            port: 443,
            action: Decision::INTERCEPT,
            after_selectors: false,
            drop_if_selected: true,
        };
        let compile = |p: PortDecision| {
            compile_action_policy(&ActionPolicy {
                local: ActionScope { default: Decision::INTERCEPT, destination_port: vec![p], ..Default::default() },
                ..Default::default()
            })
        };
        let policy = compile(port).unwrap();
        assert_eq!(policy.local_bypass_port_entries.len(), 1);
        assert_eq!(policy.local_bypass_port_entries[0].action, 3);
        port.after_selectors = true;
        assert!(compile(port).is_err());
        port.after_selectors = false;
        port.action = Decision::PASS;
        assert!(compile(port).is_err());
    }

    // sing-ebpf internal/core/cgroup_mark_test.go::TestNormalizeBypassMarks
    #[test]
    fn test_normalize_bypass_marks_library() {
        let tailscale = MarkMatch { mark: 0x80000, mask: 0xff0000 };
        let exact = MarkMatch { mark: 0xff, mask: 0xffffffff };
        assert_eq!(normalize_library_bypass_marks(&[tailscale, exact, tailscale]).unwrap(), vec![tailscale, exact]);
        assert!(normalize_library_bypass_marks(&[]).unwrap().is_empty());
        for bad in [
            MarkMatch { mark: 0, mask: 0 },
            MarkMatch { mark: 0x80000, mask: 0 },
            MarkMatch { mark: 0x80001, mask: 0xff0000 },
        ] {
            assert!(normalize_library_bypass_marks(&[bad]).is_err());
        }
        let too_many: Vec<MarkMatch> =
            (0..=MAX_BYPASS_MARKS as u32).map(|i| MarkMatch { mark: i + 1, mask: 0xffffffff }).collect();
        assert!(normalize_library_bypass_marks(&too_many).is_err());
    }

    #[test]
    fn key_encodings() {
        let k = TcPortKey { protocol: T, reserved: 0, port: 443 };
        let b = k.to_ne_bytes();
        assert_eq!(b[0], 6);
        assert_eq!(u16::from_ne_bytes([b[2], b[3]]), 443);
        let lpm = cidr_lpm_key(&p("10.0.0.0/8"));
        assert_eq!(lpm.len(), 8);
        assert_eq!(&lpm[4..], &[10, 0, 0, 0]);
        let e = compile_uid_ranges(&[UidRange { start: 10000, end: 10000 }]);
        assert_eq!(e[0].to_ne_bytes()[4..], 10000u32.to_be_bytes());
    }
}
