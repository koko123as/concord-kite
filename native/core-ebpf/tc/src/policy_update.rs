//! TCBackend.UpdatePolicy: a newly compiled runtime policy across every mutable TC policy map
//! (force-intercept CIDRs, source CIDRs / MACs, destination bypass CIDRs, destination ports) and
//! the control flags gating them, with per-map LIFO rollback and invalidation when a rollback
//! fails.
//!
//! sing-ebpf @ c897f17c110c `internal/core/policy_update.go::{(*TCBackend).UpdatePolicy,
//! policyTransaction, checkDualStackCapacity, checkChangedLPMCompat, effectiveCapacitiesLocked}`.
//! The CIDR maps move with `core-ebpf-config::ruleset::replace_cidr_policy_map_with_capacity`; the
//! port and MAC hash maps are behind [`TcPolicyMaps`] (their kernel implementation comes with the
//! object load, b.1). The LPM gate runs for every changed non-empty trie before the first write,
//! with the upstream scope text ("TC local force CIDR" …).
//!
//! This is what the policy updater (ext, `config::policy_update::CompiledPolicyTarget::apply` for
//! the `TC` backend) calls; see `TcPolicyTarget` on the ext-wiring branch.

use core_ebpf_config::consts::{MAX_DESTINATION_CIDR_POLICY_ENTRIES, TC_POLICY_PORT_CAPACITY};
use core_ebpf_config::policy::{CompiledPolicy, CompiledPortDecision, DualStackCidrPrefixes, MacAddress};
use core_ebpf_config::prefix::Prefix;
use core_ebpf_config::ruleset::{replace_cidr_policy_map_with_capacity, PolicyUpdateError, PrefixSetMap};
use core_ebpf_config::tc_flags::tc_dynamic_policy_flags;

use crate::control::{ControlWriter, TcControlState};
use crate::{LpmCheck, TcError, TcErrorKind};

/// policy_runtime.go::maxSharedSourceCIDRPolicyEntries
pub const MAX_SHARED_SOURCE_CIDR_POLICY_ENTRIES: u32 = 4096;
/// policy_runtime.go::maxSharedSourceMACPolicyEntries
pub const MAX_SHARED_SOURCE_MAC_POLICY_ENTRIES: u32 = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcCidrMap {
    LocalForce4,
    LocalForce6,
    SharedForce4,
    SharedForce6,
    IncludeSource4,
    IncludeSource6,
    ExcludeSource4,
    ExcludeSource6,
    LocalBypass4,
    LocalBypass6,
    SharedBypass4,
    SharedBypass6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcPortMap {
    Local,
    Shared,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcMacMap {
    Include,
    Exclude,
}

/// The policy maps of a loaded TC object.
pub trait TcPolicyMaps {
    fn cidr(&mut self, map: TcCidrMap) -> &mut dyn PrefixSetMap;
    /// policy_update.go::replacePortPolicyMap (its own partial rollback; `rollback_failed` when
    /// that failed too).
    fn replace_ports(
        &mut self,
        map: TcPortMap,
        current: &[CompiledPortDecision],
        next: &[CompiledPortDecision],
        capacity: u32,
    ) -> Result<(), PolicyUpdateError>;
    /// policy_update.go::replaceMACPolicyMap
    fn replace_macs(
        &mut self,
        map: TcMacMap,
        current: &[MacAddress],
        next: &[MacAddress],
        capacity: u32,
    ) -> Result<(), PolicyUpdateError>;
}

/// What the backend knows about its maps' contents: `b.policy` and the destination bypass records
/// (`b.bypassIPv4/6`, `b.sharedBypassIPv4/6`) the decision updates diff against.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TcPolicyRecord {
    pub policy: CompiledPolicy,
    pub local_bypass: DualStackCidrPrefixes,
    pub shared_bypass: DualStackCidrPrefixes,
}

impl TcPolicyRecord {
    /// The record right after prepareTC populated the maps with `policy`.
    pub fn loaded(policy: CompiledPolicy) -> Self {
        Self {
            local_bypass: policy.local_initial_bypass.clone(),
            shared_bypass: policy.shared_initial_bypass.clone(),
            policy,
        }
    }
}

/// The load-time facts UpdatePolicy reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TcPolicyScope {
    pub enable_local: bool,
    pub enable_shared: bool,
    /// `b.icmpEchoReply != nil`
    pub icmp_echo_reply: bool,
    /// `b.localPortCap` … (0: the default, `cmp.Or`)
    pub local_port_cap: u32,
    pub shared_port_cap: u32,
    pub source_cidr_cap: u32,
    pub source_mac_cap: u32,
}

fn or(v: u32, d: u32) -> u32 {
    if v == 0 {
        d
    } else {
        v
    }
}

fn capacity(what: String, have: usize, limit: u32) -> Result<(), TcError> {
    if have as u64 > u64::from(limit) {
        return Err(TcError::new(
            TcErrorKind::Capacity,
            format!("{what} ({have} > {limit}): policy exceeds map capacity"),
        ));
    }
    Ok(())
}

fn dual_capacity(scope: &str, dimension: &str, p: &DualStackCidrPrefixes, limit: u32) -> Result<(), TcError> {
    capacity(format!("{scope} IPv4 {dimension}"), p.ipv4.len(), limit)?;
    capacity(format!("{scope} IPv6 {dimension}"), p.ipv6.len(), limit)
}

fn immutable(what: &str) -> TcError {
    TcError::new(TcErrorKind::Immutable, format!("{what}: policy is immutable at runtime"))
}

/// icmp_echo_reply_backend.go::echoReplyPolicy, the force half: echo-reply prefixes when set,
/// otherwise the force prefixes.
fn answered(force: &[Prefix], echo: &[Prefix]) -> Vec<Prefix> {
    if echo.is_empty() {
        force.to_vec()
    } else {
        echo.to_vec()
    }
}

fn echo_reply_force(force: &DualStackCidrPrefixes, echo: &DualStackCidrPrefixes) -> (Vec<Prefix>, Vec<Prefix>) {
    (answered(&force.ipv4, &echo.ipv4), answered(&force.ipv6, &echo.ipv6))
}

fn canonical_macs(mut m: Vec<MacAddress>) -> Vec<MacAddress> {
    m.sort();
    m.dedup();
    m
}

enum Step<'a> {
    Cidr {
        map: TcCidrMap,
        current: &'a [Prefix],
        next: &'a [Prefix],
        capacity: u32,
        label: String,
    },
    Ports {
        map: TcPortMap,
        current: &'a [CompiledPortDecision],
        next: &'a [CompiledPortDecision],
        capacity: u32,
        label: &'static str,
    },
    Macs {
        map: TcMacMap,
        current: &'a [MacAddress],
        next: &'a [MacAddress],
        capacity: u32,
        label: &'static str,
    },
}

impl Step<'_> {
    fn unchanged(&self) -> bool {
        match self {
            Step::Cidr { current, next, .. } => current == next,
            Step::Ports { current, next, .. } => current == next,
            Step::Macs { current, next, .. } => current == next,
        }
    }

    fn apply(&self, maps: &mut dyn TcPolicyMaps, forward: bool) -> Result<(), PolicyUpdateError> {
        let verb = if forward { "update" } else { "rollback" };
        let r = match self {
            Step::Cidr { map, current, next, capacity, .. } => {
                let (from, to) = if forward { (*current, *next) } else { (*next, *current) };
                replace_cidr_policy_map_with_capacity(maps.cidr(*map), from, to, *capacity)
            }
            Step::Ports { map, current, next, capacity, .. } => {
                let (from, to) = if forward { (*current, *next) } else { (*next, *current) };
                maps.replace_ports(*map, from, to, *capacity)
            }
            Step::Macs { map, current, next, capacity, .. } => {
                let (from, to) = if forward { (*current, *next) } else { (*next, *current) };
                maps.replace_macs(*map, from, to, *capacity)
            }
        };
        let label = match self {
            Step::Cidr { label, .. } => label.as_str(),
            Step::Ports { label, .. } | Step::Macs { label, .. } => label,
        };
        r.map_err(|e| PolicyUpdateError { message: format!("{verb} {label}: {}", e.message), ..e })
    }
}

/// policyTransaction: run each step, and on a failure undo the applied ones newest first.
struct Transaction<'a> {
    applied: Vec<Step<'a>>,
}

impl<'a> Transaction<'a> {
    fn run(&mut self, maps: &mut dyn TcPolicyMaps, step: Step<'a>) -> Result<(), PolicyUpdateError> {
        if step.unchanged() {
            return Ok(());
        }
        if let Err(err) = step.apply(maps, true) {
            return Err(match self.rollback_all(maps) {
                None => err,
                Some(undo) => PolicyUpdateError { message: format!("{}\n{undo}", err.message), rollback_failed: true },
            });
        }
        self.applied.push(step);
        Ok(())
    }

    /// rollbackAll: every undo is attempted; the failures are joined.
    fn rollback_all(&mut self, maps: &mut dyn TcPolicyMaps) -> Option<String> {
        let mut errs = Vec::new();
        while let Some(step) = self.applied.pop() {
            if let Err(e) = step.apply(maps, false) {
                errs.push(e.message);
            }
        }
        (!errs.is_empty()).then(|| errs.join("\n"))
    }
}

/// (*TCBackend).UpdatePolicy. Returns whether anything changed.
#[allow(clippy::too_many_arguments)]
pub fn update_tc_policy(
    state: &mut TcControlState,
    writer: &mut dyn ControlWriter,
    maps: &mut dyn TcPolicyMaps,
    record: &mut TcPolicyRecord,
    scope: TcPolicyScope,
    next: &CompiledPolicy,
    lpm: LpmCheck<'_>,
) -> Result<bool, TcError> {
    state.require_usable()?;
    let (enable_local, enable_shared) = if !scope.enable_local && !scope.enable_shared {
        (true, true)
    } else {
        (scope.enable_local, scope.enable_shared)
    };
    let current = record.policy.clone();
    let mut eff = current.clone();
    if enable_local {
        if current.uid_default_bypass != next.uid_default_bypass || current.uid_entries != next.uid_entries {
            return Err(immutable("TC local UID policy"));
        }
        if scope.icmp_echo_reply
            && echo_reply_force(&current.local_force, &current.local_echo_reply)
                != echo_reply_force(&next.local_force, &next.local_echo_reply)
        {
            return Err(immutable("TC local ICMP echo reply prefixes"));
        }
        eff.local_force = next.local_force.clone();
        eff.local_echo_reply = next.local_echo_reply.clone();
        eff.local_initial_bypass = next.local_initial_bypass.clone();
        eff.local_bypass_port_entries = next.local_bypass_port_entries.clone();
    }
    if enable_shared {
        if current.shared_default_bypass != next.shared_default_bypass {
            return Err(immutable("TC shared default decision"));
        }
        if scope.icmp_echo_reply
            && echo_reply_force(&current.shared_force, &current.shared_echo_reply)
                != echo_reply_force(&next.shared_force, &next.shared_echo_reply)
        {
            return Err(immutable("TC shared ICMP echo reply prefixes"));
        }
        eff.shared_force = next.shared_force.clone();
        eff.shared_echo_reply = next.shared_echo_reply.clone();
        eff.include_source = next.include_source.clone();
        eff.exclude_source = next.exclude_source.clone();
        eff.include_source_mac = canonical_macs(next.include_source_mac.clone());
        eff.exclude_source_mac = canonical_macs(next.exclude_source_mac.clone());
        eff.shared_initial_bypass = next.shared_initial_bypass.clone();
        eff.shared_bypass_port_entries = next.shared_bypass_port_entries.clone();
    }

    let local_port_cap = or(scope.local_port_cap, TC_POLICY_PORT_CAPACITY as u32);
    let shared_port_cap = or(scope.shared_port_cap, TC_POLICY_PORT_CAPACITY as u32);
    let source_cidr_cap = or(scope.source_cidr_cap, MAX_SHARED_SOURCE_CIDR_POLICY_ENTRIES);
    let source_mac_cap = or(scope.source_mac_cap, MAX_SHARED_SOURCE_MAC_POLICY_ENTRIES);
    let dest_cap = MAX_DESTINATION_CIDR_POLICY_ENTRIES as u32;
    if enable_local {
        capacity("TC local ports".into(), eff.local_bypass_port_entries.len(), local_port_cap)?;
        dual_capacity("TC local", "force CIDR", &eff.local_force, dest_cap)?;
        dual_capacity("TC local", "bypass CIDR", &eff.local_initial_bypass, dest_cap)?;
    }
    if enable_shared {
        capacity("TC shared ports".into(), eff.shared_bypass_port_entries.len(), shared_port_cap)?;
        dual_capacity("TC shared", "include source CIDR", &eff.include_source, source_cidr_cap)?;
        dual_capacity("TC shared", "exclude source CIDR", &eff.exclude_source, source_cidr_cap)?;
        capacity("TC shared include source MAC".into(), eff.include_source_mac.len(), source_mac_cap)?;
        capacity("TC shared exclude source MAC".into(), eff.exclude_source_mac.len(), source_mac_cap)?;
        dual_capacity("TC shared", "force CIDR", &eff.shared_force, dest_cap)?;
        dual_capacity("TC shared", "bypass CIDR", &eff.shared_initial_bypass, dest_cap)?;
    }

    let changed = current.local_force != eff.local_force
        || current.local_initial_bypass != eff.local_initial_bypass
        || current.local_bypass_port_entries != eff.local_bypass_port_entries
        || current.shared_force != eff.shared_force
        || current.include_source != eff.include_source
        || current.exclude_source != eff.exclude_source
        || current.include_source_mac != eff.include_source_mac
        || current.exclude_source_mac != eff.exclude_source_mac
        || current.shared_initial_bypass != eff.shared_initial_bypass
        || current.shared_bypass_port_entries != eff.shared_bypass_port_entries;
    if !changed {
        return Ok(false);
    }

    // checkChangedLPMCompat, before any write
    for (lpm_scope, cur, nxt) in [
        ("TC local force CIDR", &current.local_force, &eff.local_force),
        ("TC shared force CIDR", &current.shared_force, &eff.shared_force),
        ("TC include source CIDR", &current.include_source, &eff.include_source),
        ("TC exclude source CIDR", &current.exclude_source, &eff.exclude_source),
        ("TC local bypass CIDR", &current.local_initial_bypass, &eff.local_initial_bypass),
        ("TC shared bypass CIDR", &current.shared_initial_bypass, &eff.shared_initial_bypass),
    ] {
        let count = nxt.ipv4.len() + nxt.ipv6.len();
        if cur == nxt || count == 0 {
            continue;
        }
        lpm(lpm_scope, count).map_err(|e| TcError::new(TcErrorKind::LpmRefused, e))?;
    }

    let mut steps: Vec<Step<'_>> = Vec::new();
    use TcCidrMap::*;
    if enable_local {
        steps.extend(dual_steps(
            LocalForce4,
            LocalForce6,
            &current.local_force,
            &eff.local_force,
            dest_cap,
            "local force CIDR",
        ));
    }
    if enable_shared {
        steps.extend(dual_steps(
            SharedForce4,
            SharedForce6,
            &current.shared_force,
            &eff.shared_force,
            dest_cap,
            "shared force CIDR",
        ));
        steps.extend(dual_steps(
            IncludeSource4,
            IncludeSource6,
            &current.include_source,
            &eff.include_source,
            source_cidr_cap,
            "include source CIDR",
        ));
        steps.extend(dual_steps(
            ExcludeSource4,
            ExcludeSource6,
            &current.exclude_source,
            &eff.exclude_source,
            source_cidr_cap,
            "exclude source CIDR",
        ));
        steps.push(Step::Macs {
            map: TcMacMap::Include,
            current: &current.include_source_mac,
            next: &eff.include_source_mac,
            capacity: source_mac_cap,
            label: "TC include source MAC policy",
        });
        steps.push(Step::Macs {
            map: TcMacMap::Exclude,
            current: &current.exclude_source_mac,
            next: &eff.exclude_source_mac,
            capacity: source_mac_cap,
            label: "TC exclude source MAC policy",
        });
    }
    if enable_local {
        steps.extend(dual_steps(
            LocalBypass4,
            LocalBypass6,
            &current.local_initial_bypass,
            &eff.local_initial_bypass,
            dest_cap,
            "local bypass CIDR",
        ));
        steps.push(Step::Ports {
            map: TcPortMap::Local,
            current: &current.local_bypass_port_entries,
            next: &eff.local_bypass_port_entries,
            capacity: local_port_cap,
            label: "TC local port policy",
        });
    }
    if enable_shared {
        steps.extend(dual_steps(
            SharedBypass4,
            SharedBypass6,
            &current.shared_initial_bypass,
            &eff.shared_initial_bypass,
            dest_cap,
            "shared bypass CIDR",
        ));
        steps.push(Step::Ports {
            map: TcPortMap::Shared,
            current: &current.shared_bypass_port_entries,
            next: &eff.shared_bypass_port_entries,
            capacity: shared_port_cap,
            label: "TC shared port policy",
        });
    }

    let mut tx = Transaction { applied: Vec::new() };
    for step in steps {
        if let Err(e) = tx.run(maps, step) {
            let err = TcError::kernel(e.message);
            return Err(if e.rollback_failed { state.invalidate(writer, "compiled policy", err) } else { err });
        }
    }

    let previous = state.flags();
    let flags = tc_dynamic_policy_flags(previous, &eff);
    if flags != previous {
        // `update` puts the previous flags back when the write fails
        if let Err(err) = state.update(writer, |c| c.flags = flags) {
            return Err(match tx.rollback_all(maps) {
                None => err,
                Some(undo) => {
                    let cause = TcError::kernel(format!("{}\n{undo}", err.message));
                    state.invalidate(writer, "compiled policy", cause)
                }
            });
        }
    }

    drop(tx);
    record.local_bypass = eff.local_initial_bypass.clone();
    record.shared_bypass = eff.shared_initial_bypass.clone();
    record.policy = eff;
    Ok(true)
}

/// applyDualStackCIDR: IPv6 then IPv4 as separate steps, so rollback undoes IPv4 before IPv6.
fn dual_steps<'a>(
    m4: TcCidrMap,
    m6: TcCidrMap,
    current: &'a DualStackCidrPrefixes,
    next: &'a DualStackCidrPrefixes,
    capacity: u32,
    name: &str,
) -> [Step<'a>; 2] {
    [
        Step::Cidr {
            map: m6,
            current: &current.ipv6,
            next: &next.ipv6,
            capacity,
            label: format!("TC IPv6 {name} map"),
        },
        Step::Cidr {
            map: m4,
            current: &current.ipv4,
            next: &next.ipv4,
            capacity,
            label: format!("TC IPv4 {name} map"),
        },
    ]
}

#[cfg(test)]
#[path = "policy_update_goref.rs"]
mod goref;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::tests::{state, FakeWriter};
    use core_ebpf_abi::tc::flag;
    use core_ebpf_config::policy::TcPortKey;
    use core_ebpf_config::ruleset::PrefixMapError;
    use std::cell::RefCell;
    use std::collections::{BTreeMap, BTreeSet};

    #[derive(Default)]
    struct Trie {
        set: BTreeSet<String>,
        fail_insert: bool,
    }
    impl PrefixSetMap for Trie {
        fn capacity(&self) -> u32 {
            0
        }
        fn insert(&mut self, p: &Prefix, no_exist: bool) -> Result<(), PrefixMapError> {
            if self.fail_insert {
                return Err(PrefixMapError::Other("ENOMEM".into()));
            }
            if !self.set.insert(p.to_string()) && no_exist {
                return Err(PrefixMapError::Exist);
            }
            Ok(())
        }
        fn delete(&mut self, p: &Prefix) -> Result<(), PrefixMapError> {
            if self.set.remove(&p.to_string()) {
                Ok(())
            } else {
                Err(PrefixMapError::NotExist)
            }
        }
    }

    #[derive(Default)]
    struct Maps {
        tries: BTreeMap<String, Trie>,
        ports: BTreeMap<String, Vec<CompiledPortDecision>>,
        fail_ports: bool,
        log: Vec<String>,
    }
    impl TcPolicyMaps for Maps {
        fn cidr(&mut self, map: TcCidrMap) -> &mut dyn PrefixSetMap {
            self.log.push(format!("{map:?}"));
            self.tries.entry(format!("{map:?}")).or_default()
        }
        fn replace_ports(
            &mut self,
            map: TcPortMap,
            current: &[CompiledPortDecision],
            next: &[CompiledPortDecision],
            _: u32,
        ) -> Result<(), PolicyUpdateError> {
            self.log.push(format!("ports {map:?}"));
            if self.fail_ports {
                return Err(PolicyUpdateError { message: "EPERM".into(), rollback_failed: false });
            }
            let slot = self.ports.entry(format!("{map:?}")).or_default();
            assert_eq!(slot.as_slice(), current);
            *slot = next.to_vec();
            Ok(())
        }
        fn replace_macs(
            &mut self,
            _: TcMacMap,
            _: &[MacAddress],
            _: &[MacAddress],
            _: u32,
        ) -> Result<(), PolicyUpdateError> {
            Ok(())
        }
    }

    fn ok(_: &str, _: usize) -> Result<(), String> {
        Ok(())
    }

    const LOCAL: TcPolicyScope = TcPolicyScope {
        enable_local: true,
        enable_shared: false,
        icmp_echo_reply: false,
        local_port_cap: 0,
        shared_port_cap: 0,
        source_cidr_cap: 0,
        source_mac_cap: 0,
    };

    fn port(p: u16) -> CompiledPortDecision {
        CompiledPortDecision { key: TcPortKey { protocol: 6, reserved: 0, port: p }, action: 1 }
    }

    fn next_policy() -> CompiledPolicy {
        let mut n = CompiledPolicy::default();
        n.local_force.ipv6.push(Prefix::must("2001:db8::/32"));
        n.local_initial_bypass.ipv4.push(Prefix::must("10.0.0.0/8"));
        n.local_bypass_port_entries.push(port(853));
        n
    }

    #[test]
    fn applies_maps_in_upstream_order_then_flags() {
        let mut s = state(flag::TCP | flag::IPV4);
        let mut w = FakeWriter::default();
        let mut m = Maps::default();
        let mut rec = TcPolicyRecord::default();
        let seen = RefCell::new(Vec::new());
        let lpm = |sc: &str, n: usize| {
            seen.borrow_mut().push((sc.to_string(), n));
            Ok(())
        };
        assert!(update_tc_policy(&mut s, &mut w, &mut m, &mut rec, LOCAL, &next_policy(), &lpm).unwrap());
        assert_eq!(
            *seen.borrow(),
            vec![("TC local force CIDR".to_string(), 1), ("TC local bypass CIDR".to_string(), 1)]
        );
        assert_eq!(m.log, ["LocalForce6", "LocalBypass4", "ports Local"]);
        assert_eq!(
            s.flags(),
            flag::TCP | flag::IPV4 | flag::FORCE_INTERCEPT_IPV6 | flag::BYPASS_IPV4 | flag::LOCAL_BYPASS_PORT
        );
        assert_eq!(rec.policy, next_policy());
        assert_eq!(rec.local_bypass.ipv4, vec![Prefix::must("10.0.0.0/8")]);
        // same policy again: nothing to do
        let writes = w.controls.len();
        assert!(!update_tc_policy(&mut s, &mut w, &mut m, &mut rec, LOCAL, &next_policy(), &ok).unwrap());
        assert_eq!(w.controls.len(), writes);
    }

    #[test]
    fn failed_step_rolls_back_earlier_maps_newest_first() {
        let mut s = state(0);
        let mut w = FakeWriter::default();
        let mut m = Maps { fail_ports: true, ..Default::default() };
        let mut rec = TcPolicyRecord::default();
        let e = update_tc_policy(&mut s, &mut w, &mut m, &mut rec, LOCAL, &next_policy(), &ok).unwrap_err();
        assert_eq!(e.message, "update TC local port policy: EPERM");
        assert_eq!(m.log, ["LocalForce6", "LocalBypass4", "ports Local", "LocalBypass4", "LocalForce6"]);
        assert!(m.tries.values().all(|t| t.set.is_empty()));
        assert!(w.controls.is_empty());
        assert_eq!(rec, TcPolicyRecord::default());
        assert!(!s.requires_rebuild());
    }

    #[test]
    fn failed_control_write_reverts_the_maps() {
        let mut s = state(0);
        let mut w = FakeWriter { fail_control: 1, ..Default::default() };
        let mut m = Maps::default();
        let mut rec = TcPolicyRecord::default();
        let e = update_tc_policy(&mut s, &mut w, &mut m, &mut rec, LOCAL, &next_policy(), &ok).unwrap_err();
        assert_eq!(e.kind, TcErrorKind::Kernel);
        assert!(m.tries.values().all(|t| t.set.is_empty()));
        assert!(m.ports.values().all(Vec::is_empty));
        assert_eq!(s.flags(), 0);
    }

    #[test]
    fn failed_revert_requires_a_rebuild() {
        let mut s = state(0);
        let mut w = FakeWriter::default();
        let mut m = Maps::default();
        let mut rec = TcPolicyRecord::default();
        update_tc_policy(&mut s, &mut w, &mut m, &mut rec, LOCAL, &next_policy(), &ok).unwrap();
        // the next update removes 10/8; the put-back after the failed port step cannot insert it
        let mut n = next_policy();
        n.local_initial_bypass.ipv4.clear();
        n.local_bypass_port_entries.clear();
        m.fail_ports = true;
        m.tries.get_mut("LocalBypass4").unwrap().fail_insert = true;
        let e = update_tc_policy(&mut s, &mut w, &mut m, &mut rec, LOCAL, &n, &ok).unwrap_err();
        assert_eq!(e.kind, TcErrorKind::RebuildRequired, "{e}");
        assert!(s.requires_rebuild());
        assert_eq!(w.controls.last().unwrap().enabled, 0);
    }

    #[test]
    fn immutable_and_capacity_and_lpm() {
        let mut s = state(0);
        let mut w = FakeWriter::default();
        let mut m = Maps::default();
        let mut rec = TcPolicyRecord::default();
        let mut n = CompiledPolicy { uid_default_bypass: true, ..Default::default() };
        assert_eq!(
            update_tc_policy(&mut s, &mut w, &mut m, &mut rec, LOCAL, &n, &ok).unwrap_err().kind,
            TcErrorKind::Immutable
        );
        n.uid_default_bypass = false;
        n.local_bypass_port_entries = (0..=TC_POLICY_PORT_CAPACITY as u16).map(port).collect();
        let e = update_tc_policy(&mut s, &mut w, &mut m, &mut rec, LOCAL, &n, &ok).unwrap_err();
        assert_eq!(e.kind, TcErrorKind::Capacity);
        let refuse = |_: &str, _: usize| Err("refusing".to_string());
        let e = update_tc_policy(&mut s, &mut w, &mut m, &mut rec, LOCAL, &next_policy(), &refuse).unwrap_err();
        assert_eq!(e.kind, TcErrorKind::LpmRefused);
        assert!(m.log.is_empty());
        // shared-only fields are left alone by a local-only backend
        let mut shared_only = CompiledPolicy::default();
        shared_only.include_source.ipv4.push(Prefix::must("192.168.43.0/24"));
        assert!(!update_tc_policy(&mut s, &mut w, &mut m, &mut rec, LOCAL, &shared_only, &ok).unwrap());
    }

    #[test]
    fn policy_error_classification() {
        use core_ebpf_config::ruleset_retry::{is_deterministic_policy_error, PolicyErrorKind};
        let p = crate::error::policy_error(&immutable("x"));
        assert!(is_deterministic_policy_error(p.kind) && !p.unrecoverable);
        let p = crate::error::policy_error(&TcError::new(TcErrorKind::RebuildRequired, "r"));
        assert!(p.unrecoverable);
        assert_eq!(crate::error::policy_error(&TcError::kernel("k")).kind, PolicyErrorKind::Other);
    }
}
