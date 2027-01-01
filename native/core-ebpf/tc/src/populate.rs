//! `populateCompiledPolicyMaps` (b.2): the compiled policy written into a newly loaded object's
//! policy maps, the closure [`TcBackend::assemble`](crate::backend::TcBackend::assemble) calls
//! after the first control update.
//!
//! sing-ebpf @57b271b `internal/core/policy_runtime.go:77-146` (with `populateUIDPolicyMap`
//! 41-51, `populatePortPolicyMap` 22-32, `replaceCIDRPolicyMap` 192, `populateSourceMACPolicy`
//! 321-333) and the TC targets of `tc.go:460-479` (scope `"TC eBPF"`). The CIDR maps are the
//! [`TcCidrMap`]s over [`PrefixSetMap`]; the UID, port and MAC writes are
//! [`PolicyPopulateMaps`]' (a missing map is `None`, as a nil `*Map` target).
//!
//! Behaviour list (one test each, in `populate_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | P1 | order: UID, local then shared port, the 12 CIDR maps (local force 4/6, shared force 4/6, local bypass 4/6, shared bypass 4/6, include source 4/6, exclude source 4/6), include then exclude MAC | policy_runtime.go:82-145 |
//! | P2 | an empty scope is `"eBPF"` | :78-81 |
//! | P3 | UID: written whenever the map is there (an empty list writes nothing); error `populate <scope> UID policy: <err>` | :82-86, 41-44 |
//! | P4 | ports / MACs / CIDRs: a missing map or an empty list is skipped | :95, :120, :138 |
//! | P5 | CIDR: the LPM gate runs with `<scope> <name>` and its error is returned as is, before the write | :123-125 |
//! | P6 | CIDR write is `replaceCIDRPolicyMap(m, nil, prefixes)`; error `populate <scope> <name> policy: <err>` | :126-128 |
//! | P7 | port error `populate <scope> <name> bypass policy: <err>`; MAC error `populate <scope> <name> policy: <err>`; the first error stops | :98-100, :141-143 |

use core_ebpf_config::policy::{CompiledPolicy, CompiledPortDecision, MacAddress, UidLpmKey};
use core_ebpf_config::prefix::Prefix;
use core_ebpf_config::ruleset::{replace_cidr_policy_map_with_capacity, PrefixSetMap};

use crate::{LpmCheck, TcError, TcErrorKind};

/// `policyMapTargets`' CIDR maps (tc.go:462-478, cgroup / shared-network targets by the same names).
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

/// `policyMapTargets`' port maps (tc.go:466-467).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcPortMap {
    Local,
    Shared,
}

/// `policyMapTargets`' MAC maps (tc.go:476-477).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcMacMap {
    Include,
    Exclude,
}

/// tc.go:461: the TC targets' scope.
pub const TC_POLICY_SCOPE: &str = "TC eBPF";

/// The policy maps of a loaded object as `policyMapTargets`; `None` is a nil target.
pub trait PolicyPopulateMaps {
    /// `populateUIDPolicyMap` (batch update, value 1); `None` without the map.
    fn uid(&mut self, entries: &[UidLpmKey]) -> Option<Result<(), String>>;
    /// `populatePortPolicyMap` (`Update(key, action, UpdateAny)` per entry).
    fn ports(&mut self, map: TcPortMap, entries: &[CompiledPortDecision]) -> Option<Result<(), String>>;
    fn cidr(&mut self, map: TcCidrMap) -> Option<&mut dyn PrefixSetMap>;
    /// `populateSourceMACPolicy` (batch update, value 1).
    fn macs(&mut self, map: TcMacMap, addresses: &[MacAddress]) -> Option<Result<(), String>>;
}

fn cause(e: impl std::fmt::Display, context: String) -> TcError {
    TcError::kernel(e.to_string()).cause(context)
}

/// policy_runtime.go:77-146 `populateCompiledPolicyMaps`.
pub fn populate_compiled_policy_maps(
    maps: &mut dyn PolicyPopulateMaps,
    scope: &str,
    policy: &CompiledPolicy,
    lpm: LpmCheck<'_>,
) -> Result<(), TcError> {
    let scope = if scope.is_empty() { "eBPF" } else { scope };
    // 82-86: whenever the map is there; an empty list writes nothing (41-44)
    if !policy.uid_entries.is_empty() {
        if let Some(Err(e)) = maps.uid(&policy.uid_entries) {
            return Err(cause(e, format!("populate {scope} UID policy")));
        }
    }
    for (name, map, values) in [
        ("local port", TcPortMap::Local, &policy.local_bypass_port_entries),
        ("shared port", TcPortMap::Shared, &policy.shared_bypass_port_entries),
    ] {
        if values.is_empty() {
            continue;
        }
        if let Some(Err(e)) = maps.ports(map, values) {
            return Err(cause(e, format!("populate {scope} {name} bypass policy")));
        }
    }
    let cidrs: [(&str, TcCidrMap, &[Prefix]); 12] = [
        ("local force IPv4", TcCidrMap::LocalForce4, &policy.local_force.ipv4),
        ("local force IPv6", TcCidrMap::LocalForce6, &policy.local_force.ipv6),
        ("shared force IPv4", TcCidrMap::SharedForce4, &policy.shared_force.ipv4),
        ("shared force IPv6", TcCidrMap::SharedForce6, &policy.shared_force.ipv6),
        ("local bypass IPv4", TcCidrMap::LocalBypass4, &policy.local_initial_bypass.ipv4),
        ("local bypass IPv6", TcCidrMap::LocalBypass6, &policy.local_initial_bypass.ipv6),
        ("shared bypass IPv4", TcCidrMap::SharedBypass4, &policy.shared_initial_bypass.ipv4),
        ("shared bypass IPv6", TcCidrMap::SharedBypass6, &policy.shared_initial_bypass.ipv6),
        ("include source IPv4", TcCidrMap::IncludeSource4, &policy.include_source.ipv4),
        ("include source IPv6", TcCidrMap::IncludeSource6, &policy.include_source.ipv6),
        ("exclude source IPv4", TcCidrMap::ExcludeSource4, &policy.exclude_source.ipv4),
        ("exclude source IPv6", TcCidrMap::ExcludeSource6, &policy.exclude_source.ipv6),
    ];
    for (name, map, prefixes) in cidrs {
        if prefixes.is_empty() {
            continue;
        }
        let Some(m) = maps.cidr(map) else { continue };
        lpm(&format!("{scope} {name}"), prefixes.len()).map_err(|e| TcError::new(TcErrorKind::LpmRefused, e))?;
        // replaceCIDRPolicyMap(m, nil, prefixes): no current entries, additions only
        replace_cidr_policy_map_with_capacity(m, &[], prefixes, 0)
            .map_err(|e| cause(e, format!("populate {scope} {name} policy")))?;
    }
    for (name, map, addresses) in [
        ("include source MAC", TcMacMap::Include, &policy.include_source_mac),
        ("exclude source MAC", TcMacMap::Exclude, &policy.exclude_source_mac),
    ] {
        if addresses.is_empty() {
            continue;
        }
        if let Some(Err(e)) = maps.macs(map, addresses) {
            return Err(cause(e, format!("populate {scope} {name} policy")));
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "populate_tests.rs"]
mod tests;
