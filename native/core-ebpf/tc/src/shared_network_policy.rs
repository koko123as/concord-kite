//! The shared packet-rewrite backend's policy decisions (B1b b.6, second part): the control flags
//! the recorded policy sets, the capacity checks before any map write, the LPM-gate entry counts
//! and the source MAC entries.
//!
//! sing-ebpf @57b271b `internal/core/shared_network_policy_runtime.go`: the flag computation of
//! `updatePolicyFlagsLocked` (256-277), the guards of `initializeSourceCIDRPolicy` (14-24),
//! `initializeSourceMACPolicy` (53-56), `populateSharedNetworkMACPolicy` (77-89),
//! `updateDestinationCIDRPolicy` (91-100) and `UpdateHostAddresses` (180-187); limits from
//! `policy.go:18-19` and `policy_runtime.go:18-19`. The map replacement and its rollback (the
//! `replaceDualStackCIDRPolicy` calls and the backend state they record) follow with the backend.
//!
//! Behaviour list (one test each, in `shared_network_policy_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | SP1 | the policy flags are recomputed from the recorded policy: HOST_IPV4/6 for a non-empty host family, BYPASS_IPV4/6 for a non-zero bypass count, INCLUDE/EXCLUDE_SOURCE for either family non-empty, INCLUDE/EXCLUDE_SOURCE_MAC for a non-empty list | shared_network_policy_runtime.go:259-270 |
//! | SP2 | flags outside the policy group (families, protocols, DEFAULT_BYPASS, FORCE_INTERCEPT) are kept as they are | shared_network_policy_runtime.go:258, 271, 275 |
//! | SP3 | a set BYPASS_FLOW_CACHE stays set after the policy that needed it is removed | shared_network_policy_runtime.go:255-257, 268 |
//! | SP4 | BYPASS_FLOW_CACHE is set whenever a bypass-flow flag (bypass CIDR, source CIDR, source MAC) is set; host flags alone do not set it | shared_network_policy_runtime.go:271-274 |
//! | SP5 | source CIDR: the LPM gate scope `shared-network source CIDR` over the sum of all four lists | shared_network_policy_runtime.go:18-21 |
//! | SP6 | source MAC: more than 1024 entries in either list is `shared-network source MAC policy exceeds eBPF map capacity` | shared_network_policy_runtime.go:54-56, policy_runtime.go:19 |
//! | SP7 | source MAC entries: key = the address with zero padding, value 1, in list order; an empty list writes nothing | shared_network_policy_runtime.go:77-89 |
//! | SP8 | bypass CIDR: the LPM gate scope `shared-network bypass CIDR` over both families, before the capacity check; more than 65536 in a family is `shared-network bypass CIDR policy exceeds eBPF map capacity` | shared_network_policy_runtime.go:94-100, policy.go:18 |
//! | SP9 | host addresses: compiled host prefixes; more than 4096 in a family is `shared-network host address policy exceeds eBPF map capacity` | shared_network_policy_runtime.go:184-187, policy.go:19 |
//! | SP10 | the failure causes of the populate steps: `populate shared-network include source MAC policy` / `... exclude ...` | shared_network_policy_runtime.go:61-72 |

use std::net::IpAddr;

use core_ebpf_abi::policy_vector::PolicyVector;
use core_ebpf_abi::shared_network::{flag, SharedMacKey};
use core_ebpf_config::policy::MacAddress;
use core_ebpf_config::Prefix;
use core_ebpf_probe::kernel_compat::scope;

use crate::shared_network::{bypass_flow_cache_required, compile_host_prefixes, POLICY_FLAGS};

/// policy.go:18 `maxDestinationCIDRPolicyEntries`.
pub const MAX_DESTINATION_CIDR_POLICY_ENTRIES: usize = 65536;
/// policy.go:19 `maxHostAddressPolicyEntries`.
pub const MAX_HOST_ADDRESS_POLICY_ENTRIES: usize = 4096;
/// policy_runtime.go:18 `maxSharedSourceCIDRPolicyEntries`.
pub const MAX_SOURCE_CIDR_POLICY_ENTRIES: usize = 4096;
/// policy_runtime.go:19 `maxSharedSourceMACPolicyEntries`.
pub const MAX_SOURCE_MAC_POLICY_ENTRIES: usize = 1024;

/// SP10: shared_network_policy_runtime.go:65, 71.
pub const POPULATE_INCLUDE_MAC_CAUSE: &str = "populate shared-network include source MAC policy";
pub const POPULATE_EXCLUDE_MAC_CAUSE: &str = "populate shared-network exclude source MAC policy";

/// The policy a `SharedPacketRewriteBackend` records (its `hostIPv4` ... `excludeSourceMAC`
/// fields, shared_network_backend.go).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SharedPolicyState {
    pub host_ipv4: Vec<Prefix>,
    pub host_ipv6: Vec<Prefix>,
    pub bypass_ipv4_count: usize,
    pub bypass_ipv6_count: usize,
    pub include_source_ipv4: Vec<Prefix>,
    pub include_source_ipv6: Vec<Prefix>,
    pub exclude_source_ipv4: Vec<Prefix>,
    pub exclude_source_ipv6: Vec<Prefix>,
    pub include_source_mac: Vec<MacAddress>,
    pub exclude_source_mac: Vec<MacAddress>,
}

/// shared_network_policy_runtime.go:253-277 `updatePolicyFlagsLocked`, the flags it publishes
/// from the control's `current` flags (the publish itself, `updateControl`, is the backend's).
pub fn policy_flags(current: u32, state: &SharedPolicyState) -> u32 {
    let bypass_flow_cache = current & flag::BYPASS_FLOW_CACHE;
    let kept = current & !POLICY_FLAGS;
    let vector = PolicyVector {
        host_ipv4: !state.host_ipv4.is_empty(),
        host_ipv6: !state.host_ipv6.is_empty(),
        bypass_ipv4: state.bypass_ipv4_count != 0,
        bypass_ipv6: state.bypass_ipv6_count != 0,
        include_source: !state.include_source_ipv4.is_empty() || !state.include_source_ipv6.is_empty(),
        exclude_source: !state.exclude_source_ipv4.is_empty() || !state.exclude_source_ipv6.is_empty(),
        include_source_mac: !state.include_source_mac.is_empty(),
        exclude_source_mac: !state.exclude_source_mac.is_empty(),
        bypass_flow_cache: bypass_flow_cache != 0,
        ..Default::default()
    };
    let mut policy = vector.shared_flags() & POLICY_FLAGS;
    if bypass_flow_cache_required(policy) {
        policy |= flag::BYPASS_FLOW_CACHE;
    }
    kept | policy
}

/// SP5: shared_network_policy_runtime.go:18-21, the LPM gate's scope and entry count.
pub fn source_cidr_lpm_check(
    include: (&[Prefix], &[Prefix]),
    exclude: (&[Prefix], &[Prefix]),
) -> (&'static str, usize) {
    (scope::SHARED_SOURCE_CIDR, include.0.len() + include.1.len() + exclude.0.len() + exclude.1.len())
}

/// SP6: shared_network_policy_runtime.go:54-56.
pub fn check_source_mac_capacity(include: &[MacAddress], exclude: &[MacAddress]) -> Result<(), String> {
    if include.len() > MAX_SOURCE_MAC_POLICY_ENTRIES || exclude.len() > MAX_SOURCE_MAC_POLICY_ENTRIES {
        return Err("shared-network source MAC policy exceeds eBPF map capacity".into());
    }
    Ok(())
}

/// SP7: shared_network_policy_runtime.go:77-89 `populateSharedNetworkMACPolicy`'s batch.
pub fn source_mac_entries(addresses: &[MacAddress]) -> Vec<(SharedMacKey, u8)> {
    addresses.iter().map(|a| (SharedMacKey { address: *a, reserved: [0; 2] }, 1)).collect()
}

/// SP8: shared_network_policy_runtime.go:94-100: the LPM gate (`lpm_check(scope, entries)`) first,
/// then the per-family capacity.
pub fn check_bypass_cidr(
    ipv4: &[Prefix],
    ipv6: &[Prefix],
    lpm_check: impl FnOnce(&str, usize) -> Result<(), String>,
) -> Result<(), String> {
    lpm_check(scope::SHARED_BYPASS_CIDR, ipv4.len() + ipv6.len())?;
    if ipv4.len() > MAX_DESTINATION_CIDR_POLICY_ENTRIES || ipv6.len() > MAX_DESTINATION_CIDR_POLICY_ENTRIES {
        return Err("shared-network bypass CIDR policy exceeds eBPF map capacity".into());
    }
    Ok(())
}

/// SP9: shared_network_policy_runtime.go:184-187: the host prefixes to write.
pub fn host_prefixes(addresses: &[IpAddr]) -> Result<(Vec<Prefix>, Vec<Prefix>), String> {
    let (ipv4, ipv6) = compile_host_prefixes(addresses);
    if ipv4.len() > MAX_HOST_ADDRESS_POLICY_ENTRIES || ipv6.len() > MAX_HOST_ADDRESS_POLICY_ENTRIES {
        return Err("shared-network host address policy exceeds eBPF map capacity".into());
    }
    Ok((ipv4, ipv6))
}

#[cfg(test)]
#[path = "shared_network_policy_tests.rs"]
mod tests;
