//! The TC control flags (`tc_control.flags`) user space composes from the listener
//! configuration and the compiled policy, ported from sing-ebpf c897f17c110c:
//!
//! - `internal/core/tc.go::tcFlags` (the `policyVector` of a TC load),
//! - `internal/core/tc.go::prepareTC` lines 388–423 (the `tcControl.Flags` the backend is
//!   created with: bypass marks, source include / exclude, initial destination bypass),
//!
//! (r28-c3: `tc_dynamic_policy_flags`, c897f17 `policy_update.go::updatePolicyLocked` 657–672, is
//! retired with `tc::policy_update`; the pinned 57b271b has no runtime `UpdatePolicy`.)
//!
//! The bit layout and the vector encoding are `core-ebpf-abi` (`tc::flag`, `policy_vector`).

use core_ebpf_abi::policy_vector::PolicyVector;
use core_ebpf_abi::tc::flag;

use crate::policy::CompiledPolicy;

/// The `TCConfig` fields `tcFlags` reads (sing-ebpf `internal/core/tc.go::TCConfig`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcPathConfig {
    pub enable_tcp: bool,
    pub enable_udp: bool,
    pub enable_ipv4: bool,
    pub enable_local_ipv6: bool,
    pub enable_shared_ipv6: bool,
}

/// tc.go::tcFlags
pub fn tc_flags(config: &TcPathConfig, policy: &CompiledPolicy) -> u32 {
    PolicyVector {
        enable_tcp: config.enable_tcp,
        enable_udp: config.enable_udp,
        enable_ipv4: config.enable_ipv4,
        enable_local_ipv6: config.enable_local_ipv6,
        enable_shared_ipv6: config.enable_shared_ipv6,
        uid_policy: !policy.uid_entries.is_empty() || policy.uid_default_bypass,
        uid_default_bypass: policy.uid_default_bypass,
        shared_default_bypass: policy.shared_default_bypass,
        local_bypass_port: !policy.local_bypass_port_entries.is_empty(),
        shared_bypass_port: !policy.shared_bypass_port_entries.is_empty(),
        force_intercept_ipv4: policy.local_force.ipv4.len() + policy.shared_force.ipv4.len() > 0,
        force_intercept_ipv6: policy.local_force.ipv6.len() + policy.shared_force.ipv6.len() > 0,
        include_source: policy.include_source.ipv4.len() + policy.include_source.ipv6.len() > 0,
        exclude_source: policy.exclude_source.ipv4.len() + policy.exclude_source.ipv6.len() > 0,
        include_source_mac: !policy.include_source_mac.is_empty(),
        exclude_source_mac: !policy.exclude_source_mac.is_empty(),
        ..Default::default()
    }
    .tc_flags()
}

/// tc.go::prepareTC (lines 388–423): `tcControl.Flags` at load. `bypass_mark_count` is the
/// number of normalized bypass marks (`normalizeBypassMarks(config.BypassMarks)`).
pub fn tc_control_flags(config: &TcPathConfig, policy: &CompiledPolicy, bypass_mark_count: usize) -> u32 {
    let mut flags = tc_flags(config, policy);
    if bypass_mark_count > 0 {
        flags |= flag::BYPASS_MARK;
    }
    if policy.include_source.ipv4.len() + policy.include_source.ipv6.len() > 0 {
        flags |= flag::INCLUDE_SOURCE;
    }
    if policy.exclude_source.ipv4.len() + policy.exclude_source.ipv6.len() > 0 {
        flags |= flag::EXCLUDE_SOURCE;
    }
    if !policy.include_source_mac.is_empty() {
        flags |= flag::INCLUDE_SOURCE_MAC;
    }
    if !policy.exclude_source_mac.is_empty() {
        flags |= flag::EXCLUDE_SOURCE_MAC;
    }
    if !policy.local_initial_bypass.ipv4.is_empty() {
        flags |= flag::BYPASS_IPV4;
    }
    if !policy.local_initial_bypass.ipv6.is_empty() {
        flags |= flag::BYPASS_IPV6;
    }
    if !policy.shared_initial_bypass.ipv4.is_empty() {
        flags |= flag::SHARED_BYPASS_IPV4;
    }
    if !policy.shared_initial_bypass.ipv6.is_empty() {
        flags |= flag::SHARED_BYPASS_IPV6;
    }
    flags
}

#[cfg(test)]
#[path = "tc_flags_tests.rs"]
mod tests;
