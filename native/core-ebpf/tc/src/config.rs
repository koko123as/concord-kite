//! `prepareTC`'s checks before anything is loaded, and the control values the backend starts with.
//!
//! sing-ebpf `internal/core/tc.go::prepareTC` lines 270–293 (bypass marks / netns filter need the
//! local data plane, the UID and source CIDR LPM gate) and 381–423 (the `tcControl` and
//! `tcBypassPolicy` values written by the first `updateControlLocked`). The flag composition is
//! `core-ebpf-config::tc_flags`; the network generation rule is `network_generation.go`.

use core_ebpf_abi::tc::{TcBypassPolicy, TcControl};
use core_ebpf_abi::{MarkMatch as AbiMarkMatch, MAX_BYPASS_MARKS};
use core_ebpf_config::policy::{normalize_library_bypass_marks, CompiledPolicy, MarkMatch};
use core_ebpf_config::tc_flags::{tc_control_flags, TcPathConfig};
use core_ebpf_probe::kernel_compat::scope;

use crate::{LpmCheck, TcError, TcErrorKind};

/// The `TCConfig` fields the user-space TC runtime reads (sing-ebpf `internal/core/tc.go::TCConfig`).
/// Object loading (map overrides, program selection) is the loader's and comes with b.1's load step.
#[derive(Clone, Debug, Default)]
pub struct TcConfig {
    pub enable_local: bool,
    pub enable_shared: bool,
    pub path: TcPathConfig,
    pub bypass_marks: Vec<MarkMatch>,
    pub filter_netns: bool,
    pub assignment_capacity: u32,
    pub delivery_interface: u32,
    pub routing_mark: u32,
    pub listener_port: u16,
    pub network_generation: u32,
    pub policy: CompiledPolicy,
}

/// network_generation.go::networkGenerationMask — the high bit is the compact return-route state.
pub const NETWORK_GENERATION_MASK: u32 = 0x7fff_ffff;

/// network_generation.go::normalizeNetworkGeneration
pub fn normalize_network_generation(generation: u32) -> u32 {
    match generation & NETWORK_GENERATION_MASK {
        0 => 1,
        g => g,
    }
}

/// network_generation.go::nextNetworkGeneration
pub fn next_network_generation(current: u32) -> u32 {
    normalize_network_generation(current.wrapping_add(1))
}

/// tc.go::prepareTC: the entries the first LPM write puts into the UID and source CIDR tries.
pub fn uid_and_source_lpm_entries(policy: &CompiledPolicy) -> usize {
    policy.uid_entries.len()
        + policy.include_source.ipv4.len()
        + policy.include_source.ipv6.len()
        + policy.exclude_source.ipv4.len()
        + policy.exclude_source.ipv6.len()
}

/// What `prepareTC` validated: the normalized bypass marks and the initial map values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedTc {
    pub bypass_marks: Vec<MarkMatch>,
    pub control: TcControl,
    pub bypass_policy: TcBypassPolicy,
}

/// tc.go::prepareTC up to the object load: mark normalization, the local-only options and the
/// LPM gate (scope "TC eBPF UID and source CIDR", before any map exists, as upstream).
pub fn prepare_tc(config: &TcConfig, lpm: LpmCheck<'_>) -> Result<PreparedTc, TcError> {
    let bypass_marks = normalize_library_bypass_marks(&config.bypass_marks).map_err(|e| TcError::invalid(e.0))?;
    if !bypass_marks.is_empty() && !config.enable_local {
        return Err(TcError::invalid("TC eBPF bypass marks require the local data plane"));
    }
    if config.filter_netns && !config.enable_local {
        return Err(TcError::invalid("TC eBPF network namespace filtering requires the local data plane"));
    }
    lpm(scope::TC_UID_AND_SOURCE_CIDR, uid_and_source_lpm_entries(&config.policy))
        .map_err(|e| TcError::new(TcErrorKind::LpmRefused, e))?;
    let control = initial_tc_control(config, bypass_marks.len());
    let bypass_policy = tc_bypass_policy(&bypass_marks);
    Ok(PreparedTc { bypass_marks, control, bypass_policy })
}

/// tc.go::prepareTC lines 381–423: the control value the backend publishes first; `enabled`
/// stays 0 until `Enable`.
pub fn initial_tc_control(config: &TcConfig, bypass_mark_count: usize) -> TcControl {
    TcControl {
        flags: tc_control_flags(&config.path, &config.policy, bypass_mark_count),
        delivery_ifindex: config.delivery_interface,
        routing_mark: config.routing_mark,
        listener_port: config.listener_port,
        // upstream: `if networkGeneration == 0 { networkGeneration = 1 }`; SetNetworkGeneration
        // normalizes, so the initial value takes the same rule.
        network_generation: normalize_network_generation(config.network_generation),
        ..TcControl::default()
    }
}

/// tc.go::prepareTC: `tcBypassPolicy{Count, Marks}`.
pub fn tc_bypass_policy(marks: &[MarkMatch]) -> TcBypassPolicy {
    let mut policy = TcBypassPolicy { count: marks.len().min(MAX_BYPASS_MARKS) as u32, ..Default::default() };
    for (slot, m) in policy.marks.iter_mut().zip(marks) {
        *slot = AbiMarkMatch { mark: m.mark, mask: m.mask };
    }
    policy
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_ebpf_abi::tc::flag;
    use core_ebpf_config::prefix::Prefix;
    use std::cell::RefCell;

    fn ok_lpm(_: &str, _: usize) -> Result<(), String> {
        Ok(())
    }

    #[test]
    fn network_generation_rules() {
        assert_eq!(normalize_network_generation(0), 1);
        assert_eq!(normalize_network_generation(0x8000_0000), 1);
        assert_eq!(normalize_network_generation(0x8000_0005), 5);
        assert_eq!(next_network_generation(0x7fff_ffff), 1);
        assert_eq!(next_network_generation(u32::MAX), 1);
        assert_eq!(next_network_generation(7), 8);
    }

    #[test]
    fn local_only_options_are_refused_without_local() {
        let c = TcConfig { bypass_marks: vec![MarkMatch { mark: 1, mask: 1 }], ..Default::default() };
        assert_eq!(prepare_tc(&c, &ok_lpm).unwrap_err().message, "TC eBPF bypass marks require the local data plane");
        let c = TcConfig { filter_netns: true, ..Default::default() };
        assert_eq!(
            prepare_tc(&c, &ok_lpm).unwrap_err().message,
            "TC eBPF network namespace filtering requires the local data plane"
        );
        let c =
            TcConfig { enable_local: true, bypass_marks: vec![MarkMatch { mark: 2, mask: 1 }], ..Default::default() };
        assert_eq!(prepare_tc(&c, &ok_lpm).unwrap_err().kind, TcErrorKind::Invalid);
    }

    #[test]
    fn lpm_gate_runs_with_the_upstream_scope_and_count() {
        let mut c = TcConfig { enable_local: true, ..Default::default() };
        c.policy.include_source.ipv4.push(Prefix::must("10.0.0.0/8"));
        c.policy.exclude_source.ipv6.push(Prefix::must("fd00::/8"));
        let seen = RefCell::new(Vec::new());
        let check = |s: &str, n: usize| {
            seen.borrow_mut().push((s.to_string(), n));
            Ok(())
        };
        prepare_tc(&c, &check).unwrap();
        assert_eq!(*seen.borrow(), vec![("TC eBPF UID and source CIDR".to_string(), 2)]);
        let refuse = |_: &str, _: usize| Err("refusing".to_string());
        let e = prepare_tc(&c, &refuse).unwrap_err();
        assert_eq!((e.kind, e.message.as_str()), (TcErrorKind::LpmRefused, "refusing"));
    }

    #[test]
    fn initial_control_value() {
        let mut c = TcConfig {
            enable_local: true,
            path: TcPathConfig { enable_tcp: true, enable_ipv4: true, ..Default::default() },
            bypass_marks: vec![MarkMatch { mark: 0x10, mask: 0xf0 }, MarkMatch { mark: 0x10, mask: 0xf0 }],
            delivery_interface: 3,
            routing_mark: 0x2023,
            listener_port: 7895,
            ..Default::default()
        };
        c.policy.local_initial_bypass.ipv4.push(Prefix::must("192.168.0.0/16"));
        let p = prepare_tc(&c, &ok_lpm).unwrap();
        assert_eq!(p.bypass_marks.len(), 1);
        assert_eq!(p.control.enabled, 0);
        assert_eq!(p.control.network_generation, 1);
        assert_eq!((p.control.delivery_ifindex, p.control.routing_mark, p.control.listener_port), (3, 0x2023, 7895));
        let want = flag::TCP | flag::IPV4 | flag::BYPASS_MARK | flag::BYPASS_IPV4;
        assert_eq!(p.control.flags, want);
        assert_eq!(p.bypass_policy.count, 1);
        assert_eq!((p.bypass_policy.marks[0].mark, p.bypass_policy.marks[0].mask), (0x10, 0xf0));
    }
}
