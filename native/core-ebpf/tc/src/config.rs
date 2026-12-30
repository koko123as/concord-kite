//! `prepareTC`'s checks before anything is loaded, and the control values the backend starts with.
//!
//! sing-ebpf @57b271b `internal/core/tc.go::prepareTC` lines 247–294 (the config checks and
//! defaults, bypass marks / netns filter need the local data plane, the UID and source CIDR LPM
//! gate) and 372–410 (the `tcControl` and `tcBypassPolicy` values written by the first
//! `updateControlLocked`). The flag composition is `core-ebpf-config::tc_flags`; the network
//! generation rules of later updates are `network_generation.go`. The netns cookie
//! (`prepareTCNetnsFilter`, tc.go:281-284) is decided in place by the caller's [`NetnsCheck`]
//! (production: `prepare::prepare_tc_netns_filter` over the kernel probe and
//! `current_netns_cookie`).

use core_ebpf_abi::tc::{TcBypassPolicy, TcControl};
use core_ebpf_abi::{MAX_BYPASS_MARKS, MarkMatch as AbiMarkMatch};
use core_ebpf_config::policy::{CompiledPolicy, MarkMatch, normalize_library_bypass_marks};
use core_ebpf_config::tc_flags::{TcPathConfig, tc_control_flags};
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
    /// `TCConfig.NetnsCookie`: the listener's cookie, used as given when non-zero.
    pub netns_cookie: u64,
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
/// tc.go:281 `prepareTCNetnsFilter(config.FilterNetns, config.NetnsCookie)`: the cookie the
/// netns guard compares against (0 when the filter is off).
pub type NetnsCheck<'a> = &'a dyn Fn(bool, u64) -> Result<u64, TcError>;

pub fn uid_and_source_lpm_entries(policy: &CompiledPolicy) -> usize {
    policy.uid_entries.len()
        + policy.include_source.ipv4.len()
        + policy.include_source.ipv6.len()
        + policy.exclude_source.ipv4.len()
        + policy.exclude_source.ipv6.len()
}

/// tc_redirect.go:12 `tcDeliveryPeer`: the delivery-interface bit that marks a peer target.
pub const TC_DELIVERY_PEER: u32 = 1 << 31;
/// tc.go:81 `DefaultTCRoutingMark`.
pub const DEFAULT_TC_ROUTING_MARK: u32 = 1 << 29;
/// tc.go:35 `tcAssignmentCapacity`.
pub const TC_ASSIGNMENT_CAPACITY: u32 = 32768;
/// cgroup_abi.go:31 `MaxConfigurableMapCapacity`.
pub const MAX_CONFIGURABLE_MAP_CAPACITY: u32 = 1 << 20;

/// What `prepareTC` validated: the defaults it filled in, the normalized bypass marks and the
/// initial map values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedTc {
    /// tc.go:262-264: 0 becomes [`DEFAULT_TC_ROUTING_MARK`].
    pub routing_mark: u32,
    /// tc.go:265-269: 0 becomes [`TC_ASSIGNMENT_CAPACITY`].
    pub assignment_capacity: u32,
    pub bypass_marks: Vec<MarkMatch>,
    pub control: TcControl,
    pub bypass_policy: TcBypassPolicy,
    /// tc.go:281 `config.netnsCookie`: what `prepareTCNetnsFilter` returned.
    pub netns_cookie: u64,
}

/// tc.go:246-294 `prepareTC` up to the object load, in upstream order: the delivery index, the
/// listener port, at least one family, protocol and data path (247-261), the routing-mark and
/// assignment-capacity defaults (262-269), mark normalization and the local-only options
/// (270-279), the netns filter (281-284: its error wins over the LPM gate's), then the LPM gate
/// (scope "TC eBPF UID and source CIDR", before any map exists, 285-294).
pub fn prepare_tc(config: &TcConfig, netns: NetnsCheck<'_>, lpm: LpmCheck<'_>) -> Result<PreparedTc, TcError> {
    if config.delivery_interface & TC_DELIVERY_PEER != 0 {
        return Err(TcError::invalid("invalid TC delivery interface index"));
    }
    if config.listener_port == 0 {
        return Err(TcError::invalid("invalid TC eBPF listener port"));
    }
    let p = &config.path;
    if !p.enable_ipv4 && !p.enable_local_ipv6 && !p.enable_shared_ipv6 {
        return Err(TcError::invalid("TC eBPF backend has no enabled address family"));
    }
    if !p.enable_tcp && !p.enable_udp {
        return Err(TcError::invalid("TC eBPF backend has no enabled protocol"));
    }
    if !config.enable_local && !config.enable_shared {
        return Err(TcError::invalid("TC eBPF backend has no enabled data path"));
    }
    let routing_mark = if config.routing_mark == 0 { DEFAULT_TC_ROUTING_MARK } else { config.routing_mark };
    let assignment_capacity = match config.assignment_capacity {
        0 => TC_ASSIGNMENT_CAPACITY,
        c if c > MAX_CONFIGURABLE_MAP_CAPACITY => {
            return Err(TcError::invalid(format!("invalid TC eBPF assignment map capacity: {c}")));
        }
        c => c,
    };
    let bypass_marks = normalize_library_bypass_marks(&config.bypass_marks).map_err(|e| TcError::invalid(e.0))?;
    if !bypass_marks.is_empty() && !config.enable_local {
        return Err(TcError::invalid("TC eBPF bypass marks require the local data plane"));
    }
    if config.filter_netns && !config.enable_local {
        return Err(TcError::invalid("TC eBPF network namespace filtering requires the local data plane"));
    }
    let netns_cookie = netns(config.filter_netns, config.netns_cookie)?;
    lpm(scope::TC_UID_AND_SOURCE_CIDR, uid_and_source_lpm_entries(&config.policy))
        .map_err(|e| TcError::new(TcErrorKind::LpmRefused, e))?;
    let control = initial_tc_control(config, routing_mark, bypass_marks.len());
    let bypass_policy = tc_bypass_policy(&bypass_marks);
    Ok(PreparedTc { routing_mark, assignment_capacity, bypass_marks, control, bypass_policy, netns_cookie })
}

/// tc.go:372-410: the control value the backend publishes first; `enabled` stays 0 until
/// `Enable`. The network generation takes only the zero rule (372-375: `if networkGeneration ==
/// 0 { networkGeneration = 1 }`), not `normalizeNetworkGeneration`'s mask: a configured value with
/// the high bit set is written as given.
pub fn initial_tc_control(config: &TcConfig, routing_mark: u32, bypass_mark_count: usize) -> TcControl {
    TcControl {
        flags: tc_control_flags(&config.path, &config.policy, bypass_mark_count),
        delivery_ifindex: config.delivery_interface,
        routing_mark,
        listener_port: config.listener_port,
        network_generation: if config.network_generation == 0 { 1 } else { config.network_generation },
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

    /// prepareTCNetnsFilter with the filter off: 0 (tc_netns.go:20-22).
    fn no_netns(enabled: bool, _: u64) -> Result<u64, TcError> {
        assert!(!enabled, "tests without a netns check keep FilterNetns off");
        Ok(0)
    }

    /// tc.go:277-284: the netns filter runs after the local-only checks and before the LPM gate;
    /// when both would fail, the netns error is the one returned and the LPM gate is not asked.
    #[test]
    fn netns_error_wins_over_the_lpm_gate() {
        let c = TcConfig { filter_netns: true, netns_cookie: 0, ..base() };
        let lpm_calls = RefCell::new(0);
        let refuse = |_: &str, _: usize| {
            *lpm_calls.borrow_mut() += 1;
            Err("refusing".to_string())
        };
        let netns = |enabled: bool, cookie: u64| {
            assert_eq!((enabled, cookie), (true, 0));
            crate::prepare::prepare_tc_netns_filter(enabled, cookie, || Err("ENOSYS".to_string()), || Ok(1))
        };
        let e = prepare_tc(&c, &netns, &refuse).unwrap_err();
        assert_eq!(e.kind, TcErrorKind::Kernel);
        assert_eq!(
            e.message,
            "TC netns filter requires bpf_get_netns_cookie for classifier programs (Linux 5.7+ or a backport): ENOSYS"
        );
        assert_eq!(*lpm_calls.borrow(), 0, "the LPM gate is after the netns filter");
        // netns passes: now the LPM gate decides
        let ok_netns = |_: bool, _: u64| Ok(42);
        assert_eq!(prepare_tc(&c, &ok_netns, &refuse).unwrap_err().kind, TcErrorKind::LpmRefused);
        assert_eq!(*lpm_calls.borrow(), 1);
    }

    /// tc.go:277-279 before 281: the local-data-plane check refuses before the netns filter runs.
    #[test]
    fn netns_filter_runs_after_the_local_only_checks() {
        let called = RefCell::new(false);
        let netns = |_: bool, _: u64| {
            *called.borrow_mut() = true;
            Ok(1)
        };
        let c = TcConfig { enable_local: false, enable_shared: true, filter_netns: true, ..base() };
        assert_eq!(prepare_tc(&c, &netns, &ok_lpm).unwrap_err().kind, TcErrorKind::Invalid);
        assert!(!*called.borrow());
    }

    /// tc.go:281: `config.netnsCookie` is what prepareTCNetnsFilter returned, given
    /// `(config.FilterNetns, config.NetnsCookie)`; with the filter off it is 0.
    #[test]
    fn prepared_tc_carries_the_netns_cookie() {
        let c = TcConfig { filter_netns: true, netns_cookie: 77, ..base() };
        let netns = |enabled: bool, cookie: u64| {
            crate::prepare::prepare_tc_netns_filter(enabled, cookie, || Ok(()), || panic!("listener cookie is used"))
        };
        assert_eq!(prepare_tc(&c, &netns, &ok_lpm).unwrap().netns_cookie, 77);
        let c = TcConfig { filter_netns: true, ..base() };
        let netns = |enabled: bool, cookie: u64| {
            crate::prepare::prepare_tc_netns_filter(enabled, cookie, || Ok(()), || Ok(0x1234))
        };
        assert_eq!(prepare_tc(&c, &netns, &ok_lpm).unwrap().netns_cookie, 0x1234);
        let off = |enabled: bool, cookie: u64| {
            crate::prepare::prepare_tc_netns_filter(enabled, cookie, || panic!("not probed"), || panic!("not read"))
        };
        assert_eq!(prepare_tc(&TcConfig { netns_cookie: 77, ..base() }, &off, &ok_lpm).unwrap().netns_cookie, 0);
    }

    /// The smallest config prepareTC accepts: TCP over IPv4 on the local path, port 7895.
    fn base() -> TcConfig {
        TcConfig {
            enable_local: true,
            path: TcPathConfig { enable_tcp: true, enable_ipv4: true, ..Default::default() },
            listener_port: 7895,
            ..Default::default()
        }
    }

    /// tc.go:247-261, in order; each message verbatim.
    #[test]
    fn config_checks_in_upstream_order() {
        let e = |c: &TcConfig| prepare_tc(c, &no_netns, &ok_lpm).unwrap_err();
        let c = TcConfig { delivery_interface: TC_DELIVERY_PEER | 3, listener_port: 0, ..base() };
        assert_eq!(e(&c).message, "invalid TC delivery interface index");
        assert_eq!(e(&c).kind, TcErrorKind::Invalid);
        assert_eq!(e(&TcConfig { listener_port: 0, ..Default::default() }).message, "invalid TC eBPF listener port");
        let c = TcConfig { path: TcPathConfig { enable_tcp: true, ..Default::default() }, ..base() };
        assert_eq!(e(&c).message, "TC eBPF backend has no enabled address family");
        for fam in [
            TcPathConfig { enable_local_ipv6: true, enable_udp: true, ..Default::default() },
            TcPathConfig { enable_shared_ipv6: true, enable_udp: true, ..Default::default() },
        ] {
            assert!(prepare_tc(&TcConfig { path: fam, ..base() }, &no_netns, &ok_lpm).is_ok());
        }
        let c = TcConfig { path: TcPathConfig { enable_ipv4: true, ..Default::default() }, ..base() };
        assert_eq!(e(&c).message, "TC eBPF backend has no enabled protocol");
        let c = TcConfig { enable_local: false, ..base() };
        assert_eq!(e(&c).message, "TC eBPF backend has no enabled data path");
        assert!(
            prepare_tc(&TcConfig { enable_local: false, enable_shared: true, ..base() }, &no_netns, &ok_lpm).is_ok()
        );
    }

    /// tc.go:262-269: routing mark and assignment capacity defaults and the capacity limit.
    #[test]
    fn defaults_and_capacity_limit() {
        let p = prepare_tc(&base(), &no_netns, &ok_lpm).unwrap();
        assert_eq!((p.routing_mark, p.assignment_capacity), (DEFAULT_TC_ROUTING_MARK, TC_ASSIGNMENT_CAPACITY));
        assert_eq!(p.control.routing_mark, 1 << 29);
        let p =
            prepare_tc(&TcConfig { routing_mark: 7, assignment_capacity: 8192, ..base() }, &no_netns, &ok_lpm).unwrap();
        assert_eq!((p.routing_mark, p.assignment_capacity, p.control.routing_mark), (7, 8192, 7));
        let p = prepare_tc(&TcConfig { assignment_capacity: 1 << 20, ..base() }, &no_netns, &ok_lpm).unwrap();
        assert_eq!(p.assignment_capacity, 1 << 20);
        let e = prepare_tc(&TcConfig { assignment_capacity: (1 << 20) + 1, ..base() }, &no_netns, &ok_lpm).unwrap_err();
        assert_eq!(e.message, "invalid TC eBPF assignment map capacity: 1048577");
    }

    /// tc.go:372-375: only zero becomes 1; the high bit is not masked here.
    #[test]
    fn initial_generation_takes_only_the_zero_rule() {
        let g = |n: u32| {
            prepare_tc(&TcConfig { network_generation: n, ..base() }, &no_netns, &ok_lpm)
                .unwrap()
                .control
                .network_generation
        };
        assert_eq!(g(0), 1);
        assert_eq!(g(9), 9);
        assert_eq!(g(0x8000_0005), 0x8000_0005);
        assert_eq!(g(0x8000_0000), 0x8000_0000);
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
        let c = TcConfig {
            enable_local: false,
            enable_shared: true,
            bypass_marks: vec![MarkMatch { mark: 1, mask: 1 }],
            ..base()
        };
        assert_eq!(
            prepare_tc(&c, &no_netns, &ok_lpm).unwrap_err().message,
            "TC eBPF bypass marks require the local data plane"
        );
        let c = TcConfig { enable_local: false, enable_shared: true, filter_netns: true, ..base() };
        assert_eq!(
            prepare_tc(&c, &no_netns, &ok_lpm).unwrap_err().message,
            "TC eBPF network namespace filtering requires the local data plane"
        );
        let c = TcConfig { bypass_marks: vec![MarkMatch { mark: 2, mask: 1 }], ..base() };
        assert_eq!(prepare_tc(&c, &no_netns, &ok_lpm).unwrap_err().kind, TcErrorKind::Invalid);
    }

    #[test]
    fn lpm_gate_runs_with_the_upstream_scope_and_count() {
        let mut c = base();
        c.policy.include_source.ipv4.push(Prefix::must("10.0.0.0/8"));
        c.policy.exclude_source.ipv6.push(Prefix::must("fd00::/8"));
        let seen = RefCell::new(Vec::new());
        let check = |s: &str, n: usize| {
            seen.borrow_mut().push((s.to_string(), n));
            Ok(())
        };
        prepare_tc(&c, &no_netns, &check).unwrap();
        assert_eq!(*seen.borrow(), vec![("TC eBPF UID and source CIDR".to_string(), 2)]);
        let refuse = |_: &str, _: usize| Err("refusing".to_string());
        let e = prepare_tc(&c, &no_netns, &refuse).unwrap_err();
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
        let p = prepare_tc(&c, &no_netns, &ok_lpm).unwrap();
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
