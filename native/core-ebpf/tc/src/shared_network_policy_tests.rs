//! Behaviour list of [`super`] (SP1-SP10), sing-ebpf @57b271b
//! `internal/core/shared_network_policy_runtime.go`.

use std::cell::RefCell;
use std::net::IpAddr;

use core_ebpf_abi::shared_network::{flag, SharedMacKey};
use core_ebpf_config::Prefix;

use super::*;

fn p(s: &str) -> Prefix {
    Prefix::must(s)
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// SP1 — shared_network_policy_runtime.go:259-270
#[test]
fn sp1_flags_follow_the_recorded_policy() {
    let empty = SharedPolicyState::default();
    assert_eq!(policy_flags(0, &empty), 0);
    let cases: Vec<(SharedPolicyState, u32)> = vec![
        (SharedPolicyState { host_ipv4: vec![p("10.0.0.1/32")], ..Default::default() }, flag::HOST_IPV4),
        (SharedPolicyState { host_ipv6: vec![p("fd00::1/128")], ..Default::default() }, flag::HOST_IPV6),
        (SharedPolicyState { bypass_ipv4_count: 3, ..Default::default() }, flag::BYPASS_IPV4 | flag::BYPASS_FLOW_CACHE),
        (SharedPolicyState { bypass_ipv6_count: 1, ..Default::default() }, flag::BYPASS_IPV6 | flag::BYPASS_FLOW_CACHE),
        (
            SharedPolicyState { include_source_ipv6: vec![p("fd00::/8")], ..Default::default() },
            flag::INCLUDE_SOURCE | flag::BYPASS_FLOW_CACHE,
        ),
        (
            SharedPolicyState { exclude_source_ipv4: vec![p("192.168.0.0/16")], ..Default::default() },
            flag::EXCLUDE_SOURCE | flag::BYPASS_FLOW_CACHE,
        ),
        (
            SharedPolicyState { include_source_mac: vec![[2, 0, 0, 0, 0, 1]], ..Default::default() },
            flag::INCLUDE_SOURCE_MAC | flag::BYPASS_FLOW_CACHE,
        ),
        (
            SharedPolicyState { exclude_source_mac: vec![[2, 0, 0, 0, 0, 1]], ..Default::default() },
            flag::EXCLUDE_SOURCE_MAC | flag::BYPASS_FLOW_CACHE,
        ),
    ];
    for (state, want) in cases {
        assert_eq!(policy_flags(0, &state), want, "{state:?}");
    }
    // removed policy clears its flag (other than the sticky cache flag)
    assert_eq!(policy_flags(flag::HOST_IPV4 | flag::HOST_IPV6 | flag::INCLUDE_SOURCE_MAC, &empty), 0);
}

/// SP2 — shared_network_policy_runtime.go:258, 271, 275
#[test]
fn sp2_flags_outside_the_policy_group_are_kept() {
    let outside = flag::IPV4
        | flag::IPV6
        | flag::TCP
        | flag::UDP
        | flag::DEFAULT_BYPASS
        | flag::FORCE_INTERCEPT_IPV4
        | flag::FORCE_INTERCEPT_IPV6
        | (1 << 4)
        | (1 << 15)
        | (1 << 31);
    assert_eq!(policy_flags(outside, &SharedPolicyState::default()), outside);
    let host = SharedPolicyState { host_ipv4: vec![p("10.0.0.1/32")], ..Default::default() };
    assert_eq!(policy_flags(outside | flag::EXCLUDE_SOURCE, &host), outside | flag::HOST_IPV4);
}

/// SP3 — shared_network_policy_runtime.go:255-257, 268
#[test]
fn sp3_bypass_flow_cache_is_sticky() {
    let empty = SharedPolicyState::default();
    let with = policy_flags(0, &SharedPolicyState { bypass_ipv4_count: 1, ..Default::default() });
    assert_ne!(with & flag::BYPASS_FLOW_CACHE, 0);
    assert_eq!(policy_flags(with, &empty), flag::BYPASS_FLOW_CACHE);
    assert_eq!(policy_flags(flag::BYPASS_FLOW_CACHE | flag::TCP, &empty), flag::BYPASS_FLOW_CACHE | flag::TCP);
}

/// SP4 — shared_network_policy_runtime.go:271-274
#[test]
fn sp4_host_flags_alone_do_not_need_the_flow_cache() {
    let host = SharedPolicyState {
        host_ipv4: vec![p("10.0.0.1/32")],
        host_ipv6: vec![p("fd00::1/128")],
        ..Default::default()
    };
    assert_eq!(policy_flags(0, &host), flag::HOST_IPV4 | flag::HOST_IPV6);
    let both = SharedPolicyState { bypass_ipv6_count: 2, ..host };
    assert_eq!(policy_flags(0, &both), flag::HOST_IPV4 | flag::HOST_IPV6 | flag::BYPASS_IPV6 | flag::BYPASS_FLOW_CACHE);
}

/// SP5 — shared_network_policy_runtime.go:18-21
#[test]
fn sp5_source_cidr_lpm_scope_counts_all_lists() {
    let a = [p("10.0.0.0/8"), p("172.16.0.0/12")];
    let b = [p("fd00::/8")];
    let c = [p("192.168.1.0/24")];
    let d: [Prefix; 0] = [];
    assert_eq!(source_cidr_lpm_check((&a, &b), (&c, &d)), ("shared-network source CIDR", 4));
    assert_eq!(source_cidr_lpm_check((&d, &d), (&d, &d)), ("shared-network source CIDR", 0));
}

/// SP6 — shared_network_policy_runtime.go:54-56, policy_runtime.go:19
#[test]
fn sp6_source_mac_capacity() {
    let full = vec![[2, 0, 0, 0, 0, 1]; 1024];
    let over = vec![[2, 0, 0, 0, 0, 1]; 1025];
    assert_eq!(check_source_mac_capacity(&full, &full), Ok(()));
    let err = "shared-network source MAC policy exceeds eBPF map capacity";
    assert_eq!(check_source_mac_capacity(&over, &[]).unwrap_err(), err);
    assert_eq!(check_source_mac_capacity(&[], &over).unwrap_err(), err);
}

/// SP7 — shared_network_policy_runtime.go:77-89
#[test]
fn sp7_source_mac_entries() {
    assert!(source_mac_entries(&[]).is_empty());
    let got = source_mac_entries(&[[2, 0, 0, 0, 0, 2], [2, 0, 0, 0, 0, 1]]);
    assert_eq!(
        got,
        vec![
            (SharedMacKey { address: [2, 0, 0, 0, 0, 2], reserved: [0; 2] }, 1),
            (SharedMacKey { address: [2, 0, 0, 0, 0, 1], reserved: [0; 2] }, 1),
        ]
    );
}

/// SP8 — shared_network_policy_runtime.go:94-100, policy.go:18
#[test]
fn sp8_bypass_cidr_gate_then_capacity() {
    let seen = RefCell::new(Vec::new());
    let v4 = [p("10.0.0.0/8")];
    let v6 = [p("fd00::/8"), p("2001:db8::/32")];
    check_bypass_cidr(&v4, &v6, |s, n| {
        seen.borrow_mut().push((s.to_string(), n));
        Ok(())
    })
    .unwrap();
    assert_eq!(*seen.borrow(), vec![("shared-network bypass CIDR".to_string(), 3)]);
    // the gate refuses first, even for a list over capacity
    let big: Vec<Prefix> = (0..=65536u32).map(|i| Prefix::new(IpAddr::V4(i.into()), 32).unwrap()).collect();
    assert_eq!(check_bypass_cidr(&big, &[], |_, _| Err("gate".into())).unwrap_err(), "gate");
    assert_eq!(
        check_bypass_cidr(&big, &[], |_, _| Ok(())).unwrap_err(),
        "shared-network bypass CIDR policy exceeds eBPF map capacity"
    );
    assert_eq!(check_bypass_cidr(&big[..65536], &[], |_, _| Ok(())), Ok(()));
}

/// SP9 — shared_network_policy_runtime.go:184-187, policy.go:19
#[test]
fn sp9_host_prefixes_capacity() {
    let (v4, v6) = host_prefixes(&[ip("10.0.0.2"), ip("::ffff:10.0.0.1"), ip("fd00::1"), ip("10.0.0.2")]).unwrap();
    assert_eq!(v4, vec![p("10.0.0.1/32"), p("10.0.0.2/32")]);
    assert_eq!(v6, vec![p("fd00::1/128")]);
    let ok: Vec<IpAddr> = (0..4096u32).map(|i| IpAddr::V4(i.into())).collect();
    assert_eq!(host_prefixes(&ok).unwrap().0.len(), 4096);
    let over: Vec<IpAddr> = (0..4097u32).map(|i| IpAddr::V4(i.into())).collect();
    assert_eq!(host_prefixes(&over).unwrap_err(), "shared-network host address policy exceeds eBPF map capacity");
    let over6: Vec<IpAddr> = (0..4097u128).map(|i| IpAddr::V6((0xfd00u128 << 112 | i).into())).collect();
    assert_eq!(host_prefixes(&over6).unwrap_err(), "shared-network host address policy exceeds eBPF map capacity");
}

/// SP10 — shared_network_policy_runtime.go:61-72
#[test]
fn sp10_populate_causes() {
    assert_eq!(POPULATE_INCLUDE_MAC_CAUSE, "populate shared-network include source MAC policy");
    assert_eq!(POPULATE_EXCLUDE_MAC_CAUSE, "populate shared-network exclude source MAC policy");
}
