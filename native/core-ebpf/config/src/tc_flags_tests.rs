use super::*;
use crate::policy::{CompiledPortDecision, TcPortKey};
use crate::prefix::Prefix;

fn p(s: &str) -> Prefix {
    Prefix::parse(s).unwrap()
}

// tc_test.go::TestTCIPv6PathFlags
#[test]
fn tc_ipv6_path_flags() {
    let empty = CompiledPolicy::default();
    let local = tc_flags(&TcPathConfig { enable_local_ipv6: true, ..Default::default() }, &empty);
    assert!(local & flag::LOCAL_IPV6 != 0 && local & flag::SHARED_IPV6 == 0, "unexpected local IPv6 flags: {local:#x}");
    let shared = tc_flags(&TcPathConfig { enable_shared_ipv6: true, ..Default::default() }, &empty);
    assert!(
        shared & flag::LOCAL_IPV6 == 0 && shared & flag::SHARED_IPV6 != 0,
        "unexpected shared IPv6 flags: {shared:#x}"
    );
    let hybrid =
        tc_flags(&TcPathConfig { enable_local_ipv6: true, enable_shared_ipv6: true, ..Default::default() }, &empty);
    assert_eq!(hybrid & (flag::LOCAL_IPV6 | flag::SHARED_IPV6), flag::LOCAL_IPV6 | flag::SHARED_IPV6);
}

fn full_policy() -> CompiledPolicy {
    let port = CompiledPortDecision { key: TcPortKey { protocol: 6, reserved: 0, port: 443 }, action: 1 };
    let mut policy = CompiledPolicy {
        uid_default_bypass: true,
        shared_default_bypass: true,
        include_source_mac: vec![[2, 0, 0, 0, 0, 1]],
        exclude_source_mac: vec![[2, 0, 0, 0, 0, 2]],
        local_bypass_port_entries: vec![port],
        shared_bypass_port_entries: vec![port],
        ..Default::default()
    };
    policy.local_force.ipv4.push(p("1.1.1.0/24"));
    policy.shared_force.ipv6.push(p("2001:db8::/32"));
    policy.include_source.ipv4.push(p("192.168.43.0/24"));
    policy.exclude_source.ipv6.push(p("fd00::/8"));
    policy.local_initial_bypass.ipv4.push(p("10.0.0.0/8"));
    policy.local_initial_bypass.ipv6.push(p("fc00::/7"));
    policy.shared_initial_bypass.ipv4.push(p("172.16.0.0/12"));
    policy.shared_initial_bypass.ipv6.push(p("fe80::/10"));
    policy
}

/// tc.go::tcFlags reads the policy the way policyVector's fields say: UID policy also on a
/// bare default-bypass, force bits from local + shared, the initial bypass CIDRs not at all
/// (prepareTC adds those).
#[test]
fn tc_flags_follow_the_compiled_policy() {
    let all = TcPathConfig {
        enable_tcp: true,
        enable_udp: true,
        enable_ipv4: true,
        enable_local_ipv6: true,
        enable_shared_ipv6: true,
    };
    let f = tc_flags(&all, &full_policy());
    for bit in [
        flag::IPV4,
        flag::LOCAL_IPV6,
        flag::SHARED_IPV6,
        flag::TCP,
        flag::UDP,
        flag::UID_POLICY,
        flag::UID_DEFAULT_BYPASS,
        flag::SHARED_DEFAULT_BYPASS,
        flag::LOCAL_BYPASS_PORT,
        flag::SHARED_BYPASS_PORT,
        flag::FORCE_INTERCEPT_IPV4,
        flag::FORCE_INTERCEPT_IPV6,
        flag::INCLUDE_SOURCE,
        flag::EXCLUDE_SOURCE,
        flag::INCLUDE_SOURCE_MAC,
        flag::EXCLUDE_SOURCE_MAC,
    ] {
        assert_ne!(f & bit, 0, "missing {bit:#x} in {f:#x}");
    }
    for bit in [
        flag::BYPASS_IPV4,
        flag::BYPASS_IPV6,
        flag::SHARED_BYPASS_IPV4,
        flag::SHARED_BYPASS_IPV6,
        flag::BYPASS_MARK,
        flag::HOST_IPV4,
        flag::HOST_IPV6,
        flag::PRIVATE_LOOKUP,
    ] {
        assert_eq!(f & bit, 0, "unexpected {bit:#x} in {f:#x}");
    }
    assert_eq!(tc_flags(&TcPathConfig::default(), &CompiledPolicy::default()), 0);
    let uid_only = CompiledPolicy { uid_default_bypass: false, uid_entries: Vec::new(), ..Default::default() };
    assert_eq!(tc_flags(&TcPathConfig::default(), &uid_only) & flag::UID_POLICY, 0);
}

#[test]
fn control_flags_add_marks_and_initial_bypass() {
    let cfg = TcPathConfig { enable_tcp: true, enable_ipv4: true, ..Default::default() };
    let policy = full_policy();
    let base = tc_flags(&cfg, &policy);
    let f = tc_control_flags(&cfg, &policy, 2);
    assert_eq!(
        f,
        base | flag::BYPASS_MARK
            | flag::BYPASS_IPV4
            | flag::BYPASS_IPV6
            | flag::SHARED_BYPASS_IPV4
            | flag::SHARED_BYPASS_IPV6
    );
    assert_eq!(tc_control_flags(&cfg, &policy, 0) & flag::BYPASS_MARK, 0);
    let empty = CompiledPolicy::default();
    assert_eq!(tc_control_flags(&cfg, &empty, 0), flag::TCP | flag::IPV4);
}

/// policy_update.go: a policy update rewrites only the dynamic bits; enable / UID / default
/// bypass / bypass-mark / private-lookup bits stay as loaded.
#[test]
fn dynamic_update_keeps_static_bits() {
    let cfg = TcPathConfig { enable_tcp: true, enable_udp: true, enable_ipv4: true, ..Default::default() };
    let loaded = tc_control_flags(&cfg, &full_policy(), 1) | flag::PRIVATE_LOOKUP;
    let cleared = tc_dynamic_policy_flags(loaded, &CompiledPolicy::default());
    assert_eq!(cleared, loaded & !TC_DYNAMIC_POLICY_FLAGS);
    for bit in [
        flag::TCP,
        flag::UDP,
        flag::IPV4,
        flag::UID_POLICY,
        flag::UID_DEFAULT_BYPASS,
        flag::SHARED_DEFAULT_BYPASS,
        flag::BYPASS_MARK,
        flag::PRIVATE_LOOKUP,
    ] {
        assert_ne!(cleared & bit, 0, "static bit {bit:#x} lost: {cleared:#x}");
    }
    // re-applying the full policy restores the load-time value exactly.
    assert_eq!(tc_dynamic_policy_flags(cleared, &full_policy()), loaded);
    // unchanged policy: unchanged flags (no control map write).
    assert_eq!(tc_dynamic_policy_flags(loaded, &full_policy()), loaded);
}
