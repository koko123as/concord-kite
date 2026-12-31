//! Behaviour list of [`super`] (SN1-SN16), sing-ebpf @57b271b `internal/core/shared_network_abi.go`
//! and `shared_network_policy.go`.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use core_ebpf_abi::shared_network::{flag, SharedListenerKey, SharedOriginalValue};
use core_ebpf_config::Prefix;

use super::*;

fn sa(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

const S: i64 = 1_000_000_000;

/// SN1 — shared_network_abi.go:15-17
#[test]
fn sn1_release_grace_is_one_second() {
    assert_eq!(FLOW_RELEASE_GRACE, Duration::from_secs(1));
}

/// SN2 — shared_network_abi.go:53-55, redirect_address.go:16 (minEBPFUDPTimeout = 5s)
#[test]
fn sn2_udp_timeout_below_minimum() {
    assert_eq!(udp_timeout_seconds(4 * S).unwrap_err(), "invalid shared packet-rewrite UDP timeout: 4s");
    assert_eq!(udp_timeout_seconds(5 * S - 1).unwrap_err(), "invalid shared packet-rewrite UDP timeout: 4.999999999s");
    assert_eq!(udp_timeout_seconds(0).unwrap_err(), "invalid shared packet-rewrite UDP timeout: 0s");
    assert_eq!(udp_timeout_seconds(-S).unwrap_err(), "invalid shared packet-rewrite UDP timeout: -1s");
}

/// SN3 — shared_network_abi.go:56-59
#[test]
fn sn3_udp_timeout_rounds_up_to_seconds() {
    assert_eq!(udp_timeout_seconds(5 * S), Ok(5));
    assert_eq!(udp_timeout_seconds(5 * S + 1), Ok(6));
    assert_eq!(udp_timeout_seconds(300 * S), Ok(300));
    assert_eq!(udp_timeout_seconds(300 * S + S / 2), Ok(301));
}

/// SN4 — shared_network_abi.go:60-62
#[test]
fn sn4_udp_timeout_too_large() {
    let max = u32::MAX as i64;
    assert_eq!(udp_timeout_seconds(max * S), Ok(u32::MAX));
    // one nanosecond more rounds up past MaxUint32
    assert_eq!(
        udp_timeout_seconds(max * S + 1).unwrap_err(),
        "shared packet-rewrite UDP timeout is too large: 1193046h28m15.000000001s"
    );
    assert!(udp_timeout_seconds(i64::MAX).unwrap_err().starts_with("shared packet-rewrite UDP timeout is too large: "));
}

/// SN5 — shared_network_abi.go:157-176 (iota with `_` at bits 4 and 15)
#[test]
fn sn5_flag_bits_follow_the_go_iota() {
    let go = [
        (flag::IPV4, 0),
        (flag::IPV6, 1),
        (flag::TCP, 2),
        (flag::UDP, 3),
        (flag::HOST_IPV4, 5),
        (flag::HOST_IPV6, 6),
        (flag::BYPASS_IPV4, 7),
        (flag::BYPASS_IPV6, 8),
        (flag::INCLUDE_SOURCE, 9),
        (flag::EXCLUDE_SOURCE, 10),
        (flag::INCLUDE_SOURCE_MAC, 11),
        (flag::EXCLUDE_SOURCE_MAC, 12),
        (flag::DEFAULT_BYPASS, 13),
        (flag::BYPASS_FLOW_CACHE, 14),
        (flag::FORCE_INTERCEPT_IPV4, 16),
        (flag::FORCE_INTERCEPT_IPV6, 17),
    ];
    for (value, bit) in go {
        assert_eq!(value, 1u32 << bit);
    }
}

/// SN6 — shared_network_abi.go:178-199
#[test]
fn sn6_policy_flag_groups_and_flow_cache_requirement() {
    assert_eq!(POLICY_FLAGS, 0x5fe0);
    assert_eq!(BYPASS_FLOW_POLICY_FLAGS, 0x1f80);
    for f in [
        flag::BYPASS_IPV4,
        flag::BYPASS_IPV6,
        flag::INCLUDE_SOURCE,
        flag::EXCLUDE_SOURCE,
        flag::INCLUDE_SOURCE_MAC,
        flag::EXCLUDE_SOURCE_MAC,
    ] {
        assert!(bypass_flow_cache_required(f | flag::IPV4), "{f:#x}");
    }
    for f in [
        0,
        flag::IPV4 | flag::IPV6 | flag::TCP | flag::UDP,
        flag::HOST_IPV4 | flag::HOST_IPV6,
        flag::DEFAULT_BYPASS,
        flag::BYPASS_FLOW_CACHE,
        flag::FORCE_INTERCEPT_IPV4 | flag::FORCE_INTERCEPT_IPV6,
    ] {
        assert!(!bypass_flow_cache_required(f), "{f:#x}");
    }
}

/// SN7 — shared_network_abi.go:201-213
#[test]
fn sn7_listener_key_fields() {
    let k = make_listener_key(6, sa("192.168.1.20:40000"), sa("198.18.0.7:7895")).unwrap();
    let mut token = [0u8; 16];
    token[..4].copy_from_slice(&[198, 18, 0, 7]);
    let mut client = [0u8; 16];
    client[..4].copy_from_slice(&[192, 168, 1, 20]);
    assert_eq!(
        k,
        SharedListenerKey {
            family: 2,
            protocol: 6,
            listener_port: 7895,
            token_addr: token,
            client_port: 40000,
            reserved: 0,
            client_addr: client,
        }
    );
    let k6 = make_listener_key(17, sa("[fd00::20]:5353"), sa("[fdfe::7]:7895")).unwrap();
    assert_eq!(k6.family, 10);
    assert_eq!(k6.protocol, 17);
    assert_eq!(k6.token_addr, "fdfe::7".parse::<std::net::Ipv6Addr>().unwrap().octets());
    assert_eq!(k6.client_addr, "fd00::20".parse::<std::net::Ipv6Addr>().unwrap().octets());
    assert_eq!((k6.listener_port, k6.client_port), (7895, 5353));
}

/// SN8 — shared_network_abi.go:206-211, cgroup_abi.go:307-322 (`source.Unmap()`)
#[test]
fn sn8_mapped_addresses_are_ipv4() {
    let k = make_listener_key(6, sa("[::ffff:10.0.0.2]:1000"), sa("198.18.0.7:7895")).unwrap();
    assert_eq!(k.family, 2);
    assert_eq!(&k.client_addr[..4], &[10, 0, 0, 2]);
    assert_eq!(&k.client_addr[4..], &[0u8; 12]);
    let k = make_listener_key(6, sa("10.0.0.2:1000"), sa("[::ffff:198.18.0.7]:7895")).unwrap();
    assert_eq!(k.family, 2);
    assert_eq!(&k.token_addr[..4], &[198, 18, 0, 7]);
}

/// SN9 — shared_network_abi.go:214-216
#[test]
fn sn9_client_family_mismatch() {
    assert_eq!(
        make_listener_key(6, sa("[fd00::1]:1"), sa("198.18.0.7:7895")).unwrap_err(),
        "shared-network client and redirect address families do not match"
    );
    assert_eq!(
        make_listener_key(17, sa("10.0.0.1:1"), sa("[fdfe::7]:7895")).unwrap_err(),
        "shared-network client and redirect address families do not match"
    );
}

/// SN10 — shared_network_abi.go:220-235
#[test]
fn sn10_original_address_by_family() {
    let mut v = SharedOriginalValue { family: 2, ..Default::default() };
    v.addr[..4].copy_from_slice(&[1, 2, 3, 4]);
    v.addr[4] = 9; // ignored for IPv4
    assert_eq!(original_address(&v), Ok(ip("1.2.3.4")));
    let six: std::net::Ipv6Addr = "2001:db8::5".parse().unwrap();
    v.family = 10;
    v.addr = six.octets();
    assert_eq!(original_address(&v), Ok(IpAddr::V6(six)));
    v.family = 0;
    assert_eq!(original_address(&v).unwrap_err(), "invalid shared-network address family: 0");
    assert_eq!(address(7, [0; 16]).unwrap_err(), "invalid shared-network address family: 7");
}

/// SN11 — shared_network_abi.go:237-239
#[test]
fn sn11_original_mac_is_a_copy() {
    let v = SharedOriginalValue { source_mac: [0x02, 0, 0, 0xaa, 0xbb, 0xcc], ..Default::default() };
    let mut mac = original_mac(&v);
    assert_eq!(mac, vec![0x02, 0, 0, 0xaa, 0xbb, 0xcc]);
    mac[0] = 0xff;
    assert_eq!(v.source_mac[0], 0x02);
}

fn sample() -> (SharedListenerKey, SharedOriginalValue) {
    let key = make_listener_key(6, sa("192.168.1.20:40000"), sa("198.18.0.7:7895")).unwrap();
    let mut value =
        SharedOriginalValue { family: 2, protocol: 6, port: 443, ifindex: 12, generation: 77, ..Default::default() };
    value.addr[..4].copy_from_slice(&[93, 184, 216, 34]);
    (key, value)
}

/// SN12 — shared_network_abi.go:241-256, 115-124
#[test]
fn sn12_handle_from_listener_key() {
    let (key, value) = sample();
    let h = FlowHandle::from_listener(&key, &value);
    assert_eq!(
        h.original_key,
        OriginalKey {
            ifindex: 12,
            family: 2,
            protocol: 6,
            client_port: 40000,
            original_port: 443,
            client_addr: key.client_addr,
            original_addr: value.addr,
        }
    );
    assert_eq!((h.token_addr, h.listener_port, h.generation), (key.token_addr, 7895, 77));
    assert_eq!(h.listener_key(), key);
    let abi = h.original_key.abi();
    assert_eq!(abi.reserved, 0);
    assert_eq!(OriginalKey::from_abi(&abi), h.original_key);
}

/// SN13 — shared_network_abi.go:258-270
#[test]
fn sn13_handle_from_original_key() {
    let (key, value) = sample();
    let original = FlowHandle::from_listener(&key, &value).original_key;
    let h = FlowHandle::from_original(original, [9; 16], 1234, 5);
    assert_eq!(h.original_key, original);
    assert_eq!((h.token_addr, h.listener_port, h.generation), ([9; 16], 1234, 5));
}

/// SN14 — shared_network_abi.go:126-131
#[test]
fn sn14_interface_index() {
    let (key, value) = sample();
    let h = FlowHandle::from_listener(&key, &value);
    assert_eq!(interface_index(Some(&h)), 12);
    assert_eq!(interface_index(None), 0);
}

/// SN15 — shared_network_abi.go:150-155
#[test]
fn sn15_sweep_failure_phases() {
    assert_eq!(
        [sweep_failure::CLOSED, sweep_failure::SCAN, sweep_failure::LOOKUP, sweep_failure::DELETE],
        ["closed", "scan", "lookup", "delete"]
    );
}

/// SN16 — shared_network_policy.go:8-35
#[test]
fn sn16_host_prefixes() {
    let (v4, v6) = compile_host_prefixes(&[
        ip("10.0.0.9"),
        ip("::ffff:10.0.0.1"),
        ip("10.0.0.9"),
        ip("2001:db8::2"),
        ip("fe80::1"),
        ip("2001:db8::2"),
        ip("1.1.1.1"),
    ]);
    assert_eq!(v4, vec![Prefix::must("1.1.1.1/32"), Prefix::must("10.0.0.1/32"), Prefix::must("10.0.0.9/32")]);
    assert_eq!(v6, vec![Prefix::must("2001:db8::2/128"), Prefix::must("fe80::1/128")]);
    let (v4, v6) = compile_host_prefixes(&[]);
    assert!(v4.is_empty() && v6.is_empty());
}
