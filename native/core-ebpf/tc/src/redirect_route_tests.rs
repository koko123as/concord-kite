//! Behaviour list of [`super`] (RR1-RR9), sing-box @e04d310 `protocol/ebpf/redirect_route.go` and
//! sing-ebpf @57b271b `internal/core/redirect_route*.go`.

use std::net::IpAddr;

use core_ebpf_config::Prefix;

use super::*;

fn p(s: &str) -> Prefix {
    Prefix::must(s)
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

const LO: i32 = 1;

/// RR1 — redirect_route.go:34-43, redirect_route_interface.go:24-33
#[test]
fn rr1_protocols_and_interface_priority() {
    assert_eq!((LOCAL_ROUTE_PROTOCOL, LOOPBACK_ROUTE_PROTOCOL), (83, 84));
    assert_eq!(local_interface_route_priority(LO, LO), 0);
    assert_eq!(local_interface_route_priority(7, LO), 0x5300_0007);
}

/// RR2 — sing-box redirect_route.go:38-53, ipv6.go:5-15
#[test]
fn rr2_local_route_prefixes() {
    let v4 = Some(p("127.111.0.0/16"));
    let v6 = Some(p("fdfe:dcba:9876::/64"));
    assert_eq!(local_route_prefixes(v4, v6, false, false), vec![p("127.111.0.0/16")]);
    assert_eq!(local_route_prefixes(v4, v6, true, false), vec![p("127.111.0.0/16"), p("fdfe:dcba:9876::/64")]);
    assert_eq!(local_route_prefixes(v4, v6, false, true), vec![p("127.111.0.0/16"), p("fdfe:dcba:9876::/64")]);
    assert_eq!(local_route_prefixes(None, v6, false, true), vec![p("fdfe:dcba:9876::/64")]);
    assert!(local_route_prefixes(None, None, true, true).is_empty());
}

/// RR3 — redirect_route.go:301-312
#[test]
fn rr3_candidate_family() {
    assert_eq!(candidate_family(&p("127.0.0.0/8")), Some(2));
    assert_eq!(candidate_family(&p("fd00::/64")), Some(10));
    assert_eq!(candidate_family(&p("::ffff:127.0.0.0/104")), None);
}

/// RR4 — redirect_route.go:265-279
#[test]
fn rr4_loopback_route() {
    let r = loopback_route(LO, &p("127.111.5.5/16")).unwrap();
    assert_eq!(
        r,
        RouteView {
            family: 2,
            link_index: LO,
            dst: Some((ip("127.111.0.0"), 16)),
            scope: 254,
            table: 255,
            route_type: 2,
            protocol: 84,
            src: None,
            priority: 0,
            has_next_hop: false,
        }
    );
    assert!(is_redirect_route(&r, LO));
    assert_eq!(loopback_route(LO, &p("fdfe::/64")).unwrap().family, 10);
    assert_eq!(
        loopback_route(LO, &p("::ffff:127.0.0.0/104")).unwrap_err(),
        "invalid eBPF redirect prefix: ::ffff:127.0.0.0/104"
    );
}

/// RR5 — redirect_route.go:334-348
#[test]
fn rr5_prefix_from_dst() {
    assert_eq!(prefix_from_dst(None), None);
    assert_eq!(prefix_from_dst(Some((ip("127.111.9.9"), 16))), Some(p("127.111.0.0/16")));
    assert_eq!(prefix_from_dst(Some((ip("fd00::1"), 64))), Some(p("fd00::/64")));
    assert_eq!(prefix_from_dst(Some((ip("::ffff:127.0.0.1"), 104))), None);
    assert_eq!(prefix_from_dst(Some((ip("127.0.0.1"), 33))), None);
}

/// RR6 — redirect_route.go:322-332
#[test]
fn rr6_route_prefix_contains() {
    let pre = p("127.111.0.0/16");
    assert!(route_prefix_contains(Some((ip("127.0.0.0"), 8)), &pre));
    assert!(route_prefix_contains(Some((ip("127.111.0.0"), 16)), &pre));
    assert!(!route_prefix_contains(Some((ip("127.111.4.0"), 24)), &pre), "longer");
    assert!(!route_prefix_contains(Some((ip("10.0.0.0"), 8)), &pre));
    assert!(!route_prefix_contains(Some((ip("::"), 0)), &pre), "other length");
    assert!(!route_prefix_contains(None, &pre));
    assert!(route_prefix_contains(Some((ip("0.0.0.0"), 0)), &p("127.111.5.5/16")));
}

fn interface_route(link: i32) -> RouteView {
    RouteView {
        family: 2,
        link_index: link,
        dst: Some((ip("127.111.0.0"), 16)),
        scope: libc::RT_SCOPE_HOST,
        table: libc::RT_TABLE_LOCAL as u32,
        route_type: libc::RTN_LOCAL,
        protocol: 83,
        src: Some(IpAddr::from([127, 111, 0, 1])),
        priority: local_interface_route_priority(link, LO),
        has_next_hop: false,
    }
}

/// RR7 — redirect_route_reclaim.go:70-97
#[test]
fn rr7_is_redirect_route() {
    let lo = loopback_route(LO, &p("127.111.0.0/16")).unwrap();
    let ifr = interface_route(7);
    assert!(is_redirect_route(&ifr, LO));
    let not = |f: &dyn Fn(&mut RouteView), base: RouteView| {
        let mut r = base;
        f(&mut r);
        assert!(!is_redirect_route(&r, LO), "{r:?}");
    };
    not(&|r| r.table = 254, lo);
    not(&|r| r.route_type = 1, lo);
    not(&|r| r.has_next_hop = true, lo);
    not(&|r| r.dst = None, lo);
    not(&|r| r.scope = 0, lo);
    not(&|r| r.protocol = 2, lo);
    not(&|r| r.link_index = 7, lo);
    not(&|r| r.src = Some(IpAddr::from([127, 111, 0, 1])), lo);
    not(&|r| r.priority = 5, lo);
    not(&|r| r.src = None, ifr);
    not(&|r| r.priority = 0, ifr);
    // IPv6: scope is not read; a loopback route may carry the kernel's default metric
    let mut lo6 = loopback_route(LO, &p("fdfe::/64")).unwrap();
    lo6.scope = 0;
    lo6.priority = 1024;
    assert!(is_redirect_route(&lo6, LO));
    let mut if6 = interface_route(9);
    if6.dst = Some((ip("fdfe::"), 64));
    if6.scope = 0;
    assert!(is_redirect_route(&if6, LO));
    // a protocol 83 route on the loopback itself has priority 0
    let mut on_lo = interface_route(LO);
    on_lo.priority = 0;
    assert!(is_redirect_route(&on_lo, LO));
}

/// RR8 — redirect_route_reclaim.go:17-22, ownership instance_slot.go:132-137
#[test]
fn rr8_user_slot_names() {
    assert_eq!(REDIRECT_ROUTE_MUTEX, "redirect-routes");
    assert_eq!(redirect_route_user_name(&p("127.111.5.5/16"), 0), "@sing-ebpf-redirect-route/127.111.0.0/16");
    assert_eq!(redirect_route_user_name(&p("127.111.0.0/16"), 3), "@sing-ebpf-redirect-route/127.111.0.0/16/3");
    assert_eq!(
        redirect_route_user_name(&p("fdfe:dcba:9876::1/64"), 15),
        "@sing-ebpf-redirect-route/fdfe:dcba:9876::/64/15"
    );
}

/// RR9 — redirect_route_reclaim.go:56-68, 125-132
#[test]
fn rr9_reclaim_decisions() {
    assert!(reclaim_deletes_routes(16));
    assert!(!reclaim_deletes_routes(15));
    assert!(!reclaim_deletes_routes(0));
    assert!(!prefix_has_other_users(15), "only the caller");
    assert!(prefix_has_other_users(14));
    assert!(prefix_has_other_users(0));
    assert!(!prefix_has_other_users(16));
}
