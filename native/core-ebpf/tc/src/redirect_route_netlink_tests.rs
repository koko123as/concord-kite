//! RN1-RN8, `redirect_route_netlink.rs`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use core_ebpf_config::Prefix;

use super::*;
use crate::redirect_route::{loopback_route, LOCAL_ROUTE_PROTOCOL, LOOPBACK_ROUTE_PROTOCOL};
use crate::redirect_route_set::{list_redirect_routes, LocalRouteSet};

const AF_INET: u8 = libc::AF_INET as u8;
const AF_INET6: u8 = libc::AF_INET6 as u8;

fn attr(t: u16, d: &[u8]) -> Vec<u8> {
    let mut v = ((4 + d.len()) as u16).to_ne_bytes().to_vec();
    v.extend_from_slice(&t.to_ne_bytes());
    v.extend_from_slice(d);
    v.resize((v.len() + 3) & !3, 0);
    v
}

fn privileged() -> bool {
    if std::env::var("KITE_EBPF_PRIV").as_deref() == Ok("1") {
        return true;
    }
    eprintln!("skipped: set KITE_EBPF_PRIV=1 (root)");
    false
}

/// RN1: route_linux.go:727-1000 prepareRouteReq
#[test]
fn rn1_request_layout() {
    let route = loopback_route(1, &Prefix::must("127.64.0.0/10")).unwrap();
    let (m, attrs) = route_view_request(&route);
    assert_eq!(m, [AF_INET, 10, 0, 0, 255, LOOPBACK_ROUTE_PROTOCOL, 254, 2, 0, 0, 0, 0]);
    assert_eq!(attrs, vec![(RTA_DST, vec![127, 64, 0, 0]), (RTA_OIF, 1u32.to_ne_bytes().to_vec())]);
    let with = RouteView { table: 300, priority: 1024, ..route };
    let (m, attrs) = route_view_request(&with);
    assert_eq!(m[4], 0);
    let types: Vec<u16> = attrs.iter().map(|(t, _)| *t).collect();
    assert_eq!(types, vec![RTA_DST, RTA_TABLE, RTA_PRIORITY, RTA_OIF]);
    let r6 = loopback_route(1, &Prefix::must("fd00:1::/64")).unwrap();
    let (m, attrs) = route_view_request(&r6);
    assert_eq!((m[0], m[1]), (AF_INET6, 64));
    assert_eq!(attrs[0].1, "fd00:1::".parse::<Ipv6Addr>().unwrap().octets().to_vec());
}

/// RN2: route_linux.go:1110-1200, netlink_dump.go:245-288
#[test]
fn rn2_route_decode() {
    let mut p = vec![AF_INET, 10, 0, 0, 255, LOOPBACK_ROUTE_PROTOCOL, 254, 2, 0, 0, 0, 0];
    p.extend(attr(RTA_DST, &[127, 65, 1, 2]));
    p.extend(attr(RTA_OIF, &1u32.to_ne_bytes()));
    let r = parse_route_view(&p).unwrap();
    assert_eq!(r, loopback_route(1, &Prefix::must("127.64.0.0/10")).unwrap(), "masked");
    let mut q = p.clone();
    q.extend(attr(RTA_TABLE, &300u32.to_ne_bytes()));
    q.extend(attr(RTA_PRIORITY, &7u32.to_ne_bytes()));
    q.extend(attr(RTA_PREFSRC, &[10, 0, 0, 1]));
    q.extend(attr(RTA_GATEWAY, &[10, 0, 0, 2]));
    let r = parse_route_view(&q).unwrap();
    assert_eq!((r.table, r.priority, r.src, r.has_next_hop), (300, 7, Some(IpAddr::from([10, 0, 0, 1])), true));
    // review §170: a delete of the listed route names its source again (route_linux.go:790-797).
    let (_, attrs) = route_view_request(&r);
    let types: Vec<u16> = attrs.iter().map(|(t, _)| *t).collect();
    assert_eq!(types, vec![RTA_DST, RTA_PREFSRC, RTA_TABLE, RTA_PRIORITY, RTA_OIF]);
    assert_eq!(attrs[1].1, vec![10, 0, 0, 1]);
    for t in [RTA_VIA, RTA_MULTIPATH, RTA_ENCAP] {
        let mut x = p.clone();
        x.extend(attr(t, &[0, 0, 0, 0]));
        assert!(parse_route_view(&x).unwrap().has_next_hop);
    }
    let mut cloned = p.clone();
    cloned[8..12].copy_from_slice(&RTM_F_CLONED.to_ne_bytes());
    assert!(parse_route_view(&cloned).is_none());
    let bare = vec![AF_INET, 0, 0, 0, 254, 3, 0, 1, 0, 0, 0, 0];
    assert_eq!(parse_route_view(&bare).unwrap().dst, None);
}

/// RN3: netlink_dump.go:227-233, 383-389, route_linux.go:1061-1090
#[test]
fn rn3_route_filters() {
    let base = loopback_route(1, &Prefix::must("127.64.0.0/10")).unwrap();
    let main = RouteView { table: 254, protocol: 3, ..base };
    let v6 = RouteView { family: AF_INET6, ..base };
    let local83 = RouteView { protocol: LOCAL_ROUTE_PROTOCOL, ..base };
    let all = vec![base, main, v6, local83];
    assert_eq!(filter_route_views(all.clone(), AF_INET, None, None), vec![base, main, local83]);
    assert_eq!(filter_route_views(all.clone(), AF_INET, Some(255), None), vec![base, local83]);
    assert_eq!(filter_route_views(all, AF_INET, Some(255), Some(LOOPBACK_ROUTE_PROTOCOL)), vec![base]);
}

/// RN4: netlink_dump.go:300-343
#[test]
fn rn4_address_decode() {
    let mut p = vec![AF_INET, 24, 0, 0];
    p.extend(3u32.to_ne_bytes());
    let mut a = p.clone();
    a.extend(attr(IFA_LOCAL, &[10, 0, 0, 1]));
    a.extend(attr(IFA_ADDRESS, &[10, 0, 0, 9]));
    let e = parse_address(&a, AF_INET).unwrap();
    assert_eq!((e.link_index, e.prefix), (3, Prefix::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)), 24).unwrap()));
    let mut l = p.clone();
    l.extend(attr(IFA_LOCAL, &[10, 0, 0, 1]));
    assert_eq!(parse_address(&l, AF_INET).unwrap().prefix.addr(), IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
    assert!(parse_address(&p, AF_INET).is_none(), "no address");
    assert!(parse_address(&a, AF_INET6).is_none(), "other family");
}

/// RN5: redirect_route_reclaim.go:17-22
#[test]
fn rn5_names() {
    assert_eq!(REDIRECT_ROUTE_MUTEX, "redirect-routes");
    let p = Prefix::must("127.65.0.0/10");
    assert_eq!(redirect_route_user_name(&p, 0), "@sing-ebpf-redirect-route/127.64.0.0/10");
    assert_eq!(redirect_route_user_name(&p, 2), "@sing-ebpf-redirect-route/127.64.0.0/10/2");
}

/// RN6: redirect_route_reclaim.go:125-132 — a fresh thread-local netns is not needed: an unused
/// prefix name has every slot dead, so holding one user slot leaves no other user.
#[test]
fn rn6_other_users_through_slots() {
    let mut ops = NetlinkRouteSet;
    let p = Prefix::must(&format!("fd{:02x}:{:x}::/64", std::process::id() % 256, std::process::id()));
    let mut held = ops.acquire_user(&p).unwrap();
    assert!(!ops.has_other_users(&p).unwrap());
    let other = ops.acquire_user(&p).unwrap();
    assert!(ops.has_other_users(&p).unwrap());
    ops.release_users(vec![other]).unwrap();
    assert!(!ops.has_other_users(&p).unwrap());
    held.close();
}

/// RN7
#[test]
fn rn7_error_keeps_errno_and_text() {
    let e = nl(ProbeNlError { errno: Some(libc::EEXIST), message: "file exists".into() });
    assert_eq!(e, NlError::new(Some(libc::EEXIST), "file exists"));
}

/// RN8 (privileged): redirect_route.go:90-148, 263-299 in a throwaway network namespace.
#[test]
#[ignore]
fn rn8_loopback_route_added_and_removed_in_netns() {
    if !privileged() {
        return;
    }
    std::thread::spawn(|| {
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0, "unshare: {}", std::io::Error::last_os_error());
        let up = std::process::Command::new("ip").args(["link", "set", "lo", "up"]).status().unwrap();
        assert!(up.success());
        let mut ops = NetlinkRouteSet;
        // 127.0.0.0/8 is already local on lo (localRouteExists, redirect_route_conflict.go:70-83):
        // the prefix is used, its route not added nor owned
        let ipv4 = Prefix::must("127.64.0.0/10");
        let mut set = LocalRouteSet::new(&mut ops, &[ipv4]).unwrap();
        assert!(set.owned_routes().is_empty());
        set.close(&mut ops).unwrap();
        // an IPv6 prefix gets its own protocol 84 loopback route
        let prefix = Prefix::must("fd00:5eb:1:2::/64");
        let mut set = LocalRouteSet::new(&mut ops, &[prefix]).unwrap();
        assert_eq!(set.owned_routes().len(), 1);
        let lo = ops.loopback_index().unwrap();
        let installed = ops.routes(AF_INET6, Some(255), Some(LOOPBACK_ROUTE_PROTOCOL)).unwrap();
        assert!(installed.iter().any(|r| r.dst == Some((prefix.addr(), 64)) && r.link_index == lo), "{installed:?}");
        let listed = list_redirect_routes(&mut ops, &[AF_INET, AF_INET6]).unwrap();
        assert_eq!(listed.len(), 1, "{listed:?}");
        assert_eq!(listed[0].0, prefix);
        set.close(&mut ops).unwrap();
        assert!(set.is_closed());
        let after = ops.routes(AF_INET6, Some(255), Some(LOOPBACK_ROUTE_PROTOCOL)).unwrap();
        assert!(after.is_empty(), "{after:?}");
    })
    .join()
    .unwrap();
}

/// RN9 (privileged): redirect_route_reclaim.go:37-68 in a throwaway network namespace.
#[test]
#[ignore]
fn rn9_reclaim_removes_routes_of_dead_prefixes_only() {
    if !privileged() {
        return;
    }
    std::thread::spawn(|| {
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0, "unshare: {}", std::io::Error::last_os_error());
        let up = std::process::Command::new("ip").args(["link", "set", "lo", "up"]).status().unwrap();
        assert!(up.success());
        let mut ops = NetlinkRouteSet;
        let lo = ops.loopback_index().unwrap();
        let dead = Prefix::must("fd00:5eb:3:4::/64");
        let live = Prefix::must("fd00:5eb:5:6::/64");
        for p in [dead, live] {
            ops.route_add(&loopback_route(lo, &p).unwrap()).unwrap();
        }
        let user = ops.acquire_user(&live).unwrap();
        reclaim_redirect_routes().unwrap();
        let left: Vec<_> = ops
            .routes(AF_INET6, Some(255), Some(LOOPBACK_ROUTE_PROTOCOL))
            .unwrap()
            .into_iter()
            .filter_map(|r| r.dst)
            .collect();
        assert_eq!(left, vec![(live.addr(), 64)]);
        ops.release_users(vec![user]).unwrap();
        reclaim_redirect_routes().unwrap();
        assert!(ops.routes(AF_INET6, Some(255), Some(LOOPBACK_ROUTE_PROTOCOL)).unwrap().is_empty());
        // a set dropped without close leaves its route; once its user slot is gone the reclaim
        // removes it (moved here from the A3 duplicate `rr_privileged_route_set_over_the_kernel`)
        let leftover = Prefix::must("fd00:5eb:7:8::/64");
        let set = LocalRouteSet::new(&mut ops, &[leftover]).unwrap();
        drop(set);
        let held = ops.routes(AF_INET6, Some(255), Some(LOOPBACK_ROUTE_PROTOCOL)).unwrap();
        assert!(held.iter().any(|r| r.dst == Some((leftover.addr(), 64))), "{held:?}");
        reclaim_redirect_routes().unwrap();
        assert!(ops.routes(AF_INET6, Some(255), Some(LOOPBACK_ROUTE_PROTOCOL)).unwrap().is_empty());
    })
    .join()
    .unwrap();
}
