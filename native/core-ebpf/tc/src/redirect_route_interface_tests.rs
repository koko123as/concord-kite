//! IR1-IR14 of [`super`], sing-ebpf @57b271b `internal/core/redirect_route_interface.go`.

use std::net::IpAddr;

use core_ebpf_config::Prefix;

use super::*;
use crate::redirect_route_set::{AddressEntry, LocalRouteSet};

const LO: i32 = 1;
const ETH: i32 = 2;
const WLAN: i32 = 3;
const LOCAL: u32 = libc::RT_TABLE_LOCAL as u32;

fn p(s: &str) -> Prefix {
    Prefix::must(s)
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn link(index: i32, flags: u32, kind: &str) -> LinkEntry {
    LinkEntry { index, flags, kind: kind.into() }
}

fn addr(link_index: i32, local: &str, scope: u8, flags: u32) -> InterfaceAddress {
    InterfaceAddress { link_index, local: ip(local), scope, flags }
}

fn ir(prefix: &str, link_index: i32, source: &str, priority: u32) -> LocalInterfaceRoute {
    LocalInterfaceRoute { prefix: p(prefix), link_index, source: Some(ip(source)), priority }
}

/// A kernel route the listing reports for `route`.
fn listed(route: &LocalInterfaceRoute) -> RouteView {
    let mut view = interface_route_view(route);
    view.src = route.source;
    view
}

#[derive(Default)]
struct Fake {
    links: Vec<LinkEntry>,
    addresses: Vec<InterfaceAddress>,
    /// The kernel's local-table routes (listed with their source).
    routes: Vec<RouteView>,
    uplink: i32,
    link_fail: bool,
    address_fail: bool,
    list_fail: bool,
    /// install fails with this errno for this interface.
    install_fail: Option<(i32, i32)>,
    /// delete fails with this errno for this interface.
    del_fail: Option<(i32, i32)>,
    log: Vec<String>,
    held: usize,
    shared: bool,
}

impl RouteSetOps for Fake {
    type Slot = Prefix;
    type Guard = ();
    fn loopback_index(&mut self) -> Result<i32, String> {
        Ok(LO)
    }
    fn lock(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn addresses(&mut self, _family: u8) -> Result<Vec<AddressEntry>, String> {
        Ok(Vec::new())
    }
    fn routes(&mut self, family: u8, table: Option<u32>, protocol: Option<u8>) -> Result<Vec<RouteView>, String> {
        Ok(self
            .routes
            .iter()
            .filter(|r| {
                r.family == family && table.is_none_or(|t| r.table == t) && protocol.is_none_or(|x| r.protocol == x)
            })
            .copied()
            .collect())
    }
    fn route_add(&mut self, route: &RouteView) -> Result<(), NlError> {
        self.log.push(format!("add {:?} oif {}", route.dst, route.link_index));
        self.routes.push(*route);
        Ok(())
    }
    fn route_del(&mut self, route: &RouteView) -> Result<(), NlError> {
        if let Some((link, errno)) = self.del_fail {
            if link == route.link_index {
                return Err(NlError::new(Some(errno), "device or resource busy"));
            }
        }
        self.log.push(format!(
            "del {:?} oif {} proto {} prio {:#x}",
            route.dst, route.link_index, route.protocol, route.priority
        ));
        let before = self.routes.len();
        self.routes.retain(|r| {
            !(r.dst == route.dst
                && r.link_index == route.link_index
                && r.protocol == route.protocol
                && r.priority == route.priority
                && r.table == route.table)
        });
        if before == self.routes.len() {
            return Err(NlError::new(Some(libc::ESRCH), "no such process"));
        }
        Ok(())
    }
    fn acquire_user(&mut self, prefix: &Prefix) -> Result<Prefix, String> {
        self.held += 1;
        Ok(*prefix)
    }
    fn has_other_users(&mut self, _prefix: &Prefix) -> Result<bool, String> {
        Ok(self.shared)
    }
    fn release_users(&mut self, users: Vec<Prefix>) -> Result<(), String> {
        self.held -= users.len();
        Ok(())
    }
}

impl InterfaceRouteOps for Fake {
    fn links(&mut self) -> Result<Vec<LinkEntry>, String> {
        if self.link_fail {
            return Err("link dump".into());
        }
        Ok(self.links.clone())
    }
    fn interface_addresses(&mut self, family: u8) -> Result<Vec<InterfaceAddress>, String> {
        if self.address_fail {
            return Err("address dump".into());
        }
        Ok(self.addresses.iter().filter(|a| a.local.is_ipv4() == (family == AF_INET)).copied().collect())
    }
    fn local_protocol_routes(&mut self, family: u8) -> Result<Vec<RouteView>, String> {
        if self.list_fail {
            return Err("route dump".into());
        }
        self.routes(family, Some(LOCAL), Some(LOCAL_ROUTE_PROTOCOL))
    }
    fn public_route_interface(&mut self, _family: u8) -> i32 {
        self.uplink
    }
    fn install_interface_route(&mut self, route: &LocalInterfaceRoute, replace: bool) -> Result<(), NlError> {
        if let Some((link, errno)) = self.install_fail {
            if link == route.link_index {
                return Err(NlError::new(Some(errno), "failed"));
            }
        }
        let verb = if replace { "replace" } else { "add" };
        self.log.push(format!("{verb} {} oif {} src {:?}", route.prefix, route.link_index, route.source));
        self.routes.retain(|r| {
            !(r.link_index == route.link_index
                && r.dst == interface_route_view(route).dst
                && r.priority == route.priority)
        });
        self.routes.push(listed(route));
        Ok(())
    }
}

fn host() -> Fake {
    Fake {
        links: vec![link(LO, IFF_UP | IFF_LOOPBACK, ""), link(ETH, IFF_UP, ""), link(WLAN, 0, "")],
        addresses: vec![
            addr(LO, "127.0.0.1", 254, 0),
            addr(ETH, "192.168.1.10", 0, 0),
            addr(ETH, "2001:db8::10", 0, 0),
            addr(WLAN, "10.0.0.5", 0, 0),
        ],
        ..Default::default()
    }
}

fn new_set(f: &mut Fake, prefixes: &[Prefix]) -> LocalRouteSet<Prefix> {
    LocalRouteSet::new(f, prefixes).unwrap()
}

const BASE: u32 = 0x5300_0000;

/// IR1 — redirect_route_interface.go:303-313
#[test]
fn ir1_source_eligibility() {
    let ok = |a: InterfaceAddress| local_interface_route_source(&a);
    assert!(ok(addr(ETH, "192.168.1.10", 0, 0)));
    assert!(!ok(addr(ETH, "192.168.1.11", 0, IFA_F_SECONDARY)), "secondary IPv4");
    assert!(ok(addr(ETH, "169.254.1.1", 253, 0)), "IPv4: only the secondary flag matters");
    assert!(!ok(addr(ETH, "127.0.0.1", 254, 0)));
    assert!(!ok(addr(ETH, "0.0.0.0", 0, 0)));
    assert!(!ok(addr(ETH, "224.0.0.1", 0, 0)));
    assert!(ok(addr(ETH, "::ffff:192.168.1.10", 0, 0)), "IPv4-mapped is unmapped first");
    assert!(ok(addr(ETH, "2001:db8::1", 0, 0)));
    assert!(ok(addr(ETH, "fd00::1", 0, 0)), "unique local is universe scope");
    assert!(!ok(addr(ETH, "2001:db8::2", 253, 0)), "not universe scope");
    assert!(!ok(addr(ETH, "fe80::1", 0, 0)), "link-local");
    assert!(!ok(addr(ETH, "2001:db8::3", 0, IFA_F_TENTATIVE)));
    assert!(!ok(addr(ETH, "2001:db8::4", 0, IFA_F_DADFAILED)));
    assert!(ok(addr(ETH, "2001:db8::5", 0, IFA_F_DEPRECATED)), "deprecated still qualifies");
    assert!(!ok(addr(ETH, "::1", 254, 0)));
    assert!(!ok(addr(ETH, "ff02::1", 0, 0)));
}

/// IR2 — redirect_route_interface.go:204-224, 318-320
#[test]
fn ir2_preferred_source_per_interface() {
    let up = vec![link(ETH, IFF_UP, ""), link(WLAN, IFF_UP, "")];
    let sources = local_interface_route_sources(
        &[
            addr(WLAN, "2001:db8::30", 0, 0),
            addr(ETH, "2001:db8::1", 0, IFA_F_DEPRECATED),
            addr(ETH, "2001:db8::2", 0, 0),
            addr(ETH, "2001:db8::3", 0, 0),
            addr(4, "2001:db8::40", 0, 0),
        ],
        &up,
    );
    // the deprecated first is replaced by the next preferred one, which then stays; interface 4 is
    // not up; sorted by index
    assert_eq!(sources, vec![(ETH, ip("2001:db8::2")), (WLAN, ip("2001:db8::30"))]);
    let mapped = local_interface_route_sources(&[addr(ETH, "::ffff:10.1.1.1", 0, 0)], &up);
    assert_eq!(mapped, vec![(ETH, ip("10.1.1.1"))], "the source is unmapped");
}

/// IR3 — redirect_route_interface.go:232-283
#[test]
fn ir3_limit_ranks_interfaces() {
    let links = vec![
        link(2, IFF_UP, "veth"),
        link(3, IFF_UP, "ppp"),
        link(4, IFF_UP, ""),
        link(5, IFF_UP, "bridge"),
        link(6, IFF_UP, "wireguard"),
        link(7, IFF_UP, ""),
        link(9, IFF_UP, "veth"),
    ];
    let all = |indexes: &[i32]| -> Vec<(i32, IpAddr)> { indexes.iter().map(|i| (*i, ip("10.0.0.1"))).collect() };
    let kept = |s: &Vec<(i32, IpAddr)>| s.iter().map(|(i, _)| *i).collect::<Vec<_>>();
    // at the limit nothing is dropped
    let mut s = all(&[2, 3, 4]);
    limit_local_interface_route_sources(&mut s, &links, &[], 0, 3);
    assert_eq!(kept(&s), vec![2, 3, 4]);
    // physical (4, 7) before other virtual (3, 6) before container-side (2, 5, 9)
    let mut s = all(&[2, 3, 4, 5, 6, 7, 9]);
    limit_local_interface_route_sources(&mut s, &links, &[], 0, 4);
    assert_eq!(kept(&s), vec![3, 4, 6, 7], "kept in index order");
    // the public-route interface first, even a veth
    let mut s = all(&[2, 3, 4, 5, 6, 7, 9]);
    limit_local_interface_route_sources(&mut s, &links, &[], 9, 3);
    assert_eq!(kept(&s), vec![4, 7, 9]);
    // within a rank an interface with a route already installed precedes a lower index
    let mut s = all(&[2, 5, 9]);
    limit_local_interface_route_sources(&mut s, &links, &[9], 0, 1);
    assert_eq!(kept(&s), vec![9]);
    let mut s = all(&[2, 5, 9]);
    limit_local_interface_route_sources(&mut s, &links, &[], 0, 1);
    assert_eq!(kept(&s), vec![2], "lower index wins among equals");
}

/// IR4 — redirect_route_interface.go:144-200, 28-33
#[test]
fn ir4_desired_routes_and_order() {
    let mut f = host();
    f.links.push(link(4, IFF_UP, ""));
    f.addresses.push(addr(4, "172.16.0.1", 0, 0));
    let prefixes = [p("127.64.0.0/10"), p("fd00:5eb::/64")];
    let desired = desired_local_interface_routes(&mut f, &prefixes, &[], 64).unwrap();
    assert_eq!(
        desired,
        vec![
            ir("127.64.0.0/10", LO, "127.0.0.1", 0),
            ir("127.64.0.0/10", ETH, "192.168.1.10", BASE + 2),
            ir("127.64.0.0/10", 4, "172.16.0.1", BASE + 4),
            ir("fd00:5eb::/64", ETH, "2001:db8::10", BASE + 2),
        ],
        "loopback only for IPv4; down interface 3 has none"
    );
    assert_eq!(local_interface_route_priority(LO, LO), 0);
    // the limit applies per family
    let desired = desired_local_interface_routes(&mut f, &prefixes[..1], &[], 1).unwrap();
    assert_eq!(desired.len(), 2, "{desired:?}");
}

/// IR5 — redirect_route_interface.go:149-166, 216-218
#[test]
fn ir5_link_dump_and_errors() {
    let prefixes = [p("127.64.0.0/10")];
    let mut f = host();
    f.links[0].flags = IFF_UP;
    f.links[0].kind = String::new();
    let e = desired_local_interface_routes(&mut f, &prefixes, &[], 64).unwrap_err();
    assert_eq!(e.to_string(), "find loopback interface for eBPF redirect routes");
    let mut f = host();
    f.link_fail = true;
    let e = desired_local_interface_routes(&mut f, &prefixes, &[], 64).unwrap_err();
    assert_eq!(e.to_string(), "list interfaces for eBPF redirect routes: link dump");
    let mut f = host();
    f.address_fail = true;
    let e = desired_local_interface_routes(&mut f, &prefixes, &[], 64).unwrap_err();
    assert_eq!(e.to_string(), "list interface addresses for eBPF redirect routes: address dump");
    // a loopback that is down still is the loopback; a link both loopback and up is not a source
    let mut f = host();
    f.links[0].flags = IFF_LOOPBACK;
    let desired = desired_local_interface_routes(&mut f, &prefixes, &[], 64).unwrap();
    assert_eq!(desired[0].link_index, LO);
    assert!(desired.iter().all(|d| d.link_index != LO || d.priority == 0));
}

/// IR6 — redirect_route_interface.go:324-363
#[test]
fn ir6_listing_filters_foreign_routes() {
    let mut f = host();
    let ours = ir("127.64.0.0/10", ETH, "192.168.1.10", BASE + 2);
    let lo = ir("127.64.0.0/10", LO, "127.0.0.1", 0);
    let mut foreign_priority = listed(&ir("127.64.0.0/10", WLAN, "10.0.0.5", BASE + 2));
    foreign_priority.priority = BASE + 2; // names interface 2, sits on 3
    let mut other_prefix = listed(&ir("127.32.0.0/11", ETH, "192.168.1.10", BASE + 2));
    other_prefix.priority = BASE + 2;
    let mut unicast = listed(&ours);
    unicast.route_type = libc::RTN_UNICAST;
    let mut other_protocol = listed(&ir("127.64.0.0/10", 4, "10.9.9.9", BASE + 4));
    other_protocol.protocol = 84;
    let mut no_source = listed(&ir("fd00:5eb::/64", ETH, "2001:db8::10", BASE + 2));
    no_source.src = None;
    f.routes = vec![listed(&ours), listed(&lo), foreign_priority, other_prefix, unicast, other_protocol, no_source];
    let current = list_local_interface_routes(&mut f, &[p("127.64.0.0/10"), p("fd00:5eb::/64")]).unwrap();
    assert_eq!(
        current,
        vec![
            ours,
            lo,
            LocalInterfaceRoute { prefix: p("fd00:5eb::/64"), link_index: ETH, source: None, priority: BASE + 2 }
        ]
    );
    f.list_fail = true;
    let e = list_local_interface_routes(&mut f, &[p("127.64.0.0/10")]).unwrap_err();
    assert_eq!(e.to_string(), "list eBPF redirect interface routes: route dump");
}

/// IR7 — redirect_route_interface.go:81-89
#[test]
fn ir7_closing_or_empty_set_does_nothing() {
    let mut f = host();
    let mut set = new_set(&mut f, &[]);
    assert_eq!(set.reconcile_interface_routes(&mut f), (false, None));
    let mut set2 = new_set(&mut f, &[p("fd00:5eb::/64")]);
    set2.close(&mut f).unwrap();
    f.log.clear();
    let (changed, err) = set2.reconcile_interface_routes(&mut f);
    assert!(!changed && err.is_none());
    assert!(f.log.is_empty(), "{:?}", f.log);
    set.close(&mut f).unwrap();
}

/// IR8 — redirect_route_interface.go:103-115
#[test]
fn ir8_removes_routes_no_longer_wanted() {
    let mut f = host();
    let prefix = p("fd00:5eb::/64");
    let mut set = new_set(&mut f, &[prefix]);
    f.links.push(link(WLAN + 1, IFF_UP, ""));
    f.addresses.push(addr(WLAN + 1, "2001:db8::40", 0, 0));
    let (changed, err) = set.reconcile_interface_routes(&mut f);
    assert!(changed && err.is_none(), "{err:?}");
    assert_eq!(set.interface_routes().len(), 2);
    // interface 4 loses its address: its route is deleted
    f.addresses.retain(|a| a.link_index != WLAN + 1);
    f.log.clear();
    let (changed, err) = set.reconcile_interface_routes(&mut f);
    assert!(changed && err.is_none());
    assert_eq!(f.log, vec![format!("del Some(({}, 64)) oif 4 proto 83 prio {:#x}", prefix.addr(), BASE + 4)]);
    assert_eq!(set.interface_routes(), &[ir("fd00:5eb::/64", ETH, "2001:db8::10", BASE + 2)]);
    // the kernel already dropped ETH's route along with its address: forgotten, no request
    f.addresses.retain(|a| a.link_index != ETH);
    f.routes.retain(|r| r.link_index != ETH);
    f.log.clear();
    let (changed, err) = set.reconcile_interface_routes(&mut f);
    assert!(!changed && err.is_none());
    assert!(f.log.is_empty() && set.interface_routes().is_empty());
    // a failed delete stays owned and is reported
    f.addresses.push(addr(ETH, "2001:db8::10", 0, 0));
    set.reconcile_interface_routes(&mut f);
    f.addresses.retain(|a| a.link_index != ETH);
    f.del_fail = Some((ETH, libc::EBUSY));
    let (changed, err) = set.reconcile_interface_routes(&mut f);
    assert!(!changed);
    assert_eq!(
        err.unwrap().to_string(),
        "remove local route for fd00:5eb::/64 from interface 2: device or resource busy"
    );
    assert_eq!(set.interface_routes().len(), 1);
    f.del_fail = None;
    set.close(&mut f).unwrap();
}

/// IR9 — redirect_route_interface.go:116-136
#[test]
fn ir9_installs_adopts_replaces() {
    let mut f = host();
    let prefix = p("fd00:5eb::/64");
    let mut set = new_set(&mut f, &[prefix]);
    // adopted: an identical route left behind
    let left = ir("fd00:5eb::/64", ETH, "2001:db8::10", BASE + 2);
    f.routes.push(listed(&left));
    f.log.clear();
    let (changed, err) = set.reconcile_interface_routes(&mut f);
    assert!(!changed && err.is_none());
    assert!(f.log.is_empty(), "{:?}", f.log);
    assert_eq!(set.interface_routes(), &[left]);
    // a listed route with another source is replaced
    f.addresses.retain(|a| a.link_index != ETH || a.local.is_ipv4());
    f.addresses.push(addr(ETH, "2001:db8::11", 0, 0));
    let (changed, err) = set.reconcile_interface_routes(&mut f);
    assert!(changed && err.is_none());
    assert_eq!(f.log, vec![format!("replace {prefix} oif 2 src Some({})", ip("2001:db8::11"))]);
    // a new interface is added exclusively; EEXIST is someone else's, not owned and not an error;
    // another failure is joined and the change still reported
    f.links.push(link(4, IFF_UP, ""));
    f.links.push(link(5, IFF_UP, ""));
    f.links[2].flags = IFF_UP;
    f.addresses.push(addr(WLAN, "2001:db8::30", 0, 0));
    f.addresses.push(addr(4, "2001:db8::40", 0, 0));
    f.addresses.push(addr(5, "2001:db8::50", 0, 0));
    f.install_fail = Some((4, libc::EEXIST));
    f.log.clear();
    let (changed, err) = set.reconcile_interface_routes(&mut f);
    assert!(changed && err.is_none(), "{err:?}");
    assert_eq!(f.log.len(), 2, "{:?}", f.log);
    assert!(f.log[0].starts_with("add fd00:5eb::/64 oif 3") && f.log[1].starts_with("add fd00:5eb::/64 oif 5"));
    assert!(!set.interface_routes().iter().any(|r| r.link_index == 4));
    f.install_fail = Some((6, libc::ENETDOWN));
    f.links.push(link(6, IFF_UP, ""));
    f.links.push(link(7, IFF_UP, ""));
    f.addresses.push(addr(6, "2001:db8::60", 0, 0));
    f.addresses.push(addr(7, "2001:db8::70", 0, 0));
    let (changed, err) = set.reconcile_interface_routes(&mut f);
    assert!(changed, "interface 7 was added");
    assert_eq!(err.unwrap().to_string(), "add local route for fd00:5eb::/64 on interface 6: failed");
    f.install_fail = None;
    set.close(&mut f).unwrap();
}

/// IR8 / RN10 — redirect_route_interface.go:77-80, 90-92: an inventory the kernel reports as
/// interrupted fails the pass, which removes nothing and keeps every owned route (review §175).
#[test]
fn ir8_interrupted_inventory_removes_nothing() {
    let mut f = host();
    let prefix = p("fd00:5eb::/64");
    let mut set = new_set(&mut f, &[prefix]);
    set.reconcile_interface_routes(&mut f);
    assert_eq!(set.interface_routes().len(), 1);
    // ETH's address went away, but the route listing is interrupted
    f.addresses.retain(|a| a.link_index != ETH);
    f.list_fail = true;
    f.log.clear();
    let (changed, err) = set.reconcile_interface_routes(&mut f);
    assert!(!changed);
    assert_eq!(err.unwrap().to_string(), "list eBPF redirect interface routes: route dump");
    assert!(f.log.is_empty(), "{:?}", f.log);
    assert_eq!(set.interface_routes().len(), 1, "still owned");
    // an interrupted address listing fails the same way
    f.list_fail = false;
    f.address_fail = true;
    let (changed, err) = set.reconcile_interface_routes(&mut f);
    assert!(!changed && err.is_some());
    assert!(f.log.is_empty() && set.interface_routes().len() == 1);
    f.address_fail = false;
    set.close(&mut f).unwrap();
}

/// IR10 — redirect_route_interface.go:371-395
#[test]
fn ir10_install_request() {
    let (m, attrs) = install_request(&ir("127.64.0.0/10", ETH, "192.168.1.10", BASE + 2)).unwrap();
    assert_eq!(m, [AF_INET, 10, 0, 0, 255, 83, libc::RT_SCOPE_HOST, libc::RTN_LOCAL, 0, 0, 0, 0]);
    assert_eq!(
        attrs,
        vec![
            (libc::RTA_DST, vec![127, 64, 0, 0]),
            (libc::RTA_PREFSRC, vec![192, 168, 1, 10]),
            (libc::RTA_OIF, 2u32.to_ne_bytes().to_vec()),
            (libc::RTA_PRIORITY, (BASE + 2).to_ne_bytes().to_vec()),
        ]
    );
    let (_, attrs) = install_request(&ir("127.64.0.0/10", LO, "127.0.0.1", 0)).unwrap();
    assert_eq!(attrs[3], (libc::RTA_PRIORITY, 0u32.to_ne_bytes().to_vec()), "priority 0 is sent too");
    let (m, attrs) = install_request(&ir("fd00:5eb::/64", ETH, "2001:db8::10", BASE + 2)).unwrap();
    assert_eq!((m[0], m[1]), (AF_INET6, 64));
    assert_eq!(attrs[0].1.len(), 16);
    let e = install_request(&ir("fd00:5eb::/64", ETH, "192.168.1.10", 0)).unwrap_err();
    assert_eq!(e.to_string(), "invalid eBPF redirect interface route for fd00:5eb::/64 from 192.168.1.10");
    let none = LocalInterfaceRoute { prefix: p("127.64.0.0/10"), link_index: ETH, source: None, priority: 0 };
    assert_eq!(
        install_request(&none).unwrap_err().to_string(),
        "invalid eBPF redirect interface route for 127.64.0.0/10 from invalid IP"
    );
}

/// IR11 — redirect_route_interface.go:397-408, redirect_route.go:117-123
#[test]
fn ir11_delete_request() {
    let route = ir("fd00:5eb::/64", ETH, "2001:db8::10", BASE + 2);
    let view = interface_route_view(&route);
    assert_eq!(
        view,
        RouteView {
            family: AF_INET6,
            link_index: ETH,
            dst: Some((ip("fd00:5eb::"), 64)),
            scope: libc::RT_SCOPE_HOST,
            table: LOCAL,
            route_type: libc::RTN_LOCAL,
            protocol: LOCAL_ROUTE_PROTOCOL,
            src: None,
            priority: BASE + 2,
            has_next_hop: false,
        }
    );
    let mut f = Fake::default();
    assert!(delete_local_interface_route(&mut f, &route).is_ok(), "ESRCH counts as removed");
    f.del_fail = Some((ETH, libc::ENOENT));
    assert!(delete_local_interface_route(&mut f, &route).is_ok(), "ENOENT counts as removed");
    f.del_fail = Some((ETH, libc::EBUSY));
    assert_eq!(delete_local_interface_route(&mut f, &route).unwrap_err().errno, Some(libc::EBUSY));
}

/// IR12 — redirect_route.go:204-261
#[test]
fn ir12_close_removes_interface_routes_first() {
    let mut f = host();
    let prefix = p("fd00:5eb::/64");
    let mut set = new_set(&mut f, &[prefix]);
    assert_eq!(set.owned_routes().len(), 1, "the loopback route");
    set.reconcile_interface_routes(&mut f);
    assert_eq!(set.interface_routes().len(), 1);
    // close of the last user goes through the shared path, which removes every redirect route of
    // the prefix it lists; the owned interface route is then forgotten with the prefix
    f.del_fail = Some((ETH, libc::EBUSY));
    let e = set.close(&mut f).unwrap_err();
    assert!(e.to_string().contains("remove local route for fd00:5eb::/64"), "{e}");
    assert!(!set.is_closed());
    assert_eq!(f.held, 1, "slots held while a route is left");
    f.del_fail = None;
    set.close(&mut f).unwrap();
    assert!(set.is_closed());
    assert_eq!(f.held, 0);
    assert!(f.routes.is_empty(), "{:?}", f.routes);
}

/// IR12 — redirect_route.go:204-214: a prefix another live user holds keeps its routes, and the
/// set forgets its interface routes with it.
#[test]
fn ir12_shared_prefix_forgets_interface_routes() {
    let mut f = host();
    let prefix = p("fd00:5eb::/64");
    let mut set = new_set(&mut f, &[prefix]);
    set.reconcile_interface_routes(&mut f);
    assert_eq!(set.interface_routes().len(), 1);
    f.shared = true;
    f.log.clear();
    set.close(&mut f).unwrap();
    assert!(set.is_closed() && set.interface_routes().is_empty());
    assert!(f.log.is_empty(), "nothing removed: {:?}", f.log);
    assert_eq!(f.routes.len(), 2, "the loopback and the interface route stay for the other user");
}

/// IR14 — netlink_dump.go:354-378, 300-343; route_linux.go:1355-1434
#[test]
fn ir14_system_decoding() {
    use crate::redirect_route_netlink::{
        parse_interface_address, parse_link_entry, route_get_link_index, route_get_request,
    };
    fn attr(t: u16, d: &[u8]) -> Vec<u8> {
        let mut v = ((4 + d.len()) as u16).to_ne_bytes().to_vec();
        v.extend_from_slice(&t.to_ne_bytes());
        v.extend_from_slice(d);
        v.resize((v.len() + 3) & !3, 0);
        v
    }
    // link: index, flags, nested IFLA_LINKINFO (flag bit set) / IFLA_INFO_KIND with NUL
    let mut link = vec![0u8; 16];
    link[4..8].copy_from_slice(&7i32.to_ne_bytes());
    link[8..12].copy_from_slice(&(IFF_UP | 0x40).to_ne_bytes());
    link.extend(attr(18 | 0x8000, &attr(1, b"veth\0")));
    assert_eq!(parse_link_entry(&link), Some(LinkEntry { index: 7, flags: IFF_UP | 0x40, kind: "veth".into() }));
    let mut physical = vec![0u8; 16];
    physical[4..8].copy_from_slice(&2i32.to_ne_bytes());
    assert_eq!(parse_link_entry(&physical).unwrap().kind, "");
    assert_eq!(parse_link_entry(&[0u8; 8]), None);
    // address: IFA_LOCAL over IFA_ADDRESS (point-to-point), IFA_FLAGS over the header's byte
    let mut a = vec![AF_INET, 32, IFA_F_SECONDARY as u8, 0, 0, 0, 0, 0];
    a[4..8].copy_from_slice(&3u32.to_ne_bytes());
    let mut ppp = a.clone();
    ppp.extend(attr(1, &[10, 0, 0, 2]));
    ppp.extend(attr(2, &[10, 0, 0, 1]));
    ppp.extend(attr(8, &0u32.to_ne_bytes()));
    assert_eq!(parse_interface_address(&ppp, AF_INET), Some(addr(3, "10.0.0.1", 0, 0)));
    let mut only_address = a.clone();
    only_address.extend(attr(1, &[10, 0, 0, 2]));
    assert_eq!(parse_interface_address(&only_address, AF_INET), Some(addr(3, "10.0.0.2", 0, IFA_F_SECONDARY)));
    assert_eq!(parse_interface_address(&a, AF_INET), None, "no address");
    assert_eq!(parse_interface_address(&only_address, AF_INET6), None, "other family");
    // RouteGet
    let (m, dst) = route_get_request(public_route_destination(AF_INET));
    assert_eq!((m[0], m[1]), (AF_INET, 32));
    assert_eq!(u32::from_ne_bytes(m[8..12].try_into().unwrap()), 0x1000, "RTM_F_LOOKUP_TABLE");
    assert_eq!(dst, vec![1, 1, 1, 1]);
    let (m, dst) = route_get_request(public_route_destination(AF_INET6));
    assert_eq!((m[0], m[1]), (AF_INET6, 128));
    assert_eq!(IpAddr::from(<[u8; 16]>::try_from(dst.as_slice()).unwrap()), ip("2606:4700:4700::1111"));
    let mut answer = vec![0u8; 12];
    answer.extend(attr(4, &9u32.to_ne_bytes()));
    assert_eq!(route_get_link_index(&answer), 9);
    assert_eq!(route_get_link_index(&[0u8; 12]), 0);
}

/// IR13 (privileged) — redirect_route_integration_test.go:32-110 in a throwaway network namespace.
#[test]
#[ignore]
fn ir13_interface_routes_in_netns() {
    use crate::redirect_route_netlink::NetlinkRouteSet;
    if std::env::var("KITE_EBPF_PRIV").as_deref() != Ok("1") {
        eprintln!("skipped: set KITE_EBPF_PRIV=1 (root)");
        return;
    }
    std::thread::spawn(|| {
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0, "unshare: {}", std::io::Error::last_os_error());
        let ip_cmd = |args: &[&str]| {
            let s = std::process::Command::new("ip").args(args).status().unwrap();
            assert!(s.success(), "ip {args:?}");
        };
        ip_cmd(&["link", "set", "lo", "up"]);
        ip_cmd(&["link", "add", "kite-ir0", "type", "veth", "peer", "name", "kite-ir1"]);
        ip_cmd(&["addr", "add", "198.18.7.1/24", "dev", "kite-ir0"]);
        ip_cmd(&["link", "set", "kite-ir0", "up"]);
        ip_cmd(&["link", "set", "kite-ir1", "up"]);
        let mut ops = NetlinkRouteSet;
        let prefix = Prefix::must("127.64.0.0/10");
        let mut set = LocalRouteSet::new(&mut ops, &[prefix]).unwrap();
        let (changed, err) = set.reconcile_interface_routes(&mut ops);
        assert!(changed && err.is_none(), "{err:?}");
        let lo = ops.loopback_index().unwrap();
        let routes = ops.local_protocol_routes(AF_INET).unwrap();
        assert!(
            routes.iter().any(|r| r.link_index == lo && r.priority == 0 && r.src == Some(ip("127.0.0.1"))),
            "{routes:?}"
        );
        assert!(
            routes.iter().any(|r| r.link_index != lo
                && r.src == Some(ip("198.18.7.1"))
                && r.priority == BASE + r.link_index as u32),
            "{routes:?}"
        );
        let (changed, err) = set.reconcile_interface_routes(&mut ops);
        assert!(!changed && err.is_none(), "an unchanged network only reads: {err:?}");
        set.close(&mut ops).unwrap();
        assert!(set.is_closed());
        assert!(ops.local_protocol_routes(AF_INET).unwrap().is_empty());
    })
    .join()
    .unwrap();
}
