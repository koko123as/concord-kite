//! Behaviour list of [`super`] (RS1-RS11), sing-ebpf @57b271b `internal/core/redirect_route.go`,
//! `redirect_route_conflict.go` and `redirect_route_reclaim.go`.

use std::net::IpAddr;

use core_ebpf_config::Prefix;

use super::*;
use crate::redirect_route::{AF_INET, AF_INET6};

const LO: i32 = 1;
const ETH: i32 = 2;

fn p(s: &str) -> Prefix {
    Prefix::must(s)
}

fn dst(s: &str) -> Option<(IpAddr, u8)> {
    let q = p(s);
    Some((q.addr(), q.bits()))
}

fn route(link: i32, d: &str, table: u32, route_type: u8, protocol: u8) -> RouteView {
    let q = p(d);
    RouteView {
        family: if q.is_4() { AF_INET } else { AF_INET6 },
        link_index: link,
        dst: dst(d),
        scope: libc::RT_SCOPE_HOST,
        table,
        route_type,
        protocol,
        ..Default::default()
    }
}

const LOCAL: u32 = libc::RT_TABLE_LOCAL as u32;
const MAIN: u32 = libc::RT_TABLE_MAIN as u32;

#[derive(Default)]
struct Fake {
    addresses: Vec<AddressEntry>,
    routes: Vec<RouteView>,
    /// errno a route_add returns once, adding nothing (EEXIST: someone else added `added_by_other`).
    add_errno: Option<i32>,
    added_by_other: Option<RouteView>,
    /// route_del fails with this errno for routes of this destination.
    del_fail: Option<(Option<(IpAddr, u8)>, i32)>,
    del_missing_ok: bool,
    slot_fail: Option<Prefix>,
    shared: Vec<Prefix>,
    lock_fail: bool,
    address_fail: bool,
    route_fail: bool,
    held: Vec<Prefix>,
    released: usize,
    log: Vec<String>,
}

impl RouteSetOps for Fake {
    type Slot = Prefix;
    type Guard = ();
    fn loopback_index(&mut self) -> Result<i32, String> {
        Ok(LO)
    }
    fn lock(&mut self) -> Result<(), String> {
        self.log.push("lock".into());
        if self.lock_fail {
            Err("timeout".into())
        } else {
            Ok(())
        }
    }
    fn addresses(&mut self, family: u8) -> Result<Vec<AddressEntry>, String> {
        if self.address_fail {
            return Err("dump".into());
        }
        Ok(self.addresses.iter().filter(|a| (a.prefix.is_4()) == (family == AF_INET)).copied().collect())
    }
    fn routes(&mut self, family: u8, table: Option<u32>, protocol: Option<u8>) -> Result<Vec<RouteView>, String> {
        if self.route_fail {
            return Err("dump".into());
        }
        Ok(self
            .routes
            .iter()
            .filter(|r| {
                r.family == family && table.map_or(true, |t| r.table == t) && protocol.map_or(true, |x| r.protocol == x)
            })
            .copied()
            .collect())
    }
    fn route_add(&mut self, route: &RouteView) -> Result<(), NlError> {
        if let Some(errno) = self.add_errno.take() {
            if let Some(other) = self.added_by_other.take() {
                self.routes.push(other);
            }
            return Err(NlError::new(Some(errno), "file exists"));
        }
        self.log.push(format!("add {:?}", route.dst));
        self.routes.push(*route);
        Ok(())
    }
    fn route_del(&mut self, route: &RouteView) -> Result<(), NlError> {
        if let Some((d, errno)) = self.del_fail {
            if d == route.dst {
                return Err(NlError::new(Some(errno), "busy"));
            }
        }
        self.log.push(format!("del {:?} proto {}", route.dst, route.protocol));
        let before = self.routes.len();
        self.routes.retain(|r| r != route);
        if before == self.routes.len() && !self.del_missing_ok {
            return Err(NlError::new(Some(libc::ESRCH), "no such process"));
        }
        Ok(())
    }
    fn acquire_user(&mut self, prefix: &Prefix) -> Result<Prefix, String> {
        if self.slot_fail == Some(*prefix) {
            return Err("instance slots exhausted".into());
        }
        self.held.push(*prefix);
        Ok(*prefix)
    }
    fn has_other_users(&mut self, prefix: &Prefix) -> Result<bool, String> {
        Ok(self.shared.contains(prefix))
    }
    fn release_users(&mut self, users: Vec<Prefix>) -> Result<(), String> {
        self.released += users.len();
        self.held.retain(|h| !users.contains(h));
        Ok(())
    }
}

/// RS1 — redirect_route_conflict.go:16-34
#[test]
fn rs1_interface_address_conflict() {
    let mut f = Fake::default();
    f.addresses = vec![
        AddressEntry { link_index: LO, prefix: p("198.18.0.1/15") },
        AddressEntry { link_index: ETH, prefix: p("198.18.3.4/24") },
        AddressEntry { link_index: ETH, prefix: p("198.18.200.4/24") },
    ];
    let err = check_redirect_route_conflict(&mut f, LO, AF_INET, &p("198.18.0.0/16")).unwrap_err();
    assert_eq!(err, "eBPF redirect address 198.18.0.0/16 conflicts with interface address 198.18.200.0/24");
    // A loopback address alone does not conflict for IPv4 ...
    f.addresses.truncate(1);
    check_redirect_route_conflict(&mut f, LO, AF_INET, &p("198.18.0.0/16")).unwrap();
    // ... but does for IPv6.
    f.addresses = vec![AddressEntry { link_index: LO, prefix: p("fd00::1/64") }];
    let err = check_redirect_route_conflict(&mut f, LO, AF_INET6, &p("fd00::/64")).unwrap_err();
    assert_eq!(err, "eBPF redirect address fd00::/64 conflicts with interface address fd00::/64");
}

/// RS2 — redirect_route_conflict.go:35-65
#[test]
fn rs2_route_conflict_and_skips() {
    let mut f = Fake::default();
    let prefix = p("198.18.0.0/16");
    f.routes = vec![
        route(LO, "198.0.0.0/8", MAIN, libc::RTN_UNICAST, 4), // loopback, IPv4: skipped
        route(ETH, "0.0.0.0/0", MAIN, libc::RTN_UNICAST, 4),  // default route: skipped
        route(ETH, "192.0.0.0/7", MAIN, libc::RTN_UNICAST, 4), // shorter than /8: skipped
        route(ETH, "198.18.0.0/16", LOCAL, libc::RTN_LOCAL, 83), // interface route of it: skipped
    ];
    check_redirect_route_conflict(&mut f, LO, AF_INET, &prefix).unwrap();
    f.routes.push(route(ETH, "198.18.4.0/24", 200, libc::RTN_UNICAST, 4));
    f.routes.push(route(ETH, "198.18.5.0/24", MAIN, libc::RTN_UNICAST, 4));
    let err = check_redirect_route_conflict(&mut f, LO, AF_INET, &prefix).unwrap_err();
    assert_eq!(err, "eBPF redirect address 198.18.0.0/16 conflicts with route 198.18.4.0/24");
    // The same local destination with another protocol off the loopback conflicts.
    f.routes = vec![route(ETH, "198.18.0.0/16", LOCAL, libc::RTN_LOCAL, 2)];
    assert!(check_redirect_route_conflict(&mut f, LO, AF_INET, &prefix).is_err());
    // IPv6: /7 is long enough, and the loopback is not skipped except for its own local route.
    let v6 = p("fdfe:dcba:9876::/64");
    f.routes = vec![route(LO, "fdfe:dcba:9876::/64", LOCAL, libc::RTN_LOCAL, 84)];
    check_redirect_route_conflict(&mut f, LO, AF_INET6, &v6).unwrap();
    f.routes = vec![route(LO, "fc00::/7", MAIN, libc::RTN_UNREACHABLE, 4)];
    let err = check_redirect_route_conflict(&mut f, LO, AF_INET6, &v6).unwrap_err();
    assert_eq!(err, "eBPF redirect address fdfe:dcba:9876::/64 conflicts with route fc00::/7");
    f.routes = vec![route(LO, "f800::/6", MAIN, libc::RTN_UNREACHABLE, 4)];
    check_redirect_route_conflict(&mut f, LO, AF_INET6, &v6).unwrap();
}

/// RS3 — redirect_route_conflict.go:27-28, 59-60
#[test]
fn rs3_dump_errors_wrapped() {
    let mut f = Fake { address_fail: true, ..Default::default() };
    let err = check_redirect_route_conflict(&mut f, LO, AF_INET, &p("198.18.0.0/16")).unwrap_err();
    assert_eq!(err, "list interface addresses for eBPF redirect route: dump");
    let mut f = Fake { route_fail: true, ..Default::default() };
    let err = check_redirect_route_conflict(&mut f, LO, AF_INET, &p("198.18.0.0/16")).unwrap_err();
    assert_eq!(err, "list routes for eBPF redirect address: dump");
}

/// RS4 — redirect_route_conflict.go:70-83
#[test]
fn rs4_local_route_exists() {
    let mut f = Fake::default();
    let prefix = p("198.18.0.0/16");
    f.routes = vec![
        route(ETH, "198.18.0.0/16", LOCAL, libc::RTN_LOCAL, 83), // interface route: not counted
        route(LO, "198.18.0.0/16", MAIN, libc::RTN_LOCAL, 2),    // not the local table
        route(LO, "198.18.0.0/24", LOCAL, libc::RTN_LOCAL, 2),   // narrower
    ];
    assert!(!local_route_exists(&mut f, AF_INET, &prefix).unwrap());
    f.routes.push(route(LO, "198.0.0.0/8", LOCAL, libc::RTN_LOCAL, 2));
    assert!(local_route_exists(&mut f, AF_INET, &prefix).unwrap());
}

/// RS5 — redirect_route.go:48-83
#[test]
fn rs5_select_prefix() {
    let mut f = Fake::default();
    f.routes = vec![route(ETH, "198.18.0.0/24", MAIN, libc::RTN_UNICAST, 4)];
    let candidates = [p("198.18.0.0/16"), p("198.19.0.0/16"), p("100.64.0.0/16")];
    let excluded = [p("198.19.0.0/16")];
    assert_eq!(select_redirect_prefix(&mut f, AF_INET, &candidates, &excluded).unwrap(), p("100.64.0.0/16"));
    let err = select_redirect_prefix(&mut f, AF_INET, &candidates[..2], &excluded).unwrap_err();
    assert_eq!(
        err,
        "(eBPF redirect address 198.18.0.0/16 conflicts with route 198.18.0.0/24 | \
         eBPF redirect address 198.19.0.0/16 conflicts with excluded range 198.19.0.0/16)"
    );
    let err = select_redirect_prefix(&mut f, AF_INET, &[p("fd00::/64")], &[]).unwrap_err();
    assert_eq!(err, "redirect prefix address family mismatch: fd00::/64");
    let err = select_redirect_prefix(&mut f, AF_INET, &[], &[]).unwrap_err();
    assert_eq!(err, "no redirect prefix candidates");
}

/// RS6 — redirect_route.go:263-299
#[test]
fn rs6_add_local_route() {
    let mut f = Fake::default();
    let prefix = p("198.18.0.1/16");
    let (r, owned) = add_local_route(&mut f, LO, &prefix).unwrap();
    assert!(owned);
    assert_eq!(r.dst, dst("198.18.0.0/16"));
    assert_eq!(r.protocol, 84);
    // Now it exists: used, not owned, nothing added.
    let (_, owned) = add_local_route(&mut f, LO, &prefix).unwrap();
    assert!(!owned);
    assert_eq!(f.log.iter().filter(|l| l.starts_with("add")).count(), 1);
    // EEXIST with a local route someone else added meanwhile: not owned.
    let mut f = Fake {
        add_errno: Some(libc::EEXIST),
        added_by_other: Some(route(LO, "198.18.0.0/16", LOCAL, libc::RTN_LOCAL, 2)),
        ..Default::default()
    };
    assert!(!add_local_route(&mut f, LO, &prefix).unwrap().1);
    // EEXIST without one, or any other errno: the add error.
    let mut f = Fake { add_errno: Some(libc::EEXIST), ..Default::default() };
    assert_eq!(add_local_route(&mut f, LO, &prefix).unwrap_err(), "add local route for 198.18.0.1/16: file exists");
    let mut f = Fake { add_errno: Some(libc::EPERM), ..Default::default() };
    assert!(add_local_route(&mut f, LO, &prefix).is_err());
    // Invalid prefix; conflict.
    let mut f = Fake::default();
    assert_eq!(
        add_local_route(&mut f, LO, &p("::ffff:1.2.3.0/120")).unwrap_err(),
        "invalid eBPF redirect prefix: ::ffff:1.2.3.0/120"
    );
    f.routes = vec![route(ETH, "198.18.9.0/24", MAIN, libc::RTN_UNICAST, 4)];
    assert!(add_local_route(&mut f, LO, &prefix).unwrap_err().contains("conflicts with route"));
}

/// RS7 — redirect_route.go:90-115, 197-201
#[test]
fn rs7_new_set_and_undo() {
    let v4 = p("198.18.0.0/16");
    let v6 = p("fdfe:dcba:9876::/64");
    let mut f = Fake::default();
    let set = LocalRouteSet::new(&mut f, &[v4, v6]).unwrap();
    assert_eq!(set.prefixes(), &[v4, v6]);
    assert_eq!(set.owned_routes().len(), 2);
    assert_eq!(f.held, vec![v4, v6]);
    assert_eq!(f.log[0], "lock");
    // A slot failure on the second prefix undoes the first (its route removed, its slot released).
    let mut f = Fake { slot_fail: Some(v6), ..Default::default() };
    let err = LocalRouteSet::new(&mut f, &[v4, v6]).err().unwrap();
    assert_eq!(err, "lock eBPF redirect prefix fdfe:dcba:9876::/64: instance slots exhausted");
    assert!(f.routes.is_empty());
    assert!(f.held.is_empty());
    // A route failure on the first prefix releases its slot too.
    let mut f = Fake { add_errno: Some(libc::EPERM), ..Default::default() };
    assert!(LocalRouteSet::new(&mut f, &[v4]).is_err());
    assert!(f.held.is_empty());
    // The mutex failure is returned as is.
    let mut f = Fake { lock_fail: true, ..Default::default() };
    assert_eq!(LocalRouteSet::new(&mut f, &[v4]).err().unwrap(), "timeout");
}

/// RS8 — redirect_route.go:133-193, 204-214
#[test]
fn rs8_close_last_user_and_shared() {
    let v4 = p("198.18.0.0/16");
    let mut f = Fake::default();
    let mut set = LocalRouteSet::new(&mut f, &[v4]).unwrap();
    // Another instance's interface route of the prefix (protocol 83) is removed by the last user.
    let mut iface = route(ETH, "198.18.0.0/16", LOCAL, libc::RTN_LOCAL, 83);
    iface.src = Some(IpAddr::from([198, 18, 0, 1]));
    iface.priority = crate::redirect_route::local_interface_route_priority(ETH, LO);
    f.routes.push(iface);
    set.close(&mut f).unwrap();
    assert!(f.routes.is_empty());
    assert!(set.is_closed());
    // Shared: the routes stay and the set forgets them.
    let mut f = Fake::default();
    let mut set = LocalRouteSet::new(&mut f, &[v4]).unwrap();
    f.shared = vec![v4];
    set.close(&mut f).unwrap();
    assert_eq!(f.routes.len(), 1);
    assert!(set.is_closed());
    assert!(set.is_closing());
    assert_eq!(f.released, 1);
    // The close mutex failure.
    let mut f = Fake::default();
    let mut set = LocalRouteSet::new(&mut f, &[v4]).unwrap();
    f.lock_fail = true;
    assert_eq!(set.close(&mut f).unwrap_err(), "lock eBPF redirect routes: timeout");
    assert!(!set.is_closed());
}

/// RS8 — redirect_route.go:269-280 (localRouteExists adopts), 133-193: another instance's
/// loopback route (protocol 84) already covering the prefix is adopted, not owned, and the last
/// user still removes it with the prefix's redirect routes (moved here from the A3 duplicate
/// `rr7_last_user_removes_adopted_routes`, MIGRATION.md).
#[test]
fn rs8_last_user_removes_an_adopted_loopback_route() {
    let v4 = p("198.18.0.0/16");
    let mut f = Fake::default();
    f.routes.push(route(LO, "198.18.0.0/16", LOCAL, libc::RTN_LOCAL, crate::redirect_route::LOOPBACK_ROUTE_PROTOCOL));
    let mut set = LocalRouteSet::new(&mut f, &[v4]).unwrap();
    assert!(set.owned_routes().is_empty(), "adopted, not owned");
    assert!(!f.log.iter().any(|l| l.starts_with("add")), "{:?}", f.log);
    set.close(&mut f).unwrap();
    assert!(f.routes.is_empty());
    assert!(set.is_closed());
}

/// RS9 — redirect_route.go:117-123, 218-251
#[test]
fn rs9_failed_removal_retried() {
    let v4 = p("198.18.0.0/16");
    let mut f = Fake::default();
    let mut set = LocalRouteSet::new(&mut f, &[v4]).unwrap();
    f.del_fail = Some((dst("198.18.0.0/16"), libc::EBUSY));
    assert_eq!(set.close(&mut f).unwrap_err(), "remove local route for 198.18.0.0/16: busy");
    assert_eq!(set.owned_routes().len(), 1);
    assert_eq!(f.held, vec![v4]);
    assert!(!set.is_closed());
    f.del_fail = None;
    set.close(&mut f).unwrap();
    assert!(set.is_closed());
    assert!(f.held.is_empty());
    // A route already gone (ESRCH from the fake) counts as removed.
    let mut f = Fake::default();
    let mut set = LocalRouteSet::new(&mut f, &[v4]).unwrap();
    f.routes.clear();
    set.close(&mut f).unwrap();
    assert!(set.is_closed());
}

/// RS10 — redirect_route_reclaim.go:99-120
#[test]
fn rs10_list_redirect_routes() {
    let mut f = Fake::default();
    let mut iface = route(ETH, "198.18.0.0/16", LOCAL, libc::RTN_LOCAL, 83);
    iface.src = Some(IpAddr::from([198, 18, 0, 1]));
    iface.priority = crate::redirect_route::local_interface_route_priority(ETH, LO);
    f.routes = vec![
        iface,
        route(LO, "198.18.0.0/16", LOCAL, libc::RTN_LOCAL, 84),
        route(ETH, "198.19.0.0/16", LOCAL, libc::RTN_LOCAL, 84), // 84 off the loopback: not ours
        route(LO, "198.20.0.0/16", LOCAL, libc::RTN_LOCAL, 2),
        route(LO, "fdfe:dcba:9876::/64", LOCAL, libc::RTN_LOCAL, 84),
    ];
    let got = list_redirect_routes(&mut f, &[AF_INET]).unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].0, p("198.18.0.0/16"));
    assert_eq!(got[0].1.iter().map(|r| r.protocol).collect::<Vec<_>>(), vec![84, 83]);
    let got = list_redirect_routes(&mut f, &[AF_INET, AF_INET6]).unwrap();
    assert_eq!(got.len(), 2);
    let mut f = Fake { route_fail: true, ..Default::default() };
    assert_eq!(list_redirect_routes(&mut f, &[AF_INET]).unwrap_err(), "list eBPF redirect routes: dump");
}

/// RS11 — redirect_route.go:254-261, 141-143
#[test]
fn rs11_is_closed_and_repeat_close() {
    let mut f = Fake::default();
    let mut set = LocalRouteSet::new(&mut f, &[p("198.18.0.0/16")]).unwrap();
    assert!(!set.is_closed());
    set.close(&mut f).unwrap();
    assert!(set.is_closed());
    let locks = f.log.iter().filter(|l| *l == "lock").count();
    set.close(&mut f).unwrap();
    assert_eq!(f.log.iter().filter(|l| *l == "lock").count(), locks);
    let empty: LocalRouteSet<Prefix> = LocalRouteSet::new(&mut f, &[]).unwrap();
    assert!(empty.is_closed());
}
