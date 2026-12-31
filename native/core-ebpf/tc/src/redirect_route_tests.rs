//! Tests of `redirect_route.rs` (RR1–RR9) against sing-ebpf @57b271b `internal/core`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};

use super::*;

const LO: i32 = 1;
const ETH: i32 = 2;

fn p(s: &str) -> Prefix {
    Prefix::must(s)
}

fn nl(errno: i32, msg: &str) -> NlError {
    NlError { errno: Some(errno), message: msg.into() }
}

fn loopback_route(prefix: &str) -> RouteEntry {
    let dst = p(prefix);
    RouteEntry {
        family: candidate_family(&dst).unwrap(),
        table: RT_TABLE_LOCAL,
        route_type: RTN_LOCAL,
        protocol: LOOPBACK_ROUTE_PROTOCOL,
        scope: RT_SCOPE_HOST,
        dst: Some(dst),
        has_dst_attr: true,
        link_index: LO,
        ..Default::default()
    }
}

/// Shared kernel state of the fake: routes per family, addresses, live user slots per prefix.
#[derive(Default)]
struct World {
    routes: Vec<RouteEntry>,
    addresses: Vec<AddressEntry>,
    /// prefix → number of live users held by *other* instances.
    others: HashMap<Prefix, usize>,
    /// prefix → slots held by this fake (acquire_user_slot without release).
    held: HashMap<Prefix, usize>,
    del_fail: Option<NlError>,
    add_fail: Option<NlError>,
    slot_fail: bool,
    log: Vec<String>,
}

#[derive(Clone, Default)]
struct Fake(Arc<StdMutex<World>>);

struct Slot(Arc<StdMutex<World>>, Prefix);
impl Drop for Slot {
    fn drop(&mut self) {
        let mut w = self.0.lock().unwrap();
        *w.held.get_mut(&self.1).unwrap() -= 1;
    }
}

impl Fake {
    fn w(&self) -> std::sync::MutexGuard<'_, World> {
        self.0.lock().unwrap()
    }
}

impl RedirectRouteSys for Fake {
    type Slot = Slot;
    type Mutex = ();
    fn loopback_index(&mut self) -> Result<i32, String> {
        Ok(LO)
    }
    fn acquire_mutex(&mut self) -> Result<(), String> {
        self.w().log.push("mutex".into());
        Ok(())
    }
    fn acquire_user_slot(&mut self, prefix: &Prefix) -> Result<Slot, String> {
        let mut w = self.w();
        if w.slot_fail {
            return Err("every sing-ebpf instance slot is in use".into());
        }
        *w.held.entry(prefix.masked()).or_default() += 1;
        Ok(Slot(self.0.clone(), prefix.masked()))
    }
    fn acquire_dead_user_slots(&mut self, prefix: &Prefix) -> Result<Vec<Slot>, String> {
        let mut w = self.w();
        let live = w.others.get(prefix).copied().unwrap_or(0) + w.held.get(prefix).copied().unwrap_or(0);
        let dead = MAX_INSTANCE_SLOTS - live;
        *w.held.entry(*prefix).or_default() += dead;
        Ok((0..dead).map(|_| Slot(self.0.clone(), *prefix)).collect())
    }
    fn addresses(&mut self, family: u8) -> Result<Vec<AddressEntry>, String> {
        Ok(self.w().addresses.iter().filter(|a| candidate_family(&a.prefix) == Some(family)).copied().collect())
    }
    fn routes(&mut self, family: u8, table: u32, protocol: u8) -> Result<Vec<RouteEntry>, String> {
        Ok(self
            .w()
            .routes
            .iter()
            .filter(|r| {
                r.family == family && (table == 0 || r.table == table) && (protocol == 0 || r.protocol == protocol)
            })
            .cloned()
            .collect())
    }
    fn route_add(&mut self, route: &RouteEntry) -> Result<(), NlError> {
        let mut w = self.w();
        if let Some(e) = w.add_fail.take() {
            return Err(e);
        }
        w.log.push(format!("add {}", route.dst.unwrap()));
        w.routes.push(route.clone());
        Ok(())
    }
    fn route_del(&mut self, route: &RouteEntry) -> Result<(), NlError> {
        let mut w = self.w();
        if let Some(e) = w.del_fail.clone() {
            return Err(e);
        }
        w.log.push(format!("del {} proto {}", route.dst.unwrap(), route.protocol));
        let before = w.routes.len();
        w.routes.retain(|r| r != route);
        if w.routes.len() == before {
            return Err(nl(libc::ESRCH, "no such process"));
        }
        Ok(())
    }
}

fn attr(t: u16, d: &[u8]) -> Vec<u8> {
    let mut v = ((4 + d.len()) as u16).to_ne_bytes().to_vec();
    v.extend_from_slice(&t.to_ne_bytes());
    v.extend_from_slice(d);
    while v.len() % 4 != 0 {
        v.push(0);
    }
    v
}

/// RR1: netlink_dump.go:245-286.
#[test]
fn rr1_parse_route_entry() {
    let mut m = vec![AF_INET, 9, 0, 0, 255, LOOPBACK_ROUTE_PROTOCOL, RT_SCOPE_HOST, RTN_LOCAL, 0, 0, 0, 0];
    m.extend(attr(RTA_DST, &[127, 200, 0, 0]));
    m.extend(attr(RTA_OIF, &1u32.to_ne_bytes()));
    m.extend(attr(RTA_PRIORITY, &7u32.to_ne_bytes()));
    let r = parse_route_entry(&m).unwrap();
    assert_eq!(r.dst, Some(p("127.128.0.0/9")));
    assert!(r.has_dst_attr && !r.has_nexthop);
    assert_eq!((r.table, r.link_index, r.priority, r.protocol), (255, 1, 7, LOOPBACK_ROUTE_PROTOCOL));
    // RTA_TABLE over the header byte; gateway remembered; source parsed
    let mut m2 = vec![AF_INET, 0, 0, 0, 252, 3, 0, 1, 0, 0, 0, 0];
    m2.extend(attr(RTA_TABLE, &1000u32.to_ne_bytes()));
    m2.extend(attr(RTA_GATEWAY, &[10, 0, 0, 1]));
    m2.extend(attr(RTA_PREFSRC, &[10, 0, 0, 2]));
    let r2 = parse_route_entry(&m2).unwrap();
    assert_eq!(r2.table, 1000);
    assert_eq!(r2.dst, Some(p("0.0.0.0/0")), "zero length = the family's default");
    assert!(r2.has_nexthop && !r2.has_dst_attr);
    assert_eq!(r2.pref_src, Some("10.0.0.2".parse().unwrap()));
    // a non-zero length without RTA_DST is invalid; cloned skipped; short skipped
    let m3 = vec![AF_INET6, 64, 0, 0, 254, 3, 0, 1, 0, 0, 0, 0];
    assert_eq!(parse_route_entry(&m3).unwrap().dst, None);
    let mut m4 = m3.clone();
    m4[8..12].copy_from_slice(&RTM_F_CLONED.to_ne_bytes());
    assert!(parse_route_entry(&m4).is_none());
    assert!(parse_route_entry(&m3[..8]).is_none());
}

/// RR1 (addresses): netlink_dump.go:300-342 — IFA_ADDRESS, else IFA_LOCAL; other families skipped.
#[test]
fn rr1_parse_address_entry() {
    let mut m = vec![AF_INET, 24, 0, 0];
    m.extend_from_slice(&2u32.to_ne_bytes());
    m.extend(attr(IFA_LOCAL, &[192, 168, 1, 5]));
    let a = parse_address_entry(&m, AF_INET).unwrap();
    assert_eq!((a.link_index, a.prefix), (2, p("192.168.1.5/24")));
    assert!(parse_address_entry(&m, AF_INET6).is_none());
    m.extend(attr(IFA_ADDRESS, &[192, 168, 1, 1]));
    assert_eq!(parse_address_entry(&m, AF_INET).unwrap().prefix, p("192.168.1.1/24"));
}

/// RR2: redirect_route_conflict.go:17-66.
#[test]
fn rr2_conflicts() {
    let pre = p("127.128.0.0/9");
    // lo's IPv4 address (127.0.0.1/8) overlaps but is skipped
    let lo_addr = AddressEntry { link_index: LO, prefix: p("127.0.0.1/8") };
    assert!(redirect_route_conflict(LO, &pre, &[lo_addr], &[]).is_ok());
    let eth = AddressEntry { link_index: ETH, prefix: p("127.200.0.1/16") };
    assert_eq!(
        redirect_route_conflict(LO, &pre, &[eth], &[]).unwrap_err(),
        "eBPF redirect address 127.128.0.0/9 conflicts with interface address 127.200.0.0/16"
    );
    // routes: lo skipped for IPv4, short routes skipped, own loopback route adopted, others conflict
    let mut own = loopback_route("127.128.0.0/9");
    own.link_index = ETH;
    own.protocol = LOCAL_ROUTE_PROTOCOL;
    let default = RouteEntry { family: AF_INET, dst: Some(p("0.0.0.0/0")), link_index: ETH, ..Default::default() };
    let other = RouteEntry {
        family: AF_INET,
        dst: Some(p("127.192.0.0/10")),
        link_index: ETH,
        route_type: 1,
        ..Default::default()
    };
    assert!(redirect_route_conflict(LO, &pre, &[], &[own.clone(), default.clone()]).is_ok());
    assert_eq!(
        redirect_route_conflict(LO, &pre, &[], &[own, default, other]).unwrap_err(),
        "eBPF redirect address 127.128.0.0/9 conflicts with route 127.192.0.0/10"
    );
    // IPv6: lo is not skipped and /7 is the minimum
    let v6 = p("fd7f:5a4e:3d2c:1b0a::/64");
    let ula = RouteEntry { family: AF_INET6, dst: Some(p("fc00::/7")), link_index: LO, ..Default::default() };
    assert!(redirect_route_conflict(LO, &v6, &[], &[ula]).is_err());
    let lo6 = AddressEntry { link_index: LO, prefix: p("fd7f:5a4e:3d2c:1b0a::1/128") };
    assert!(redirect_route_conflict(LO, &v6, &[lo6], &[]).is_err());
}

/// RR3: redirect_route_conflict.go:70-82.
#[test]
fn rr3_local_route_exists() {
    let pre = p("127.128.0.0/9");
    let lo8 = loopback_route("127.0.0.0/8");
    assert!(local_route_exists_in(&pre, &[lo8.clone()]));
    let mut iface = loopback_route("127.128.0.0/9");
    iface.protocol = LOCAL_ROUTE_PROTOCOL;
    assert!(!local_route_exists_in(&pre, &[iface]), "interface routes do not count");
    let narrower = loopback_route("127.128.0.0/10");
    assert!(!local_route_exists_in(&pre, &[narrower]));
}

/// RR4: redirect_route.go:269-300.
#[test]
fn rr4_add_local_route() {
    let mut f = Fake::default();
    let (r, owned) = add_local_route(&mut f, LO, &p("127.128.0.1/9")).unwrap();
    assert!(owned);
    assert_eq!(r, loopback_route("127.128.0.0/9"));
    // now it exists: adopted, not owned, nothing added
    let (_, owned) = add_local_route(&mut f, LO, &p("127.128.0.0/9")).unwrap();
    assert!(!owned);
    assert_eq!(f.w().log.iter().filter(|l| l.starts_with("add")).count(), 1);
    // add failure text
    let mut g = Fake::default();
    g.w().add_fail = Some(nl(libc::EPERM, "operation not permitted"));
    assert_eq!(
        add_local_route(&mut g, LO, &p("127.128.0.0/9")).unwrap_err(),
        "add local route for 127.128.0.0/9: operation not permitted"
    );
    // EEXIST with no local route after the re-check is still an error
    g.w().add_fail = Some(nl(libc::EEXIST, "file exists"));
    assert!(add_local_route(&mut g, LO, &p("127.128.0.0/9")).unwrap_err().ends_with("file exists"));
    // invalid family (4in6)
    assert_eq!(
        add_local_route(&mut g, LO, &p("::ffff:127.128.0.0/105")).unwrap_err(),
        "invalid eBPF redirect prefix: ::ffff:127.128.0.0/105"
    );
}

/// RR5: redirect_route_reclaim.go:73-96, redirect_route_interface.go:28-33.
#[test]
fn rr5_is_redirect_route() {
    let r = loopback_route("127.128.0.0/9");
    assert!(is_redirect_route(&r, LO));
    assert!(!is_redirect_route(&RouteEntry { priority: 5, ..r.clone() }, LO), "IPv4 loopback route has priority 0");
    assert!(!is_redirect_route(&RouteEntry { scope: 0, ..r.clone() }, LO));
    assert!(!is_redirect_route(&RouteEntry { has_nexthop: true, ..r.clone() }, LO));
    assert!(!is_redirect_route(&RouteEntry { link_index: ETH, ..r.clone() }, LO));
    assert!(!is_redirect_route(&RouteEntry { protocol: 3, ..r.clone() }, LO));
    let v6 = RouteEntry { scope: 0, priority: 1024, ..loopback_route("fd7f:5a4e:3d2c:1b0a::/64") };
    assert!(is_redirect_route(&v6, LO), "IPv6: no scope, default metric");
    let iface = RouteEntry {
        protocol: LOCAL_ROUTE_PROTOCOL,
        link_index: ETH,
        pref_src: Some("10.0.0.2".parse().unwrap()),
        priority: LOCAL_ROUTE_INTERFACE_PRIORITY_BASE + ETH as u32,
        ..r.clone()
    };
    assert!(is_redirect_route(&iface, LO));
    assert!(!is_redirect_route(&RouteEntry { priority: 1, ..iface }, LO));
    assert_eq!(local_interface_route_priority(LO, LO), 0);
    assert_eq!(redirect_route_user_base(&p("127.128.0.1/9")), "@sing-ebpf-redirect-route/127.128.0.0/9");
}

/// RR6 + RR7: redirect_route.go:91-117, :135-252 — the last user removes the routes and releases.
#[test]
fn rr6_rr7_new_and_close_last_user() {
    let f = Fake::default();
    let set = LocalRouteSet::new(&[p("127.128.0.0/9"), p("fd7f:5a4e:3d2c:1b0a::/64")], f.clone()).unwrap();
    assert_eq!(f.w().routes.len(), 2);
    assert_eq!(f.w().held[&p("127.128.0.0/9")], 1);
    assert!(!set.is_closed());
    set.close().unwrap();
    assert!(set.is_closed());
    assert!(f.w().routes.is_empty());
    assert_eq!(f.w().held[&p("127.128.0.0/9")], 0);
    // closing again is a no-op
    set.close().unwrap();
}

/// RR7: a prefix another live instance uses keeps its routes (handed over).
#[test]
fn rr7_shared_prefix_keeps_routes() {
    let f = Fake::default();
    let set = LocalRouteSet::new(&[p("127.128.0.0/9")], f.clone()).unwrap();
    f.w().others.insert(p("127.128.0.0/9"), 1);
    set.close().unwrap();
    assert!(set.is_closed());
    assert_eq!(f.w().routes.len(), 1, "left to the other user");
}

/// RR7: the last user also removes routes another set left (adopted, not owned).
#[test]
fn rr7_last_user_removes_adopted_routes() {
    let f = Fake::default();
    f.w().routes.push(loopback_route("127.128.0.0/9"));
    let set = LocalRouteSet::new(&[p("127.128.0.0/9")], f.clone()).unwrap();
    assert!(!f.w().log.iter().any(|l| l.starts_with("add")), "adopted");
    set.close().unwrap();
    assert!(f.w().routes.is_empty());
}

/// RR7: a failed removal keeps the prefix owned and the users held; a later close retries.
#[test]
fn rr7_failed_removal_is_retried() {
    let f = Fake::default();
    let set = LocalRouteSet::new(&[p("127.128.0.0/9")], f.clone()).unwrap();
    f.w().del_fail = Some(nl(libc::EPERM, "operation not permitted"));
    assert_eq!(set.close().unwrap_err(), "remove local route for 127.128.0.0/9: operation not permitted");
    assert!(!set.is_closed());
    f.w().del_fail = None;
    set.close().unwrap();
    assert!(set.is_closed());
}

/// RR6: a failure part way closes what was set up and joins the error.
#[test]
fn rr6_failure_rolls_back() {
    let f = Fake::default();
    // the IPv6 prefix conflicts with an interface address
    f.w().addresses.push(AddressEntry { link_index: ETH, prefix: p("fd7f:5a4e:3d2c:1b0a::5/64") });
    let err = LocalRouteSet::new(&[p("127.128.0.0/9"), p("fd7f:5a4e:3d2c:1b0a::/64")], f.clone()).err().unwrap();
    assert_eq!(
        err,
        "eBPF redirect address fd7f:5a4e:3d2c:1b0a::/64 conflicts with interface address fd7f:5a4e:3d2c:1b0a::/64"
    );
    assert!(f.w().routes.is_empty(), "the IPv4 route was removed");
    assert!(f.w().held.values().all(|&n| n == 0), "user slots released");
    // slot failure text
    let g = Fake::default();
    g.w().slot_fail = true;
    assert_eq!(
        LocalRouteSet::new(&[p("127.128.0.0/9")], g).err().unwrap(),
        "lock eBPF redirect prefix 127.128.0.0/9: every sing-ebpf instance slot is in use"
    );
}

/// RR8 + RR9: redirect_route_reclaim.go:25-71 — only prefixes without a live user lose their
/// routes; foreign local routes are left alone.
#[test]
fn rr8_reclaim() {
    let mut f = Fake::default();
    f.w().routes.push(loopback_route("127.128.0.0/9"));
    f.w().routes.push(loopback_route("fd7f:5a4e:3d2c:1b0a::/64"));
    let foreign = RouteEntry { protocol: 2, ..loopback_route("127.0.0.0/8") };
    f.w().routes.push(foreign.clone());
    f.w().others.insert(p("fd7f:5a4e:3d2c:1b0a::/64"), 1);
    reclaim_redirect_routes(&mut f).unwrap();
    let routes = f.w().routes.clone();
    assert_eq!(routes.len(), 2);
    assert!(routes.contains(&foreign));
    assert!(routes.iter().any(|r| r.dst == Some(p("fd7f:5a4e:3d2c:1b0a::/64"))));
    assert!(f.w().held.values().all(|&n| n == 0));
    // a removal failure is reported per prefix
    f.w().others.clear();
    f.w().del_fail = Some(nl(libc::EPERM, "operation not permitted"));
    assert_eq!(
        reclaim_redirect_routes(&mut f).unwrap_err(),
        "reclaim eBPF redirect routes of fd7f:5a4e:3d2c:1b0a::/64: operation not permitted"
    );
}

/// The add / del message and the dump selector (sagernet prepareRouteReq; netlink_dump.go:214-226).
#[test]
fn rr_messages() {
    let (m, a) = route_message(&loopback_route("127.128.0.0/9"));
    assert_eq!(&m[..8], &[AF_INET, 9, 0, 0, 255, LOOPBACK_ROUTE_PROTOCOL, RT_SCOPE_HOST, RTN_LOCAL]);
    assert_eq!(a, vec![(RTA_DST, vec![127, 128, 0, 0]), (RTA_OIF, 1u32.to_ne_bytes().to_vec())]);
    let (h, a) = route_dump_request(AF_INET6, RT_TABLE_LOCAL, LOCAL_ROUTE_PROTOCOL);
    assert_eq!((h[0], h[4], h[5]), (AF_INET6, 255, LOCAL_ROUTE_PROTOCOL));
    assert!(a.is_empty());
    let (h, a) = route_dump_request(AF_INET, 1000, 0);
    assert_eq!(h[4], 0);
    assert_eq!(a, vec![(RTA_TABLE, 1000)]);
}

/// The join of sing `E.Errors`.
#[test]
fn rr_join() {
    assert_eq!(join([None, None]), None);
    assert_eq!(join([Some("a".into()), Some("a".into())]), Some("a".into()));
    assert_eq!(join([Some("a".into()), None, Some("b".into())]), Some("(a | b)".into()));
}

/// RR4–RR8 over the kernel's local table: the IPv4 prefix is already local through lo's
/// 127.0.0.0/8 (adopted, nothing added); the IPv6 one gets a protocol-84 route that a held set
/// keeps through a reclaim, its close removes, and a reclaim removes once its set is gone without
/// closing.
#[test]
#[ignore = "privileged: KITE_EBPF_PRIV=1, root"]
fn rr_privileged_route_set_over_the_kernel() {
    if std::env::var("KITE_EBPF_PRIV").as_deref() != Ok("1") {
        return;
    }
    let v6 = p("fd7f:5a4e:3d2c:1b0f::/64");
    let mut sys = ProdRedirectRouteSys;
    let has = |sys: &mut ProdRedirectRouteSys| list_redirect_routes(sys, &[AF_INET6]).unwrap().contains_key(&v6);
    let set = LocalRouteSet::new(&[p("127.128.0.0/9"), v6], ProdRedirectRouteSys).expect("new");
    assert!(has(&mut sys), "IPv6 redirect route installed");
    assert!(!list_redirect_routes(&mut sys, &[AF_INET]).unwrap().contains_key(&p("127.128.0.0/9")), "IPv4 adopted");
    reclaim_redirect_routes(&mut sys).expect("reclaim while held");
    assert!(has(&mut sys), "a live user keeps the route");
    set.close().expect("close");
    assert!(set.is_closed());
    assert!(!has(&mut sys), "the last user removed it");
    let leftover = LocalRouteSet::new(&[v6], ProdRedirectRouteSys).expect("new again");
    drop(leftover);
    assert!(has(&mut sys), "an unclosed set leaves its route");
    reclaim_redirect_routes(&mut sys).expect("reclaim");
    assert!(!has(&mut sys), "reclaimed once no user is alive");
}
