//! sing-ebpf @57b271b `internal/core/redirect_route.go` (`NewLocalRouteSet`, `LocalRouteSet.Close` /
//! `IsClosed`, `addLocalRoute`), `redirect_route_conflict.go` (`checkRedirectRouteConflict`,
//! `localRouteExists`) and `redirect_route_reclaim.go` (`ReclaimRedirectRoutes`,
//! `isRedirectRoute`, `listRedirectRoutes`, `redirectPrefixHasOtherUsers`): the local-table routes
//! that make a redirect token prefix local, shared by every instance using the prefix through its
//! user slots, and reclaimed once no user is alive. sing-box `protocol/ebpf/redirect_route.go:39-64`
//! (`setupLocalRoutes` / `removeLocalRoutes`) drives them from the ext crate.
//!
//! Behaviour list (tests in `redirect_route_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | RR1 | route entry parse: cloned routes skipped; a zero-length destination is the family's /0 and a non-zero one without RTA_DST invalid; RTA_TABLE over the header; OIF, PRIORITY, PREFSRC; gateway / via / multipath / encap remembered | netlink_dump.go:245-286 |
//! | RR2 | conflict: an interface address (not lo for IPv4) overlapping the prefix — the last one — is `conflicts with interface address`; then the first route of any table (not lo for IPv4, at least /8 or /7, not this prefix's own local loopback / interface route) overlapping it is `conflicts with route` | redirect_route_conflict.go:17-66 |
//! | RR3 | `localRouteExists`: a local-table RTN_LOCAL route not of protocol 83 covering the prefix | redirect_route_conflict.go:70-82 |
//! | RR4 | `addLocalRoute`: invalid family error; conflict check; an existing local route is adopted (not owned); add (protocol 84, scope host, table local, lo); EEXIST re-checked; error `add local route for <p>: …` | redirect_route.go:269-300 |
//! | RR5 | `isRedirectRoute`: local table, RTN_LOCAL, no gateway / via / multipath / encap, a destination; IPv4 scope host; protocol 84 = lo, no source, IPv4 priority 0; protocol 83 = a source and priority `localInterfaceRoutePriority` | redirect_route_reclaim.go:73-96, redirect_route_interface.go:28-33 |
//! | RR6 | `NewLocalRouteSet`: loopback, mutex, per prefix a user slot (`lock eBPF redirect prefix <p>: …`) and the route; any failure closes what was set up and joins its error | redirect_route.go:91-117 |
//! | RR7 | `Close`: with users, under the mutex (`lock eBPF redirect routes: …`): a prefix with other live users keeps its routes; else every redirect route of it is removed (`remove local route for <p>: …`); removed / handed-over prefixes are forgotten; then owned routes are removed in reverse (ENOENT / ESRCH ignored, failures kept) and the user slots released only when nothing is left | redirect_route.go:135-252 |
//! | RR8 | `ReclaimRedirectRoutes`: under the mutex, per prefix of the listed redirect routes take its dead user slots; all 16 dead = remove its routes (stop at the first failure); errors `reclaim eBPF redirect routes of <p>: …`, joined | redirect_route_reclaim.go:25-71 |
//! | RR9 | `redirectPrefixHasOtherUsers` = 16 − dead − 1 > 0 | redirect_route_reclaim.go:123-132 |
//!
//! Decisions (推断):
//! - `ReconcileInterfaceRoutes` (redirect_route_interface.go) is not ported: sing-box e04d310 never
//!   calls it, so a set never owns interface routes. Interface routes another instance left
//!   (protocol 83) are still recognised (RR5) and removed with the prefix (RR7 / RR8).
//! - `listRedirectRoutes` reads routes through the same strict-check dump as `dumpRoutes`
//!   (netlink_dump.go:214-243) instead of sagernet/netlink `RouteListFiltered`; both ask the kernel
//!   for one table and protocol and filter again here.
//! - Deleting a listed route sends its destination, table, protocol, scope, type, OIF, priority and
//!   preferred source (what `netlink.RouteDel` sends for those fields).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Mutex;

use core_ebpf_config::prefix::{prefixes_overlap, Prefix};
use core_ebpf_probe::netlink::NlError;
use core_ebpf_runtime_core::ownership::MAX_INSTANCE_SLOTS;

use crate::routing::{AF_INET, AF_INET6, RTN_LOCAL, RT_SCOPE_HOST};

/// rtm_protocol of the per-interface routes (redirect_route.go:33-36).
pub const LOCAL_ROUTE_PROTOCOL: u8 = 83;
/// rtm_protocol of the loopback route of a prefix (redirect_route.go:38-41).
pub const LOOPBACK_ROUTE_PROTOCOL: u8 = 84;
/// redirect_route_interface.go:24
pub const LOCAL_ROUTE_INTERFACE_PRIORITY_BASE: u32 = 0x5300_0000;
/// redirect_route_reclaim.go:17
pub const REDIRECT_ROUTE_MUTEX: &str = "redirect-routes";
pub const RT_TABLE_LOCAL: u32 = 255;

/// redirect_route_reclaim.go:19-22 `redirectRouteUserName` (the base; slot names via
/// `instance_slot_name`).
pub fn redirect_route_user_base(prefix: &Prefix) -> String {
    format!("@sing-ebpf-redirect-route/{}", prefix.masked())
}

/// redirect_route_interface.go:28-33
pub fn local_interface_route_priority(link_index: i32, loopback_index: i32) -> u32 {
    if link_index == loopback_index {
        0
    } else {
        LOCAL_ROUTE_INTERFACE_PRIORITY_BASE.wrapping_add(link_index as u32)
    }
}

/// redirect_route.go:302-313 `candidateFamily`.
pub fn candidate_family(prefix: &Prefix) -> Option<u8> {
    if prefix.is_4() {
        Some(AF_INET)
    } else if prefix.is_4in6() {
        None
    } else {
        Some(AF_INET6)
    }
}

/// One route as `parseRouteEntry` (plus the fields `isRedirectRoute` reads off sagernet's Route).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RouteEntry {
    pub family: u8,
    pub table: u32,
    pub route_type: u8,
    pub protocol: u8,
    pub scope: u8,
    /// `None` = netip's invalid prefix (a malformed or missing RTA_DST with a non-zero length).
    pub dst: Option<Prefix>,
    /// Whether the message carried RTA_DST (sagernet's `Route.Dst != nil`).
    pub has_dst_attr: bool,
    pub link_index: i32,
    pub priority: u32,
    pub pref_src: Option<IpAddr>,
    /// RTA_GATEWAY, RTA_VIA, RTA_MULTIPATH or RTA_ENCAP present.
    pub has_nexthop: bool,
}

/// One interface address as `dumpAddresses` reports it (link and prefix).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddressEntry {
    pub link_index: i32,
    pub prefix: Prefix,
}

const RTMSG_LEN: usize = 12;
const IFADDRMSG_LEN: usize = 8;
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
const RTA_PREFSRC: u16 = 7;
const RTA_MULTIPATH: u16 = 9;
const RTA_TABLE: u16 = 15;
const RTA_VIA: u16 = 18;
const RTA_ENCAP: u16 = 22;
const RTM_F_CLONED: u32 = 0x200;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;

fn attrs(mut b: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    while b.len() >= 4 {
        let len = u16::from_ne_bytes([b[0], b[1]]) as usize;
        let ty = u16::from_ne_bytes([b[2], b[3]]) & 0x3fff;
        if len < 4 || len > b.len() {
            break;
        }
        out.push((ty, &b[4..len]));
        let next = (len + 3) & !3;
        b = if next >= b.len() { &[] } else { &b[next..] };
    }
    out
}

fn ip_from(b: &[u8]) -> Option<IpAddr> {
    match b.len() {
        4 => Some(IpAddr::from(<[u8; 4]>::try_from(b).ok()?)),
        16 => Some(IpAddr::from(<[u8; 16]>::try_from(b).ok()?)),
        _ => None,
    }
}

fn u32_of(b: &[u8]) -> u32 {
    b.get(..4).map_or(0, |v| u32::from_ne_bytes(v.try_into().unwrap()))
}

/// RR1: netlink_dump.go:245-286 `parseRouteEntry`.
pub fn parse_route_entry(payload: &[u8]) -> Option<RouteEntry> {
    if payload.len() < RTMSG_LEN {
        return None;
    }
    if u32_of(&payload[8..12]) & RTM_F_CLONED != 0 {
        return None;
    }
    let family = payload[0];
    let bits = payload[1];
    let mut e = RouteEntry {
        family,
        table: u32::from(payload[4]),
        protocol: payload[5],
        scope: payload[6],
        route_type: payload[7],
        ..Default::default()
    };
    if bits == 0 {
        e.dst = match family {
            AF_INET => Prefix::new(IpAddr::from([0u8; 4]), 0),
            AF_INET6 => Prefix::new(IpAddr::from([0u8; 16]), 0),
            _ => None,
        };
    }
    for (t, v) in attrs(&payload[RTMSG_LEN..]) {
        match t {
            RTA_DST => {
                e.has_dst_attr = true;
                if let Some(ip) = ip_from(v) {
                    e.dst = Prefix::new(ip, bits).map(|p| p.masked());
                }
            }
            RTA_TABLE => e.table = u32_of(v),
            RTA_OIF => e.link_index = u32_of(v) as i32,
            RTA_PRIORITY => e.priority = u32_of(v),
            RTA_PREFSRC => e.pref_src = ip_from(v),
            RTA_GATEWAY | RTA_VIA | RTA_MULTIPATH | RTA_ENCAP => e.has_nexthop = true,
            _ => {}
        }
    }
    Some(e)
}

/// netlink_dump.go:300-342 `dumpAddresses` over one RTM_NEWADDR payload of `family`.
pub fn parse_address_entry(payload: &[u8], family: u8) -> Option<AddressEntry> {
    if payload.len() < IFADDRMSG_LEN || payload[0] != family {
        return None;
    }
    let link_index = u32_of(&payload[4..8]) as i32;
    let (mut address, mut local) = (None, None);
    for (t, v) in attrs(&payload[IFADDRMSG_LEN..]) {
        match t {
            IFA_ADDRESS => address = ip_from(v),
            IFA_LOCAL => local = ip_from(v),
            _ => {}
        }
    }
    let address = address.or(local)?;
    Some(AddressEntry { link_index, prefix: Prefix::new(address, payload[1])? })
}

/// RR2: redirect_route_conflict.go:17-66 over the family's addresses and routes of every table.
pub fn redirect_route_conflict(
    loopback_index: i32,
    prefix: &Prefix,
    addresses: &[AddressEntry],
    routes: &[RouteEntry],
) -> Result<(), String> {
    let mut conflict = None;
    for a in addresses {
        if a.link_index == loopback_index && prefix.is_4() {
            continue;
        }
        if prefixes_overlap(prefix, &a.prefix) {
            conflict = Some(a.prefix.masked());
        }
    }
    if let Some(c) = conflict {
        return Err(format!("eBPF redirect address {prefix} conflicts with interface address {c}"));
    }
    let minimum_bits = if prefix.is_4() { 8 } else { 7 };
    for r in routes {
        if r.link_index == loopback_index && prefix.is_4() {
            continue;
        }
        let Some(dst) = r.dst else { continue };
        if dst.bits() < minimum_bits {
            continue;
        }
        if r.route_type == RTN_LOCAL
            && dst == *prefix
            && (r.link_index == loopback_index || r.protocol == LOCAL_ROUTE_PROTOCOL)
        {
            continue;
        }
        if prefixes_overlap(prefix, &dst) {
            return Err(format!("eBPF redirect address {prefix} conflicts with route {dst}"));
        }
    }
    Ok(())
}

/// RR3: redirect_route_conflict.go:70-82 over the local table's routes.
pub fn local_route_exists_in(prefix: &Prefix, local_routes: &[RouteEntry]) -> bool {
    let p = prefix.masked();
    local_routes.iter().any(|r| {
        r.protocol != LOCAL_ROUTE_PROTOCOL
            && r.route_type == RTN_LOCAL
            && r.dst.is_some_and(|d| d.bits() <= p.bits() && d.contains(&p.addr()))
    })
}

/// RR5: redirect_route_reclaim.go:73-96 `isRedirectRoute`.
pub fn is_redirect_route(r: &RouteEntry, loopback_index: i32) -> bool {
    if r.table != RT_TABLE_LOCAL || r.route_type != RTN_LOCAL || r.has_nexthop {
        return false;
    }
    let Some(dst) = r.dst.filter(|_| r.has_dst_attr) else { return false };
    let ipv4 = dst.is_4();
    if ipv4 && r.scope != RT_SCOPE_HOST {
        return false;
    }
    match r.protocol {
        LOOPBACK_ROUTE_PROTOCOL => r.link_index == loopback_index && r.pref_src.is_none() && (!ipv4 || r.priority == 0),
        LOCAL_ROUTE_PROTOCOL => {
            r.pref_src.is_some() && r.priority == local_interface_route_priority(r.link_index, loopback_index)
        }
        _ => false,
    }
}

/// sing `E.Errors` over texts: empty dropped, duplicates dropped, one as is, more as `(a | b)`.
pub fn join(errors: impl IntoIterator<Item = Option<String>>) -> Option<String> {
    let mut uniq: Vec<String> = Vec::new();
    for e in errors.into_iter().flatten() {
        if !uniq.contains(&e) {
            uniq.push(e);
        }
    }
    match uniq.len() {
        0 => None,
        1 => uniq.pop(),
        _ => Some(format!("({})", uniq.join(" | "))),
    }
}

/// The system calls of the route set: netlink and the instance slots / mutex.
pub trait RedirectRouteSys: Send {
    /// Held until dropped.
    type Slot: Send;
    /// Held until dropped.
    type Mutex;
    fn loopback_index(&mut self) -> Result<i32, String>;
    fn acquire_mutex(&mut self) -> Result<Self::Mutex, String>;
    fn acquire_user_slot(&mut self, prefix: &Prefix) -> Result<Self::Slot, String>;
    fn acquire_dead_user_slots(&mut self, prefix: &Prefix) -> Result<Vec<Self::Slot>, String>;
    /// `dumpAddresses(family, 0, …)`.
    fn addresses(&mut self, family: u8) -> Result<Vec<AddressEntry>, String>;
    /// `dumpRoutes(family, {table, protocol}, …)`: 0 selects every table / protocol; a missing
    /// table is no routes.
    fn routes(&mut self, family: u8, table: u32, protocol: u8) -> Result<Vec<RouteEntry>, String>;
    fn route_add(&mut self, route: &RouteEntry) -> Result<(), NlError>;
    fn route_del(&mut self, route: &RouteEntry) -> Result<(), NlError>;
}

/// RR2 over the system (`checkRedirectRouteConflict`).
pub fn check_redirect_route_conflict<S: RedirectRouteSys + ?Sized>(
    sys: &mut S,
    loopback_index: i32,
    family: u8,
    prefix: &Prefix,
) -> Result<(), String> {
    let addresses =
        sys.addresses(family).map_err(|e| format!("list interface addresses for eBPF redirect route: {e}"))?;
    redirect_route_conflict(loopback_index, prefix, &addresses, &[])?;
    let routes = sys.routes(family, 0, 0).map_err(|e| format!("list routes for eBPF redirect address: {e}"))?;
    redirect_route_conflict(loopback_index, prefix, &[], &routes)
}

fn local_route_exists<S: RedirectRouteSys + ?Sized>(sys: &mut S, family: u8, prefix: &Prefix) -> Result<bool, String> {
    let routes = sys.routes(family, RT_TABLE_LOCAL, 0).map_err(|e| format!("list local routes: {e}"))?;
    Ok(local_route_exists_in(prefix, &routes))
}

/// RR4: redirect_route.go:269-300 `addLocalRoute` → (route, owned).
pub fn add_local_route<S: RedirectRouteSys + ?Sized>(
    sys: &mut S,
    loopback_index: i32,
    prefix: &Prefix,
) -> Result<(RouteEntry, bool), String> {
    let Some(family) = candidate_family(prefix) else {
        return Err(format!("invalid eBPF redirect prefix: {prefix}"));
    };
    let route = RouteEntry {
        family,
        table: RT_TABLE_LOCAL,
        route_type: RTN_LOCAL,
        protocol: LOOPBACK_ROUTE_PROTOCOL,
        scope: RT_SCOPE_HOST,
        dst: Some(prefix.masked()),
        has_dst_attr: true,
        link_index: loopback_index,
        ..Default::default()
    };
    check_redirect_route_conflict(sys, loopback_index, family, prefix)?;
    if local_route_exists(sys, family, prefix)? {
        return Ok((route, false));
    }
    if let Err(e) = sys.route_add(&route) {
        if e.errno == Some(libc::EEXIST) && local_route_exists(sys, family, prefix) == Ok(true) {
            return Ok((route, false));
        }
        return Err(format!("add local route for {prefix}: {}", e.message));
    }
    Ok((route, true))
}

/// redirect_route.go:119-125 `deleteLocalRoute`.
fn delete_local_route<S: RedirectRouteSys + ?Sized>(sys: &mut S, route: &RouteEntry) -> Result<(), String> {
    match sys.route_del(route) {
        Err(e) if e.errno != Some(libc::ENOENT) && e.errno != Some(libc::ESRCH) => Err(e.message),
        _ => Ok(()),
    }
}

/// RR5 over the system: redirect_route_reclaim.go:100-121 `listRedirectRoutes`.
pub fn list_redirect_routes<S: RedirectRouteSys + ?Sized>(
    sys: &mut S,
    families: &[u8],
) -> Result<BTreeMap<Prefix, Vec<RouteEntry>>, String> {
    let lo = sys.loopback_index().map_err(|e| format!("find loopback interface: {e}"))?;
    let mut out: BTreeMap<Prefix, Vec<RouteEntry>> = BTreeMap::new();
    for &family in families {
        for protocol in [LOOPBACK_ROUTE_PROTOCOL, LOCAL_ROUTE_PROTOCOL] {
            let routes =
                sys.routes(family, RT_TABLE_LOCAL, protocol).map_err(|e| format!("list eBPF redirect routes: {e}"))?;
            for r in routes {
                if r.protocol == protocol && is_redirect_route(&r, lo) {
                    out.entry(r.dst.expect("checked")).or_default().push(r);
                }
            }
        }
    }
    Ok(out)
}

/// RR9: redirect_route_reclaim.go:123-132.
fn redirect_prefix_has_other_users<S: RedirectRouteSys + ?Sized>(sys: &mut S, prefix: &Prefix) -> Result<bool, String> {
    let free = sys.acquire_dead_user_slots(prefix)?;
    let others = MAX_INSTANCE_SLOTS as i64 - free.len() as i64 - 1;
    Ok(others > 0)
}

/// RR8: redirect_route_reclaim.go:36-71 `ReclaimRedirectRoutes`.
pub fn reclaim_redirect_routes<S: RedirectRouteSys + ?Sized>(sys: &mut S) -> Result<(), String> {
    let _mutex = sys.acquire_mutex()?;
    let routes = list_redirect_routes(sys, &[AF_INET, AF_INET6])?;
    let mut errs = Vec::new();
    for (prefix, prefix_routes) in &routes {
        if let Err(e) = reclaim_redirect_prefix(sys, prefix, prefix_routes) {
            errs.push(Some(format!("reclaim eBPF redirect routes of {prefix}: {e}")));
        }
    }
    join(errs).map_or(Ok(()), Err)
}

fn reclaim_redirect_prefix<S: RedirectRouteSys + ?Sized>(
    sys: &mut S,
    prefix: &Prefix,
    routes: &[RouteEntry],
) -> Result<(), String> {
    let users = sys.acquire_dead_user_slots(prefix)?;
    let mut err = Ok(());
    if users.len() == MAX_INSTANCE_SLOTS {
        for r in routes {
            err = delete_local_route(sys, r);
            if err.is_err() {
                break;
            }
        }
    }
    drop(users);
    err
}

struct Inner<S: RedirectRouteSys> {
    sys: S,
    prefixes: Vec<Prefix>,
    users: Vec<S::Slot>,
    routes: Vec<RouteEntry>,
}

/// RR6–RR7: redirect_route.go `LocalRouteSet` (without the interface routes, see the module's
/// decisions).
pub struct LocalRouteSet<S: RedirectRouteSys> {
    inner: Mutex<Inner<S>>,
}

impl<S: RedirectRouteSys> LocalRouteSet<S> {
    /// RR6: redirect_route.go:91-117 `NewLocalRouteSet`.
    pub fn new(prefixes: &[Prefix], mut sys: S) -> Result<Self, String> {
        let lo = sys.loopback_index().map_err(|e| format!("find loopback interface: {e}"))?;
        let mutex = sys.acquire_mutex()?;
        let mut inner = Inner { sys, prefixes: Vec::new(), users: Vec::new(), routes: Vec::new() };
        for prefix in prefixes {
            let user = match inner.sys.acquire_user_slot(prefix) {
                Ok(u) => u,
                Err(e) => {
                    let close = inner.close_shared().err();
                    return Err(join([Some(format!("lock eBPF redirect prefix {prefix}: {e}")), close]).unwrap());
                }
            };
            inner.users.push(user);
            inner.prefixes.push(prefix.masked());
            match add_local_route(&mut inner.sys, lo, prefix) {
                Ok((route, owned)) => {
                    if owned {
                        inner.routes.push(route);
                    }
                }
                Err(e) => {
                    let close = inner.close_shared().err();
                    return Err(join([Some(e), close]).unwrap());
                }
            }
        }
        drop(mutex);
        Ok(Self { inner: Mutex::new(inner) })
    }

    /// RR7: redirect_route.go:135-152 `Close`.
    pub fn close(&self) -> Result<(), String> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.users.is_empty() {
            return inner.close_owned();
        }
        let _mutex = inner.sys.acquire_mutex().map_err(|e| format!("lock eBPF redirect routes: {e}"))?;
        inner.close_shared()
    }

    /// redirect_route.go:256-264 `IsClosed`.
    pub fn is_closed(&self) -> bool {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.routes.is_empty() && inner.users.is_empty()
    }

    /// The masked prefixes the set uses.
    pub fn prefixes(&self) -> Vec<Prefix> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).prefixes.clone()
    }
}

impl<S: RedirectRouteSys> Inner<S> {
    /// redirect_route.go:156-196 `closeSharedLocked` (the caller holds the mutex).
    fn close_shared(&mut self) -> Result<(), String> {
        if self.users.is_empty() {
            return self.close_owned();
        }
        let mut families: Vec<u8> = Vec::new();
        for p in &self.prefixes {
            if let Some(f) = candidate_family(p) {
                if !families.contains(&f) {
                    families.push(f);
                }
            }
        }
        let installed = list_redirect_routes(&mut self.sys, &families)?;
        let mut errs = Vec::new();
        for prefix in self.prefixes.clone() {
            let shared = match redirect_prefix_has_other_users(&mut self.sys, &prefix) {
                Ok(s) => s,
                Err(e) => {
                    errs.push(Some(format!("check users of eBPF redirect prefix {prefix}: {e}")));
                    continue;
                }
            };
            let mut removed = true;
            if !shared {
                for r in installed.get(&prefix).map(Vec::as_slice).unwrap_or(&[]) {
                    if let Err(e) = delete_local_route(&mut self.sys, r) {
                        errs.push(Some(format!("remove local route for {prefix}: {e}")));
                        removed = false;
                    }
                }
            }
            if removed {
                self.routes.retain(|r| r.dst != Some(prefix));
            }
        }
        if let Some(e) = join(errs) {
            return Err(e);
        }
        self.close_owned()
    }

    /// redirect_route.go:221-252 `closeOwnedLocked` + `releaseUsersLocked`.
    fn close_owned(&mut self) -> Result<(), String> {
        let mut errs = Vec::new();
        let mut remaining = Vec::new();
        for route in std::mem::take(&mut self.routes).into_iter().rev() {
            match self.sys.route_del(&route) {
                Err(e) if e.errno != Some(libc::ENOENT) && e.errno != Some(libc::ESRCH) => {
                    errs.push(Some(e.message));
                    remaining.push(route);
                }
                _ => {}
            }
        }
        remaining.reverse();
        self.routes = remaining;
        if let Some(e) = join(errs) {
            return Err(e);
        }
        if self.routes.is_empty() {
            self.users.clear();
        }
        Ok(())
    }
}

/// The production [`RedirectRouteSys`]: rtnetlink in the calling thread's namespace and the
/// abstract-socket instance slots / mutex of runtime-core.
#[derive(Debug, Default, Clone, Copy)]
pub struct ProdRedirectRouteSys;

const RTM_GETADDR: u16 = 22;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;

/// The rtmsg and attributes of a route add / del (sagernet `prepareRouteReq` for these fields).
pub fn route_message(r: &RouteEntry) -> ([u8; RTMSG_LEN], Vec<(u16, Vec<u8>)>) {
    let mut m = [0u8; RTMSG_LEN];
    m[0] = r.family;
    let mut a = Vec::new();
    if let Some(dst) = r.dst.filter(|_| r.has_dst_attr) {
        m[1] = dst.bits();
        a.push((
            RTA_DST,
            match dst.addr() {
                IpAddr::V4(v) => v.octets().to_vec(),
                IpAddr::V6(v) => v.octets().to_vec(),
            },
        ));
    }
    if r.table >= 256 {
        a.push((RTA_TABLE, r.table.to_ne_bytes().to_vec()));
    } else {
        m[4] = r.table as u8;
    }
    m[5] = r.protocol;
    m[6] = r.scope;
    m[7] = r.route_type;
    if let Some(src) = r.pref_src {
        a.push((
            RTA_PREFSRC,
            match src {
                IpAddr::V4(v) => v.octets().to_vec(),
                IpAddr::V6(v) => v.octets().to_vec(),
            },
        ));
    }
    if r.link_index > 0 {
        a.push((RTA_OIF, (r.link_index as u32).to_ne_bytes().to_vec()));
    }
    if r.priority > 0 {
        a.push((RTA_PRIORITY, r.priority.to_ne_bytes().to_vec()));
    }
    (m, a)
}

/// netlink_dump.go:214-226: the dump request's rtmsg and attributes for a selector.
pub fn route_dump_request(family: u8, table: u32, protocol: u8) -> ([u8; RTMSG_LEN], Vec<(u16, u32)>) {
    let mut h = [0u8; RTMSG_LEN];
    h[0] = family;
    h[5] = protocol;
    let mut a = Vec::new();
    if table > 0 && table < 256 {
        h[4] = table as u8;
    } else if table != 0 {
        a.push((RTA_TABLE, table));
    }
    (h, a)
}

fn nl_send(msg_type: u16, flags: u16, r: &RouteEntry) -> Result<(), NlError> {
    let (m, a) = route_message(r);
    let borrowed: Vec<(u16, &[u8])> = a.iter().map(|(t, d)| (*t, d.as_slice())).collect();
    core_ebpf_probe::default_iface::execute(msg_type, flags, &m, &borrowed, 0).map(|_| ())
}

impl RedirectRouteSys for ProdRedirectRouteSys {
    type Slot = core_ebpf_runtime_core::ownership::InstanceSlot;
    type Mutex = core_ebpf_runtime_core::ownership::InstanceMutex;

    fn loopback_index(&mut self) -> Result<i32, String> {
        core_ebpf_probe::netlink::link_by_name("lo").map(|(i, _)| i).map_err(|e| e.message)
    }

    fn acquire_mutex(&mut self) -> Result<Self::Mutex, String> {
        core_ebpf_runtime_core::ownership::acquire_instance_mutex(
            REDIRECT_ROUTE_MUTEX,
            core_ebpf_runtime_core::ownership::DEFAULT_INSTANCE_MUTEX_TIMEOUT,
        )
    }

    fn acquire_user_slot(&mut self, prefix: &Prefix) -> Result<Self::Slot, String> {
        let base = redirect_route_user_base(prefix);
        core_ebpf_runtime_core::ownership::acquire_instance_slot(&|s| {
            core_ebpf_runtime_core::ownership::instance_slot_name(&base, s)
        })
        .map_err(|e| e.to_string())
    }

    fn acquire_dead_user_slots(&mut self, prefix: &Prefix) -> Result<Vec<Self::Slot>, String> {
        let base = redirect_route_user_base(prefix);
        core_ebpf_runtime_core::ownership::acquire_dead_instance_slots(&|s| {
            core_ebpf_runtime_core::ownership::instance_slot_name(&base, s)
        })
        .map_err(|e| e.to_string())
    }

    fn addresses(&mut self, family: u8) -> Result<Vec<AddressEntry>, String> {
        let mut header = [0u8; IFADDRMSG_LEN];
        header[0] = family;
        let mut out = Vec::new();
        let out_ref = std::cell::RefCell::new(&mut out);
        crate::delivery_netlink::netlink_dump::netlink_dump(
            RTM_GETADDR,
            &header,
            &[],
            || out_ref.borrow_mut().clear(),
            |p| {
                if let Some(a) = parse_address_entry(p, family) {
                    out_ref.borrow_mut().push(a);
                }
                true
            },
        )
        .map_err(|e| e.message)?;
        Ok(out)
    }

    fn routes(&mut self, family: u8, table: u32, protocol: u8) -> Result<Vec<RouteEntry>, String> {
        let (h, a) = route_dump_request(family, table, protocol);
        let mut out = Vec::new();
        let out_ref = std::cell::RefCell::new(&mut out);
        let res = crate::delivery_netlink::netlink_dump::netlink_dump(
            RTM_GETROUTE,
            &h,
            &a,
            || out_ref.borrow_mut().clear(),
            |p| {
                if let Some(r) = parse_route_entry(p) {
                    if r.family == family
                        && (table == 0 || r.table == table)
                        && (protocol == 0 || r.protocol == protocol)
                    {
                        out_ref.borrow_mut().push(r);
                    }
                }
                true
            },
        );
        match res {
            Ok(()) => Ok(out),
            Err(e) if table != 0 && e.errno == Some(libc::ENOENT) => Ok(Vec::new()),
            Err(e) => Err(e.message),
        }
    }

    fn route_add(&mut self, route: &RouteEntry) -> Result<(), NlError> {
        nl_send(RTM_NEWROUTE, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, route)
    }

    fn route_del(&mut self, route: &RouteEntry) -> Result<(), NlError> {
        nl_send(RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK, route)
    }
}

#[cfg(test)]
#[path = "redirect_route_tests.rs"]
mod tests;
