//! kite `local.fake6` runtime (docs/ebpf-config.md §5): the dummy link `concord6` with the fake
//! address `<fake6>/128` (nodad), and in the routing table of every uplink network without real
//! global IPv6 a `default dev concord6 src <fake6> metric 4096`, so that apps see an IPv6-capable
//! network; real interfaces are never touched. Built at listener start, torn down at close,
//! re-planned on each coordinated network change.
//!
//! No upstream counterpart (NetProxy dfa0788 has no fake6; it is kite's one intended extension, Q6).
//! The planning rules are the ones the r9 kited library ran (`native/core-ebpf/src/fake6.rs` before
//! 4790485: `FAKE6_IFNAME`, `FAKE6_METRIC`, `is_real_global6`, `wanted_tables`, `present_tables`,
//! `stale_addrs`, `cleanup_plan`), moved here when the core owns the data plane. Differences from
//! kited, all recorded:
//! - the uplinks are the interfaces that carry an IPv4 default route (kited used its own steered
//!   interface list, which no longer exists);
//! - "Android" (skip the main table) is decided from the routes themselves: when any IPv4 default
//!   route sits in a table other than main / local / default, only those per-network tables count
//!   (netd's layout), otherwise the main table does (plain Linux). kited looked for netd's rule;
//! - a `concord6` left by a crashed run is adopted and removed at close (kited's `orphan_record`);
//! - the core's own TC delivery interfaces (`sbt…`) are never uplinks.
//!
//! Behaviour list (one test each, `fake6_runtime_tests.rs`):
//!
//! | # | behaviour |
//! |---|---|
//! | F1 | a real global IPv6 address is in 2000::/3, not the fake address, not in 2001:db8::/32 |
//! | F2 | wanted tables: per-network tables of up uplinks with an IPv4 default route, main only without per-network tables; none whose network has a real global IPv6 address (a clat `v4-X` also looks at `X`) or a non-concord6 IPv6 default route; concord6, loopback and `sbt…` are no uplinks |
//! | F3 | ensure: an existing concord6 is adopted, else a dummy is created; it is set up; stale addresses (not the fake one, not link-local) are removed; the fake /128 nodad is added (EEXIST is fine) |
//! | F4 | reconcile: routes of wanted tables missing are added (EEXIST is fine), concord6 default routes of tables no longer wanted are removed (ENOENT / ESRCH are fine); errors are joined, the rest still runs |
//! | F5 | the route request: IPv6, no destination, table, src = fake, priority 4096, oif concord6, protocol static, scope universe, type unicast |
//! | F6 | close: concord6's default routes go first, then the link; a failure keeps the state for the next close; a gone link is done |
//! | F7 | creating the dummy fails permanently on EOPNOTSUPP (no CONFIG_DUMMY) / EPERM / EACCES: `local.fake6: create dummy link concord6: …` |

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv6Addr};

use crate::redirect_route::RouteView;
use crate::redirect_route_set::NlError;

/// The dummy link's name.
pub const FAKE6_IFNAME: &str = "concord6";
/// Metric of the fake default routes: below any real default route netd adds.
pub const FAKE6_METRIC: u32 = 4096;

const RT_TABLE_UNSPEC: u32 = 0;
const RT_TABLE_DEFAULT: u32 = 253;
const RT_TABLE_MAIN: u32 = 254;
const RT_TABLE_LOCAL: u32 = 255;
const RTN_UNICAST: u8 = 1;
const RTPROT_STATIC: u8 = 4;
const RT_SCOPE_UNIVERSE: u8 = 0;
const AF_INET6: u8 = libc::AF_INET6 as u8;
const AF_INET: u8 = libc::AF_INET as u8;

/// One interface of the link dump.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fake6Link {
    pub index: i32,
    pub name: String,
    pub up: bool,
    pub loopback: bool,
}

/// F1: a real global IPv6 address (2000::/3, not `fake`, not 2001:db8::/32).
pub fn is_real_global6(a: &Ipv6Addr, fake: &Ipv6Addr) -> bool {
    let s = a.segments();
    a != fake && (s[0] & 0xe000) == 0x2000 && !(s[0] == 0x2001 && s[1] == 0x0db8)
}

fn is_default(route: &RouteView) -> bool {
    route.dst.map_or(true, |(_, bits)| bits == 0) && route.route_type == RTN_UNICAST
}

/// The interface behind a clat (464XLAT) interface: `v4-rmnet_data0` -> `rmnet_data0`.
fn base_iface(name: &str) -> &str {
    name.strip_prefix("v4-").unwrap_or(name)
}

fn is_uplink(link: &Fake6Link) -> bool {
    link.up
        && !link.loopback
        && link.name != FAKE6_IFNAME
        && !core_ebpf_probe::default_iface::is_tc_delivery_interface(&link.name)
}

/// F2: the tables that should carry the fake default route.
pub fn wanted_tables(
    links: &[Fake6Link],
    routes4: &[RouteView],
    routes6: &[RouteView],
    addrs6: &[(i32, Ipv6Addr)],
    fake_index: i32,
    fake: &Ipv6Addr,
) -> BTreeSet<u32> {
    let per_network =
        |table: u32| !matches!(table, RT_TABLE_UNSPEC | RT_TABLE_DEFAULT | RT_TABLE_MAIN | RT_TABLE_LOCAL);
    let uplink = |index: i32| links.iter().find(|l| l.index == index && is_uplink(l));
    let defaults4: Vec<&RouteView> =
        routes4.iter().filter(|r| r.family == AF_INET && is_default(r) && uplink(r.link_index).is_some()).collect();
    let android = defaults4.iter().any(|r| per_network(r.table));
    let mut nets: BTreeMap<u32, BTreeSet<&str>> = BTreeMap::new();
    for r in defaults4 {
        if (android && !per_network(r.table)) || (!android && r.table != RT_TABLE_MAIN) {
            continue;
        }
        if let Some(l) = uplink(r.link_index) {
            nets.entry(r.table).or_default().insert(l.name.as_str());
        }
    }
    let mut out = BTreeSet::new();
    for (table, names) in nets {
        let indices: BTreeSet<i32> = links
            .iter()
            .filter(|l| names.iter().any(|n| l.name == *n || l.name == base_iface(n)))
            .map(|l| l.index)
            .collect();
        let real_addr = addrs6.iter().any(|(i, a)| indices.contains(i) && is_real_global6(a, fake));
        let real_route = routes6.iter().any(|r| {
            r.family == AF_INET6 && r.table == table && is_default(r) && r.link_index > 0 && r.link_index != fake_index
        });
        if !real_addr && !real_route {
            out.insert(table);
        }
    }
    out
}

/// Tables that already hold a default route through concord6.
pub fn present_tables(routes6: &[RouteView], fake_index: i32) -> BTreeSet<u32> {
    routes6
        .iter()
        .filter(|r| r.family == AF_INET6 && is_default(r) && r.link_index == fake_index)
        .map(|r| r.table)
        .collect()
}

/// Addresses on concord6 other than the fake one and link-local ones.
pub fn stale_addrs(addrs6: &[(i32, Ipv6Addr)], index: i32, fake: &Ipv6Addr) -> Vec<Ipv6Addr> {
    addrs6
        .iter()
        .filter(|(i, a)| *i == index && a != fake && (a.segments()[0] & 0xffc0) != 0xfe80)
        .map(|(_, a)| *a)
        .collect()
}

/// F5: the fake default route in `table`.
pub fn fake6_route(index: i32, table: u32, fake: Ipv6Addr) -> RouteView {
    RouteView {
        family: AF_INET6,
        link_index: index,
        dst: None,
        scope: RT_SCOPE_UNIVERSE,
        table,
        route_type: RTN_UNICAST,
        protocol: RTPROT_STATIC,
        src: Some(IpAddr::V6(fake)),
        priority: FAKE6_METRIC,
        has_next_hop: false,
    }
}

/// F7: a dummy-link failure that retrying will not cure.
pub fn permanent_link_error(errno: Option<i32>) -> bool {
    matches!(errno, Some(libc::EOPNOTSUPP) | Some(libc::EPERM) | Some(libc::EACCES))
}

/// The kernel operations of the runtime (system: [`SysFake6Kernel`]).
pub trait Fake6Kernel {
    fn link_index(&mut self, name: &str) -> Result<Option<i32>, NlError>;
    fn add_dummy(&mut self, name: &str) -> Result<(), NlError>;
    fn set_up(&mut self, index: i32) -> Result<(), NlError>;
    fn del_link(&mut self, index: i32) -> Result<(), NlError>;
    fn links(&mut self) -> Result<Vec<Fake6Link>, String>;
    fn addresses6(&mut self) -> Result<Vec<(i32, Ipv6Addr)>, String>;
    fn addr_add(&mut self, index: i32, addr: Ipv6Addr) -> Result<(), NlError>;
    fn addr_del(&mut self, index: i32, addr: Ipv6Addr) -> Result<(), NlError>;
    fn routes(&mut self, family: u8) -> Result<Vec<RouteView>, String>;
    fn route_add(&mut self, route: &RouteView) -> Result<(), NlError>;
    fn route_del(&mut self, route: &RouteView) -> Result<(), NlError>;
}

fn text(e: &NlError) -> &str {
    &e.text
}

fn join(errors: Vec<String>) -> Result<(), String> {
    match errors.len() {
        0 => Ok(()),
        1 => Err(errors.into_iter().next().unwrap_or_default()),
        _ => Err(format!("({})", errors.join(" | "))),
    }
}

/// The runtime state of one listener's fake6.
#[derive(Debug)]
pub struct Fake6 {
    pub addr: Ipv6Addr,
    /// concord6's index while it exists
    pub index: Option<i32>,
}

impl Fake6 {
    pub fn new(addr: Ipv6Addr) -> Self {
        Fake6 { addr, index: None }
    }

    /// F3 + F4: the link with its address, then the routes.
    pub fn start<K: Fake6Kernel>(&mut self, kernel: &mut K) -> Result<(), String> {
        self.ensure_link(kernel)?;
        self.reconcile(kernel).map(|_| ())
    }

    /// F3
    pub fn ensure_link<K: Fake6Kernel>(&mut self, kernel: &mut K) -> Result<(), String> {
        let lookup = |k: &mut K| {
            k.link_index(FAKE6_IFNAME).map_err(|e| format!("local.fake6: find {FAKE6_IFNAME}: {}", text(&e)))
        };
        let index = match lookup(&mut *kernel)? {
            Some(index) => index,
            None => {
                kernel
                    .add_dummy(FAKE6_IFNAME)
                    .map_err(|e| format!("local.fake6: create dummy link {FAKE6_IFNAME}: {}", text(&e)))?;
                lookup(&mut *kernel)?.ok_or_else(|| format!("local.fake6: {FAKE6_IFNAME} missing after creation"))?
            }
        };
        self.index = Some(index);
        kernel.set_up(index).map_err(|e| format!("local.fake6: set {FAKE6_IFNAME} up: {}", text(&e)))?;
        let addrs = kernel.addresses6().map_err(|e| format!("local.fake6: list addresses: {e}"))?;
        for stale in stale_addrs(&addrs, index, &self.addr) {
            match kernel.addr_del(index, stale) {
                Ok(()) => {}
                Err(e) if matches!(e.errno, Some(libc::EADDRNOTAVAIL) | Some(libc::ENOENT)) => {}
                Err(e) => return Err(format!("local.fake6: remove stale address {stale}: {}", text(&e))),
            }
        }
        match kernel.addr_add(index, self.addr) {
            Ok(()) => Ok(()),
            Err(e) if e.errno == Some(libc::EEXIST) => Ok(()),
            Err(e) => Err(format!("local.fake6: add address {}/128: {}", self.addr, text(&e))),
        }
    }

    /// F4: whether a route changed.
    pub fn reconcile<K: Fake6Kernel>(&mut self, kernel: &mut K) -> Result<bool, String> {
        let Some(index) = self.index else { return Ok(false) };
        let links = kernel.links().map_err(|e| format!("local.fake6: list interfaces: {e}"))?;
        let routes4 = kernel.routes(AF_INET).map_err(|e| format!("local.fake6: list IPv4 routes: {e}"))?;
        let routes6 = kernel.routes(AF_INET6).map_err(|e| format!("local.fake6: list IPv6 routes: {e}"))?;
        let addrs6 = kernel.addresses6().map_err(|e| format!("local.fake6: list addresses: {e}"))?;
        let wanted = wanted_tables(&links, &routes4, &routes6, &addrs6, index, &self.addr);
        let present = present_tables(&routes6, index);
        let mut changed = false;
        let mut errors = Vec::new();
        for &table in present.difference(&wanted) {
            match kernel.route_del(&fake6_route(index, table, self.addr)) {
                Ok(()) => changed = true,
                Err(e) if matches!(e.errno, Some(libc::ENOENT) | Some(libc::ESRCH)) => {}
                Err(e) => errors.push(format!("local.fake6: remove default route from table {table}: {}", text(&e))),
            }
        }
        for &table in wanted.difference(&present) {
            match kernel.route_add(&fake6_route(index, table, self.addr)) {
                Ok(()) => changed = true,
                Err(e) if e.errno == Some(libc::EEXIST) => {}
                Err(e) => errors.push(format!("local.fake6: add default route to table {table}: {}", text(&e))),
            }
        }
        join(errors).map(|_| changed)
    }

    /// F6
    pub fn close<K: Fake6Kernel>(&mut self, kernel: &mut K) -> Result<(), String> {
        let index = match kernel.link_index(FAKE6_IFNAME) {
            Ok(Some(index)) => index,
            Ok(None) => {
                self.index = None;
                return Ok(());
            }
            Err(e) => return Err(format!("local.fake6: find {FAKE6_IFNAME}: {}", text(&e))),
        };
        let mut errors = Vec::new();
        match kernel.routes(AF_INET6) {
            Ok(routes6) => {
                for table in present_tables(&routes6, index) {
                    match kernel.route_del(&fake6_route(index, table, self.addr)) {
                        Ok(()) => {}
                        Err(e) if matches!(e.errno, Some(libc::ENOENT) | Some(libc::ESRCH)) => {}
                        Err(e) => {
                            errors.push(format!("local.fake6: remove default route from table {table}: {}", text(&e)))
                        }
                    }
                }
            }
            Err(e) => errors.push(format!("local.fake6: list IPv6 routes: {e}")),
        }
        if errors.is_empty() {
            match kernel.del_link(index) {
                Ok(()) => {}
                Err(e) if e.errno == Some(libc::ENODEV) => {}
                Err(e) => errors.push(format!("local.fake6: delete {FAKE6_IFNAME}: {}", text(&e))),
            }
        }
        join(errors)?;
        self.index = None;
        Ok(())
    }
}

/// The system [`Fake6Kernel`] (rtnetlink in the calling thread's namespace).
#[derive(Debug, Default)]
pub struct SysFake6Kernel;

const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const IFLA_IFNAME: u16 = 3;
const IFLA_LINKINFO: u16 = 18;
const IFLA_INFO_KIND: u16 = 1;
const IFINFOMSG_LEN: usize = 16;

fn kernel_err(e: crate::error::KernelError) -> NlError {
    NlError::new(e.errno, e.message)
}

/// The IFLA_LINKINFO { IFLA_INFO_KIND "dummy" } attribute data.
pub fn dummy_link_info() -> Vec<u8> {
    let kind = b"dummy";
    let len = 4 + kind.len();
    let mut data = Vec::with_capacity(12);
    data.extend_from_slice(&(len as u16).to_ne_bytes());
    data.extend_from_slice(&IFLA_INFO_KIND.to_ne_bytes());
    data.extend_from_slice(kind);
    while data.len() % 4 != 0 {
        data.push(0);
    }
    data
}

/// One RTM_NEWLINK payload as a [`Fake6Link`].
pub fn parse_fake6_link(payload: &[u8]) -> Option<Fake6Link> {
    if payload.len() < IFINFOMSG_LEN {
        return None;
    }
    let index = i32::from_ne_bytes(payload[4..8].try_into().ok()?);
    let flags = u32::from_ne_bytes(payload[8..12].try_into().ok()?);
    let mut name = String::new();
    crate::redirect_route_netlink::each_attribute(&payload[IFINFOMSG_LEN..], |t, v| {
        if t == IFLA_IFNAME {
            let end = v.iter().position(|b| *b == 0).unwrap_or(v.len());
            name = String::from_utf8_lossy(&v[..end]).into_owned();
        }
    });
    Some(Fake6Link {
        index,
        name,
        up: flags & libc::IFF_UP as u32 != 0,
        loopback: flags & libc::IFF_LOOPBACK as u32 != 0,
    })
}

impl Fake6Kernel for SysFake6Kernel {
    fn link_index(&mut self, name: &str) -> Result<Option<i32>, NlError> {
        match core_ebpf_probe::netlink::link_by_name(name) {
            Ok((index, _)) => Ok(Some(index)),
            Err(e) if matches!(e.errno, Some(libc::ENODEV) | Some(libc::ENOENT)) => Ok(None),
            Err(e) => Err(NlError::new(e.errno, e.message)),
        }
    }

    fn add_dummy(&mut self, name: &str) -> Result<(), NlError> {
        let mut ifname = name.as_bytes().to_vec();
        ifname.push(0);
        let info = dummy_link_info();
        let flags = (libc::NLM_F_REQUEST | libc::NLM_F_ACK | libc::NLM_F_CREATE | libc::NLM_F_EXCL) as u16;
        core_ebpf_probe::default_iface::execute(
            RTM_NEWLINK,
            flags,
            &[0u8; IFINFOMSG_LEN],
            &[(IFLA_IFNAME, &ifname), (IFLA_LINKINFO, &info)],
            0,
        )
        .map(|_| ())
        .map_err(|e| NlError::new(e.errno, e.message))
    }

    fn set_up(&mut self, index: i32) -> Result<(), NlError> {
        crate::delivery_kernel::execute_link_request(&crate::delivery_kernel::link_set_up_request(index))
            .map_err(kernel_err)
    }

    fn del_link(&mut self, index: i32) -> Result<(), NlError> {
        crate::delivery_kernel::execute_link_request(&crate::delivery_kernel::link_del_request(index))
            .map_err(kernel_err)
    }

    fn links(&mut self) -> Result<Vec<Fake6Link>, String> {
        let collected = std::cell::RefCell::new(Vec::new());
        crate::delivery_netlink::netlink_dump::netlink_dump(
            RTM_GETLINK,
            &[0u8; IFINFOMSG_LEN],
            &[],
            || collected.borrow_mut().clear(),
            |payload| {
                collected.borrow_mut().extend(parse_fake6_link(payload));
                true
            },
        )
        .map_err(|e| e.message)?;
        Ok(collected.into_inner())
    }

    fn addresses6(&mut self) -> Result<Vec<(i32, Ipv6Addr)>, String> {
        use crate::redirect_route_interface::InterfaceRouteOps;
        let mut set = crate::redirect_route_netlink::NetlinkRouteSet;
        Ok(set
            .interface_addresses(AF_INET6)?
            .into_iter()
            .filter_map(|a| match a.local {
                IpAddr::V6(v6) => Some((a.link_index, v6)),
                IpAddr::V4(_) => None,
            })
            .collect())
    }

    fn addr_add(&mut self, index: i32, addr: Ipv6Addr) -> Result<(), NlError> {
        let address = crate::delivery::LinkAddress { addr: IpAddr::V6(addr), bits: 128, nodad: true };
        crate::delivery_netlink::addr_change(index, address, true).map_err(kernel_err)
    }

    fn addr_del(&mut self, index: i32, addr: Ipv6Addr) -> Result<(), NlError> {
        let address = crate::delivery::LinkAddress { addr: IpAddr::V6(addr), bits: 128, nodad: false };
        crate::delivery_netlink::addr_change(index, address, false).map_err(kernel_err)
    }

    fn routes(&mut self, family: u8) -> Result<Vec<RouteView>, String> {
        use crate::redirect_route_set::RouteSetOps;
        crate::redirect_route_netlink::NetlinkRouteSet.routes(family, None, None)
    }

    fn route_add(&mut self, route: &RouteView) -> Result<(), NlError> {
        use crate::redirect_route_set::RouteSetOps;
        crate::redirect_route_netlink::NetlinkRouteSet.route_add(route)
    }

    fn route_del(&mut self, route: &RouteView) -> Result<(), NlError> {
        use crate::redirect_route_set::RouteSetOps;
        crate::redirect_route_netlink::NetlinkRouteSet.route_del(route)
    }
}

#[cfg(test)]
#[path = "fake6_runtime_tests.rs"]
mod tests;
