//! The system implementation of [`RouteSetOps`] (B5): rtnetlink route and address dumps, route add
//! and delete, the loopback index, the `redirect-routes` instance mutex and the per-prefix user
//! slots, all in the calling thread's network namespace.
//!
//! sing-ebpf @57b271b `internal/core/netlink_dump.go::{dumpRoutes (214-243), parseRouteEntry
//! (245-288), dumpAddresses (300-343), ListRoutes (383-389)}`, `redirect_route_reclaim.go::
//! {redirectRouteMutex (17), redirectRouteUserName (19-22), redirectPrefixHasOtherUsers
//! (125-132)}`, and sagernet/netlink @b006b90 `route_linux.go::{prepareRouteReq (727-1000),
//! deserializeRoute (1110-1200), RouteListFilteredIter (1049-1109)}` for `RouteAdd` / `RouteDel` /
//! `ListRoutes`.
//!
//! Behaviour list (tests below; RN8 privileged, in a throwaway netns):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | RN1 | add / del request: rtmsg (family, dst_len, table byte below 256 else RTA_TABLE, protocol, scope, type), then RTA_DST, RTA_PREFSRC (the listed route's source, review §170), RTA_TABLE, RTA_PRIORITY (when non-zero), RTA_OIF; add is CREATE \| EXCL \| ACK, del ACK | route_linux.go:727-1000 |
//! | RN2 | route decode: cloned routes left out; RTA_DST masked by dst_len (none without it); RTA_TABLE over the header's table; RTA_OIF, RTA_PRIORITY; RTA_PREFSRC kept as `src`; RTA_GATEWAY / RTA_VIA / RTA_MULTIPATH / RTA_ENCAP set `has_next_hop` | route_linux.go:1110-1200, netlink_dump.go:245-288 |
//! | RN10 | addresses, routes and the interface-route dumps go through core's `netlinkDump` ([`crate::delivery_netlink::netlink_dump`]): an NLM_F_DUMP_INTR dump is retried and, five times interrupted, an error rather than a partial inventory (review §175) | netlink_dump.go:57-87 |
//! | RN3 | route list filter: only the requested family; a table, when given, must match; a protocol, when given, must match | netlink_dump.go:227-233, 383-389, route_linux.go:1061-1090 |
//! | RN4 | address decode: only the requested family; IFA_ADDRESS, else IFA_LOCAL, with the header's prefix length and link index; none of either is skipped | netlink_dump.go:300-343 |
//! | RN5 | the user slot of a prefix is `@sing-ebpf-redirect-route/<masked prefix>[/<slot>]`; the mutex is `redirect-routes` | redirect_route_reclaim.go:17-22 |
//! | RN6 | other users: the dead slots are taken and released; another user is alive when fewer than all but the caller's slot were dead | redirect_route_reclaim.go:125-132 |
//! | RN7 | a netlink error keeps its errno and its Go text | route_linux.go (`req.Execute`) |
//! | RN9 | (privileged) ReclaimRedirectRoutes under the mutex: the redirect routes of a prefix whose user slots are all dead are deleted (ENOENT / ESRCH count as gone), a prefix with a live user keeps them; a prefix's failure is `reclaim eBPF redirect routes of <p>: …`, all joined | redirect_route_reclaim.go:37-68 |
//! | RN8 | (privileged) in a new netns with lo up: 127.64.0.0/10 is already local (127.0.0.0/8 on lo), so it is used but no route is owned; fd00:5eb:1:2::/64 gets a protocol 84 local route on lo that the redirect-route listing finds and Close deletes | redirect_route.go:90-148, 263-299, redirect_route_conflict.go:70-83 |
//!
//! Divergences (推断):
//! - RN2: `dumpRoutes` reports a destination-less route as 0/0, `ListRoutes` as none; both are
//!   below the shortest destination the conflict check considers, so `None` serves both.
//! - RN9: Go ranges over a map of prefixes, so the joined errors come in random order; here they
//!   come in the listing's first-seen order.
//! - RN3: the dump request carries only the family (as [`crate::routing_netlink`] does) and the
//!   filters run here; a kernel without the table answers nothing, which is Go's ENOENT → empty.

use std::net::IpAddr;

use core_ebpf_config::Prefix;
use core_ebpf_probe::default_iface::execute;
use core_ebpf_probe::netlink::{link_by_name, NlError as ProbeNlError};
use core_ebpf_runtime_core::ownership::{
    acquire_dead_instance_slots, acquire_instance_mutex, acquire_instance_slot, close_instance_slots, InstanceMutex,
    InstanceSlot, DEFAULT_INSTANCE_MUTEX_TIMEOUT,
};

use crate::redirect_route::{prefix_has_other_users, redirect_route_user_name, RouteView, REDIRECT_ROUTE_MUTEX};
use core_ebpf_runtime_core::cleanup::{join_errors, SingError};

use crate::redirect_route::LOCAL_ROUTE_PROTOCOL;
use crate::redirect_route::{reclaim_deletes_routes, AF_INET as FAMILY_INET, AF_INET6 as FAMILY_INET6};
use crate::redirect_route_interface::{
    install_request, public_route_destination, InterfaceAddress, InterfaceRouteOps, LinkEntry, LocalInterfaceRoute,
};
use crate::redirect_route_set::{delete_local_route, list_redirect_routes, AddressEntry, NlError, RouteSetOps};
use crate::routing::{parse_route_attrs, route_destination};

const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
const RTA_PREFSRC: u16 = 7;
const RTA_MULTIPATH: u16 = 9;
const RTA_TABLE: u16 = 15;
const RTA_VIA: u16 = 18;
const RTA_ENCAP: u16 = 22;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const RTM_F_CLONED: u32 = 0x200;
const RTMSG_LEN: usize = 12;
const IFADDRMSG_LEN: usize = 8;

/// RN1: the rtmsg and attributes of a `RouteAdd` / `RouteDel` of `route`.
pub fn route_view_request(route: &RouteView) -> ([u8; RTMSG_LEN], Vec<(u16, Vec<u8>)>) {
    let mut m = [0u8; RTMSG_LEN];
    m[0] = route.family;
    let mut attrs = Vec::new();
    if let Some((ip, bits)) = route.dst {
        m[1] = bits;
        let data = match ip {
            IpAddr::V4(v4) => v4.octets().to_vec(),
            IpAddr::V6(v6) => v6.octets().to_vec(),
        };
        attrs.push((RTA_DST, data));
    }
    if let Some(src) = route.src {
        attrs.push((RTA_PREFSRC, ip_bytes(src)));
    }
    if route.table > 0 {
        if route.table >= 256 {
            attrs.push((RTA_TABLE, route.table.to_ne_bytes().to_vec()));
        } else {
            m[4] = route.table as u8;
        }
    }
    if route.priority > 0 {
        attrs.push((RTA_PRIORITY, route.priority.to_ne_bytes().to_vec()));
    }
    m[5] = route.protocol;
    m[6] = route.scope;
    m[7] = route.route_type;
    if route.link_index > 0 {
        attrs.push((RTA_OIF, (route.link_index as u32).to_ne_bytes().to_vec()));
    }
    (m, attrs)
}

fn ip_bytes(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

/// RTA_PREFSRC as an address (4 or 16 bytes; anything else is no source).
fn ip_of(data: &[u8]) -> Option<IpAddr> {
    match data.len() {
        4 => Some(IpAddr::from(<[u8; 4]>::try_from(data).ok()?)),
        16 => Some(IpAddr::from(<[u8; 16]>::try_from(data).ok()?)),
        _ => None,
    }
}

fn u32_of(data: &[u8]) -> Option<u32> {
    Some(u32::from_ne_bytes(data.get(..4)?.try_into().ok()?))
}

/// RN2: one RTM_NEWROUTE payload as `RouteView`.
pub fn parse_route_view(payload: &[u8]) -> Option<RouteView> {
    if payload.len() < RTMSG_LEN {
        return None;
    }
    let flags = u32::from_ne_bytes(payload[8..12].try_into().ok()?);
    if flags & RTM_F_CLONED != 0 {
        return None;
    }
    let mut route = RouteView {
        family: payload[0],
        link_index: 0,
        dst: None,
        scope: payload[6],
        table: u32::from(payload[4]),
        route_type: payload[7],
        protocol: payload[5],
        src: None,
        priority: 0,
        has_next_hop: false,
    };
    let dst_len = payload[1];
    for (t, data) in parse_route_attrs(&payload[RTMSG_LEN..]).ok()? {
        match t {
            RTA_DST => route.dst = route_destination(data, dst_len),
            RTA_OIF => route.link_index = u32_of(data)? as i32,
            RTA_TABLE => route.table = u32_of(data)?,
            RTA_PRIORITY => route.priority = u32_of(data)?,
            RTA_PREFSRC => route.src = ip_of(data),
            RTA_GATEWAY | RTA_VIA | RTA_MULTIPATH | RTA_ENCAP => route.has_next_hop = true,
            _ => {}
        }
    }
    Some(route)
}

/// RN3
pub fn filter_route_views(
    routes: Vec<RouteView>,
    family: u8,
    table: Option<u32>,
    protocol: Option<u8>,
) -> Vec<RouteView> {
    routes
        .into_iter()
        .filter(|r| r.family == family)
        .filter(|r| table.is_none_or(|t| r.table == t))
        .filter(|r| protocol.is_none_or(|p| r.protocol == p))
        .collect()
}

/// RN4: one RTM_NEWADDR payload of `family`.
pub fn parse_address(payload: &[u8], family: u8) -> Option<AddressEntry> {
    if payload.len() < IFADDRMSG_LEN || payload[0] != family {
        return None;
    }
    let bits = payload[1];
    let link_index = u32::from_ne_bytes(payload[4..8].try_into().ok()?) as i32;
    let mut address = None;
    let mut local = None;
    let decode = |data: &[u8]| -> Option<IpAddr> {
        match data.len() {
            4 => Some(IpAddr::from(<[u8; 4]>::try_from(data).ok()?)),
            16 => Some(IpAddr::from(<[u8; 16]>::try_from(data).ok()?)),
            _ => None,
        }
    };
    for (t, data) in parse_route_attrs(&payload[IFADDRMSG_LEN..]).ok()? {
        match t {
            IFA_ADDRESS => address = decode(data),
            IFA_LOCAL => local = decode(data),
            _ => {}
        }
    }
    let prefix = Prefix::new(address.or(local)?, bits)?;
    Some(AddressEntry { link_index, prefix })
}

/// RN7
fn nl(e: ProbeNlError) -> NlError {
    NlError::new(e.errno, e.message)
}

fn send(msg_type: u16, flags: u16, route: &RouteView) -> Result<(), NlError> {
    let (m, attrs) = route_view_request(route);
    let borrowed: Vec<(u16, &[u8])> = attrs.iter().map(|(t, d)| (*t, d.as_slice())).collect();
    execute(msg_type, flags, &m, &borrowed, 0).map(|_| ()).map_err(nl)
}

/// rtnetlink and the instance slots in the calling thread's network namespace.
#[derive(Debug, Default)]
pub struct NetlinkRouteSet;

impl RouteSetOps for NetlinkRouteSet {
    type Slot = InstanceSlot;
    type Guard = InstanceMutex;

    fn loopback_index(&mut self) -> Result<i32, String> {
        link_by_name("lo").map(|(index, _)| index).map_err(|e| e.message)
    }

    fn lock(&mut self) -> Result<InstanceMutex, String> {
        acquire_instance_mutex(REDIRECT_ROUTE_MUTEX, DEFAULT_INSTANCE_MUTEX_TIMEOUT)
    }

    /// netlink_dump.go:300-343 `dumpAddresses(family, 0, …)` over core's `netlinkDump` (retried
    /// while NLM_F_DUMP_INTR, an interrupted inventory is an error, review §175).
    fn addresses(&mut self, family: u8) -> Result<Vec<AddressEntry>, String> {
        let mut fixed = [0u8; IFADDRMSG_LEN];
        fixed[0] = family;
        core_dump(RTM_GETADDR, &fixed, &[], |p| parse_address(p, family)).map_err(|e| e.message)
    }

    /// netlink_dump.go:214-243 `dumpRoutes` / :383-425 `ListRoutes` over core's `netlinkDump` (review
    /// §175: an interrupted dump is retried, then an error, never a partial inventory); a table
    /// the kernel has not created yet is no route (ENOENT).
    fn routes(&mut self, family: u8, table: Option<u32>, protocol: Option<u8>) -> Result<Vec<RouteView>, String> {
        let mut fixed = [0u8; RTMSG_LEN];
        fixed[0] = family;
        let routes = match core_dump(RTM_GETROUTE, &fixed, &[], parse_route_view) {
            Ok(routes) => routes,
            Err(e) if table.is_some() && e.errno == Some(libc::ENOENT) => Vec::new(),
            Err(e) => return Err(e.message),
        };
        Ok(filter_route_views(routes, family, table, protocol))
    }

    fn route_add(&mut self, route: &RouteView) -> Result<(), NlError> {
        send(RTM_NEWROUTE, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, route)
    }

    fn route_del(&mut self, route: &RouteView) -> Result<(), NlError> {
        send(RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK, route)
    }

    fn acquire_user(&mut self, prefix: &Prefix) -> Result<InstanceSlot, String> {
        acquire_instance_slot(&|slot| redirect_route_user_name(prefix, slot)).map_err(|e| e.to_string())
    }

    fn has_other_users(&mut self, prefix: &Prefix) -> Result<bool, String> {
        let mut free =
            acquire_dead_instance_slots(&|slot| redirect_route_user_name(prefix, slot)).map_err(|e| e.to_string())?;
        let others = prefix_has_other_users(free.len());
        close_instance_slots(&mut free);
        Ok(others)
    }

    fn release_users(&mut self, mut users: Vec<InstanceSlot>) -> Result<(), String> {
        close_instance_slots(&mut users);
        Ok(())
    }
}

/// IR14: netlink_dump.go:166-176 `eachNetlinkAttribute`: attributes until one is malformed, the
/// type without its two flag bits.
pub fn each_attribute(mut data: &[u8], mut visit: impl FnMut(u16, &[u8])) {
    while data.len() >= 4 {
        let length = u16::from_ne_bytes([data[0], data[1]]) as usize;
        if length < 4 || length > data.len() {
            return;
        }
        visit(u16::from_ne_bytes([data[2], data[3]]) & 0x3fff, &data[4..length]);
        data = &data[((length + 3) & !3).min(data.len())..];
    }
}

const IFINFOMSG_LEN: usize = 16;
const IFLA_LINKINFO: u16 = 18;
const IFLA_INFO_KIND: u16 = 1;
const IFLA_EXT_MASK: u16 = 29;
const RTEXT_FILTER_SKIP_STATS: u32 = 1 << 3;
const IFA_FLAGS: u16 = 8;
const RTM_GETLINK: u16 = 18;
const RTM_F_LOOKUP_TABLE: u32 = 0x1000;
const NLM_F_REPLACE: u16 = 0x100;

/// IR14: netlink_dump.go:354-378 `dumpLinks`' entry.
pub fn parse_link_entry(payload: &[u8]) -> Option<LinkEntry> {
    if payload.len() < IFINFOMSG_LEN {
        return None;
    }
    let mut entry = LinkEntry {
        index: i32::from_ne_bytes(payload[4..8].try_into().ok()?),
        flags: u32::from_ne_bytes(payload[8..12].try_into().ok()?),
        kind: String::new(),
    };
    each_attribute(&payload[IFINFOMSG_LEN..], |t, value| {
        if t != IFLA_LINKINFO {
            return;
        }
        each_attribute(value, |info, data| {
            if info == IFLA_INFO_KIND {
                let end = data.iter().position(|b| *b == 0).unwrap_or(data.len());
                entry.kind = String::from_utf8_lossy(&data[..end]).into_owned();
            }
        });
    });
    Some(entry)
}

/// IR14: netlink_dump.go:300-343 `dumpAddresses`' entry for `family`.
pub fn parse_interface_address(payload: &[u8], family: u8) -> Option<InterfaceAddress> {
    if payload.len() < IFADDRMSG_LEN || payload[0] != family {
        return None;
    }
    let mut flags = u32::from(payload[2]);
    let mut address = None;
    let mut local = None;
    each_attribute(&payload[IFADDRMSG_LEN..], |t, value| match t {
        IFA_ADDRESS => address = ip_of(value),
        IFA_LOCAL => local = ip_of(value),
        IFA_FLAGS => flags = if value.len() >= 4 { u32_of(value).unwrap_or(0) } else { 0 },
        _ => {}
    });
    Some(InterfaceAddress {
        link_index: u32::from_ne_bytes(payload[4..8].try_into().ok()?) as i32,
        local: local.or(address)?,
        scope: payload[3],
        flags,
    })
}

/// IR14: route_linux.go:1355-1377 `RouteGet`'s rtmsg and RTA_DST.
pub fn route_get_request(destination: IpAddr) -> ([u8; RTMSG_LEN], Vec<u8>) {
    let mut m = [0u8; RTMSG_LEN];
    m[0] = if destination.is_ipv4() { FAMILY_INET } else { FAMILY_INET6 };
    m[1] = if destination.is_ipv4() { 32 } else { 128 };
    m[8..12].copy_from_slice(&RTM_F_LOOKUP_TABLE.to_ne_bytes());
    (m, ip_bytes(destination))
}

/// IR14: the RTA_OIF of a `RouteGet` answer (0 without one).
pub fn route_get_link_index(payload: &[u8]) -> i32 {
    let mut index = 0;
    if payload.len() >= RTMSG_LEN {
        each_attribute(&payload[RTMSG_LEN..], |t, value| {
            if t == RTA_OIF {
                index = u32_of(value).unwrap_or(0) as i32;
            }
        });
    }
    index
}

fn core_dump<T>(
    request_type: u16,
    header: &[u8],
    attributes: &[(u16, u32)],
    mut decode: impl FnMut(&[u8]) -> Option<T>,
) -> Result<Vec<T>, crate::error::KernelError> {
    let collected = std::cell::RefCell::new(Vec::new());
    crate::delivery_netlink::netlink_dump::netlink_dump(
        request_type,
        header,
        attributes,
        || collected.borrow_mut().clear(),
        |payload| {
            collected.borrow_mut().extend(decode(payload));
            true
        },
    )?;
    Ok(collected.into_inner())
}

impl InterfaceRouteOps for NetlinkRouteSet {
    /// netlink_dump.go:354-378 `dumpLinks`.
    fn links(&mut self) -> Result<Vec<LinkEntry>, String> {
        core_dump(RTM_GETLINK, &[0u8; IFINFOMSG_LEN], &[(IFLA_EXT_MASK, RTEXT_FILTER_SKIP_STATS)], parse_link_entry)
            .map_err(|e| e.message)
    }

    /// netlink_dump.go:300-343 `dumpAddresses(family, 0, …)`.
    fn interface_addresses(&mut self, family: u8) -> Result<Vec<InterfaceAddress>, String> {
        let mut header = [0u8; IFADDRMSG_LEN];
        header[0] = family;
        core_dump(RTM_GETADDR, &header, &[], |p| parse_interface_address(p, family)).map_err(|e| e.message)
    }

    /// netlink_dump.go:214-243 `dumpRoutes(family, {table: local, protocol: 83})`; a kernel
    /// without the table answers ENOENT, which is no route.
    fn local_protocol_routes(&mut self, family: u8) -> Result<Vec<RouteView>, String> {
        let mut header = [0u8; RTMSG_LEN];
        header[0] = family;
        header[4] = libc::RT_TABLE_LOCAL;
        header[5] = LOCAL_ROUTE_PROTOCOL;
        let collected = std::cell::RefCell::new(Vec::new());
        let r = crate::delivery_netlink::netlink_dump::netlink_dump(
            RTM_GETROUTE,
            &header,
            &[],
            || collected.borrow_mut().clear(),
            |payload| {
                collected.borrow_mut().extend(parse_route_view(payload));
                true
            },
        );
        match r {
            Ok(()) => {}
            Err(e) if e.errno == Some(libc::ENOENT) => return Ok(Vec::new()),
            Err(e) => return Err(e.message),
        }
        let table = Some(libc::RT_TABLE_LOCAL as u32);
        Ok(filter_route_views(collected.into_inner(), family, table, Some(LOCAL_ROUTE_PROTOCOL)))
    }

    /// redirect_route_interface.go:287-297 `publicRouteInterface`.
    fn public_route_interface(&mut self, family: u8) -> i32 {
        let (m, dst) = route_get_request(public_route_destination(family));
        match execute(RTM_GETROUTE, NLM_F_REQUEST, &m, &[(RTA_DST, &dst)], RTM_NEWROUTE) {
            Ok(answers) => answers.first().map_or(0, |(_, p)| route_get_link_index(p)),
            Err(_) => 0,
        }
    }

    /// redirect_route_interface.go:371-395 `installLocalInterfaceRoute`.
    fn install_interface_route(&mut self, route: &LocalInterfaceRoute, replace: bool) -> Result<(), NlError> {
        let (m, attrs) = install_request(route).map_err(|e| NlError::new(None, e.to_string()))?;
        let exclusive = if replace { NLM_F_REPLACE } else { NLM_F_EXCL };
        let borrowed: Vec<(u16, &[u8])> = attrs.iter().map(|(t, d)| (*t, d.as_slice())).collect();
        execute(RTM_NEWROUTE, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | exclusive, &m, &borrowed, 0)
            .map(|_| ())
            .map_err(nl)
    }
}

/// RN9: redirect_route_reclaim.go:37-53 `ReclaimRedirectRoutes`.
pub fn reclaim_redirect_routes() -> Result<(), SingError> {
    let mut ops = NetlinkRouteSet;
    let _mutex = ops.lock().map_err(SingError::new)?;
    let routes = list_redirect_routes(&mut ops, &[FAMILY_INET, FAMILY_INET6])?;
    let mut errors = Vec::new();
    for (prefix, prefix_routes) in routes {
        if let Err(e) = reclaim_redirect_prefix(&mut ops, &prefix, &prefix_routes) {
            errors.push(Some(SingError::new(format!("reclaim eBPF redirect routes of {prefix}: {e}"))));
        }
    }
    match join_errors(errors) {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// RN9: redirect_route_reclaim.go:55-68 `reclaimRedirectPrefix`.
fn reclaim_redirect_prefix(ops: &mut NetlinkRouteSet, prefix: &Prefix, routes: &[RouteView]) -> Result<(), String> {
    let mut users =
        acquire_dead_instance_slots(&|slot| redirect_route_user_name(prefix, slot)).map_err(|e| e.to_string())?;
    let mut result = Ok(());
    if reclaim_deletes_routes(users.len()) {
        for route in routes {
            if let Err(e) = delete_local_route(ops, route) {
                result = Err(e.text);
                break;
            }
        }
    }
    close_instance_slots(&mut users);
    result
}

#[cfg(test)]
#[path = "redirect_route_netlink_tests.rs"]
mod tests;
