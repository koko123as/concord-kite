//! The per-interface routes of the redirect prefixes (B5, third part): `ReconcileInterfaceRoutes`
//! installs each prefix as a local route on the interfaces that are up and carry an address of the
//! prefix's family (at most 64 of them), with that address as the preferred source, and removes the
//! routes it installed for interfaces that no longer qualify.
//!
//! sing-ebpf @57b271b `internal/core/redirect_route_interface.go::{localInterfaceRoutePriority
//! (28-33), maxRedirectInterfaceRoutes (41), ReconcileInterfaceRoutes (81-137),
//! desiredLocalInterfaceRoutes (144-200), localInterfaceRouteSources (204-224),
//! limitLocalInterfaceRouteSources (232-276), boolRank (278-283), publicRouteInterface (287-297),
//! localInterfaceRouteSource (303-313), localInterfaceRouteSourcePreferred (318-320),
//! listLocalInterfaceRoutes (324-363), installLocalInterfaceRoute (371-395),
//! deleteLocalInterfaceRoute (397-408)}`, the interface-route parts of `redirect_route.go::
//! {forgetPrefixLocked (204-214), closeOwnedLocked (218-242), releaseUsersLocked (244-251),
//! IsClosed (254-261)}` (in [`crate::redirect_route_set`]), and `netlink_dump.go::{dumpRoutes
//! (214-243), parseRouteEntry (245-286), dumpAddresses (300-343), dumpLinks (354-378)}` plus
//! sagernet/netlink @b006b90 `route_linux.go:1355-1434 RouteGetWithOptions` for the system side.
//!
//! Behaviour list (one test each, in `redirect_route_interface_tests.rs`; IR13 privileged):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | IR1 | a source is an IPv4 address that is not secondary, or an IPv6 address of universe scope, not link-local, neither tentative nor DAD-failed; invalid, loopback, unspecified and multicast never are (IPv4-mapped addresses are unmapped first) | redirect_route_interface.go:303-313 |
//! | IR2 | per interface the first source listed wins, unless it is deprecated and a later one is not; only up interfaces count; the source is the address unmapped | :204-224, 318-320 |
//! | IR3 | at most `limit` interfaces: the public-route interface first, then physical (no kind), then other virtual kinds, then veth / netkit / bridge / dummy / macvlan / macvtap / ipvlan / ipvtap / ifb; within a rank one with a route of the family already installed first, then the lower index; at or under the limit nothing is dropped | :232-283 |
//! | IR4 | desired routes: every IPv4 prefix on loopback with source 127.0.0.1 and priority 0; every prefix on each source interface of its family with priority 0x53000000 + index; an unsupported family gets none; the order is prefix order, loopback first, then interfaces by index (fixed, review §170 定案) | :144-200, 28-33 |
//! | IR5 | the link dump picks loopback (IFF_LOOPBACK) and up interfaces (IFF_UP); no loopback is `find loopback interface for eBPF redirect routes`; the dump's errors are `list interfaces for eBPF redirect routes: …` and `list interface addresses for eBPF redirect routes: …` | :149-166, 216-218 |
//! | IR6 | listing: local-table protocol-83 local routes of exactly a set prefix whose priority is 0 or 0x53000000 + their own interface (another program's route of the same protocol is left out); one listing per family present; its error is `list eBPF redirect interface routes: …` | :324-363 |
//! | IR7 | reconcile: a nil (closing) set or one without prefixes does nothing and reports no change | :81-89 |
//! | IR8 | reconcile removes an owned route no longer desired: deleted when the kernel still lists it (a change), only forgotten when it does not; a failed delete stays owned, `remove local route for <p> from interface <i>: …`, joined | :103-115 |
//! | IR9 | reconcile installs desired routes: an identical listed route is adopted (no request, no change); a listed route that differs is replaced (NLM_F_REPLACE); a missing one is added exclusively (NLM_F_EXCL); EEXIST is someone else's route, neither owned nor an error; other failures `add local route for <p> on interface <i>: …`, joined; the change flag survives errors | :116-136 |
//! | IR10 | the install request: rtmsg (family, dst_len, table local, protocol 83, scope host, type local), RTA_DST (masked), RTA_PREFSRC, RTA_OIF, RTA_PRIORITY (even 0); a source of the other family or an unsupported prefix is `invalid eBPF redirect interface route for <p> from <s>` | :371-395 |
//! | IR11 | delete: the prefix's local route on the interface with protocol 83 and its priority, no source; ENOENT / ESRCH count as removed | :397-408, redirect_route.go:117-123 |
//! | IR12 | close removes the owned interface routes before the loopback routes; a failure keeps them owned and the user slots held; a prefix forgotten on close (another live user) drops its interface routes too; is closed only with none left | redirect_route.go:204-261 |
//! | IR13 | (privileged) in a new netns: a veth pair up with an address gets the prefix on lo and on the veth with the veth address as source; a second pass changes nothing; Close removes both | redirect_route_integration_test.go:32-110 |
//! | IR14 | system decoding: a link's index, flags and IFLA_LINKINFO/IFLA_INFO_KIND (NUL cut); an address's IFA_LOCAL (else IFA_ADDRESS), scope, flags (IFA_FLAGS over the header's byte); RouteGet asks with RTM_F_LOOKUP_TABLE and RTA_DST (1.1.1.1 / 2606:4700:4700::1111) and reads RTA_OIF of the first answer, 0 on any error | netlink_dump.go:300-378, route_linux.go:1355-1434, redirect_route_interface.go:287-297 |
//!
//! Divergences (推断):
//! - IR4 / IR8 / IR9: Go ranges over maps, so the order of requests and of joined errors is random;
//!   here it is fixed (review §170 定案「遍历顺序固定」).
//! - IR3: the two capacity limits are not validated here (review §170 定案「两容量非法先报 proxy」,
//!   unchanged): `limit` is the constant 64.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use core_ebpf_config::Prefix;
use core_ebpf_runtime_core::cleanup::{join_errors, SingError};

use crate::redirect_route::{
    candidate_family, local_interface_route_priority, RouteView, AF_INET, AF_INET6,
    LOCAL_ROUTE_INTERFACE_PRIORITY_BASE, LOCAL_ROUTE_PROTOCOL,
};
use crate::redirect_route_set::{delete_local_route, NlError, RouteSetOps};

/// redirect_route_interface.go:41 `maxRedirectInterfaceRoutes`.
pub const MAX_REDIRECT_INTERFACE_ROUTES: usize = 64;

pub const IFF_UP: u32 = libc::IFF_UP as u32;
pub const IFF_LOOPBACK: u32 = libc::IFF_LOOPBACK as u32;
pub const IFA_F_SECONDARY: u32 = 0x01;
pub const IFA_F_DADFAILED: u32 = 0x08;
pub const IFA_F_DEPRECATED: u32 = 0x20;
pub const IFA_F_TENTATIVE: u32 = 0x40;
pub const RT_SCOPE_UNIVERSE: u8 = 0;

/// netlink_dump.go:345-352 `linkEntry`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkEntry {
    pub index: i32,
    pub flags: u32,
    /// The kind a virtual interface was created with, empty for a physical one.
    pub kind: String,
}

/// netlink_dump.go:288-297 `addressEntry` (the fields the interface routes read).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InterfaceAddress {
    pub link_index: i32,
    /// The interface's own address (IFA_LOCAL, else IFA_ADDRESS).
    pub local: IpAddr,
    pub scope: u8,
    pub flags: u32,
}

/// redirect_route_interface.go:48-55 `localInterfaceRoute`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalInterfaceRoute {
    pub prefix: Prefix,
    pub link_index: i32,
    /// None when a listed route carries no RTA_PREFSRC (Go's invalid `netip.Addr`).
    pub source: Option<IpAddr>,
    pub priority: u32,
}

impl LocalInterfaceRoute {
    fn key(&self) -> (Prefix, i32) {
        (self.prefix, self.link_index)
    }
}

/// The kernel effects the interface routes need beyond [`RouteSetOps`].
pub trait InterfaceRouteOps: RouteSetOps {
    /// `dumpLinks`.
    fn links(&mut self) -> Result<Vec<LinkEntry>, String>;
    /// `dumpAddresses(family, 0, …)` with scope and flags.
    fn interface_addresses(&mut self, family: u8) -> Result<Vec<InterfaceAddress>, String>;
    /// `dumpRoutes(family, {table: local, protocol: 83})`.
    fn local_protocol_routes(&mut self, family: u8) -> Result<Vec<RouteView>, String>;
    /// `publicRouteInterface`: the interface a public destination leaves through, or 0.
    fn public_route_interface(&mut self, family: u8) -> i32;
    /// `installLocalInterfaceRoute`'s request.
    fn install_interface_route(&mut self, route: &LocalInterfaceRoute, replace: bool) -> Result<(), NlError>;
}

fn unmap(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

fn is_link_local_unicast(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

/// IR1: redirect_route_interface.go:303-313 `localInterfaceRouteSource`.
pub fn local_interface_route_source(address: &InterfaceAddress) -> bool {
    let ip = unmap(address.local);
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    if ip.is_ipv4() {
        return address.flags & IFA_F_SECONDARY == 0;
    }
    address.scope == RT_SCOPE_UNIVERSE
        && !is_link_local_unicast(&ip)
        && address.flags & (IFA_F_TENTATIVE | IFA_F_DADFAILED) == 0
}

/// IR2: redirect_route_interface.go:318-320 `localInterfaceRouteSourcePreferred`.
pub fn local_interface_route_source_preferred(candidate: &InterfaceAddress, current: &InterfaceAddress) -> bool {
    current.flags & IFA_F_DEPRECATED != 0 && candidate.flags & IFA_F_DEPRECATED == 0
}

/// IR2: redirect_route_interface.go:204-224 `localInterfaceRouteSources`, by interface index.
pub fn local_interface_route_sources(addresses: &[InterfaceAddress], up_links: &[LinkEntry]) -> Vec<(i32, IpAddr)> {
    let mut preferred: Vec<InterfaceAddress> = Vec::new();
    for address in addresses {
        if !up_links.iter().any(|l| l.index == address.link_index) || !local_interface_route_source(address) {
            continue;
        }
        match preferred.iter_mut().find(|p| p.link_index == address.link_index) {
            Some(existing) => {
                if local_interface_route_source_preferred(address, existing) {
                    *existing = *address;
                }
            }
            None => preferred.push(*address),
        }
    }
    let mut sources: Vec<(i32, IpAddr)> = preferred.iter().map(|a| (a.link_index, unmap(a.local))).collect();
    sources.sort_by_key(|(index, _)| *index);
    sources
}

fn kind_rank(kind: &str) -> u8 {
    match kind {
        "" => 1,
        "veth" | "netkit" | "bridge" | "dummy" | "macvlan" | "macvtap" | "ipvlan" | "ipvtap" | "ifb" => 3,
        _ => 2,
    }
}

/// IR3: redirect_route_interface.go:232-283 `limitLocalInterfaceRouteSources`. `installed` are the
/// interfaces with a listed route of the family; the kept sources stay in index order.
pub fn limit_local_interface_route_sources(
    sources: &mut Vec<(i32, IpAddr)>,
    links: &[LinkEntry],
    installed: &[i32],
    uplink: i32,
    limit: usize,
) {
    if sources.len() <= limit {
        return;
    }
    let rank = |index: i32| links.iter().find(|l| l.index == index).map_or(1, |l| kind_rank(&l.kind));
    let mut indexes: Vec<i32> = sources.iter().map(|(i, _)| *i).collect();
    indexes.sort_by(|&left, &right| {
        if left == uplink || right == uplink {
            return (left != uplink).cmp(&(right != uplink));
        }
        rank(left)
            .cmp(&rank(right))
            .then((!installed.contains(&left)).cmp(&!installed.contains(&right)))
            .then(left.cmp(&right))
    });
    let dropped: Vec<i32> = indexes[limit..].to_vec();
    sources.retain(|(i, _)| !dropped.contains(i));
}

fn cause(err: impl std::fmt::Display, message: impl std::fmt::Display) -> SingError {
    SingError::new(format!("{message}: {err}"))
}

/// IR6: redirect_route_interface.go:324-363 `listLocalInterfaceRoutes`.
pub fn list_local_interface_routes<O: InterfaceRouteOps>(
    ops: &mut O,
    prefixes: &[Prefix],
) -> Result<Vec<LocalInterfaceRoute>, SingError> {
    let mut families: Vec<u8> = Vec::new();
    for prefix in prefixes {
        if let Some(family) = candidate_family(prefix) {
            if !families.contains(&family) {
                families.push(family);
            }
        }
    }
    let mut current = Vec::new();
    for family in families {
        let routes = ops.local_protocol_routes(family).map_err(|e| cause(e, "list eBPF redirect interface routes"))?;
        for route in routes {
            if route.route_type != libc::RTN_LOCAL
                || route.table != libc::RT_TABLE_LOCAL as u32
                || route.protocol != LOCAL_ROUTE_PROTOCOL
                || route.family != family
            {
                continue;
            }
            let Some((ip, bits)) = route.dst else { continue };
            let Some(destination) = Prefix::new(ip, bits).map(|p| p.masked()) else { continue };
            if !prefixes.contains(&destination) {
                continue;
            }
            if route.priority != 0
                && route.priority != LOCAL_ROUTE_INTERFACE_PRIORITY_BASE.wrapping_add(route.link_index as u32)
            {
                continue;
            }
            let entry = LocalInterfaceRoute {
                prefix: destination,
                link_index: route.link_index,
                source: route.src,
                priority: route.priority,
            };
            match current.iter_mut().find(|c: &&mut LocalInterfaceRoute| c.key() == entry.key()) {
                Some(existing) => *existing = entry,
                None => current.push(entry),
            }
        }
    }
    Ok(current)
}

/// IR4 / IR5: redirect_route_interface.go:144-200 `desiredLocalInterfaceRoutes`.
pub fn desired_local_interface_routes<O: InterfaceRouteOps>(
    ops: &mut O,
    prefixes: &[Prefix],
    current: &[LocalInterfaceRoute],
    limit: usize,
) -> Result<Vec<LocalInterfaceRoute>, SingError> {
    let links = ops.links().map_err(|e| cause(e, "list interfaces for eBPF redirect routes"))?;
    let mut loopback_index = 0;
    let mut up_links: Vec<LinkEntry> = Vec::new();
    for link in links {
        if link.flags & IFF_LOOPBACK != 0 {
            loopback_index = link.index;
        } else if link.flags & IFF_UP != 0 {
            up_links.push(link);
        }
    }
    if loopback_index == 0 {
        return Err(SingError::new("find loopback interface for eBPF redirect routes"));
    }
    let mut sources: Vec<(u8, Vec<(i32, IpAddr)>)> = Vec::with_capacity(2);
    for prefix in prefixes {
        let Some(family) = candidate_family(prefix) else { continue };
        if sources.iter().any(|(f, _)| *f == family) {
            continue;
        }
        let addresses = ops
            .interface_addresses(family)
            .map_err(|e| cause(e, "list interface addresses for eBPF redirect routes"))?;
        let mut family_sources = local_interface_route_sources(&addresses, &up_links);
        if family_sources.len() > limit {
            let installed: Vec<i32> =
                current.iter().filter(|c| candidate_family(&c.prefix) == Some(family)).map(|c| c.link_index).collect();
            let uplink = ops.public_route_interface(family);
            limit_local_interface_route_sources(&mut family_sources, &up_links, &installed, uplink, limit);
        }
        sources.push((family, family_sources));
    }
    let mut desired = Vec::new();
    for prefix in prefixes {
        let Some(family) = candidate_family(prefix) else { continue };
        if family == AF_INET {
            desired.push(LocalInterfaceRoute {
                prefix: *prefix,
                link_index: loopback_index,
                source: Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))),
                priority: 0,
            });
        }
        if let Some((_, family_sources)) = sources.iter().find(|(f, _)| *f == family) {
            for (link_index, source) in family_sources {
                desired.push(LocalInterfaceRoute {
                    prefix: *prefix,
                    link_index: *link_index,
                    source: Some(*source),
                    priority: local_interface_route_priority(*link_index, loopback_index),
                });
            }
        }
    }
    Ok(desired)
}

/// IR10: redirect_route_interface.go:371-395, the rtmsg and attributes of
/// `installLocalInterfaceRoute`.
pub fn install_request(route: &LocalInterfaceRoute) -> Result<([u8; 12], Vec<(u16, Vec<u8>)>), SingError> {
    let invalid = || {
        let source = route.source.map_or_else(|| "invalid IP".to_string(), |s| s.to_string());
        SingError::new(format!("invalid eBPF redirect interface route for {} from {source}", route.prefix))
    };
    let family = candidate_family(&route.prefix).ok_or_else(invalid)?;
    let source = match route.source {
        Some(s) if s.is_ipv4() == route.prefix.is_4() => s,
        _ => return Err(invalid()),
    };
    let mut m = [0u8; 12];
    m[0] = family;
    m[1] = route.prefix.bits();
    m[4] = libc::RT_TABLE_LOCAL;
    m[5] = LOCAL_ROUTE_PROTOCOL;
    m[6] = libc::RT_SCOPE_HOST;
    m[7] = libc::RTN_LOCAL;
    let bytes = |ip: IpAddr| match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    };
    let attrs = vec![
        (libc::RTA_DST, bytes(route.prefix.masked().addr())),
        (libc::RTA_PREFSRC, bytes(source)),
        (libc::RTA_OIF, (route.link_index as u32).to_ne_bytes().to_vec()),
        (libc::RTA_PRIORITY, route.priority.to_ne_bytes().to_vec()),
    ];
    Ok((m, attrs))
}

/// IR11: redirect_route_interface.go:397-408, the route `deleteLocalInterfaceRoute` removes.
pub fn interface_route_view(route: &LocalInterfaceRoute) -> RouteView {
    let masked = route.prefix.masked();
    RouteView {
        family: candidate_family(&route.prefix).unwrap_or(0),
        link_index: route.link_index,
        dst: Some((masked.addr(), masked.bits())),
        scope: libc::RT_SCOPE_HOST,
        table: libc::RT_TABLE_LOCAL as u32,
        route_type: libc::RTN_LOCAL,
        protocol: LOCAL_ROUTE_PROTOCOL,
        src: None,
        priority: route.priority,
        has_next_hop: false,
    }
}

/// IR11: `deleteLocalInterfaceRoute` (ENOENT / ESRCH count as removed).
pub fn delete_local_interface_route<O: RouteSetOps>(ops: &mut O, route: &LocalInterfaceRoute) -> Result<(), NlError> {
    delete_local_route(ops, &interface_route_view(route))
}

/// IR7–IR9: redirect_route_interface.go:81-137 `ReconcileInterfaceRoutes` over the set's state:
/// the owned routes are updated in place; returns whether any route changed and the joined error.
pub(crate) fn reconcile<O: InterfaceRouteOps>(
    ops: &mut O,
    prefixes: &[Prefix],
    owned: &mut Vec<LocalInterfaceRoute>,
) -> (bool, Option<SingError>) {
    let current = match list_local_interface_routes(ops, prefixes) {
        Ok(current) => current,
        Err(e) => return (false, Some(e)),
    };
    let desired = match desired_local_interface_routes(ops, prefixes, &current, MAX_REDIRECT_INTERFACE_ROUTES) {
        Ok(desired) => desired,
        Err(e) => return (false, Some(e)),
    };
    let mut changed = false;
    let mut errors: Vec<Option<SingError>> = Vec::new();
    let mut kept = Vec::with_capacity(owned.len());
    for route in owned.drain(..) {
        if desired.iter().any(|d| d.key() == route.key()) {
            kept.push(route);
            continue;
        }
        if current.iter().any(|c| c.key() == route.key()) {
            if let Err(e) = delete_local_interface_route(ops, &route) {
                errors.push(Some(cause(
                    e.text,
                    format!("remove local route for {} from interface {}", route.prefix, route.link_index),
                )));
                kept.push(route);
                continue;
            }
            changed = true;
        }
    }
    *owned = kept;
    for route in &desired {
        let installed = current.iter().find(|c| c.key() == route.key());
        if installed == Some(route) {
            // A matching route left by an instance that did not shut down is adopted.
            set_owned(owned, *route);
            continue;
        }
        let result = install_request(route)
            .map_err(|e| NlError::new(None, e.to_string()))
            .and_then(|_| ops.install_interface_route(route, installed.is_some()));
        if let Err(e) = result {
            if e.errno == Some(libc::EEXIST) {
                // Someone else's route of the same prefix and priority serves the same lookups.
                continue;
            }
            errors.push(Some(cause(
                e.text,
                format!("add local route for {} on interface {}", route.prefix, route.link_index),
            )));
            continue;
        }
        set_owned(owned, *route);
        changed = true;
    }
    (changed, join_errors(errors))
}

fn set_owned(owned: &mut Vec<LocalInterfaceRoute>, route: LocalInterfaceRoute) {
    match owned.iter_mut().find(|o| o.key() == route.key()) {
        Some(existing) => *existing = route,
        None => owned.push(route),
    }
}

/// IR14: the destination `publicRouteInterface` looks up for a family.
pub fn public_route_destination(family: u8) -> IpAddr {
    if family == AF_INET6 {
        IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111))
    } else {
        IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))
    }
}

#[cfg(test)]
#[path = "redirect_route_interface_tests.rs"]
mod tests;
