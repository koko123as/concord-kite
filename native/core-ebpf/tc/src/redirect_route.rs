//! The redirect prefix routes (B1b b.5, first part): which prefixes get a local route, the
//! loopback route a set installs, how a route this port installed is told from anyone else's, the
//! user slot names that keep a live set's prefix off the reclaim, and the reclaim decisions.
//!
//! sing-box @e04d310 `protocol/ebpf/redirect_route.go::setupLocalRoutes` (38-53) with `ipv6.go`;
//! sing-ebpf @57b271b `internal/core/redirect_route.go::{localRouteProtocol, loopbackRouteProtocol
//! (34-43), addLocalRoute's route (265-279), candidateFamily (301-312), routePrefixContains
//! (322-332), prefixFromIPNet (334-348)}`, `redirect_route_interface.go::{localRouteInterfacePriorityBase
//! (24), localInterfaceRoutePriority (28-33)}`, `redirect_route_reclaim.go::{redirectRouteMutex,
//! redirectRouteUserName (17-22), reclaimRedirectPrefix's decision (56-68), isRedirectRoute
//! (70-97), redirectPrefixHasOtherUsers (125-132)}`. The rtnetlink side (list / add / delete,
//! the conflict check, the instance slots themselves) follows with the route set.
//!
//! Behaviour list (one test each, in `redirect_route_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | RR1 | protocols 83 (interface routes) and 84 (loopback route); interface route priority = 0x53000000 + ifindex, 0 on the loopback | redirect_route.go:34-43, redirect_route_interface.go:24-33 |
//! | RR2 | the prefixes of a set: the IPv4 prefix when valid, then the IPv6 one when local cgroup IPv6 or shared rewrite IPv6 is on | sing-box redirect_route.go:38-53, ipv6.go:5-15 |
//! | RR3 | candidate family: IPv4, IPv6 that is not 4in6, else none | redirect_route.go:301-312 |
//! | RR4 | the loopback route: link = lo, family, masked destination, host scope, local table, local type, protocol 84; an invalid prefix is `invalid eBPF redirect prefix: <p>` | :265-279 |
//! | RR5 | a route destination is a prefix only with matching address length (an IPv4-mapped destination of a 128-bit mask is not); unmapped and masked | :334-348 |
//! | RR6 | a route covers a prefix when it is of the same length, no longer, and contains the prefix's address | :322-332 |
//! | RR7 | a redirect route: local table, local type, no gateway / via / multipath / encap, a valid destination, host scope for IPv4 (IPv6 scope not read); protocol 84 needs the loopback link, no source and (IPv4) no priority; protocol 83 needs a source and the interface priority; any other protocol is not | redirect_route_reclaim.go:70-97 |
//! | RR8 | user slot names `@sing-ebpf-redirect-route/<masked prefix>`, `/<slot>` after slot 0; the reclaim mutex `redirect-routes` | :17-22, ownership instance_slot.go:132-137 |
//! | RR9 | reclaim deletes a prefix's routes only when every one of the 16 user slots was free; other users = 16 − free − 1 | :56-68, 125-132 |

use std::net::IpAddr;

use core_ebpf_config::Prefix;
use core_ebpf_runtime_core::ownership::{instance_slot_name, MAX_INSTANCE_SLOTS};

/// redirect_route.go:38 `localRouteProtocol`.
pub const LOCAL_ROUTE_PROTOCOL: u8 = 83;
/// redirect_route.go:43 `loopbackRouteProtocol`.
pub const LOOPBACK_ROUTE_PROTOCOL: u8 = 84;
/// redirect_route_interface.go:24 `localRouteInterfacePriorityBase`.
pub const LOCAL_ROUTE_INTERFACE_PRIORITY_BASE: u32 = 0x5300_0000;
/// redirect_route_reclaim.go:17 `redirectRouteMutex`.
pub const REDIRECT_ROUTE_MUTEX: &str = "redirect-routes";

/// redirect_route_interface.go:28-33 `localInterfaceRoutePriority`.
pub fn local_interface_route_priority(link_index: i32, loopback_index: i32) -> u32 {
    if link_index == loopback_index {
        return 0;
    }
    LOCAL_ROUTE_INTERFACE_PRIORITY_BASE.wrapping_add(link_index as u32)
}

/// RR2: sing-box redirect_route.go:38-53 `setupLocalRoutes`' prefixes. `cgroup_ipv6` is
/// `cgroupIPv6Enabled()`, `shared_rewrite_ipv6` `sharedRewriteIPv6Enabled()` (both already require
/// a valid IPv6 prefix, ipv6.go:5-15).
pub fn local_route_prefixes(
    redirect_ipv4: Option<Prefix>,
    redirect_ipv6: Option<Prefix>,
    cgroup_ipv6: bool,
    shared_rewrite_ipv6: bool,
) -> Vec<Prefix> {
    let mut prefixes = Vec::with_capacity(2);
    prefixes.extend(redirect_ipv4);
    if cgroup_ipv6 || shared_rewrite_ipv6 {
        prefixes.extend(redirect_ipv6);
    }
    prefixes
}

/// `unix.AF_INET` / `unix.AF_INET6`.
pub const AF_INET: u8 = libc::AF_INET as u8;
pub const AF_INET6: u8 = libc::AF_INET6 as u8;

/// RR3: redirect_route.go:301-312 `candidateFamily` (`None` is `AF_UNSPEC`).
pub fn candidate_family(prefix: &Prefix) -> Option<u8> {
    match prefix.addr() {
        IpAddr::V4(_) => Some(AF_INET),
        IpAddr::V6(_) if !prefix.is_4in6() => Some(AF_INET6),
        IpAddr::V6(_) => None,
    }
}

/// The fields of a netlink `Route` the redirect routes use (vishvananda/netlink `Route`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RouteView {
    pub family: u8,
    pub link_index: i32,
    /// `Dst`: the address and prefix length as rtnetlink reports them.
    pub dst: Option<(IpAddr, u8)>,
    pub scope: u8,
    pub table: u32,
    pub route_type: u8,
    pub protocol: u8,
    /// `Src`: kept so a delete names it again (RTA_PREFSRC), as `RouteDel(&listed)` does
    /// (review §170).
    pub src: Option<IpAddr>,
    pub priority: u32,
    /// `Gw != nil || Via != nil || len(MultiPath) != 0 || Encap != nil`.
    pub has_next_hop: bool,
}

/// RR4: redirect_route.go:265-279, the route `addLocalRoute` installs for a prefix.
pub fn loopback_route(loopback_index: i32, prefix: &Prefix) -> Result<RouteView, String> {
    let family = candidate_family(prefix).ok_or_else(|| format!("invalid eBPF redirect prefix: {prefix}"))?;
    let masked = prefix.masked();
    Ok(RouteView {
        family,
        link_index: loopback_index,
        dst: Some((masked.addr(), masked.bits())),
        scope: libc::RT_SCOPE_HOST,
        table: libc::RT_TABLE_LOCAL as u32,
        route_type: libc::RTN_LOCAL,
        protocol: LOOPBACK_ROUTE_PROTOCOL,
        ..Default::default()
    })
}

/// RR5: redirect_route.go:334-348 `prefixFromIPNet` over rtnetlink's destination (netlink builds
/// the `IPNet` with a mask as long as the address it read, so an IPv4-mapped address under a
/// 128-bit mask does not unmap to a valid prefix).
pub fn prefix_from_dst(dst: Option<(IpAddr, u8)>) -> Option<Prefix> {
    let (addr, bits) = dst?;
    match addr {
        IpAddr::V6(a) if a.to_ipv4_mapped().is_some() => None,
        addr => Prefix::new(addr, bits).map(|p| p.masked()),
    }
}

/// RR6: redirect_route.go:322-332 `routePrefixContains`.
pub fn route_prefix_contains(dst: Option<(IpAddr, u8)>, prefix: &Prefix) -> bool {
    let Some(destination) = prefix_from_dst(dst) else {
        return false;
    };
    let prefix = prefix.masked();
    if destination.is_4() != prefix.is_4() || destination.bits() > prefix.bits() {
        return false;
    }
    destination.contains(&prefix.addr())
}

/// RR7: redirect_route_reclaim.go:70-97 `isRedirectRoute`.
pub fn is_redirect_route(route: &RouteView, loopback_index: i32) -> bool {
    if route.table != libc::RT_TABLE_LOCAL as u32 || route.route_type != libc::RTN_LOCAL || route.has_next_hop {
        return false;
    }
    let Some(dst) = prefix_from_dst(route.dst) else {
        return false;
    };
    let ipv4 = dst.is_4();
    if ipv4 && route.scope != libc::RT_SCOPE_HOST {
        return false;
    }
    match route.protocol {
        LOOPBACK_ROUTE_PROTOCOL => {
            route.link_index == loopback_index && route.src.is_none() && (!ipv4 || route.priority == 0)
        }
        LOCAL_ROUTE_PROTOCOL => {
            route.src.is_some() && route.priority == local_interface_route_priority(route.link_index, loopback_index)
        }
        _ => false,
    }
}

/// RR8: redirect_route_reclaim.go:19-22 `redirectRouteUserName`.
pub fn redirect_route_user_name(prefix: &Prefix, slot: usize) -> String {
    instance_slot_name(&format!("@sing-ebpf-redirect-route/{}", prefix.masked()), slot)
}

/// RR9: redirect_route_reclaim.go:61-66: the routes of a prefix go only when every user slot was
/// dead (`free` is how many `AcquireDeadInstanceSlots` took).
pub fn reclaim_deletes_routes(free: usize) -> bool {
    free == MAX_INSTANCE_SLOTS
}

/// RR9: redirect_route_reclaim.go:125-132 `redirectPrefixHasOtherUsers` for a caller that holds
/// one slot.
pub fn prefix_has_other_users(free: usize) -> bool {
    MAX_INSTANCE_SLOTS as i64 - free as i64 - 1 > 0
}

#[cfg(test)]
#[path = "redirect_route_tests.rs"]
mod tests;
