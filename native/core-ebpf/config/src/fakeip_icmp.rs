//! `fakeip-icmp: reply`: the pure parts of sing-box `protocol/ebpf/fakeip_icmp_route.go`
//! (`warnIfLocalFakeIPICMPIPv6Unroutable`, `interfaceRoutesIPv6Prefix`). The configuration checks are
//! `config::{normalize_fakeip_icmp, validate_fakeip_icmp}` and the echo-reply destination decisions
//! `action_policy` / `policy`; the runtime resolves the route (`RTM_GETROUTE`) and logs through the
//! interface warning limiter.
//!
//! A local IPv6 ping to the FakeIP range is only answered when ordinary routing sends it out the local
//! TC interface; without such a route it fails at the kernel's own lookup. This never blocks startup:
//! missing IPv6 connectivity is transient network state.

use crate::prefix::Prefix;

/// The inputs of `warnIfLocalFakeIPICMPIPv6Unroutable`'s early return.
pub fn local_ipv6_route_check_needed(
    local_interface: &str,
    fakeip_icmp_reply: bool,
    local_ipv6: bool,
    fakeip_v6: Option<Prefix>,
) -> bool {
    !local_interface.is_empty() && fakeip_icmp_reply && local_ipv6 && fakeip_v6.is_some()
}

/// The address the route is resolved for (`prefix.Masked().Addr()`).
pub fn route_probe_address(fakeip_v6: &Prefix) -> std::net::IpAddr {
    fakeip_v6.masked().addr()
}

/// One route `RouteGet` returned: its output interface and those of its multipath next hops.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResolvedRoute {
    pub link_index: u32,
    pub multipath: Vec<u32>,
}

/// The result of resolving the route (`ENETUNREACH` / `EHOSTUNREACH` count as "no route").
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RouteLookup {
    Routes(Vec<ResolvedRoute>),
    Unreachable,
    Failed(String),
}

/// sing-box `fakeip_icmp_route.go::interfaceRoutesIPv6Prefix`: whether the selected route leaves
/// through `link_index` (directly or as a multipath next hop).
pub fn routes_leave_via(routes: &[ResolvedRoute], link_index: u32) -> bool {
    routes.iter().any(|r| r.link_index == link_index || r.multipath.contains(&link_index))
}

/// sing-box `fakeip_icmp_route.go::warnIfLocalFakeIPICMPIPv6Unroutable`: the WARN line, if any.
pub fn local_ipv6_route_warning(local_interface: &str, fakeip_v6: &Prefix, lookup: &RouteLookup, link_index: u32) -> Option<String> {
    match lookup {
        RouteLookup::Failed(err) => Some(format!(
            "inspect local IPv6 route for fakeip-icmp on interface {local_interface}: resolve IPv6 route to {}: {err}",
            route_probe_address(fakeip_v6)
        )),
        RouteLookup::Routes(routes) if routes_leave_via(routes, link_index) => None,
        RouteLookup::Routes(_) | RouteLookup::Unreachable => Some(format!(
            "fakeip-icmp=reply has no IPv6 route out local interface {local_interface}; a local IPv6 ping to the FakeIP \
             range will not be answered until this host has real IPv6 connectivity"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_check() {
        let f6 = Prefix::must("fc00::5/18");
        assert!(local_ipv6_route_check_needed("wlan0", true, true, Some(f6)));
        assert!(!local_ipv6_route_check_needed("", true, true, Some(f6)));
        assert!(!local_ipv6_route_check_needed("wlan0", false, true, Some(f6)));
        assert!(!local_ipv6_route_check_needed("wlan0", true, true, None));
        assert_eq!(route_probe_address(&f6).to_string(), "fc00::");
        let routes = vec![ResolvedRoute { link_index: 3, multipath: vec![] }, ResolvedRoute { link_index: 0, multipath: vec![5, 7] }];
        assert!(routes_leave_via(&routes, 3) && routes_leave_via(&routes, 7) && !routes_leave_via(&routes, 4));
        assert_eq!(local_ipv6_route_warning("wlan0", &f6, &RouteLookup::Routes(routes.clone()), 7), None);
        let w = local_ipv6_route_warning("wlan0", &f6, &RouteLookup::Unreachable, 7).unwrap();
        assert!(w.starts_with("fakeip-icmp=reply has no IPv6 route out local interface wlan0;"));
        assert_eq!(local_ipv6_route_warning("wlan0", &f6, &RouteLookup::Routes(routes), 4), Some(w));
        assert_eq!(
            local_ipv6_route_warning("wlan0", &f6, &RouteLookup::Failed("EPERM".into()), 4).unwrap(),
            "inspect local IPv6 route for fakeip-icmp on interface wlan0: resolve IPv6 route to fc00::: EPERM"
        );
    }
}
