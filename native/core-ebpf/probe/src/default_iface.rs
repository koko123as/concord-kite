//! The host's default interface, looked up by the listener itself.
//!
//! sing-box `protocol/ebpf/interface_events.go::startTCInterfaceMonitor` reads the default interface
//! from the core's monitor when there is one and otherwise creates its own
//! (`tun.NewDefaultInterfaceMonitor`, "defaultInterfaceOwned"). concord's extension API has no such
//! monitor, so the eBPF listener always takes the owned path; this module is the lookup of that
//! monitor, ported from reF1nd/sing-tun @ 561a769:
//!
//! - `monitor_android.go::checkUpdate`: the first rule (IPv4, then IPv6) with fwmark mask `0xffff`
//!   names the default network's table (a VPN's `0x20000` UID-range rule is skipped: sing-box's
//!   `overrideAndroidVPN` is off); the first route of that table is the default interface.
//! - `monitor_linux_default.go::checkDefaultRoute`: the first unicast route of the main table with no
//!   destination (or its first live multipath next hop).
//!
//! The core runs as a static musl binary on Android, so the Android variant is chosen at run time
//! ([`is_android`]) instead of by build tag. A name of a socket_assign delivery pair
//! (sing-ebpf `runtime.IsTCDeliveryInterface`) is never reported (`hostDefaultInterfaceName`).

use crate::netlink::{attributes, request_messages, NlError};

const NLM_F_REQUEST: u16 = 1;
const NLM_F_DUMP: u16 = 0x300;
const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const RTM_NEWROUTE: u16 = 24;
const RTM_GETROUTE: u16 = 26;
const RTM_NEWRULE: u16 = 32;
const RTM_GETRULE: u16 = 34;
const IFLA_IFNAME: u16 = 3;
const IFINFOMSG_LEN: usize = 16;
const RTMSG_LEN: usize = 12;
const FIB_RULE_HDR_LEN: usize = 12;
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_MULTIPATH: u16 = 9;
const RTA_TABLE: u16 = 15;
const FRA_FWMASK: u16 = 11;
const FRA_TABLE: u16 = 15;
const FRA_UID_RANGE: u16 = 20;
const RTN_UNICAST: u8 = 1;
const RTM_F_CLONED: u32 = 0x200;
const RTNH_F_DEAD: u8 = 1;
const RTNH_LEN: usize = 8;
/// linux/rtnetlink.h `RT_TABLE_MAIN`.
pub const RT_TABLE_MAIN: u32 = 254;

/// Android's default-network rule: `fwmark 0x0/0xffff iif lo lookup <table>` (netd).
const ANDROID_DEFAULT_MASK: u32 = 0xffff;
/// A VPN's UID-range rule (netd's explicit-network mark bit).
const ANDROID_VPN_MASK: u32 = 0x20000;

/// sing-ebpf `runtime/tc_delivery.go`: `tcRedirectNamePrefix`, `tcDeliveryNameSuffixLength`.
const TC_DELIVERY_PREFIX: &str = "sbt";
const TC_DELIVERY_SUFFIX_LEN: usize = 8;

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// The fields of one RTM_NEWRULE the lookup reads.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuleEntry {
    pub table: u32,
    pub fwmask: u32,
    pub uid_range: bool,
}

/// The fields of one RTM_NEWROUTE the lookup reads.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RouteEntry {
    pub table: u32,
    pub route_type: u8,
    pub cloned: bool,
    pub has_dst: bool,
    pub link_index: u32,
    /// (ifindex, rtnh_flags) of each `RTA_MULTIPATH` next hop.
    pub multipath: Vec<(u32, u8)>,
}

fn u32_attr(data: &[u8]) -> Option<u32> {
    Some(u32::from_ne_bytes(data.get(..4)?.try_into().ok()?))
}

/// vishvananda/netlink `RuleListFiltered`'s decode, the fields read here: the table (`FRA_TABLE`
/// over the header's byte), the fwmark mask and whether a UID range is set.
pub fn parse_rule(payload: &[u8]) -> Option<RuleEntry> {
    if payload.len() < FIB_RULE_HDR_LEN {
        return None;
    }
    let mut rule = RuleEntry { table: payload[4] as u32, ..Default::default() };
    for (t, data) in attributes(payload, FIB_RULE_HDR_LEN) {
        match t {
            FRA_TABLE => rule.table = u32_attr(data)?,
            FRA_FWMASK => rule.fwmask = u32_attr(data)?,
            FRA_UID_RANGE => rule.uid_range = true,
            _ => {}
        }
    }
    Some(rule)
}

/// vishvananda/netlink `deserializeRoute`, the fields read here.
pub fn parse_route_entry(payload: &[u8]) -> Option<RouteEntry> {
    if payload.len() < RTMSG_LEN {
        return None;
    }
    let mut route = RouteEntry {
        table: payload[4] as u32,
        route_type: payload[7],
        cloned: u32::from_ne_bytes(payload[8..12].try_into().ok()?) & RTM_F_CLONED != 0,
        ..Default::default()
    };
    for (t, data) in attributes(payload, RTMSG_LEN) {
        match t {
            RTA_TABLE => route.table = u32_attr(data)?,
            RTA_DST => route.has_dst = true,
            RTA_OIF => route.link_index = u32_attr(data)?,
            RTA_MULTIPATH => {
                let mut off = 0;
                while off + RTNH_LEN <= data.len() {
                    let len = u16::from_ne_bytes(data[off..off + 2].try_into().ok()?) as usize;
                    if len < RTNH_LEN || off + len > data.len() {
                        break;
                    }
                    let flags = data[off + 2];
                    let ifindex = u32::from_ne_bytes(data[off + 4..off + 8].try_into().ok()?);
                    route.multipath.push((ifindex, flags));
                    off += align4(len);
                }
            }
            _ => {}
        }
    }
    Some(route)
}

/// monitor_android.go: the table of the first `0xffff`-mask rule; 0x20000 UID-range (VPN) rules are
/// passed over (overrideAndroidVPN off). `None` is sing-tun's `ErrNoRoute`.
pub fn android_default_table(rules: &[RuleEntry]) -> Option<u32> {
    rules
        .iter()
        .filter(|r| !(r.fwmask == ANDROID_VPN_MASK && r.uid_range))
        .find(|r| r.fwmask == ANDROID_DEFAULT_MASK)
        .map(|r| r.table)
        .filter(|&t| t != 0)
}

/// monitor_android.go: the first route of the default table (`routes[0].LinkIndex`; RouteListFiltered
/// drops cloned routes and those of other tables). `None` is "no route in default table"
/// (`ErrNoRoute`). A first route without an output interface gives `Some(0)`: like Go's
/// `LinkByIndex(0)` (monitor_android.go:48-51) the name lookup then fails, so the monitor logs
/// "check interface", re-checks a second later and keeps the previous default (review D2).
pub fn android_default_link(routes: &[RouteEntry], table: u32) -> Option<u32> {
    routes.iter().filter(|r| !r.cloned && r.table == table).map(|r| r.link_index).next()
}

/// monitor_linux_default.go::checkDefaultRoute: the first unicast destination-less route of the main
/// table, or the first next hop of a multipath one that is not dead.
pub fn main_default_link(routes: &[RouteEntry]) -> Option<u32> {
    for r in routes.iter().filter(|r| !r.cloned && r.table == RT_TABLE_MAIN) {
        if r.has_dst || r.route_type != RTN_UNICAST {
            continue;
        }
        let index = if r.multipath.is_empty() {
            r.link_index
        } else {
            r.multipath.iter().find(|(_, flags)| flags & RTNH_F_DEAD == 0).map_or(0, |(i, _)| *i)
        };
        if index != 0 {
            return Some(index);
        }
    }
    None
}

/// sing-ebpf `runtime.IsTCDeliveryInterface`: the host end of a socket_assign delivery pair.
pub fn is_tc_delivery_interface(name: &str) -> bool {
    name.strip_prefix(TC_DELIVERY_PREFIX)
        .is_some_and(|s| s.len() == TC_DELIVERY_SUFFIX_LEN && s.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')))
}

/// sing-box `interface_events.go::hostDefaultInterfaceName`.
pub fn host_default_interface_name(name: &str) -> &str {
    if is_tc_delivery_interface(name) {
        ""
    } else {
        name
    }
}

/// Whether the core runs on Android (sing-tun's `android` build tag; the core is a linux-musl binary).
pub fn is_android() -> bool {
    std::path::Path::new("/system/build.prop").exists()
}

fn dump(msg_type: u16, reply: u16, fixed: &[u8]) -> Result<Vec<Vec<u8>>, NlError> {
    Ok(request_messages(msg_type, NLM_F_REQUEST | NLM_F_DUMP, fixed, &[])?
        .into_iter()
        .filter(|(t, _)| *t == reply)
        .map(|(_, p)| p)
        .collect())
}

/// netlink `RuleList(FAMILY_ALL)`: IPv4 rules, then IPv6.
pub fn rule_list() -> Result<Vec<RuleEntry>, NlError> {
    let mut out = Vec::new();
    for family in [libc::AF_INET, libc::AF_INET6] {
        let mut fixed = [0u8; FIB_RULE_HDR_LEN];
        fixed[0] = family as u8;
        out.extend(dump(RTM_GETRULE, RTM_NEWRULE, &fixed)?.iter().filter_map(|p| parse_rule(p)));
    }
    Ok(out)
}

/// netlink `RouteListFiltered(FAMILY_ALL, {Table}, RT_FILTER_TABLE)`: every route of both families;
/// the selection filters the table.
pub fn route_list() -> Result<Vec<RouteEntry>, NlError> {
    let mut out = Vec::new();
    for family in [libc::AF_INET, libc::AF_INET6] {
        let mut fixed = [0u8; RTMSG_LEN];
        fixed[0] = family as u8;
        out.extend(dump(RTM_GETROUTE, RTM_NEWROUTE, &fixed)?.iter().filter_map(|p| parse_route_entry(p)));
    }
    Ok(out)
}

/// netlink `LinkByIndex(index).Attrs().Name`.
pub fn link_name(index: u32) -> Result<String, NlError> {
    let mut fixed = [0u8; IFINFOMSG_LEN];
    fixed[4..8].copy_from_slice(&(index as i32).to_ne_bytes());
    let messages = request_messages(RTM_GETLINK, NLM_F_REQUEST, &fixed, &[])?;
    messages
        .iter()
        .filter(|(t, _)| *t == RTM_NEWLINK)
        .find_map(|(_, p)| {
            attributes(p, IFINFOMSG_LEN).into_iter().find(|(t, _)| *t == IFLA_IFNAME).map(|(_, d)| {
                let end = d.iter().position(|&b| b == 0).unwrap_or(d.len());
                String::from_utf8_lossy(&d[..end]).into_owned()
            })
        })
        .ok_or(NlError { errno: Some(libc::ENODEV), message: "Link not found".into() })
}

/// The default interface's index: sing-tun's `checkUpdate` for Android or `checkDefaultRoute`.
/// `Ok(None)` is `ErrNoRoute` (no default network right now).
pub fn default_interface_index(android: bool) -> Result<Option<u32>, NlError> {
    let routes = route_list()?;
    if android {
        let Some(table) = android_default_table(&rule_list()?) else { return Ok(None) };
        Ok(android_default_link(&routes, table))
    } else {
        Ok(main_default_link(&routes))
    }
}

/// The host's default interface name for the listener (`currentDefaultInterfaceName`): empty when
/// there is no default route, the lookup failed, or it is a delivery pair's host end.
pub fn default_interface_name() -> Result<String, NlError> {
    let Some(index) = default_interface_index(is_android())? else { return Ok(String::new()) };
    Ok(host_default_interface_name(&link_name(index)?).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attr(t: u16, data: &[u8]) -> Vec<u8> {
        let mut v = ((4 + data.len()) as u16).to_ne_bytes().to_vec();
        v.extend_from_slice(&t.to_ne_bytes());
        v.extend_from_slice(data);
        v.resize(align4(v.len()), 0);
        v
    }

    fn rule_payload(table: u32, mask: Option<u32>, uid: bool) -> Vec<u8> {
        let mut p = vec![libc::AF_INET as u8, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        p.extend(attr(FRA_TABLE, &table.to_ne_bytes()));
        if let Some(m) = mask {
            p.extend(attr(FRA_FWMASK, &m.to_ne_bytes()));
        }
        if uid {
            p.extend(attr(FRA_UID_RANGE, &[0u8; 8]));
        }
        p
    }

    fn route_payload(table: u32, rtype: u8, dst: bool, oif: Option<u32>, mp: &[(u32, u8)]) -> Vec<u8> {
        let mut p = vec![libc::AF_INET as u8, if dst { 24 } else { 0 }, 0, 0, 0, 3, 0, rtype, 0, 0, 0, 0];
        p.extend(attr(RTA_TABLE, &table.to_ne_bytes()));
        if dst {
            p.extend(attr(RTA_DST, &[10, 0, 0, 0]));
        }
        if let Some(o) = oif {
            p.extend(attr(RTA_OIF, &o.to_ne_bytes()));
        }
        if !mp.is_empty() {
            let mut hops = Vec::new();
            for (i, f) in mp {
                hops.extend_from_slice(&(RTNH_LEN as u16).to_ne_bytes());
                hops.push(*f);
                hops.push(0);
                hops.extend_from_slice(&i.to_ne_bytes());
            }
            p.extend(attr(RTA_MULTIPATH, &hops));
        }
        p
    }

    #[test]
    fn parses_rule_and_route_payloads() {
        let r = parse_rule(&rule_payload(1021, Some(0xffff), false)).unwrap();
        assert_eq!(r, RuleEntry { table: 1021, fwmask: 0xffff, uid_range: false });
        let r = parse_rule(&rule_payload(1050, Some(0x20000), true)).unwrap();
        assert!(r.uid_range);
        let route = parse_route_entry(&route_payload(254, 1, false, Some(7), &[])).unwrap();
        assert_eq!(route.table, 254);
        assert_eq!(route.link_index, 7);
        assert!(!route.has_dst);
        let route = parse_route_entry(&route_payload(254, 1, false, None, &[(3, 1), (4, 0)])).unwrap();
        assert_eq!(route.multipath, vec![(3, 1), (4, 0)]);
        assert!(parse_rule(&[0; 4]).is_none());
    }

    // sing-tun monitor_android.go: netd's default-network rule wins; a VPN UID-range rule ahead of it
    // is passed over (overrideAndroidVPN off); no such rule is ErrNoRoute.
    #[test]
    fn android_picks_the_default_network_table() {
        let rules = vec![
            RuleEntry { table: 255, fwmask: 0, uid_range: false },
            RuleEntry { table: 1050, fwmask: ANDROID_VPN_MASK, uid_range: true },
            RuleEntry { table: 97, fwmask: 0x1ffff, uid_range: false },
            RuleEntry { table: 1021, fwmask: 0xffff, uid_range: false },
            RuleEntry { table: 1030, fwmask: 0xffff, uid_range: false },
        ];
        assert_eq!(android_default_table(&rules), Some(1021));
        assert_eq!(android_default_table(&rules[..3]), None);
        let routes = vec![
            parse_route_entry(&route_payload(1030, 1, false, Some(9), &[])).unwrap(),
            parse_route_entry(&route_payload(1021, 1, true, Some(12), &[])).unwrap(),
            parse_route_entry(&route_payload(1021, 1, false, Some(13), &[])).unwrap(),
        ];
        // routes[0] of the table: the first one, whatever its destination
        assert_eq!(android_default_link(&routes, 1021), Some(12));
        assert_eq!(android_default_link(&routes, 1040), None);
    }

    // sing-tun monitor_android.go:44-51: only an empty table is ErrNoRoute; a first route with
    // LinkIndex 0 (a multipath route, no RTA_OIF) goes to LinkByIndex(0), which fails, so
    // monitor_shared.go:102-110 logs "check interface" and re-checks after a second with the old
    // default kept (review D2). It must not read as "no default interface".
    #[test]
    fn android_first_route_without_oif_is_an_error_not_no_route() {
        let routes = vec![
            parse_route_entry(&route_payload(1021, 1, false, None, &[(12, 0), (13, 0)])).unwrap(),
            parse_route_entry(&route_payload(1021, 1, false, Some(13), &[])).unwrap(),
        ];
        assert_eq!(android_default_link(&routes, 1021), Some(0));
        // netlink LinkByIndex(0): the kernel refuses an RTM_GETLINK with neither index nor name
        assert!(link_name(0).is_err());
    }

    // sing-tun monitor_linux_default.go: only destination-less unicast routes of main count; a
    // multipath route gives its first live next hop.
    #[test]
    fn linux_picks_the_main_default_route() {
        let p = |t, ty, d, o, mp: &[(u32, u8)]| parse_route_entry(&route_payload(t, ty, d, o, mp)).unwrap();
        let routes = vec![
            p(255, 1, false, Some(1), &[]),
            p(254, 1, true, Some(2), &[]),
            p(254, 2, false, Some(3), &[]),
            p(254, 1, false, Some(4), &[]),
        ];
        assert_eq!(main_default_link(&routes), Some(4));
        let mp = vec![p(254, 1, false, None, &[(5, RTNH_F_DEAD), (6, 0)])];
        assert_eq!(main_default_link(&mp), Some(6));
        let dead = vec![p(254, 1, false, None, &[(5, RTNH_F_DEAD)])];
        assert_eq!(main_default_link(&dead), None);
        let mut cloned = p(254, 1, false, Some(8), &[]);
        cloned.cloned = true;
        assert_eq!(main_default_link(&[cloned]), None);
    }

    #[test]
    fn delivery_pair_names_are_not_the_default_interface() {
        assert!(is_tc_delivery_interface("sbt0123abcd"));
        assert!(!is_tc_delivery_interface("sbt0123abc"));
        assert!(!is_tc_delivery_interface("sbt0123ABCD"));
        assert!(!is_tc_delivery_interface("wlan0"));
        assert_eq!(host_default_interface_name("sbt0123abcd"), "");
        assert_eq!(host_default_interface_name("rmnet_data1"), "rmnet_data1");
    }

    // Reads this host's tables; needs only an rtnetlink socket (`--ignored`).
    #[test]
    #[ignore]
    fn live_default_interface() {
        let name = default_interface_name().unwrap();
        eprintln!("default interface: {name:?}");
    }
}
