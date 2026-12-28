//! IPV6_FAKE (`--fake6 ADDR`, with `--v6`): fake IPv6 on networks without IPv6, the root
//! equivalent of what a VPN app's tun interface does.
//!
//! kited creates a dummy link `concord6` (its own netlink code, kind "dummy"), puts ADDR/128 on it
//! (nodad) and, in the routing table of every uplink network that has no real global IPv6, adds
//! `default dev concord6 src ADDR metric 4096`. Android looks up an app's IPv6 in that network's
//! table (netd's per-network / default-network rules), so the network looks IPv6-capable to apps.
//! The app's IPv6 then leaves through concord6, whose egress carries kited's uplink program: it
//! steers the packet to the core like any other IPv6; whatever is not steered dies in the dummy
//! (counted as `fake6_drop`). Real interfaces are never touched (no disable_ipv6 / accept_ra, no
//! address on them). Everything kited adds is recorded in state.json (`fake6`) and removed by
//! `down` or the next run's crash cleanup. The functions here are the pure parts: which tables get
//! the route, and what a cleanup deletes.
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv6Addr;

use crate::netlink::{Link, Route, Rule, RTN_UNICAST, RT_TABLE_MAIN};
use crate::sys::Fake6Saved;

/// The dummy link's name (also excluded from automatic uplink selection: kited attaches it
/// explicitly while it is its own).
pub const FAKE6_IFNAME: &str = "concord6";
/// Metric of kited's fake default routes: below any real default route netd would add.
pub const FAKE6_METRIC: u32 = 4096;
const RT_TABLE_LOCAL: u32 = 255;

/// The built-in fake addresses (FAKE6_PREFER in concordd ebpf): a ULA, so that by RFC 6724 dual-stack
/// destinations are reached over IPv4 (default), or the documentation prefix, which source
/// address selection treats like a global address (apps prefer IPv6).
pub const FAKE6_ULA: &str = "fd00:c0c0::1";
pub const FAKE6_DOC: &str = "2001:db8:c0c0::1";

/// A real global IPv6 address: in 2000::/3, not the fake address and not in the documentation
/// prefix 2001:db8::/32 (never a real network's address). A ULA fake address (fc00::/7) is outside
/// 2000::/3 anyway, so it never makes a network look IPv6-capable either.
pub fn is_real_global6(a: &Ipv6Addr, fake: &Ipv6Addr) -> bool {
    let s = a.segments();
    a != fake && (s[0] & 0xe000) == 0x2000 && !(s[0] == 0x2001 && s[1] == 0x0db8)
}

/// Whether `a` can be the fake source address (same rule as concordd ebpf / settings::fake6_ok): not ::/96
/// (::, ::1, IPv4-compatible), not ::ffff:0:0/96, link-local or multicast, and not a real global
/// address (2000::/3 outside 2001:db8::/32), which would hide a real network's IPv6.
pub fn fake_addr_ok(a: &Ipv6Addr) -> Result<(), &'static str> {
    let s = a.segments();
    if s[..6].iter().all(|&x| x == 0) {
        return Err("::/96 (unspecified, loopback or IPv4-compatible)");
    }
    if s[..5].iter().all(|&x| x == 0) && s[5] == 0xffff {
        return Err("an IPv4-mapped address");
    }
    if (s[0] & 0xffc0) == 0xfe80 {
        return Err("link-local");
    }
    if (s[0] & 0xff00) == 0xff00 {
        return Err("multicast");
    }
    if is_real_global6(a, &Ipv6Addr::UNSPECIFIED) {
        return Err("a real global address (2000::/3 outside 2001:db8::/32)");
    }
    Ok(())
}

/// Addresses on kited's dummy link other than the fake one (and link-local): left by an earlier
/// run with another FAKE6_PREFER / FAKE6 when the link survived. Removed, so the link never carries
/// two fake sources.
pub fn stale_addrs(addrs6: &[(u32, Ipv6Addr)], ifindex: u32, fake: &Ipv6Addr) -> Vec<Ipv6Addr> {
    addrs6
        .iter()
        .filter(|(i, a)| *i == ifindex && a != fake && (a.segments()[0] & 0xffc0) != 0xfe80)
        .map(|(_, a)| *a)
        .collect()
}

/// The interface behind a clat (464XLAT) interface: `v4-rmnet_data0` -> `rmnet_data0`.
fn base_iface(name: &str) -> &str {
    name.strip_prefix("v4-").unwrap_or(name)
}

/// Tables that should carry the fake IPv6 default route: every table holding an IPv4 default
/// route through one of the uplinks kited steers (the per-network tables netd's rules point to;
/// the main table only off Android, where nothing else routes), unless that network has real IPv6
/// already: a global address on one of its interfaces (for a clat `v4-X` interface also on X) or
/// an IPv6 default route in the same table that is not kited's.
#[allow(clippy::too_many_arguments)]
pub fn wanted_tables(
    links: &[Link],
    routes4: &[Route],
    routes6: &[Route],
    addrs6: &[(u32, Ipv6Addr)],
    rules4: &[Rule],
    uplinks: &BTreeSet<String>,
    fake_ifindex: Option<u32>,
    fake: &Ipv6Addr,
    own_table: u32,
) -> BTreeSet<u32> {
    let android = crate::sys::android_default_rule(rules4, routes4).is_some();
    let name_of = |i: u32| links.iter().find(|l| l.index == i && l.up).map(|l| l.name.as_str());
    // table -> names of the interfaces its IPv4 default routes leave on
    let mut nets: BTreeMap<u32, BTreeSet<&str>> = BTreeMap::new();
    for r in routes4 {
        if r.dst_len != 0 || r.rtype != RTN_UNICAST || r.table == own_table || r.table == RT_TABLE_LOCAL {
            continue;
        }
        if android && r.table == RT_TABLE_MAIN {
            continue;
        }
        let Some(name) = r.oif.and_then(name_of) else { continue };
        if name == FAKE6_IFNAME || !uplinks.contains(name) {
            continue;
        }
        nets.entry(r.table).or_default().insert(name);
    }
    let mut out = BTreeSet::new();
    for (table, names) in nets {
        let idx: BTreeSet<u32> = links
            .iter()
            .filter(|l| names.iter().any(|n| l.name == *n || l.name == base_iface(n)))
            .map(|l| l.index)
            .collect();
        let real_addr = addrs6.iter().any(|(i, a)| idx.contains(i) && is_real_global6(a, fake));
        let real_route = routes6.iter().any(|r| {
            r.table == table && r.dst_len == 0 && r.rtype == RTN_UNICAST && r.oif.is_some() && r.oif != fake_ifindex
        });
        if !real_addr && !real_route {
            out.insert(table);
        }
    }
    out
}

/// Tables that already have kited's fake default route (through the dummy link).
pub fn present_tables(routes6: &[Route], fake_ifindex: u32) -> BTreeSet<u32> {
    routes6
        .iter()
        .filter(|r| r.dst_len == 0 && r.rtype == RTN_UNICAST && r.oif == Some(fake_ifindex))
        .map(|r| r.table)
        .collect()
}

/// One netlink deletion of a cleanup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Undo {
    Route { table: u32, oif: u32, metric: u32 },
    Addr { ifindex: u32, addr: Ipv6Addr },
    Link { ifindex: u32 },
}

/// What a cleanup deletes, from the saved record and the links that exist now. The link is found
/// by name (its ifindex may have changed if someone re-created it). A link kited created goes
/// with its routes (deleted first, explicitly); otherwise only the routes and the address go.
/// Nothing when the link is gone: its routes and address went with it.
pub fn cleanup_plan(saved: &Fake6Saved, links: &[Link]) -> Vec<Undo> {
    let Some(l) = links.iter().find(|l| l.name == saved.ifname) else { return Vec::new() };
    let mut v: Vec<Undo> =
        saved.tables.iter().map(|&t| Undo::Route { table: t, oif: l.index, metric: saved.metric }).collect();
    if saved.link_created {
        v.push(Undo::Link { ifindex: l.index });
    } else if let Ok(a) = saved.addr.parse() {
        v.push(Undo::Addr { ifindex: l.index, addr: a });
    }
    v
}

/// The record a cleanup uses when there is no state file (a crashed run that lost it): the dummy
/// link by its name, which only kited uses.
pub fn orphan_record() -> Fake6Saved {
    Fake6Saved { ifname: FAKE6_IFNAME.into(), link_created: true, metric: FAKE6_METRIC, ..Default::default() }
}

/// A failure creating the dummy link that will not go away by retrying (no CONFIG_DUMMY: the
/// kernel answers EOPNOTSUPP for an unknown link kind; no permission).
pub fn permanent_link_error(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::EOPNOTSUPP) | Some(libc::EPERM) | Some(libc::EACCES))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(i: u32, n: &str) -> Link {
        Link { index: i, name: n.into(), hwtype: 1, up: true }
    }
    fn dflt(table: u32, oif: u32) -> Route {
        Route { table, rtype: RTN_UNICAST, oif: Some(oif), ..Default::default() }
    }
    fn netd_rule(table: u32) -> Rule {
        Rule { prio: 31000, table, fwmask: 0xffff, iif: Some("lo".into()), action: 1, ..Default::default() }
    }
    fn set(v: &[&str]) -> BTreeSet<String> {
        v.iter().map(|s| s.to_string()).collect()
    }
    const FAKE: &str = "2001:db8:c0c0::1";

    #[test]
    fn real_global_addresses() {
        let f: Ipv6Addr = FAKE.parse().unwrap();
        for (a, real) in [
            ("2408:8207:1:2::5", true),
            ("2001:4860::1", true),
            ("3fff::1", true),
            (FAKE, false),
            ("2001:db8::1", false),
            ("fd00::1", false),
            ("fe80::1", false),
            ("64:ff9b::1", false),
            ("::1", false),
        ] {
            assert_eq!(is_real_global6(&a.parse().unwrap(), &f), real, "{a}");
        }
    }

    #[test]
    fn tables_of_networks_without_ipv6() {
        let f: Ipv6Addr = FAKE.parse().unwrap();
        let links = vec![
            link(1, "lo"),
            link(20, "wlan0"),
            link(30, "rmnet_data0"),
            link(31, "v4-rmnet_data0"),
            link(90, FAKE6_IFNAME),
        ];
        // Wi-Fi (table 1020) without IPv6; mobile (1030) is IPv6-only with 464XLAT: the IPv4
        // default goes to v4-rmnet_data0, the real IPv6 address is on rmnet_data0
        let routes4 = vec![dflt(1020, 20), dflt(1030, 31), dflt(2026, 1), dflt(254, 20)];
        let addrs6 = vec![(30, "2408:8207::5".parse().unwrap()), (20, "fe80::1".parse().unwrap()), (90, f)];
        let rules = vec![netd_rule(1020)];
        let up = set(&["wlan0", "rmnet_data0", "v4-rmnet_data0"]);
        let w = wanted_tables(&links, &routes4, &[], &addrs6, &rules, &up, Some(90), &f, 2026);
        // main (254) skipped on Android, kited's own table skipped
        assert_eq!(w, [1020].into_iter().collect());
        // kited's own fake route in 1020 does not count as real IPv6 (the decision is stable)
        let routes6 = vec![dflt(1020, 90)];
        assert_eq!(wanted_tables(&links, &routes4, &routes6, &addrs6, &rules, &up, Some(90), &f, 2026), w);
        assert_eq!(present_tables(&routes6, 90), w);
        // the Wi-Fi network gains real IPv6 (an RA default route, then an address): no fake route
        let routes6 = vec![dflt(1020, 90), dflt(1020, 20)];
        assert!(wanted_tables(&links, &routes4, &routes6, &addrs6, &rules, &up, Some(90), &f, 2026).is_empty());
        let mut a2 = addrs6.clone();
        a2.push((20, "240e:1:2::3".parse().unwrap()));
        assert!(wanted_tables(&links, &routes4, &[], &a2, &rules, &up, Some(90), &f, 2026).is_empty());
        // a ULA-only network has no global IPv6: still faked
        let mut a3 = addrs6.clone();
        a3.push((20, "fd12::3".parse().unwrap()));
        assert_eq!(wanted_tables(&links, &routes4, &[], &a3, &rules, &up, Some(90), &f, 2026), w);
        // an interface kited does not steer (fixed --ifaces list) gets nothing
        assert!(wanted_tables(&links, &routes4, &[], &addrs6, &rules, &set(&["rmnet_data0"]), Some(90), &f, 2026)
            .is_empty());
    }

    #[test]
    fn plain_linux_main_table_and_down_links() {
        let f: Ipv6Addr = FAKE.parse().unwrap();
        let mut links = vec![link(2, "eth0")];
        let routes4 = vec![dflt(254, 2)];
        let up = set(&["eth0"]);
        assert_eq!(wanted_tables(&links, &routes4, &[], &[], &[], &up, None, &f, 2026), [254].into_iter().collect());
        links[0].up = false;
        assert!(wanted_tables(&links, &routes4, &[], &[], &[], &up, None, &f, 2026).is_empty());
    }

    #[test]
    fn cleanup_removes_exactly_what_was_added() {
        let saved = Fake6Saved {
            ifname: FAKE6_IFNAME.into(),
            ifindex: 90,
            addr: FAKE.into(),
            link_created: true,
            tables: vec![1020, 1030],
            metric: FAKE6_METRIC,
            ..Default::default()
        };
        // re-created under another ifindex: found by name
        let links = vec![link(1, "lo"), link(20, "wlan0"), link(91, FAKE6_IFNAME)];
        assert_eq!(
            cleanup_plan(&saved, &links),
            vec![
                Undo::Route { table: 1020, oif: 91, metric: 4096 },
                Undo::Route { table: 1030, oif: 91, metric: 4096 },
                Undo::Link { ifindex: 91 },
            ]
        );
        // a link kited did not create keeps existing: routes and address only
        let mut adopted = saved.clone();
        adopted.link_created = false;
        adopted.tables = vec![1020];
        assert_eq!(
            cleanup_plan(&adopted, &links),
            vec![
                Undo::Route { table: 1020, oif: 91, metric: 4096 },
                Undo::Addr { ifindex: 91, addr: FAKE.parse().unwrap() }
            ]
        );
        // link gone: nothing left to delete; never touches wlan0
        assert!(cleanup_plan(&saved, &links[..2]).is_empty());
        // no state file: the link by name
        assert_eq!(cleanup_plan(&orphan_record(), &links), vec![Undo::Link { ifindex: 91 }]);
    }

    #[test]
    fn fake_address_rules() {
        for a in [FAKE6_ULA, FAKE6_DOC, "fd12:3456::1", "2001:db8::1", "100::1"] {
            assert!(fake_addr_ok(&a.parse().unwrap()).is_ok(), "{a}");
        }
        for a in
            ["::", "::1", "::1.2.3.4", "::ffff:1.2.3.4", "fe80::1", "febf::1", "ff02::1", "2408:8207::5", "3fff::1"]
        {
            assert!(fake_addr_ok(&a.parse().unwrap()).is_err(), "{a}");
        }
    }

    /// FAKE6_PREFER=ipv4: the ULA fake address. The decisions are the same as with the
    /// documentation address: the fake address never counts as real IPv6, a network with only
    /// ULA addresses is still faked, a real global address or RA route still turns it off.
    #[test]
    fn ula_fake_address() {
        let f: Ipv6Addr = FAKE6_ULA.parse().unwrap();
        assert!(!is_real_global6(&f, &f));
        assert!(!is_real_global6(&FAKE6_DOC.parse().unwrap(), &f));
        assert!(is_real_global6(&"2408:8207::5".parse().unwrap(), &f));
        let links = vec![link(1, "lo"), link(20, "wlan0"), link(90, FAKE6_IFNAME)];
        let routes4 = vec![dflt(1020, 20)];
        let rules = vec![netd_rule(1020)];
        let up = set(&["wlan0"]);
        let addrs6 = vec![(90, f), (20, "fd12::3".parse().unwrap()), (20, "fe80::1".parse().unwrap())];
        let w = wanted_tables(&links, &routes4, &[], &addrs6, &rules, &up, Some(90), &f, 2026);
        assert_eq!(w, [1020].into_iter().collect());
        // the fake ULA on the dummy itself must not count (the dummy is no uplink, but even on one)
        let on_wlan = vec![(20, f)];
        assert_eq!(wanted_tables(&links, &routes4, &[], &on_wlan, &rules, &up, Some(90), &f, 2026), w);
        let real = vec![(20, "240e:1:2::3".parse().unwrap())];
        assert!(wanted_tables(&links, &routes4, &[], &real, &rules, &up, Some(90), &f, 2026).is_empty());
        assert!(wanted_tables(&links, &routes4, &[dflt(1020, 20)], &addrs6, &rules, &up, Some(90), &f, 2026).is_empty());
        // switching FAKE6_PREFER while the link survived: the old address goes, link-local stays
        let a = vec![
            (90, FAKE6_DOC.parse().unwrap()),
            (90, f),
            (90, "fe80::5".parse().unwrap()),
            (20, "fd12::3".parse().unwrap()),
        ];
        assert_eq!(stale_addrs(&a, 90, &f), vec![FAKE6_DOC.parse::<Ipv6Addr>().unwrap()]);
        assert_eq!(stale_addrs(&a, 90, &FAKE6_DOC.parse().unwrap()), vec![f]);
        // cleanup with a ULA record
        let saved = Fake6Saved {
            ifname: FAKE6_IFNAME.into(),
            ifindex: 90,
            addr: FAKE6_ULA.into(),
            link_created: false,
            tables: vec![1020],
            metric: FAKE6_METRIC,
            ..Default::default()
        };
        assert_eq!(
            cleanup_plan(&saved, &links),
            vec![Undo::Route { table: 1020, oif: 90, metric: 4096 }, Undo::Addr { ifindex: 90, addr: f }]
        );
    }

    #[test]
    fn permanent_errors() {
        assert!(permanent_link_error(&std::io::Error::from_raw_os_error(libc::EOPNOTSUPP)));
        assert!(!permanent_link_error(&std::io::Error::from_raw_os_error(libc::EBUSY)));
    }
}
