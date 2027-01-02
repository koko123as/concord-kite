use super::*;

const FAKE: &str = "fd00:c0c0::1";
/// the core's socket mark with the default ROUTING_MARK (0x2000000 | 0x20000)
const CORE: u32 = 0x2020000;

fn fake() -> Ipv6Addr {
    FAKE.parse().unwrap()
}

fn link(index: i32, name: &str) -> Fake6Link {
    Fake6Link { index, name: name.into(), up: true, loopback: name == "lo" }
}

fn dflt(family: u8, table: u32, oif: i32) -> RouteView {
    RouteView { family, link_index: oif, table, route_type: RTN_UNICAST, ..Default::default() }
}

fn v4(table: u32, oif: i32) -> RouteView {
    dflt(AF_INET, table, oif)
}

fn v6(table: u32, oif: i32) -> RouteView {
    dflt(AF_INET6, table, oif)
}

fn errno(e: i32) -> NlError {
    NlError::new(Some(e), format!("errno {e}"))
}

// F1
#[test]
fn f1_real_global_addresses() {
    let f = fake();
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
    let doc: Ipv6Addr = "2001:db8:c0c0::1".parse().unwrap();
    assert!(!is_real_global6(&doc, &doc));
}

// F2 (the kited cases of fake6::tests::{tables_of_networks_without_ipv6,
// plain_linux_main_table_and_down_links, ula_fake_address}, on the route-derived uplinks)
#[test]
fn f2_wanted_tables() {
    let f = fake();
    let links = vec![
        link(1, "lo"),
        link(20, "wlan0"),
        link(30, "rmnet_data0"),
        link(31, "v4-rmnet_data0"),
        link(40, "sbt0123abcd"),
        link(90, FAKE6_IFNAME),
    ];
    // Wi-Fi (1020) without IPv6; mobile (1030) IPv6-only with 464XLAT: the IPv4 default is on
    // v4-rmnet_data0, the real IPv6 address on rmnet_data0; main (254) is skipped on Android;
    // a delivery interface and concord6 are no uplinks
    let routes4 = vec![v4(1020, 20), v4(1030, 31), v4(254, 20), v4(1040, 40), v4(1090, 90), v4(1001, 1)];
    let addrs6 = vec![(30, "2408:8207::5".parse().unwrap()), (20, "fe80::1".parse().unwrap()), (90, f)];
    let w = wanted_tables(&links, &routes4, &[], &addrs6, 90, &f);
    assert_eq!(w, [1020].into_iter().collect());
    // the fake route itself is no real IPv6
    let routes6 = vec![v6(1020, 90)];
    assert_eq!(wanted_tables(&links, &routes4, &routes6, &addrs6, 90, &f), w);
    assert_eq!(present_tables(&routes6, 90), w);
    // the network gains real IPv6: an RA default route, or a global address
    assert!(wanted_tables(&links, &routes4, &[v6(1020, 90), v6(1020, 20)], &addrs6, 90, &f).is_empty());
    let mut with_global = addrs6.clone();
    with_global.push((20, "240e:1:2::3".parse().unwrap()));
    assert!(wanted_tables(&links, &routes4, &[], &with_global, 90, &f).is_empty());
    // ULA-only is still faked; the fake address on the uplink does not count
    let mut ula = addrs6.clone();
    ula.push((20, "fd12::3".parse().unwrap()));
    ula.push((20, f));
    assert_eq!(wanted_tables(&links, &routes4, &[], &ula, 90, &f), w);
    // plain Linux: the main table; a down uplink gets nothing
    let mut plain = vec![link(2, "eth0")];
    assert_eq!(wanted_tables(&plain, &[v4(254, 2)], &[], &[], 0, &f), [254].into_iter().collect());
    plain[0].up = false;
    assert!(wanted_tables(&plain, &[v4(254, 2)], &[], &[], 0, &f).is_empty());
    // a non-default or non-unicast route is no network
    let mut net = v4(1020, 20);
    net.dst = Some(("10.0.0.0".parse().unwrap(), 8));
    let mut unreachable = v4(1020, 20);
    unreachable.route_type = 7;
    assert!(wanted_tables(&links, &[net, unreachable], &[], &[], 90, &f).is_empty());
}

/// a dumped rule: (priority, table, action)
fn rule(priority: u32, table: u32, action: u8) -> Fake6ListedRule {
    Fake6ListedRule { priority: Some(priority), table, action, ..Default::default() }
}

/// as the kernel lists `rule`
fn listed(r: &Fake6Rule) -> Fake6ListedRule {
    Fake6ListedRule {
        priority: Some(r.priority),
        table: FAKE6_TABLE,
        action: crate::routing::FR_ACT_TO_TBL,
        invert: r.mark != 0,
        mark: (r.mark != 0).then_some(r.mark),
        mask: (r.mark != 0).then_some(r.mask),
    }
}

/// Android 13 netd (RouteController.h): local 0, ... uid-default-unreachable 30000, the default
/// network (Wi-Fi, table 1020) 31000, the catch-all unreachable 32000
fn netd_rules() -> Vec<Fake6ListedRule> {
    vec![
        rule(0, 255, 1),
        rule(10000, 97, 1),
        rule(13000, 1050, 1),
        rule(16000, 1020, 1),
        rule(23000, 1020, 1),
        rule(30000, 0, FR_ACT_UNREACHABLE),
        rule(31000, 1020, 1),
        rule(NETD_UNREACHABLE_PRIORITY, 0, FR_ACT_UNREACHABLE),
    ]
}

// F2b
#[test]
fn f2b_rule_priority_after_netd() {
    // after netd's default network (31000) and every VPN / explicit / local rule, before 32000
    assert_eq!(fake6_rule_priority(&netd_rules()), 31999);
    // the uid-default unreachable (30000) is not the catch-all
    let mut only_uid = netd_rules();
    only_uid.retain(|r| r.priority != Some(NETD_UNREACHABLE_PRIORITY));
    assert_eq!(fake6_rule_priority(&only_uid), 29999);
    // plain Linux: local 0, main 32766, default 32767 -> after them
    let plain = vec![rule(0, 255, 1), rule(32766, 254, 1), rule(32767, 253, 1)];
    assert_eq!(fake6_rule_priority(&plain), FAKE6_RULE_PRIORITY_PLAIN);
    assert!(FAKE6_RULE_PRIORITY_PLAIN > 32767);
    assert_eq!(fake6_rule_priority(&[]), FAKE6_RULE_PRIORITY_PLAIN);
    // fake6's own rule never moves the priority
    let mut ours = netd_rules();
    ours.push(listed(&Fake6Rule::wanted(31999, CORE)));
    assert_eq!(fake6_rule_priority(&ours), 31999);
    // the wanted rule matches only itself
    let w = Fake6Rule::wanted(31999, CORE);
    assert!(w.matches(&listed(&w)));
    assert!(!w.matches(&listed(&Fake6Rule::wanted(32768, CORE))));
    assert!(!w.matches(&listed(&Fake6Rule::wanted(31999, 0x4020000))));
    assert!(!w.matches(&listed(&Fake6Rule::wanted(31999, 0))));
    let mut not_inverted = listed(&w);
    not_inverted.invert = false;
    assert!(!w.matches(&not_inverted));
    let bare = Fake6Rule::wanted(31999, 0);
    assert!(bare.matches(&listed(&bare)) && !bare.matches(&listed(&w)));
    assert_eq!(Fake6Rule::of(&listed(&w)), w);
}

#[derive(Default)]
struct FakeKernel {
    index: Option<i32>,
    fail_dummy: Option<i32>,
    fail_route_add: Option<i32>,
    fail_route_del: Option<i32>,
    fail_del_link: Option<i32>,
    addr_add_errno: Option<i32>,
    links: Vec<Fake6Link>,
    routes4: Vec<RouteView>,
    routes6: Vec<RouteView>,
    addrs6: Vec<(i32, Ipv6Addr)>,
    rules: Vec<Fake6ListedRule>,
    fail_rule_add: Option<i32>,
    fail_rule_del: Option<i32>,
    calls: Vec<String>,
}

impl Fake6Kernel for FakeKernel {
    fn link_index(&mut self, _: &str) -> Result<Option<i32>, NlError> {
        Ok(self.index)
    }
    fn add_dummy(&mut self, name: &str) -> Result<(), NlError> {
        self.calls.push(format!("add_dummy {name}"));
        if let Some(e) = self.fail_dummy {
            return Err(errno(e));
        }
        self.index = Some(90);
        self.links.push(link(90, name));
        Ok(())
    }
    fn set_up(&mut self, index: i32) -> Result<(), NlError> {
        self.calls.push(format!("up {index}"));
        for l in self.links.iter_mut().filter(|l| l.index == index) {
            l.up = true;
        }
        Ok(())
    }
    fn del_link(&mut self, index: i32) -> Result<(), NlError> {
        self.calls.push(format!("del_link {index}"));
        if let Some(e) = self.fail_del_link {
            return Err(errno(e));
        }
        self.index = None;
        Ok(())
    }
    fn links(&mut self) -> Result<Vec<Fake6Link>, String> {
        Ok(self.links.clone())
    }
    fn addresses6(&mut self) -> Result<Vec<(i32, Ipv6Addr)>, String> {
        Ok(self.addrs6.clone())
    }
    fn addr_add(&mut self, index: i32, addr: Ipv6Addr) -> Result<(), NlError> {
        self.calls.push(format!("addr_add {index} {addr}"));
        match self.addr_add_errno {
            Some(e) => Err(errno(e)),
            None => {
                self.addrs6.push((index, addr));
                Ok(())
            }
        }
    }
    fn addr_del(&mut self, index: i32, addr: Ipv6Addr) -> Result<(), NlError> {
        self.calls.push(format!("addr_del {index} {addr}"));
        Ok(())
    }
    fn routes(&mut self, family: u8) -> Result<Vec<RouteView>, String> {
        Ok(if family == AF_INET { self.routes4.clone() } else { self.routes6.clone() })
    }
    fn route_add(&mut self, route: &RouteView) -> Result<(), NlError> {
        self.calls.push(format!("route_add {}", route.table));
        match self.fail_route_add {
            Some(e) => Err(errno(e)),
            None => {
                self.routes6.push(*route);
                Ok(())
            }
        }
    }
    fn route_del(&mut self, route: &RouteView) -> Result<(), NlError> {
        self.calls.push(format!("route_del {}", route.table));
        match self.fail_route_del {
            Some(e) => Err(errno(e)),
            None => {
                self.routes6.retain(|r| r.table != route.table || r.link_index != route.link_index);
                Ok(())
            }
        }
    }
    fn rules6(&mut self) -> Result<Vec<Fake6ListedRule>, String> {
        Ok(self.rules.clone())
    }
    fn rule_add(&mut self, rule: &Fake6Rule) -> Result<(), NlError> {
        self.calls.push(format!("rule_add {} 0x{:x}", rule.priority, rule.mark));
        match self.fail_rule_add {
            Some(e) => Err(errno(e)),
            None => {
                self.rules.push(listed(rule));
                Ok(())
            }
        }
    }
    fn rule_del(&mut self, rule: &Fake6Rule) -> Result<(), NlError> {
        self.calls.push(format!("rule_del {} 0x{:x}", rule.priority, rule.mark));
        match self.fail_rule_del {
            Some(e) => Err(errno(e)),
            None => {
                // the kernel deletes the one rule equal to the request (priority, selector, table)
                self.rules.retain(|r| !rule.matches(r));
                Ok(())
            }
        }
    }
}

fn wifi_kernel() -> FakeKernel {
    FakeKernel {
        links: vec![link(1, "lo"), link(20, "wlan0")],
        routes4: vec![v4(1020, 20)],
        rules: netd_rules(),
        ..Default::default()
    }
}

// F3
#[test]
fn f3_ensure_creates_adopts_and_cleans_addresses() {
    let f = fake();
    let mut k = wifi_kernel();
    let mut s = Fake6::new(f, CORE);
    s.ensure_link(&mut k).unwrap();
    assert_eq!(s.index, Some(90));
    assert_eq!(k.calls, vec!["add_dummy concord6".to_string(), "up 90".into(), format!("addr_add 90 {f}")]);
    // adopted (a crashed run's link), the old address goes, link-local stays, EEXIST is fine
    let mut k = wifi_kernel();
    k.index = Some(77);
    k.addr_add_errno = Some(libc::EEXIST);
    k.addrs6 = vec![(77, "2001:db8:c0c0::1".parse().unwrap()), (77, "fe80::5".parse().unwrap()), (77, f)];
    let mut s = Fake6::new(f, CORE);
    s.ensure_link(&mut k).unwrap();
    assert_eq!(k.calls, vec!["up 77".to_string(), "addr_del 77 2001:db8:c0c0::1".into(), format!("addr_add 77 {f}")]);
    // another address error is reported
    let mut k = wifi_kernel();
    k.addr_add_errno = Some(libc::EINVAL);
    let e = Fake6::new(f, CORE).ensure_link(&mut k).unwrap_err();
    assert!(e.starts_with("local.fake6: add address fd00:c0c0::1/128: "), "{e}");
}

// F4
#[test]
fn f4_reconcile_adds_and_removes() {
    let f = fake();
    let mut k = wifi_kernel();
    let mut s = Fake6::new(f, CORE);
    s.start(&mut k).unwrap();
    // the route goes into the dedicated table only, never into the network's table (1020)
    assert!(k.calls.contains(&format!("route_add {FAKE6_TABLE}")));
    assert!(!k.calls.iter().any(|c| c == "route_add 1020"));
    assert_eq!(present_tables(&k.routes6, 90), [FAKE6_TABLE].into_iter().collect());
    // the rule: after netd's default network, before its catch-all unreachable, the core excluded
    assert!(k.calls.contains(&"rule_add 31999 0x2020000".to_string()));
    let ours: Vec<_> = k.rules.iter().filter(|r| r.table == FAKE6_TABLE).copied().collect();
    assert_eq!(ours, vec![listed(&Fake6Rule::wanted(31999, CORE))]);
    // stable: nothing to do, also across a switch to mobile data (no per-network planning)
    k.calls.clear();
    assert!(!s.reconcile(&mut k).unwrap());
    k.links.push(link(30, "rmnet_data0"));
    k.routes4 = vec![v4(1030, 30)];
    assert!(!s.reconcile(&mut k).unwrap());
    assert!(k.calls.is_empty(), "{:?}", k.calls);
    // an older run's per-network fake route goes; a rule at the wrong priority or mark is replaced
    k.routes6.push(v6(1020, 90));
    k.rules.retain(|r| r.table != FAKE6_TABLE);
    k.rules.push(listed(&Fake6Rule::wanted(32768, CORE)));
    k.rules.push(listed(&Fake6Rule::wanted(31999, 0)));
    assert!(s.reconcile(&mut k).unwrap());
    assert_eq!(
        k.calls,
        vec![
            "route_del 1020".to_string(),
            "rule_del 32768 0x2020000".into(),
            "rule_del 31999 0x0".into(),
            "rule_add 31999 0x2020000".into()
        ]
    );
    assert_eq!(present_tables(&k.routes6, 90), [FAKE6_TABLE].into_iter().collect());
    // no core mark configured: a plain `lookup` rule (the core is not excluded)
    let mut k = wifi_kernel();
    Fake6::new(f, 0).start(&mut k).unwrap();
    assert!(k.calls.contains(&"rule_add 31999 0x0".to_string()));
    // plain Linux (no netd catch-all): after main / default
    let mut k = wifi_kernel();
    k.rules = vec![rule(0, 255, 1), rule(32766, 254, 1), rule(32767, 253, 1)];
    Fake6::new(f, CORE).start(&mut k).unwrap();
    assert!(k.calls.contains(&"rule_add 32768 0x2020000".to_string()));
    // EEXIST on add and ENOENT on delete are no errors; other failures are joined
    let mut k = wifi_kernel();
    k.index = Some(90);
    k.links.push(link(90, FAKE6_IFNAME));
    k.addrs6 = vec![(90, f)];
    k.routes6 = vec![v6(1050, 90)];
    k.rules.push(listed(&Fake6Rule::wanted(100, CORE)));
    k.fail_route_add = Some(libc::EEXIST);
    k.fail_route_del = Some(libc::ENOENT);
    k.fail_rule_add = Some(libc::EEXIST);
    k.fail_rule_del = Some(libc::ENOENT);
    let mut s = Fake6::new(f, CORE);
    s.index = Some(90);
    assert!(!s.reconcile(&mut k).unwrap());
    k.fail_route_add = Some(libc::EPERM);
    k.fail_route_del = Some(libc::EPERM);
    k.fail_rule_add = Some(libc::EPERM);
    k.fail_rule_del = Some(libc::EPERM);
    let e = s.reconcile(&mut k).unwrap_err();
    assert!(
        e.starts_with("(local.fake6: remove default route from table 1050: ")
            && e.contains(&format!(" | local.fake6: add default route to table {FAKE6_TABLE}: "))
            && e.contains(" | local.fake6: remove rule priority 100 not fwmark 0x2020000/0x2020000 lookup 49350: ")
            && e.contains(" | local.fake6: add rule priority 31999 not fwmark 0x2020000/0x2020000 lookup 49350: "),
        "{e}"
    );
    // without a link nothing is planned
    let mut none = Fake6::new(f, CORE);
    assert!(!none.reconcile(&mut wifi_kernel()).unwrap());
}

// F9 (ck33 DP-5)
#[test]
fn f9_reconcile_repairs_concord6() {
    let f = fake();
    let healthy = vec![link(20, "wlan0"), link(90, FAKE6_IFNAME)];
    let addrs = vec![(90, f), (90, "fe80::1".parse().unwrap())];
    assert!(!link_needs_ensure(&healthy, &addrs, 90, &f));
    assert!(link_needs_ensure(&healthy[..1], &addrs, 90, &f), "gone");
    assert!(link_needs_ensure(&healthy, &addrs, 77, &f), "another ifindex");
    let mut down = healthy.clone();
    down[1].up = false;
    assert!(link_needs_ensure(&down, &addrs, 90, &f), "down");
    assert!(link_needs_ensure(&healthy, &addrs[1..], 90, &f), "the fake address gone");
    // set down (its address and route flushed): up again, address and route back
    let mut k = wifi_kernel();
    let mut s = Fake6::new(f, CORE);
    s.start(&mut k).unwrap();
    k.links.iter_mut().filter(|l| l.index == 90).for_each(|l| l.up = false);
    k.addrs6.clear();
    k.routes6.clear();
    k.calls.clear();
    assert!(s.reconcile(&mut k).unwrap());
    assert_eq!(k.calls, vec!["up 90".to_string(), format!("addr_add 90 {f}"), format!("route_add {FAKE6_TABLE}")]);
    // deleted: created again (new ifindex), route follows; the rule stays as it is
    k.links.retain(|l| l.index != 90);
    k.addrs6.clear();
    k.routes6.clear();
    k.index = None;
    k.calls.clear();
    assert!(s.reconcile(&mut k).unwrap());
    assert_eq!(
        k.calls,
        vec![
            "add_dummy concord6".to_string(),
            "up 90".into(),
            format!("addr_add 90 {f}"),
            format!("route_add {FAKE6_TABLE}")
        ]
    );
    assert_eq!(s.index, Some(90));
    // healthy again: nothing
    k.calls.clear();
    assert!(!s.reconcile(&mut k).unwrap());
    assert!(k.calls.is_empty());
    // a closed runtime (no index) never re-creates the link
    s.close(&mut k).unwrap();
    k.calls.clear();
    assert!(!s.reconcile(&mut k).unwrap());
    assert!(k.calls.is_empty(), "{:?}", k.calls);
    // creating it again fails: reported, nothing else tried
    let mut k = wifi_kernel();
    let mut s = Fake6::new(f, CORE);
    s.start(&mut k).unwrap();
    k.links.retain(|l| l.index != 90);
    k.index = None;
    k.fail_dummy = Some(libc::EPERM);
    let e = s.reconcile(&mut k).unwrap_err();
    assert!(e.starts_with("local.fake6: create dummy link concord6: "), "{e}");
}

// F5
#[test]
fn f5_route_request() {
    let r = fake6_route(90, FAKE6_TABLE, fake());
    assert_eq!((r.family, r.link_index, r.dst, r.table), (AF_INET6, 90, None, FAKE6_TABLE));
    assert_eq!((r.src, r.priority), (Some(IpAddr::V6(fake())), FAKE6_METRIC));
    assert_eq!(
        (r.protocol, r.scope, r.route_type, r.has_next_hop),
        (RTPROT_STATIC, RT_SCOPE_UNIVERSE, RTN_UNICAST, false)
    );
    let (m, attrs) = crate::redirect_route_netlink::route_view_request(&r);
    assert_eq!((m[0], m[1], m[4], m[5], m[6], m[7]), (AF_INET6, 0, 0, RTPROT_STATIC, 0, RTN_UNICAST));
    let kinds: Vec<u16> = attrs.iter().map(|(t, _)| *t).collect();
    // RTA_PREFSRC, RTA_TABLE, RTA_PRIORITY, RTA_OIF; no RTA_DST
    assert_eq!(kinds, vec![7, 15, 6, 4]);
    assert_eq!(attrs[1].1, FAKE6_TABLE.to_ne_bytes().to_vec());
}

fn nlattr(t: u16, d: &[u8]) -> Vec<u8> {
    let mut v = ((4 + d.len()) as u16).to_ne_bytes().to_vec();
    v.extend_from_slice(&t.to_ne_bytes());
    v.extend_from_slice(d);
    v.resize((v.len() + 3) & !3, 0);
    v
}

// F5b
#[test]
fn f5b_rule_request_and_decode() {
    use crate::routing::{FIB_RULE_INVERT, FRA_FWMARK, FRA_FWMASK, FRA_PRIORITY, FRA_TABLE, FR_ACT_TO_TBL};
    let w = Fake6Rule::wanted(31999, CORE);
    let (h, attrs) = fake6_rule_request(&w);
    assert_eq!((h[0], h[1], h[2], h[3], h[4], h[7]), (AF_INET6, 0, 0, 0, 0, FR_ACT_TO_TBL));
    assert_eq!(u32::from_ne_bytes(h[8..12].try_into().unwrap()), FIB_RULE_INVERT);
    assert_eq!(
        attrs,
        vec![
            (FRA_PRIORITY, 31999u32.to_ne_bytes().to_vec()),
            (FRA_FWMARK, CORE.to_ne_bytes().to_vec()),
            (FRA_FWMASK, CORE.to_ne_bytes().to_vec()),
            (FRA_TABLE, FAKE6_TABLE.to_ne_bytes().to_vec()),
        ]
    );
    // no core mark: no selector, no invert
    let (h, attrs) = fake6_rule_request(&Fake6Rule::wanted(31999, 0));
    assert_eq!(u32::from_ne_bytes(h[8..12].try_into().unwrap()), 0);
    assert_eq!(attrs.iter().map(|(t, _)| *t).collect::<Vec<_>>(), vec![FRA_PRIORITY, FRA_TABLE]);
    // a dump payload decodes back (FRA_PROTOCOL and other attributes are skipped)
    let (h, attrs) = fake6_rule_request(&w);
    let mut p = h.to_vec();
    for (t, d) in &attrs {
        p.extend(nlattr(*t, d));
    }
    p.extend(nlattr(crate::routing::FRA_PROTOCOL, &[4]));
    assert_eq!(parse_fake6_rule(&p), Some(listed(&w)));
    assert!(w.matches(&parse_fake6_rule(&p).unwrap()));
    // netd's catch-all: action unreachable, table 0, no FRA_TABLE
    let mut u = vec![AF_INET6, 0, 0, 0, 0, 0, 0, FR_ACT_UNREACHABLE, 0, 0, 0, 0];
    u.extend(nlattr(FRA_PRIORITY, &32000u32.to_ne_bytes()));
    assert_eq!(parse_fake6_rule(&u), Some(rule(32000, 0, FR_ACT_UNREACHABLE)));
    assert_eq!(parse_fake6_rule(&u[..8]), None);
}

// F6
#[test]
fn f6_close_routes_then_link() {
    let f = fake();
    let mut k = wifi_kernel();
    let mut s = Fake6::new(f, CORE);
    s.start(&mut k).unwrap();
    k.calls.clear();
    s.close(&mut k).unwrap();
    assert_eq!(
        k.calls,
        vec!["rule_del 31999 0x2020000".to_string(), format!("route_del {FAKE6_TABLE}"), "del_link 90".into()]
    );
    assert_eq!(s.index, None);
    assert!(!k.rules.iter().any(|r| r.table == FAKE6_TABLE));
    assert_eq!(k.rules, netd_rules(), "netd's rules stay");
    // gone already: done
    k.calls.clear();
    s.close(&mut k).unwrap();
    assert!(k.calls.is_empty());
    // the link gone (deleted by someone else) but the rule left: the rule still goes
    k.rules.push(listed(&Fake6Rule::wanted(31999, CORE)));
    s.close(&mut k).unwrap();
    assert_eq!(k.calls, vec!["rule_del 31999 0x2020000".to_string()]);
    // a failed rule or route delete keeps the link and the state for the next close
    let mut k = wifi_kernel();
    let mut s = Fake6::new(f, CORE);
    s.start(&mut k).unwrap();
    k.fail_rule_del = Some(libc::EPERM);
    k.calls.clear();
    let e = s.close(&mut k).unwrap_err();
    assert!(
        e.starts_with("local.fake6: remove rule priority 31999 not fwmark 0x2020000/0x2020000 lookup 49350: "),
        "{e}"
    );
    assert_eq!(k.calls, vec!["rule_del 31999 0x2020000".to_string(), format!("route_del {FAKE6_TABLE}")]);
    assert_eq!(s.index, Some(90));
    k.fail_rule_del = None;
    k.fail_route_del = Some(libc::EPERM);
    k.routes6.push(fake6_route(90, FAKE6_TABLE, f));
    k.calls.clear();
    let e = s.close(&mut k).unwrap_err();
    assert!(e.starts_with(&format!("local.fake6: remove default route from table {FAKE6_TABLE}: ")), "{e}");
    assert_eq!(k.calls, vec!["rule_del 31999 0x2020000".to_string(), format!("route_del {FAKE6_TABLE}")]);
    assert_eq!(s.index, Some(90));
    k.fail_route_del = None;
    k.fail_del_link = Some(libc::EBUSY);
    assert!(s.close(&mut k).unwrap_err().starts_with("local.fake6: delete concord6: "));
    k.fail_del_link = Some(libc::ENODEV);
    s.close(&mut k).unwrap();
    assert_eq!(s.index, None);
}

// F6, problem 7 (bughunt 2027-01-02): close removes only this runtime's rule, never another
// runtime's rule in FAKE6_TABLE; and neither routes nor link of a concord6 with another ifindex.
#[test]
fn f6_p7_close_leaves_what_is_not_ours() {
    let f = fake();
    let other_mark = 0x4040000;
    // an old listener (core mark CORE) and the new one of a reload (another core mark) overlap:
    // the new one adopts concord6 and its reconcile (F4) already replaced the old rule by its own
    let mut k = wifi_kernel();
    let mut old = Fake6::new(f, CORE);
    old.start(&mut k).unwrap();
    let mut new = Fake6::new(f, other_mark);
    new.start(&mut k).unwrap();
    assert_eq!(new.index, Some(90), "the new one adopts concord6");
    let ours = |k: &FakeKernel| -> Vec<Fake6ListedRule> {
        k.rules.iter().filter(|r| r.table == FAKE6_TABLE).copied().collect()
    };
    assert_eq!(ours(&k), vec![listed(&Fake6Rule::wanted(31999, other_mark))]);
    // concord6 was re-created meanwhile (F9 on the new side): another ifindex
    k.index = Some(91);
    k.links.retain(|l| l.index != 90);
    k.links.push(link(91, FAKE6_IFNAME));
    k.routes6 = vec![fake6_route(91, FAKE6_TABLE, f)];
    k.addrs6 = vec![(91, f)];
    new.index = Some(91);
    k.calls.clear();
    old.close(&mut k).unwrap();
    assert!(k.calls.is_empty(), "not the new rule, not its route, not its link: {:?}", k.calls);
    assert_eq!(ours(&k), vec![listed(&Fake6Rule::wanted(31999, other_mark))], "the new rule stays");
    assert_eq!(k.index, Some(91));
    assert_eq!(present_tables(&k.routes6, 91), [FAKE6_TABLE].into_iter().collect());
    assert_eq!((old.index, old.rule), (None, None));
    // the new one still reconciles to nothing and closes everything of its own
    k.calls.clear();
    assert!(!new.reconcile(&mut k).unwrap());
    new.close(&mut k).unwrap();
    assert_eq!(
        k.calls,
        vec![format!("rule_del 31999 0x{other_mark:x}"), format!("route_del {FAKE6_TABLE}"), "del_link 91".into()]
    );
    assert!(ours(&k).is_empty());
    assert_eq!(k.rules, netd_rules(), "netd's rules stay");
    // a rule of another shape in FAKE6_TABLE (not fake6's) is never touched by close
    let mut k = wifi_kernel();
    let mut s = Fake6::new(f, CORE);
    s.start(&mut k).unwrap();
    let foreign = rule(12345, FAKE6_TABLE, crate::routing::FR_ACT_TO_TBL);
    k.rules.push(foreign);
    k.calls.clear();
    s.close(&mut k).unwrap();
    assert!(k.rules.contains(&foreign));
    assert!(!k.calls.iter().any(|c| c.starts_with("rule_del 12345")), "{:?}", k.calls);
}

// F6: close also removes the rule its last reconcile put in place when the wanted priority moved
// since (problem 7: the recorded rule is ours)
#[test]
fn f6_p7_close_removes_the_recorded_rule_after_the_priority_moved() {
    let f = fake();
    let mut k = wifi_kernel();
    let mut s = Fake6::new(f, CORE);
    s.start(&mut k).unwrap();
    assert_eq!(s.rule, Some(Fake6Rule::wanted(31999, CORE)));
    // netd's catch-all is gone before close: the wanted priority moved (29999)
    k.rules.retain(|r| r.priority != Some(NETD_UNREACHABLE_PRIORITY));
    k.calls.clear();
    s.close(&mut k).unwrap();
    assert_eq!(k.calls[0], "rule_del 31999 0x2020000");
    assert!(!k.rules.iter().any(|r| r.table == FAKE6_TABLE));
}

// F6b, problem 13 (bughunt 2027-01-02): the rule dump request is a 12-byte fib_rule_hdr
#[test]
fn f6b_p13_rule_dump_header_is_a_fib_rule_hdr() {
    let h = fake6_rule_dump_header();
    assert_eq!(h.len(), crate::routing::FIB_RULE_HDR_LEN);
    assert_eq!(h.len(), 12);
    assert_eq!(h[0], AF_INET6);
    assert!(h[1..].iter().all(|b| *b == 0), "only the family: a strict dump rejects any other field");
}

// F7
#[test]
fn f7_dummy_failure() {
    let mut k = wifi_kernel();
    k.fail_dummy = Some(libc::EOPNOTSUPP);
    let e = Fake6::new(fake(), CORE).start(&mut k).unwrap_err();
    assert_eq!(e, format!("local.fake6: create dummy link concord6: errno {}", libc::EOPNOTSUPP));
    assert!(permanent_link_error(Some(libc::EOPNOTSUPP)));
    assert!(permanent_link_error(Some(libc::EPERM)));
    assert!(!permanent_link_error(Some(libc::EBUSY)));
    assert!(!permanent_link_error(None));
}

// the system request builders
#[test]
fn sys_link_info_and_link_parse() {
    let info = dummy_link_info();
    assert_eq!(info.len() % 4, 0);
    assert_eq!(u16::from_ne_bytes([info[0], info[1]]), 9);
    assert_eq!(u16::from_ne_bytes([info[2], info[3]]), IFLA_INFO_KIND);
    assert_eq!(&info[4..9], b"dummy");
    let mut p = vec![0u8; IFINFOMSG_LEN];
    p[4..8].copy_from_slice(&7i32.to_ne_bytes());
    p[8..12].copy_from_slice(&(libc::IFF_UP as u32).to_ne_bytes());
    let name = b"concord6\0";
    p.extend_from_slice(&((4 + name.len()) as u16).to_ne_bytes());
    p.extend_from_slice(&IFLA_IFNAME.to_ne_bytes());
    p.extend_from_slice(name);
    while p.len() % 4 != 0 {
        p.push(0);
    }
    assert_eq!(
        parse_fake6_link(&p),
        Some(Fake6Link { index: 7, name: FAKE6_IFNAME.into(), up: true, loopback: false })
    );
    assert_eq!(parse_fake6_link(&p[..8]), None);
}

fn privileged() -> bool {
    if std::env::var("KITE_EBPF_PRIV").as_deref() == Ok("1") {
        return true;
    }
    eprintln!("skipped: set KITE_EBPF_PRIV=1 (root)");
    false
}

fn ip(args: &[&str]) {
    let status = std::process::Command::new("ip").args(args).status().unwrap();
    assert!(status.success(), "ip {args:?}");
}

/// `ip -6 route get <dst> [mark <m>]`: the output when it resolves, None when it fails
fn route_get(dst: &str, mark: Option<u32>) -> Option<String> {
    let mut args = vec!["-6".to_string(), "route".into(), "get".into(), dst.into()];
    if let Some(m) = mark {
        args.extend(["mark".to_string(), format!("0x{m:x}")]);
    }
    let out = std::process::Command::new("ip").args(&args).output().unwrap();
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// F8 (privileged): the system kernel in a throwaway network namespace. Plain Linux first: concord6
/// with the fake route in FAKE6_TABLE and the rule after main (32768); an unmarked lookup of a
/// global IPv6 goes out concord6 with the fake source, the core's marked one is unreachable; a real
/// IPv6 default route in main wins. Then netd's catch-all `unreachable` at 32000: the rule moves to
/// 31999 on the next reconcile and the core still gets unreachable. Close removes the rule, the
/// route and concord6.
#[test]
#[ignore]
fn f8_system_kernel_in_netns() {
    if !privileged() {
        return;
    }
    std::thread::spawn(|| {
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0, "unshare: {}", std::io::Error::last_os_error());
        ip(&["link", "set", "lo", "up"]);
        ip(&["link", "add", "up0", "type", "dummy"]);
        ip(&["link", "set", "up0", "up"]);
        ip(&["addr", "add", "10.9.0.2/24", "dev", "up0"]);
        ip(&["route", "add", "default", "via", "10.9.0.1", "dev", "up0", "table", "1020"]);
        let f = fake();
        let mut k = SysFake6Kernel;
        let mut s = Fake6::new(f, CORE);
        s.start(&mut k).unwrap();
        let index = k.link_index(FAKE6_IFNAME).unwrap().expect("concord6 created");
        assert_eq!(s.index, Some(index));
        assert!(k.addresses6().unwrap().contains(&(index, f)));
        let routes6 = k.routes(AF_INET6).unwrap();
        let route = routes6.iter().find(|r| r.link_index == index && r.table == FAKE6_TABLE).expect("fake route");
        assert_eq!((route.dst, route.src, route.priority), (None, Some(IpAddr::V6(f)), FAKE6_METRIC));
        assert_eq!(present_tables(&routes6, index), [FAKE6_TABLE].into_iter().collect());
        let ours = |k: &mut SysFake6Kernel| -> Vec<Fake6ListedRule> {
            k.rules6().unwrap().into_iter().filter(|r| r.table == FAKE6_TABLE).collect()
        };
        assert_eq!(ours(&mut k), vec![listed(&Fake6Rule::wanted(FAKE6_RULE_PRIORITY_PLAIN, CORE))]);
        // apps (unmarked) reach concord6 with the fake source; the core's marked sockets do not
        let app = route_get("2606:4700::1", None).expect("app lookup resolves");
        assert!(app.contains("dev concord6") && app.contains(&format!("src {f}")), "{app}");
        assert_eq!(route_get("2606:4700::1", Some(CORE)), None, "the core's IPv6 is unreachable");
        // another mark without the core bits still gets fake6
        assert!(route_get("2606:4700::1", Some(0x20000)).is_some_and(|o| o.contains("dev concord6")));
        // stable
        assert!(!s.reconcile(&mut k).unwrap());
        // F9 (ck33 DP-5): set down (address and route flushed) -> repaired
        ip(&["link", "set", FAKE6_IFNAME, "down"]);
        assert!(s.reconcile(&mut k).unwrap());
        assert!(route_get("2606:4700::1", None).is_some_and(|o| o.contains("dev concord6")));
        // deleted -> created again with a new ifindex
        ip(&["link", "del", FAKE6_IFNAME]);
        assert!(s.reconcile(&mut k).unwrap());
        let index = k.link_index(FAKE6_IFNAME).unwrap().expect("concord6 created again");
        assert_eq!(s.index, Some(index));
        assert!(route_get("2606:4700::1", None).is_some_and(|o| o.contains("dev concord6")));
        assert!(!s.reconcile(&mut k).unwrap());
        // netd's catch-all: the rule moves in front of it, the core stays unreachable
        ip(&["-6", "rule", "add", "pref", "32000", "unreachable"]);
        assert!(s.reconcile(&mut k).unwrap());
        assert_eq!(ours(&mut k), vec![listed(&Fake6Rule::wanted(31999, CORE))]);
        assert!(route_get("2606:4700::1", None).is_some_and(|o| o.contains("dev concord6")));
        assert_eq!(route_get("2606:4700::1", Some(CORE)), None);
        // real IPv6 on the network (a route in a table before the rule) wins for everyone
        ip(&["-6", "addr", "add", "2001:4860::5/64", "dev", "up0", "nodad"]);
        // gatewayless: the on-link /64 is in main, not in 1020 (a gateway there is EHOSTUNREACH)
        ip(&["-6", "route", "add", "default", "dev", "up0", "table", "1020"]);
        ip(&["-6", "rule", "add", "pref", "31000", "lookup", "1020"]);
        assert!(route_get("2606:4700::1", None).is_some_and(|o| o.contains("dev up0")));
        assert!(route_get("2606:4700::1", Some(CORE)).is_some_and(|o| o.contains("dev up0")));
        // a second start adopts the link
        let mut again = Fake6::new(f, CORE);
        again.ensure_link(&mut k).unwrap();
        assert_eq!(again.index, Some(index));
        s.close(&mut k).unwrap();
        assert_eq!(k.link_index(FAKE6_IFNAME).unwrap(), None);
        assert!(ours(&mut k).is_empty(), "the rule is removed");
    })
    .join()
    .unwrap();
}
