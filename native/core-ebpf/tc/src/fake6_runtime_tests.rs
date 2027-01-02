use super::*;

const FAKE: &str = "fd00:c0c0::1";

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
            None => Ok(()),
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
}

fn wifi_kernel() -> FakeKernel {
    FakeKernel { links: vec![link(1, "lo"), link(20, "wlan0")], routes4: vec![v4(1020, 20)], ..Default::default() }
}

// F3
#[test]
fn f3_ensure_creates_adopts_and_cleans_addresses() {
    let f = fake();
    let mut k = wifi_kernel();
    let mut s = Fake6::new(f);
    s.ensure_link(&mut k).unwrap();
    assert_eq!(s.index, Some(90));
    assert_eq!(k.calls, vec!["add_dummy concord6".to_string(), "up 90".into(), format!("addr_add 90 {f}")]);
    // adopted (a crashed run's link), the old address goes, link-local stays, EEXIST is fine
    let mut k = wifi_kernel();
    k.index = Some(77);
    k.addr_add_errno = Some(libc::EEXIST);
    k.addrs6 = vec![(77, "2001:db8:c0c0::1".parse().unwrap()), (77, "fe80::5".parse().unwrap()), (77, f)];
    let mut s = Fake6::new(f);
    s.ensure_link(&mut k).unwrap();
    assert_eq!(k.calls, vec!["up 77".to_string(), "addr_del 77 2001:db8:c0c0::1".into(), format!("addr_add 77 {f}")]);
    // another address error is reported
    let mut k = wifi_kernel();
    k.addr_add_errno = Some(libc::EINVAL);
    let e = Fake6::new(f).ensure_link(&mut k).unwrap_err();
    assert!(e.starts_with("local.fake6: add address fd00:c0c0::1/128: "), "{e}");
}

// F4
#[test]
fn f4_reconcile_adds_and_removes() {
    let f = fake();
    let mut k = wifi_kernel();
    let mut s = Fake6::new(f);
    s.start(&mut k).unwrap();
    assert!(k.calls.contains(&"route_add 1020".to_string()));
    assert_eq!(present_tables(&k.routes6, 90), [1020].into_iter().collect());
    // stable: nothing to do
    k.calls.clear();
    assert!(!s.reconcile(&mut k).unwrap());
    assert!(k.calls.is_empty());
    // switched to mobile data (1030): 1020 goes, 1030 comes
    k.links.push(link(30, "rmnet_data0"));
    k.routes4 = vec![v4(1030, 30)];
    assert!(s.reconcile(&mut k).unwrap());
    assert_eq!(k.calls, vec!["route_del 1020".to_string(), "route_add 1030".into()]);
    // EEXIST on add and ENOENT on delete are no errors; other failures are joined
    let mut k = wifi_kernel();
    k.index = Some(90);
    k.links.push(link(90, FAKE6_IFNAME));
    k.routes6 = vec![v6(1050, 90)];
    k.fail_route_add = Some(libc::EEXIST);
    k.fail_route_del = Some(libc::ENOENT);
    let mut s = Fake6::new(f);
    s.index = Some(90);
    assert!(!s.reconcile(&mut k).unwrap());
    k.fail_route_add = Some(libc::EPERM);
    k.fail_route_del = Some(libc::EPERM);
    let e = s.reconcile(&mut k).unwrap_err();
    assert!(
        e.starts_with("(local.fake6: remove default route from table 1050: ")
            && e.contains(" | local.fake6: add default route to table 1020: "),
        "{e}"
    );
    // without a link nothing is planned
    let mut none = Fake6::new(f);
    assert!(!none.reconcile(&mut wifi_kernel()).unwrap());
}

// F5
#[test]
fn f5_route_request() {
    let r = fake6_route(90, 1020, fake());
    assert_eq!((r.family, r.link_index, r.dst, r.table), (AF_INET6, 90, None, 1020));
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
}

// F6
#[test]
fn f6_close_routes_then_link() {
    let f = fake();
    let mut k = wifi_kernel();
    let mut s = Fake6::new(f);
    s.start(&mut k).unwrap();
    k.calls.clear();
    s.close(&mut k).unwrap();
    assert_eq!(k.calls, vec!["route_del 1020".to_string(), "del_link 90".into()]);
    assert_eq!(s.index, None);
    // gone already: done
    s.close(&mut k).unwrap();
    // a failed route delete keeps the link and the state for the next close
    let mut k = wifi_kernel();
    let mut s = Fake6::new(f);
    s.start(&mut k).unwrap();
    k.fail_route_del = Some(libc::EPERM);
    k.calls.clear();
    let e = s.close(&mut k).unwrap_err();
    assert!(e.starts_with("local.fake6: remove default route from table 1020: "), "{e}");
    assert_eq!(k.calls, vec!["route_del 1020".to_string()]);
    assert_eq!(s.index, Some(90));
    k.fail_route_del = None;
    k.fail_del_link = Some(libc::EBUSY);
    assert!(s.close(&mut k).unwrap_err().starts_with("local.fake6: delete concord6: "));
    k.fail_del_link = Some(libc::ENODEV);
    s.close(&mut k).unwrap();
    assert_eq!(s.index, None);
}

// F7
#[test]
fn f7_dummy_failure() {
    let mut k = wifi_kernel();
    k.fail_dummy = Some(libc::EOPNOTSUPP);
    let e = Fake6::new(fake()).start(&mut k).unwrap_err();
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

/// F8 (privileged): the system kernel in a throwaway network namespace: an uplink with an IPv4
/// default route in a per-network table gets concord6's fake default route there; a real global
/// address on the uplink removes it; close removes concord6.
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
        let mut s = Fake6::new(f);
        s.start(&mut k).unwrap();
        let index = k.link_index(FAKE6_IFNAME).unwrap().expect("concord6 created");
        assert_eq!(s.index, Some(index));
        assert!(k.addresses6().unwrap().contains(&(index, f)));
        let routes6 = k.routes(AF_INET6).unwrap();
        let route = routes6.iter().find(|r| r.link_index == index && r.table == 1020).expect("fake route");
        assert_eq!((route.dst, route.src, route.priority), (None, Some(IpAddr::V6(f)), FAKE6_METRIC));
        assert_eq!(present_tables(&routes6, index), [1020].into_iter().collect());
        // stable, then a real global address turns it off
        assert!(!s.reconcile(&mut k).unwrap());
        ip(&["-6", "addr", "add", "2001:4860::5/64", "dev", "up0", "nodad"]);
        assert!(s.reconcile(&mut k).unwrap());
        assert!(present_tables(&k.routes(AF_INET6).unwrap(), index).is_empty());
        // a second start adopts the link
        let mut again = Fake6::new(f);
        again.ensure_link(&mut k).unwrap();
        assert_eq!(again.index, Some(index));
        s.close(&mut k).unwrap();
        assert_eq!(k.link_index(FAKE6_IFNAME).unwrap(), None);
    })
    .join()
    .unwrap();
}
