//! DK6-DK12 of [`super`]. The kernel round trip is an `#[ignore]`d privileged test in two fresh
//! network namespaces: `KITE_EBPF_PRIV=1 cargo test -p core-ebpf-tc delivery_netlink -- --ignored
//! --test-threads=1` (root).

use super::*;

fn attr(t: u16, v: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&((4 + v.len()) as u16).to_ne_bytes());
    out.extend_from_slice(&t.to_ne_bytes());
    out.extend_from_slice(v);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out
}

fn nested(t: u16, children: &[Vec<u8>]) -> Vec<u8> {
    attr(t, &children.concat())
}

fn u32b(v: u32) -> Vec<u8> {
    v.to_ne_bytes().to_vec()
}

const HOST_MAC: [u8; 6] = [0x02, 1, 2, 3, 4, 5];
const PEER_MAC: [u8; 6] = [0x02, 6, 7, 8, 9, 10];

fn veth() -> PairRequest {
    PairRequest {
        kind: PairKind::Veth,
        host_name: "sbt0000beef".into(),
        peer_name: "sbd0000beef".into(),
        host_mac: Some(HOST_MAC),
        peer_mac: Some(PEER_MAC),
    }
}

/// DK6: tc_isolated_delivery.go:93-120; link_linux.go:1211-1597 (TxQLen of a literal LinkAttrs is
/// 0, so IFLA_TXQLEN 0 goes out on both ends); tc_netkit_linux.go:18-50
#[test]
fn dk6_pair_requests() {
    let r = pair_request(&veth(), 7);
    assert_eq!(r.msg_type, RTM_NEWLINK);
    assert_eq!(r.flags, NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK);
    let peer = nested(
        VETH_INFO_PEER,
        &[
            vec![0; IFINFOMSG_LEN],
            attr(IFLA_IFNAME, b"sbd0000beef\0"),
            attr(IFLA_TXQLEN, &u32b(0)),
            attr(IFLA_MTU, &u32b(65535)),
            attr(IFLA_ADDRESS, &PEER_MAC),
            attr(IFLA_NET_NS_FD, &u32b(7)),
        ],
    );
    let mut want = vec![0u8; IFINFOMSG_LEN];
    want.extend(attr(IFLA_IFNAME, b"sbt0000beef\0"));
    want.extend(attr(IFLA_MTU, &u32b(65535)));
    want.extend(attr(IFLA_TXQLEN, &u32b(0)));
    want.extend(attr(IFLA_ADDRESS, &HOST_MAC));
    want.extend(nested(IFLA_LINKINFO, &[attr(IFLA_INFO_KIND, b"veth"), nested(IFLA_INFO_DATA, &[peer])]));
    assert_eq!(r.body, want);

    // netkit is addTCNetkitPair (headroom 0) and keeps its wording
    let mut nk = veth();
    nk.kind = PairKind::Netkit;
    let r = pair_request(&nk, 7);
    assert_eq!((r.msg_type, r.flags), netkit_request_type());
    assert_eq!(r.body, netkit_pair_request("sbt0000beef", "sbd0000beef", 7, 0));
    let failing =
        |_: &NlRequest| Err(KernelError { errno: Some(libc::EOPNOTSUPP), message: "operation not supported".into() });
    let e = add_pair_with(&nk, 7, failing).unwrap_err();
    assert_eq!(
        (e.errno, e.message.as_str()),
        (Some(libc::EOPNOTSUPP), "create netkit L2 pair: operation not supported")
    );
    let e = add_pair_with(&veth(), 7, failing).unwrap_err();
    assert_eq!(e.message, "operation not supported");
    add_pair_with(&veth(), 7, |_| Ok(Vec::new())).unwrap();
}

/// DK7: addr_linux.go:30-33, 71-165
#[test]
fn dk7_address_requests() {
    let a = LinkAddress { addr: "169.254.0.2".parse().unwrap(), bits: 32, nodad: true };
    let r = addr_request(9, a, true);
    assert_eq!((r.msg_type, r.flags), (RTM_NEWADDR, NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK));
    let mut want = vec![libc::AF_INET as u8, 32, IFA_F_NODAD as u8, 0];
    want.extend(9u32.to_ne_bytes());
    want.extend(attr(IFA_LOCAL, &[169, 254, 0, 2]));
    want.extend(attr(IFA_ADDRESS, &[169, 254, 0, 2]));
    assert_eq!(r.body, want);
    // a host address below /31 carries its broadcast; delete is ACK only
    let a = LinkAddress { addr: "192.168.7.9".parse().unwrap(), bits: 24, nodad: false };
    let r = addr_request(9, a, false);
    assert_eq!((r.msg_type, r.flags), (RTM_DELADDR, NLM_F_REQUEST | NLM_F_ACK));
    assert_eq!(&r.body[..4], &[libc::AF_INET as u8, 24, 0, 0]);
    assert!(r.body.ends_with(&attr(IFA_BROADCAST, &[192, 168, 7, 255])));
    // IPv6: 16 bytes, no broadcast
    let a = LinkAddress { addr: "fe80::2".parse().unwrap(), bits: 128, nodad: true };
    let r = addr_request(9, a, true);
    assert_eq!(r.body[0], libc::AF_INET6 as u8);
    assert_eq!(r.body.len(), IFADDRMSG_LEN + 2 * 20);
}

fn ifaddr(family: i32, prefix: u8, index: u32, attrs: &[Vec<u8>]) -> Vec<u8> {
    let mut m = vec![family as u8, prefix, 0, 0];
    m.extend(index.to_ne_bytes());
    m.extend(attrs.concat());
    m
}

/// DK8: addr_linux.go:177-276
#[test]
fn dk8_addr_list() {
    let ptp = ifaddr(libc::AF_INET, 24, 9, &[attr(IFA_LOCAL, &[10, 0, 0, 1]), attr(IFA_ADDRESS, &[10, 0, 0, 2])]);
    let same =
        ifaddr(libc::AF_INET, 32, 9, &[attr(IFA_LOCAL, &[169, 254, 0, 2]), attr(IFA_ADDRESS, &[169, 254, 0, 2])]);
    let other_link = ifaddr(libc::AF_INET, 32, 8, &[attr(IFA_ADDRESS, &[1, 1, 1, 1])]);
    let v6 = ifaddr(
        libc::AF_INET6,
        128,
        9,
        &[
            attr(IFA_ADDRESS, &[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
            attr(IFA_FLAGS, &u32b(IFA_F_NODAD)),
        ],
    );
    let got = parse_addr_list(&[ptp.clone(), same.clone(), other_link, v6.clone()], 9, Family::V4).unwrap();
    assert_eq!(
        got,
        [
            // a peer address: the local address with its full mask
            LinkAddress { addr: "10.0.0.1".parse().unwrap(), bits: 32, nodad: false },
            LinkAddress { addr: "169.254.0.2".parse().unwrap(), bits: 32, nodad: false },
        ]
    );
    let got = parse_addr_list(&[v6], 9, Family::V6).unwrap();
    assert_eq!(got, [LinkAddress { addr: "fe80::2".parse().unwrap(), bits: 128, nodad: true }]);
    // a malformed attribute block ends the list with an error
    let mut bad = same;
    bad.extend([8, 0, 1, 0]);
    assert!(parse_addr_list(&[bad], 9, Family::V4).is_err());
}

/// DK9: netlink_dump.go:300-345 (core)
#[test]
fn dk9_interface_addresses() {
    let ptp = ifaddr(libc::AF_INET, 24, 9, &[attr(IFA_LOCAL, &[10, 0, 0, 1]), attr(IFA_ADDRESS, &[10, 0, 0, 2])]);
    let only_address = ifaddr(libc::AF_INET, 16, 9, &[attr(IFA_ADDRESS, &[172, 16, 0, 1])]);
    let none = ifaddr(libc::AF_INET, 16, 9, &[]);
    let v6 =
        ifaddr(libc::AF_INET6, 64, 9, &[attr(IFA_ADDRESS, &[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])]);
    let got = parse_interface_addresses(&[ptp, only_address, none, v6, vec![1, 2]], 9, Family::V4);
    assert_eq!(
        got,
        [
            // the local address with the message's prefix length
            LinkAddress { addr: "10.0.0.1".parse().unwrap(), bits: 24, nodad: false },
            LinkAddress { addr: "172.16.0.1".parse().unwrap(), bits: 16, nodad: false },
        ]
    );
}

/// DK10: neigh_linux.go:106-185, 247-340
#[test]
fn dk10_neighbours() {
    let n = Neighbor {
        link_index: 9,
        ip: "169.254.0.1".parse().unwrap(),
        permanent: true,
        hardware_addr: HOST_MAC.to_vec(),
    };
    let r = neigh_set_request(&n);
    assert_eq!((r.msg_type, r.flags), (RTM_NEWNEIGH, NLM_F_REQUEST | NLM_F_CREATE | NLM_F_REPLACE | NLM_F_ACK));
    let mut want = vec![libc::AF_INET as u8, 0, 0, 0];
    want.extend(9u32.to_ne_bytes());
    want.extend(NUD_PERMANENT.to_ne_bytes());
    want.extend([0, 0]);
    want.extend(attr(NDA_DST, &[169, 254, 0, 1]));
    want.extend(attr(NDA_LLADDR, &HOST_MAC));
    assert_eq!(r.body, want);

    let mut other = want.clone();
    other[4..8].copy_from_slice(&8u32.to_ne_bytes());
    let mut ll_ip = want[..NDMSG_LEN].to_vec();
    ll_ip.extend(attr(NDA_DST, &[169, 254, 0, 3]));
    ll_ip.extend(attr(NDA_LLADDR, &[1, 2, 3, 4]));
    let mut broken = want[..NDMSG_LEN].to_vec();
    broken.extend([8, 0, 1, 0]);
    let got = parse_neigh_list(&[want, other, ll_ip, broken], 9, Family::V4);
    assert_eq!(
        got,
        [
            n,
            // a 4-byte NDA_LLADDR is LLIPAddr, no hardware address
            Neighbor { link_index: 9, ip: "169.254.0.3".parse().unwrap(), permanent: true, hardware_addr: Vec::new() },
        ]
    );
    assert!(parse_neigh_list(&[], 9, Family::V6).is_empty());
}

/// DK8 request: nl addr_linux.go:187-190 `NewIfAddrmsg(family)` (index 0); DK9's header keeps the
/// index (core netlink_dump.go:301-303)
#[test]
fn dk8_dk9_dump_headers() {
    let r = addr_list_request(Family::V4);
    assert_eq!((r.msg_type, r.flags), (RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP));
    assert_eq!(r.body, [libc::AF_INET as u8, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(addr_list_request(Family::V6).body[0], libc::AF_INET6 as u8);
    let h = interface_addresses_header(9, Family::V6);
    assert_eq!(h[0], libc::AF_INET6 as u8);
    assert_eq!(u32::from_ne_bytes(h[4..8].try_into().unwrap()), 9);
}

/// DK9 / DK12 over the kernel (no root): core netlink_dump.go:57-86 with strict checking on lo;
/// an interface that does not exist is an empty list (ENODEV, :339-341 / :413-415)
#[test]
fn dk9_dk12_strict_dumps_on_the_kernel() {
    interface_addresses(1, Family::V4).unwrap();
    assert!(interface_addresses(0x7fff_fff0, Family::V4).unwrap().is_empty());
    interface_routes(1, Family::V4).unwrap();
    assert!(interface_routes(0x7fff_fff0, Family::V4).unwrap().is_empty());
}

/// DK10: nl neigh_linux.go:307-322 — a 16-byte NDA_LLADDR asks LinkByIndex: on a `tunnel6` link it
/// is the IP, otherwise (or when the lookup fails) the hardware address
#[test]
fn dk10_sixteen_byte_lladdr() {
    let v6: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7];
    let mut m = vec![libc::AF_INET6 as u8, 0, 0, 0];
    m.extend(9u32.to_ne_bytes());
    m.extend(NUD_PERMANENT.to_ne_bytes());
    m.extend([0, 0]);
    m.extend(attr(NDA_DST, &[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]));
    m.extend(attr(NDA_LLADDR, &v6));
    let mut asked = Vec::new();
    let got = parse_neigh_list_with(&[m.clone()], 9, Family::V6, |link| {
        asked.push(link);
        Some("tunnel6".into())
    });
    assert_eq!(asked, [9]);
    assert_eq!(got[0].ip, std::net::IpAddr::from(v6));
    assert!(got[0].hardware_addr.is_empty());
    let got = parse_neigh_list_with(&[m.clone()], 9, Family::V6, |_| Some("ieee1394".into()));
    assert_eq!(got[0].hardware_addr, v6);
    assert_eq!(got[0].ip, "2001:db8::1".parse::<std::net::IpAddr>().unwrap());
    assert_eq!(parse_neigh_list(&[m], 9, Family::V6)[0].hardware_addr, v6, "lookup failed");
    // other lengths do not ask
    let mut six = vec![libc::AF_INET as u8, 0, 0, 0];
    six.extend(9u32.to_ne_bytes());
    six.extend([0, 0, 0, 0]);
    six.extend(attr(NDA_LLADDR, &HOST_MAC));
    let got = parse_neigh_list_with(&[six], 9, Family::V4, |_| panic!("asked"));
    assert_eq!(got[0].hardware_addr, HOST_MAC);
}

/// DK11 decision: a RouteDel carries no RTA_METRICS (route_linux.go:795-950 resends what was read;
/// only the MTU is kept here, and the kernel's delete compares only the metrics sent)
#[test]
fn dk11_route_del_has_no_metrics() {
    let route = want_route("169.254.0.1");
    assert_eq!(route.mtu, 1500);
    let replace = route_request(&route, true).unwrap();
    let del = route_request(&route, false).unwrap();
    let has_metrics = |body: &[u8]| {
        let mut rest = &body[RTMSG_LEN..];
        let mut found = false;
        while rest.len() >= 4 {
            let len = u16::from_ne_bytes([rest[0], rest[1]]) as usize;
            found |= u16::from_ne_bytes([rest[2], rest[3]]) == RTA_METRICS;
            rest = &rest[((len + 3) & !3).min(rest.len())..];
        }
        found
    };
    assert!(has_metrics(&replace.body));
    assert!(!has_metrics(&del.body));
    assert_eq!(del.msg_type, RTM_DELROUTE);
}

fn want_route(gateway: &str) -> DeliveryRoute {
    DeliveryRoute {
        family: Family::V4,
        link_index: 9,
        dst: None,
        gateway: Some(gateway.parse().unwrap()),
        table: 254,
        unicast: true,
        onlink: true,
        mtu: 1500,
        extra: RouteExtra { protocol: libc::RTPROT_STATIC, ..Default::default() },
    }
}

/// DK11: route_linux.go:698-717, 727-995; tc_isolated_delivery.go:327-329
#[test]
fn dk11_route_requests() {
    let r = route_request(&want_route("169.254.0.1"), true).unwrap();
    assert_eq!((r.msg_type, r.flags), (RTM_NEWROUTE, NLM_F_REQUEST | NLM_F_CREATE | NLM_F_REPLACE | NLM_F_ACK));
    let mut want = vec![libc::AF_INET as u8, 0, 0, 0, 254, libc::RTPROT_STATIC, 0, RTN_UNICAST];
    want.extend(RTNH_F_ONLINK.to_ne_bytes());
    want.extend(attr(RTA_GATEWAY, &[169, 254, 0, 1]));
    want.extend(nested(RTA_METRICS, &[attr(RTAX_MTU, &u32b(1500))]));
    want.extend(attr(RTA_OIF, &u32b(9)));
    assert_eq!(r.body, want);
    // a v4-mapped gateway is v4 and goes out as 4 bytes (GetIPFamily / To4)
    assert_eq!(route_request(&want_route("::ffff:169.254.0.1"), true).unwrap().body, want);
    // IPv6
    let mut v6 = want_route("fe80::1");
    v6.family = Family::V6;
    let r = route_request(&v6, true).unwrap();
    assert_eq!(r.body[0], libc::AF_INET6 as u8);
    assert!(r.body.windows(20).any(|w| w == attr(RTA_GATEWAY, &"fe80::1".parse::<Ipv6Addr>().unwrap().octets())));

    // delete a listed host route: NewRtDelMsg, its scope, type, protocol, priority, prefsrc, table ≥ 256
    let listed = DeliveryRoute {
        family: Family::V4,
        link_index: 9,
        dst: Some(("10.1.0.0".parse().unwrap(), 16)),
        gateway: None,
        table: 1000,
        unicast: false,
        onlink: false,
        mtu: 0,
        extra: RouteExtra {
            protocol: 2,
            scope: 253,
            route_type: 2,
            priority: 100,
            src: Some(("10.1.0.5".parse().unwrap(), 0)),
            ..Default::default()
        },
    };
    let r = route_request(&listed, false).unwrap();
    assert_eq!((r.msg_type, r.flags), (RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK));
    let mut want = vec![libc::AF_INET as u8, 16, 0, 0, 0, 2, 253, 2, 0, 0, 0, 0];
    want.extend(attr(RTA_DST, &[10, 1, 0, 0]));
    want.extend(attr(RTA_PREFSRC, &[10, 1, 0, 5]));
    want.extend(attr(RTA_TABLE, &u32b(1000)));
    want.extend(attr(RTA_PRIORITY, &u32b(100)));
    want.extend(attr(RTA_OIF, &u32b(9)));
    assert_eq!(r.body, want);

    // errors as routeHandle words them
    let mut none = want_route("1.1.1.1");
    none.gateway = None;
    assert_eq!(route_request(&none, true).unwrap_err().message, "Either Dst.IP, Src.IP or Gw must be set");
    let mut mixed = want_route("fe80::1");
    mixed.dst = Some(("0.0.0.0".parse().unwrap(), 0));
    assert_eq!(
        route_request(&mixed, true).unwrap_err().message,
        "gateway, source, and destination ip are not the same IP family"
    );
}

fn rtmsg(
    family: i32,
    dst_len: u8,
    table: u8,
    protocol: u8,
    scope: u8,
    kind: u8,
    flags: u32,
    attrs: &[Vec<u8>],
) -> Vec<u8> {
    let mut m = vec![family as u8, dst_len, 0, 0, table, protocol, scope, kind];
    m.extend(flags.to_ne_bytes());
    m.extend(attrs.concat());
    m
}

/// DK12: route_linux.go:1049-1160; netlink_dump.go:393-425 (core)
#[test]
fn dk12_route_lists() {
    let r = route_dump_request(Family::V4, 254, 0);
    assert_eq!((r.msg_type, r.flags), (RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP));
    assert_eq!(r.body, [libc::AF_INET as u8, 0, 0, 0, 254, 0, 0, 0, 0, 0, 0, 0]);
    let r = route_dump_request(Family::V6, 0, 9);
    assert_eq!(&r.body[RTMSG_LEN..], attr(RTA_OIF, &u32b(9)).as_slice());

    let default = rtmsg(
        libc::AF_INET,
        0,
        254,
        4,
        0,
        1,
        RTNH_F_ONLINK,
        &[
            attr(RTA_GATEWAY, &[169, 254, 0, 1]),
            attr(RTA_OIF, &u32b(9)),
            attr(RTA_PRIORITY, &u32b(5)),
            nested(RTA_METRICS, &[attr(RTAX_MTU, &u32b(1500))]),
        ],
    );
    let cloned = rtmsg(libc::AF_INET, 0, 254, 4, 0, 1, RTM_F_CLONED, &[attr(RTA_OIF, &u32b(9))]);
    let local = rtmsg(libc::AF_INET, 32, 255, 2, 254, 2, 0, &[attr(RTA_DST, &[10, 0, 0, 1]), attr(RTA_OIF, &u32b(9))]);
    let other = rtmsg(libc::AF_INET, 0, 254, 4, 0, 1, 0, &[attr(RTA_OIF, &u32b(8))]);
    let big_table = rtmsg(libc::AF_INET, 0, 0, 4, 0, 1, 0, &[attr(RTA_TABLE, &u32b(1000)), attr(RTA_OIF, &u32b(9))]);
    let all = [default.clone(), cloned, local.clone(), other, big_table];

    let main = parse_route_list(&all, Family::V4, 254, 0).unwrap();
    assert_eq!(main.len(), 2);
    assert_eq!(
        main[0],
        DeliveryRoute {
            family: Family::V4,
            link_index: 9,
            dst: None,
            gateway: Some("169.254.0.1".parse().unwrap()),
            table: 254,
            unicast: true,
            onlink: true,
            mtu: 1500,
            extra: RouteExtra { protocol: 4, route_type: 1, priority: 5, ..Default::default() },
        }
    );
    // the interface's routes in every table
    let link = parse_route_list(&all, Family::V4, 0, 9).unwrap();
    assert_eq!(link.iter().map(|r| r.table).collect::<Vec<_>>(), [254, 255, 1000]);
    assert_eq!(link[1].dst, Some(("10.0.0.1".parse().unwrap(), 32)));
    assert_eq!((link[1].extra.scope, link[1].extra.route_type, link[1].unicast), (254, 2, false));
    // a listed route deletes with what was listed
    let del = route_request(&link[1], false).unwrap();
    assert_eq!(&del.body[..8], &[libc::AF_INET as u8, 32, 0, 0, 255, 2, 254, 2]);
    // a parse error fails the dump
    let mut bad = default;
    bad.extend([8, 0, 1, 0]);
    assert!(parse_route_list(&[bad], Family::V4, 254, 0).is_err());
    let short = rtmsg(libc::AF_INET, 0, 254, 4, 0, 1, 0, &[attr(RTA_OIF, &[9])]);
    assert!(parse_route_list(&[short], Family::V4, 254, 0).is_err());
}

fn privileged() -> bool {
    if std::env::var("KITE_EBPF_PRIV").as_deref() == Ok("1") {
        return true;
    }
    eprintln!("skipped: set KITE_EBPF_PRIV=1 (root)");
    false
}

fn ns_fd() -> i32 {
    let fd = unsafe { libc::open(c"/proc/thread-self/ns/net".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    assert!(fd >= 0);
    fd
}

fn enter(fd: i32) {
    assert_eq!(unsafe { libc::setns(fd, libc::CLONE_NEWNET) }, 0);
}

/// DK6-DK12 against the kernel: a veth pair whose peer goes to a second fresh namespace, the
/// peer's address, neighbour and onlink default route added, listed and deleted.
#[test]
#[ignore]
fn dk6_dk12_kernel_round_trip() {
    if !privileged() {
        return;
    }
    std::thread::spawn(|| {
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
        let host = ns_fd();
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
        let peer = ns_fd();
        enter(host);
        add_pair_with(&veth(), peer, |r| send(r, 0)).unwrap();
        let h = crate::delivery_kernel::delivery_link_by_name("sbt0000beef").unwrap().unwrap();
        assert_eq!((h.kind.as_str(), h.hardware_addr.as_slice(), h.mtu), ("veth", &HOST_MAC[..], 65535));
        assert!(crate::delivery_kernel::delivery_link_by_name("sbd0000beef").unwrap().is_none());
        // the host end gets an address and loses it again (core.InterfaceAddresses + AddrDel)
        let host_addr = LinkAddress { addr: "192.168.77.1".parse().unwrap(), bits: 24, nodad: false };
        addr_change(h.index, host_addr, true).unwrap();
        assert_eq!(interface_addresses(h.index, Family::V4).unwrap(), [host_addr]);
        addr_change(h.index, host_addr, false).unwrap();
        assert!(interface_addresses(h.index, Family::V4).unwrap().is_empty());

        enter(peer);
        let p = crate::delivery_kernel::delivery_link_by_name("sbd0000beef").unwrap().unwrap();
        assert_eq!(p.hardware_addr, PEER_MAC);
        crate::delivery_kernel::execute_link_request(&crate::delivery_kernel::link_set_up_request(p.index)).unwrap();
        let a = LinkAddress { addr: "169.254.0.2".parse().unwrap(), bits: 32, nodad: true };
        addr_change(p.index, a, true).unwrap();
        // IPv4 does not report IFA_F_NODAD back; `Addr.Equal` compares IP and prefix only
        let listed: Vec<_> = addr_list(p.index, Family::V4).unwrap().iter().map(|l| (l.addr, l.bits)).collect();
        assert_eq!(listed, [(a.addr, a.bits)]);
        assert_eq!(addr_change(p.index, a, true).unwrap_err().errno, Some(libc::EEXIST));
        let n = Neighbor {
            link_index: p.index,
            ip: "169.254.0.1".parse().unwrap(),
            permanent: true,
            hardware_addr: HOST_MAC.to_vec(),
        };
        neigh_set(&n).unwrap();
        neigh_set(&n).unwrap();
        assert_eq!(neigh_list(p.index, Family::V4).unwrap(), [n]);
        let mut want = want_route("169.254.0.1");
        want.link_index = p.index;
        route_change(&want, true).unwrap();
        route_change(&want, true).unwrap();
        let main = route_list_main(Family::V4).unwrap();
        let listed: Vec<_> = main.iter().filter(|r| r.gateway.is_some()).collect();
        assert_eq!(listed.len(), 1);
        let r = listed[0];
        assert_eq!(
            (r.link_index, r.dst, r.gateway, r.mtu, r.onlink, r.unicast),
            (p.index, None, want.gateway, 1500, true, true)
        );
        assert_eq!((r.extra.protocol, r.extra.scope), (libc::RTPROT_STATIC, 0));
        // the peer's routes in every table: the default route and the kernel's local / v6 ones
        let link = interface_routes(p.index, Family::V4).unwrap();
        assert!(link.iter().any(|r| r.table == 255), "{link:?}");
        for r in link {
            crate::delivery::delete_tc_delivery_host_route(&mut Deleter, r).unwrap();
        }
        assert!(interface_routes(p.index, Family::V4).unwrap().is_empty());
        assert!(interface_routes(9999, Family::V4).unwrap().is_empty());
    })
    .join()
    .unwrap();
}

/// `deleteTCDeliveryHostRoute` reaches `RouteDel` through the kernel trait; only that call is used.
struct Deleter;

impl crate::delivery::DeliveryKernel for Deleter {
    fn route_del(&mut self, route: &DeliveryRoute) -> Result<(), KernelError> {
        route_change(route, false)
    }
    fn link_by_name(&mut self, _: &str) -> Result<Option<crate::delivery::DeliveryLinkInfo>, KernelError> {
        unreachable!()
    }
    fn pid(&self) -> u32 {
        unreachable!()
    }
    fn next_sequence(&mut self) -> u32 {
        unreachable!()
    }
    fn random_bytes(&mut self) -> Result<[u8; 6], KernelError> {
        unreachable!()
    }
    fn udev_begin(&mut self, _: &str) {}
    fn udev_wait(&mut self) {}
    fn udev_close(&mut self) {}
    fn add_pair(&mut self, _: &PairRequest) -> Result<bool, KernelError> {
        unreachable!()
    }
    fn set_dormant(&mut self, _: i32) -> Result<(), KernelError> {
        unreachable!()
    }
    fn link_set_up(&mut self, _: i32) -> Result<(), KernelError> {
        unreachable!()
    }
    fn link_del(&mut self, _: i32) -> Result<(), KernelError> {
        unreachable!()
    }
    fn enter_namespace(&mut self) -> Result<(), crate::error::TcError> {
        unreachable!()
    }
    fn leave_namespace(&mut self) {}
    fn read_file(&mut self, _: &str) -> Result<String, KernelError> {
        unreachable!()
    }
    fn write_file(&mut self, _: &str, _: &str) -> Result<(), KernelError> {
        unreachable!()
    }
    fn addr_list(&mut self, _: i32, _: Family) -> Result<Vec<LinkAddress>, KernelError> {
        unreachable!()
    }
    fn addr_add(&mut self, _: i32, _: LinkAddress) -> Result<(), KernelError> {
        unreachable!()
    }
    fn addr_del(&mut self, _: i32, _: LinkAddress) -> Result<(), KernelError> {
        unreachable!()
    }
    fn neigh_list(&mut self, _: i32, _: Family) -> Result<Vec<Neighbor>, KernelError> {
        unreachable!()
    }
    fn neigh_set(&mut self, _: &Neighbor) -> Result<(), KernelError> {
        unreachable!()
    }
    fn route_list_main(&mut self, _: Family) -> Result<Vec<DeliveryRoute>, KernelError> {
        unreachable!()
    }
    fn route_replace(&mut self, _: &DeliveryRoute) -> Result<(), KernelError> {
        unreachable!()
    }
    fn interface_routes(&mut self, _: i32, _: Family) -> Result<Vec<DeliveryRoute>, KernelError> {
        unreachable!()
    }
}
