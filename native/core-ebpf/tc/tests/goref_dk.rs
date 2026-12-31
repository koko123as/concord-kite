//! Differential test (V2-DK): the production delivery kernel's rtnetlink requests and dumps (DK6-DK12
//! of `delivery_netlink.rs`) and the udev monitor message parser (DK13 of `delivery_prod.rs`)
//! against sing-ebpf @57b271b `runtime` over sagernet/netlink @b006b90.
//!
//! * `udev_message_matches_go` (no root): `tcUdevAddedInterface` (tc_udev.go:139-174) over random
//!   monitor messages built around the valid shape (prefix, magic, header offsets, properties)
//!   against [`tc_udev_added_interface`].
//! * `delivery_netlink_matches_go` (root, `KITE_EBPF_PRIV=1`): each random case runs twice, each
//!   time in a fresh network namespace with a fresh driver (so interface indexes agree): once
//!   with every write made by Go, once with every write made by Rust. Writes: the pair (DK6:
//!   `netlink.LinkAdd(&Veth{…})` as tc_isolated_delivery.go:93-120 builds it / `createTCNetkitPair`
//!   against [`add_pair_with`], the peer in a second namespace), then a random sequence of
//!   address add / delete (DK7 `AddrAdd` / `AddrDel`), neighbour set (DK10 `NeighSet`) and route
//!   replace / delete (DK11 `RouteReplace` / `RouteDel`) on the host end. Each write's outcome
//!   (success, or the errno; a non-errno failure only as such) must agree. After the sequence the
//!   two runs' kernel state must agree as Go reads it (both links' attributes; `AddrList`,
//!   `core.InterfaceAddresses`, `NeighList`, `RouteListFiltered(main)`, `core.ListInterfaceRoutes`
//!   for both families), and in every run Rust's reads (DK8 [`addr_list`], DK9
//!   [`interface_addresses`], DK10 [`neigh_list`], DK12 [`route_list_main`] / [`interface_routes`])
//!   must equal Go's, entry by entry and in order.
//!
//! The Go side is a test-only driver (`goref-delivery.test`, `CKDIFF=delivery`) built outside this
//! repository from a sing-ebpf 57b271b checkout (the repository contains no Go code). Without
//! `CK_GOREF_BIN` the tests skip; `CK_GOREF_REQUIRED=1` turns a missing driver into a failure.
//! `CK_DK_CASES` sets the number of kernel cases (default 48). Not compared: error texts.
//!
//! Open difference this test finds (DK13): an `INTERFACE=` value that is not valid UTF-8 (the
//! kernel accepts such interface names; here a property cut inside a multi-byte character) is
//! returned by Go as its raw bytes and by [`tc_udev_added_interface`] through a lossy UTF-8
//! conversion (U+FFFD). `udev_message_matches_go` fails on such a message until the parser keeps
//! the bytes.
use std::io::{BufRead, BufReader, Write};
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use core_ebpf_tc::delivery::{DeliveryRoute, Family, LinkAddress, Neighbor, PairKind, PairRequest, RouteExtra};
use core_ebpf_tc::delivery_netlink::{
    add_pair_with, addr_change, addr_list, interface_addresses, interface_routes, neigh_list, neigh_set, route_change,
    route_list_main, send,
};
use core_ebpf_tc::delivery_prod::tc_udev_added_interface;
use core_ebpf_tc::error::KernelError;
use proptest::prelude::*;

struct Driver {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Driver {
    fn start(dir: &str, netns: &str) -> Self {
        let mut child = Command::new("env")
            .args(["CKDIFF=delivery", &format!("CKDIFF_NETNS={netns}"), &format!("{dir}/goref-delivery.test")])
            .args(["-test.run", "TestCkDiffDelivery"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("start goref-delivery");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self { child, stdin, stdout }
    }

    fn call(&mut self, line: &str) -> String {
        writeln!(self.stdin, "{line}").unwrap();
        self.stdin.flush().unwrap();
        let mut answer = String::new();
        self.stdout.read_line(&mut answer).unwrap();
        assert!(!answer.is_empty(), "goref-delivery closed its output");
        answer.trim_end().to_owned()
    }
}

impl Drop for Driver {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn driver_dir() -> Option<String> {
    match std::env::var("CK_GOREF_BIN") {
        Ok(d) => Some(d),
        Err(_) => {
            assert!(
                std::env::var("CK_GOREF_REQUIRED").as_deref() != Ok("1"),
                "CK_GOREF_REQUIRED=1 but CK_GOREF_BIN is unset"
            );
            None
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ---- DK13 -------------------------------------------------------------------------------------

fn udev_message() -> impl Strategy<Value = Vec<u8>> {
    let prop = prop_oneof![
        3 => Just("ACTION=add".to_owned()),
        1 => prop::sample::select(vec!["ACTION=remove", "ACTION=", "ACTION", "action=add", "ACTION=add=x"]).prop_map(str::to_owned),
        3 => Just("SUBSYSTEM=net".to_owned()),
        1 => prop::sample::select(vec!["SUBSYSTEM=block", "SUBSYSTEM=", "SUBSYSTEM=net "]).prop_map(str::to_owned),
        3 => "[a-z0-9]{0,6}".prop_map(|n| format!("INTERFACE={n}")),
        1 => Just("INTERFACE=sbt0000ffff".to_owned()),
        1 => Just("INTERFACE=é=x".to_owned()),
        1 => "[A-Z_]{1,8}=[a-z]{0,4}".prop_map(|s| s),
        1 => Just(String::new()),
    ];
    (
        prop_oneof![8 => Just(b"libudev\0".to_vec()), 1 => Just(b"libudeV\0".to_vec()), 1 => Just(b"libudev".to_vec())],
        prop_oneof![8 => Just(0xfeedcafeu32), 1 => any::<u32>()],
        prop::collection::vec(prop, 0..6),
        prop_oneof![6 => Just(0i64), 1 => -50i64..50, 1 => Just(-40i64)],
        prop_oneof![6 => Just(0i64), 1 => -5i64..5],
        0usize..8,
        prop_oneof![8 => Just(None), 1 => (0usize..60).prop_map(Some)],
    )
        .prop_map(|(prefix, magic, props, off_delta, len_delta, gap, truncate)| {
            let mut m = vec![0u8; 40];
            m[..prefix.len().min(40)].copy_from_slice(&prefix[..prefix.len().min(40)]);
            m[8..12].copy_from_slice(&magic.to_be_bytes());
            let body: Vec<u8> = props.iter().flat_map(|p| p.bytes().chain(std::iter::once(0))).collect();
            m.extend(std::iter::repeat_n(0xaa, gap));
            let offset = 40 + gap as i64 + off_delta;
            let length = body.len() as i64 + len_delta;
            m[16..20].copy_from_slice(&(offset as u32).to_ne_bytes());
            m[20..24].copy_from_slice(&(length as u32).to_ne_bytes());
            m.extend(body);
            if let Some(t) = truncate {
                m.truncate(t);
            }
            m
        })
}

#[test]
fn udev_message_matches_go() {
    let Some(dir) = driver_dir() else { return };
    let go = std::cell::RefCell::new(Driver::start(&dir, "inherit"));
    let mut runner =
        proptest::test_runner::TestRunner::new(ProptestConfig { cases: 1000, ..ProptestConfig::default() });
    let named = std::cell::Cell::new(0);
    runner
        .run(&udev_message(), |m| {
            let theirs = go.borrow_mut().call(&format!("udev {}", hex(&m)));
            let ours = match tc_udev_added_interface(&m) {
                Some(n) => {
                    named.set(named.get() + 1);
                    format!("OK {}", hex(n.as_bytes()))
                }
                None => "NO".into(),
            };
            prop_assert_eq!(theirs, ours, "{}", hex(&m));
            Ok(())
        })
        .unwrap();
    eprintln!("goref udev: 1000 messages compared ({} named an interface)", named.get());
}

// ---- DK6-DK12 ---------------------------------------------------------------------------------

const NO_TAG: u32 = 999;

fn fam_no(f: Family) -> u8 {
    match f {
        Family::V4 => 2,
        Family::V6 => 10,
    }
}

fn fam_arg(f: Family) -> &'static str {
    match f {
        Family::V4 => "4",
        Family::V6 => "6",
    }
}

fn net(n: Option<(IpAddr, u8)>) -> String {
    n.map_or("-".into(), |(ip, bits)| format!("{ip}/{bits}"))
}

fn route_line(r: &DeliveryRoute, self_index: i32) -> String {
    let x = &r.extra;
    let oif = if r.link_index == self_index { "SELF".into() } else { r.link_index.to_string() };
    format!(
        "f{},oif{},dst{},gw{},t{},ty{},s{},p{},tos{},on{},fl{},mtu{},pr{},re{},src{}",
        fam_no(r.family),
        oif,
        net(r.dst),
        r.gateway.map_or("-".into(), |g| g.to_string()),
        r.table,
        x.route_type,
        x.scope,
        x.protocol,
        x.tos,
        u8::from(r.onlink),
        x.flags,
        r.mtu,
        x.priority,
        x.realm,
        net(x.src)
    )
}

fn ok_lines(items: Result<Vec<String>, KernelError>) -> String {
    match items {
        Ok(v) => format!("OK {}", v.join(" ")).trim_end().to_owned(),
        Err(e) => verdict_rust(&Err(e)),
    }
}

fn verdict_rust(r: &Result<(), KernelError>) -> String {
    match r {
        Ok(()) => "OK".into(),
        Err(KernelError { errno: Some(n), .. }) => format!("ERR errno={n}"),
        Err(_) => "ERR errno=-".into(),
    }
}

/// Go's answer without the error text.
fn verdict_go(answer: &str) -> String {
    if answer.starts_with("ERR") {
        answer.split(' ').take(2).collect::<Vec<_>>().join(" ")
    } else {
        answer.into()
    }
}

#[derive(Clone, Debug)]
struct RouteSpec {
    v6: bool,
    dst: Option<u8>,
    gw: Option<bool>,
    src: bool,
    table: u32,
    rtype: u8,
    scope: u8,
    proto: u8,
    onlink: bool,
    mtu: i32,
    prio: u32,
    realm: u32,
    tos: u8,
}

#[derive(Clone, Debug)]
enum Op {
    Addr { add: bool, v6: bool, host: u8, bits: u8, nodad: bool },
    Neigh { v6: bool, host: u8, hw: Option<Vec<u8>>, permanent: bool },
    Route { replace: bool, spec: RouteSpec },
}

#[derive(Clone, Debug)]
struct Case {
    netkit: bool,
    host_mac: Option<[u8; 6]>,
    peer_mac: Option<[u8; 6]>,
    up: bool,
    ops: Vec<Op>,
}

fn mac() -> impl Strategy<Value = Option<[u8; 6]>> {
    prop_oneof![1 => Just(None), 4 => any::<[u8; 6]>().prop_map(|mut m| { m[0] = m[0] & !1 | 2; Some(m) })]
}

fn route_spec() -> impl Strategy<Value = RouteSpec> {
    (
        any::<bool>(),
        prop_oneof![2 => Just(None), 3 => (0u8..3).prop_map(Some)],
        prop_oneof![1 => Just(None), 5 => Just(Some(true)), 1 => Just(Some(false))],
        prop::bool::weighted(0.15),
        prop::sample::select(vec![0u32, 254, 254, 100, 300]),
        prop::sample::select(vec![0u8, 0, 0, 1, 1, 2]),
        prop::sample::select(vec![0u8, 0, 0, 253]),
        prop::sample::select(vec![0u8, 4, 3]),
        any::<bool>(),
        prop::sample::select(vec![0i32, 1300, 1400]),
        (
            prop::sample::select(vec![0u32, 7, 100]),
            prop::sample::select(vec![0u32, 0, 0, 0, 5]),
            prop::sample::select(vec![0u8, 0, 0, 0, 4]),
        ),
    )
        .prop_map(|(v6, dst, gw, src, table, rtype, scope, proto, onlink, mtu, (prio, realm, tos))| RouteSpec {
            v6,
            dst,
            gw,
            src,
            table,
            rtype,
            scope,
            proto,
            onlink,
            mtu,
            prio,
            realm,
            tos,
        })
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        4 => (prop::bool::weighted(0.8), any::<bool>(), 1u8..4, prop::sample::select(vec![8u8, 16, 24, 31, 32, 48, 64, 128]), any::<bool>())
            .prop_map(|(add, v6, host, bits, nodad)| Op::Addr { add, v6, host, bits: if v6 { bits.max(16) } else { bits.min(32) }, nodad }),
        2 => (any::<bool>(), 9u8..11, prop_oneof![4 => any::<[u8; 6]>().prop_map(|m| Some(m.to_vec())), 1 => Just(None), 1 => any::<[u8; 4]>().prop_map(|m| Some(m.to_vec()))], prop::bool::weighted(0.7))
            .prop_map(|(v6, host, hw, permanent)| Op::Neigh { v6, host, hw, permanent }),
        5 => (prop::bool::weighted(0.75), route_spec()).prop_map(|(replace, spec)| Op::Route { replace, spec }),
    ]
}

fn case() -> impl Strategy<Value = Case> {
    (prop::bool::weighted(0.1), mac(), mac(), prop::bool::weighted(0.85), prop::collection::vec(op(), 1..9))
        .prop_map(|(netkit, host_mac, peer_mac, up, ops)| Case { netkit, host_mac, peer_mac, up, ops })
}

fn v4(c: u8, d: u8) -> IpAddr {
    IpAddr::from([10, 11, c, d])
}

fn v6(group: u16, last: u16) -> IpAddr {
    IpAddr::from([0xfd00, 11, group, 0, 0, 0, 0, last])
}

fn addr_of(v6_: bool, host: u8, bits: u8) -> (IpAddr, u8) {
    if v6_ {
        (v6(0, host as u16), bits)
    } else {
        (v4(0, host), bits)
    }
}

fn route_of(s: &RouteSpec, index: i32) -> (DeliveryRoute, String) {
    let dst = s.dst.map(|n| if s.v6 { (v6(5 + n as u16, 0), 64) } else { (v4(5 + n, 0), 24) });
    // Some(false): a gateway of the other family
    let gw = s.gw.map(|same| if s.v6 == same { v6(0, 0xfe) } else { v4(0, 254) });
    let src = s.src.then(|| if s.v6 { (v6(0, 1), 128) } else { (v4(0, 1), 32) });
    let family = if s.v6 { Family::V6 } else { Family::V4 };
    let route = DeliveryRoute {
        family,
        link_index: index,
        dst,
        gateway: gw,
        table: s.table,
        unicast: false,
        onlink: s.onlink,
        mtu: s.mtu,
        extra: RouteExtra {
            protocol: s.proto,
            scope: s.scope,
            route_type: s.rtype,
            tos: s.tos,
            flags: 0,
            priority: s.prio,
            realm: s.realm,
            src,
        },
    };
    let spec = format!(
        "fam={} dst={} gw={} src={} table={} type={} scope={} proto={} onlink={} mtu={} prio={} realm={} tos={}",
        fam_arg(family),
        net(dst),
        gw.map_or("-".into(), |g| g.to_string()),
        net(src),
        s.table,
        s.rtype,
        s.scope,
        s.proto,
        u8::from(s.onlink),
        s.mtu,
        s.prio,
        s.realm,
        s.tos
    );
    (route, spec)
}

fn index_of(go: &mut Driver, name: &str) -> Option<i32> {
    let l = go.call(&format!("link {name}"));
    l.strip_prefix("OK ").map(|r| r.split(' ').next().unwrap().parse().unwrap())
}

/// Go's view of the namespace after a run, and Rust's reads compared against Go's.
/// `random_*`: the link's hardware address is the kernel's random one (none was given).
fn state(go: &mut Driver, random_host: bool, random_peer: bool) -> Result<String, TestCaseError> {
    let mask = |line: String, random: bool| {
        if !random {
            return line;
        }
        line.split(' ')
            .map(|t| if t.starts_with("hw") && t.len() == 14 { "hw*" } else { t })
            .collect::<Vec<_>>()
            .join(" ")
    };
    let mut out = vec![mask(go.call("rlink gx 0"), random_host), mask(go.call("rlink gxp 1"), random_peer)];
    let Some(index) = index_of(go, "gx") else { return Ok(out.join("\n")) };
    for f in [Family::V4, Family::V6] {
        let fa = fam_arg(f);
        let theirs = go.call(&format!("raddrs gx {fa} {NO_TAG}"));
        let ours = ok_lines(addr_list(index, f).map(|v| v.iter().map(addr_line).collect()));
        prop_assert_eq!(&verdict_go(&theirs), &ours, "DK8 AddrList {:?}", f);
        out.push(theirs);
        let theirs = go.call(&format!("rifaddrs gx {fa} {NO_TAG}"));
        let ours = ok_lines(
            interface_addresses(index, f).map(|v| v.iter().map(|a| format!("{}/{}", a.addr, a.bits)).collect()),
        );
        prop_assert_eq!(&verdict_go(&theirs), &ours, "DK9 InterfaceAddresses {:?}", f);
        out.push(theirs);
        // MLD reports add multicast neighbours from a timer: read both again on a mismatch
        let mut tries = 0;
        let theirs = loop {
            let theirs = go.call(&format!("rneighs gx {fa} {NO_TAG}"));
            let ours = ok_lines(neigh_list(index, f).map(|v| v.iter().map(neigh_line).collect()));
            tries += 1;
            if verdict_go(&theirs) == ours || tries == 5 {
                prop_assert_eq!(&verdict_go(&theirs), &ours, "DK10 NeighList {:?}", f);
                break theirs;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        };
        // the neighbour table's dump order follows a per-namespace random hash: across runs the
        // entries are compared as a set, without the multicast ones (timer driven)
        let mut sorted: Vec<&str> =
            theirs.split(' ').filter(|t| !t.starts_with("ff") && !t.starts_with("224.")).collect();
        sorted.sort_unstable();
        out.push(sorted.join(" "));
        let theirs = go.call(&format!("rroutes {fa} {NO_TAG} gx"));
        let ours = ok_lines(route_list_main(f).map(|v| v.iter().map(|r| route_line(r, index)).collect()));
        prop_assert_eq!(&verdict_go(&theirs), &ours, "DK12 RouteListFiltered main {:?}", f);
        out.push(theirs);
        let theirs = go.call(&format!("rifroutes gx {fa} {NO_TAG}"));
        let ours = ok_lines(interface_routes(index, f).map(|v| v.iter().map(|r| route_line(r, index)).collect()));
        prop_assert_eq!(&verdict_go(&theirs), &ours, "DK12 ListInterfaceRoutes {:?}", f);
        out.push(theirs);
    }
    Ok(out.join("\n"))
}

/// Wait until Go's view stays the same (IPv6 address and route set-up runs from a work queue).
fn settle(go: &mut Driver) {
    let snapshot = |go: &mut Driver| {
        ["4", "6"]
            .iter()
            .flat_map(|f| {
                ["raddrs", "rifaddrs", "rneighs", "rifroutes"]
                    .iter()
                    .map(|c| go.call(&format!("{c} gx {f} {NO_TAG}")))
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>()
    };
    let mut last = snapshot(go);
    let mut stable = 0;
    for _ in 0..80 {
        std::thread::sleep(std::time::Duration::from_millis(20));
        let now = snapshot(go);
        stable = if now == last { stable + 1 } else { 0 };
        if stable >= 3 {
            return;
        }
        last = now;
    }
}

fn addr_line(a: &LinkAddress) -> String {
    format!("{}/{},nd{}", a.addr, a.bits, u8::from(a.nodad))
}

fn neigh_line(n: &Neighbor) -> String {
    format!(
        "{},perm{},hw{}",
        n.ip,
        u8::from(n.permanent),
        if n.hardware_addr.is_empty() { "-".into() } else { hex(&n.hardware_addr) }
    )
}

/// One run of a case in a fresh namespace: every write by Go (`rust == false`) or by Rust.
/// Returns the write outcomes and the end state.
fn run(dir: &str, c: &Case, rust: bool) -> Result<(Vec<String>, String), TestCaseError> {
    // SAFETY: plain syscall; the test thread moves to a fresh namespace, the driver inherits it.
    assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0, "unshare: {}", std::io::Error::last_os_error());
    let mut go = Driver::start(dir, "inherit");
    let pns = go.call("pns");
    let pns = pns.strip_prefix("OK ").unwrap_or_else(|| panic!("pns: {pns}")).to_owned();
    let mut outcomes = Vec::new();
    // DK6
    let kind = if c.netkit { "netkit" } else { "veth" };
    let outcome = if rust {
        let ns = std::fs::File::open(&pns).expect("open peer namespace");
        let request = PairRequest {
            kind: if c.netkit { PairKind::Netkit } else { PairKind::Veth },
            host_name: "gx".into(),
            peer_name: "gxp".into(),
            host_mac: c.host_mac,
            peer_mac: c.peer_mac,
        };
        verdict_rust(&add_pair_with(&request, ns.as_raw_fd(), |r| send(r, 0)))
    } else {
        let m = |m: Option<[u8; 6]>| m.map_or("-".into(), |m| hex(&m));
        verdict_go(&go.call(&format!("wpair {kind} gx gxp {} {}", m(c.host_mac), m(c.peer_mac))))
    };
    outcomes.push(format!("pair {outcome}"));
    if outcome != "OK" {
        // the rest of the case on a plain veth made by the driver in both runs
        prop_assert_eq!(go.call("mk veth gx"), "OK");
    }
    if c.up {
        prop_assert_eq!(go.call("up gx"), "OK");
    }
    let index = index_of(&mut go, "gx").expect("gx exists");
    for o in &c.ops {
        let outcome = match o {
            Op::Addr { add, v6, host, bits, nodad } => {
                let (ip, bits) = addr_of(*v6, *host, *bits);
                if rust {
                    verdict_rust(&addr_change(index, LinkAddress { addr: ip, bits, nodad: *nodad }, *add))
                } else {
                    let verb = if *add { "add" } else { "del" };
                    verdict_go(&go.call(&format!("waddr {verb} gx {ip}/{bits} {}", u8::from(*nodad))))
                }
            }
            Op::Neigh { v6: is6, host, hw, permanent } => {
                let ip = if *is6 { v6(0, *host as u16) } else { v4(0, *host) };
                if rust {
                    let n = Neighbor {
                        link_index: index,
                        ip,
                        permanent: *permanent,
                        hardware_addr: hw.clone().unwrap_or_default(),
                    };
                    verdict_rust(&neigh_set(&n))
                } else {
                    let hw = hw.as_ref().map_or("-".into(), |h| hex(h));
                    verdict_go(&go.call(&format!("wneigh gx {ip} {hw} {}", u8::from(*permanent))))
                }
            }
            Op::Route { replace, spec } => {
                let (route, line) = route_of(spec, index);
                if rust {
                    verdict_rust(&route_change(&route, *replace))
                } else {
                    let verb = if *replace { "replace" } else { "del" };
                    verdict_go(&go.call(&format!("wroute {verb} gx {line}")))
                }
            }
        };
        outcomes.push(outcome);
    }
    settle(&mut go);
    let made = outcome == "OK";
    let end = state(&mut go, !made || c.host_mac.is_none(), !made || c.peer_mac.is_none())?;
    Ok((outcomes, end))
}

#[test]
fn delivery_netlink_matches_go() {
    let Some(dir) = driver_dir() else { return };
    if std::env::var("KITE_EBPF_PRIV").as_deref() != Ok("1") {
        eprintln!("skipped: set KITE_EBPF_PRIV=1 (needs root)");
        return;
    }
    let cases = std::env::var("CK_DK_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(48);
    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig { cases, ..ProptestConfig::default() });
    let (writes, failed) = (std::cell::Cell::new(0), std::cell::Cell::new(0));
    runner
        .run(&case(), |c| {
            let (go_out, go_end) = run(&dir, &c, false)?;
            let (rust_out, rust_end) = run(&dir, &c, true)?;
            prop_assert_eq!(&go_out, &rust_out, "write outcomes (Go left, Rust right) {:?}", c);
            prop_assert_eq!(&go_end, &rust_end, "state after the writes (Go left, Rust right) {:?}", c);
            writes.set(writes.get() + go_out.len());
            failed.set(failed.get() + go_out.iter().filter(|o| o.contains("ERR")).count());
            Ok(())
        })
        .unwrap();
    eprintln!(
        "goref delivery_netlink: {cases} cases, {} writes compared ({} failing on both sides)",
        writes.get(),
        failed.get()
    );
}
