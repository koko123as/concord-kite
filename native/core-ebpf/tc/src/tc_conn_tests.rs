//! C1-C6, U1-U6 of `tc_conn.rs` (sing-box e04d310 `protocol/ebpf/tc_connection.go`,
//! `tc_listener.go`, `inbound_connection.go`, `counters.go`).

use std::cell::RefCell;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use core_ebpf_abi::tc::{TcAssignValue, PATH_SHARED};
use core_ebpf_config::udp::{UdpSessionKey, UdpSessionScope};
use core_ebpf_maps::Errno;

use super::*;
use crate::assignment_store::ReturnError;
use crate::assignment_store::{AssignmentError, PROTOCOL_TCP, PROTOCOL_UDP};

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

#[derive(Default)]
struct Fake {
    calls: RefCell<Vec<String>>,
    lookup: RefCell<Option<Result<TcAssignValue, AssignmentError>>>,
    acquire_fails: bool,
}

impl TcConnBackend for Fake {
    type Return = u32;
    fn lookup_assignment(
        &self,
        protocol: u8,
        source: SocketAddr,
        destination: SocketAddr,
        interface_index: u32,
        remove: bool,
    ) -> Result<TcAssignValue, AssignmentError> {
        self.calls.borrow_mut().push(format!("lookup {protocol} {source} {destination} {interface_index} {remove}"));
        self.lookup.borrow().clone().unwrap_or_else(|| Ok(TcAssignValue::default()))
    }
    fn acquire_return_route(
        &self,
        protocol: u8,
        source: SocketAddr,
        destination: SocketAddr,
    ) -> Result<u32, ReturnError> {
        self.calls.borrow_mut().push(format!("acquire {protocol} {source} {destination}"));
        if self.acquire_fails {
            return Err(ReturnError::Closed);
        }
        Ok(7)
    }
}

fn run_tcp(b: &Fake) -> (Option<(TcRouteMeta, u32)>, Vec<String>, AssignmentLookupCounters, Arc<AtomicUsize>) {
    let counters = AssignmentLookupCounters::default();
    let warnings = TcConnWarnings::default();
    let maint = Arc::new(AtomicUsize::new(0));
    let m = maint.clone();
    let request = move || {
        m.fetch_add(1, Ordering::SeqCst);
    };
    let mut logs = Vec::new();
    let r =
        new_tc_connection(b, addr("10.0.0.2:4000"), addr("1.1.1.1:443"), &request, &counters, &warnings, &mut |l| {
            logs.push(l)
        });
    (r, logs, counters, maint)
}

/// C1: tc_connection.go:36-38 — peer → source, local → destination, TCP, ifindex 0, remove.
#[test]
fn c1_tcp_lookup_takes_peer_local_and_removes() {
    let b = Fake::default();
    let (r, _, _, _) = run_tcp(&b);
    assert!(r.is_some());
    assert_eq!(b.calls.borrow()[0], format!("lookup {PROTOCOL_TCP} 10.0.0.2:4000 1.1.1.1:443 0 true"));
}

/// C2: tc_connection.go:39 — maintenance after the lookup, success or failure.
#[test]
fn c2_maintenance_requested_after_any_lookup() {
    let b = Fake::default();
    assert_eq!(run_tcp(&b).3.load(Ordering::SeqCst), 1);
    let b = Fake { lookup: RefCell::new(Some(Err(AssignmentError::Stale))), ..Default::default() };
    assert_eq!(run_tcp(&b).3.load(Ordering::SeqCst), 1);
}

/// C3: tc_connection.go:40-45, counters.go:30-38 — counted by kind, logged, closed, no acquire.
#[test]
fn c3_failed_lookup_counts_logs_and_closes() {
    let b =
        Fake { lookup: RefCell::new(Some(Err(AssignmentError::NotFound(Errno(libc::ENOENT))))), ..Default::default() };
    let (r, logs, counters, _) = run_tcp(&b);
    assert!(r.is_none());
    assert_eq!(logs, vec!["lookup TC eBPF TCP assignment: TC eBPF assignment not found: no such file or directory"]);
    assert_eq!(counters.snapshot(), (1, 1, 0));
    assert_eq!(b.calls.borrow().len(), 1, "no AcquireReturnRoute after a failed lookup");
    counters.record(&AssignmentError::Stale);
    counters.record(&AssignmentError::Closed);
    assert_eq!(counters.snapshot(), (3, 1, 1));
}

/// C3: the TCP error limiter lets one line through per 10s, counting the rest.
#[test]
fn c3_lookup_errors_rate_limited() {
    let b = Fake { lookup: RefCell::new(Some(Err(AssignmentError::Closed))), ..Default::default() };
    let counters = AssignmentLookupCounters::default();
    let warnings = TcConnWarnings::default();
    let mut logs = Vec::new();
    for _ in 0..3 {
        new_tc_connection(&b, addr("10.0.0.2:1"), addr("1.1.1.1:2"), &|| {}, &counters, &warnings, &mut |l| {
            logs.push(l)
        });
    }
    assert_eq!(logs, vec!["lookup TC eBPF TCP assignment: bad file descriptor"]);
    assert_eq!(counters.snapshot().0, 3);
}

/// C4: tc_connection.go:46-51 — AcquireReturnRoute(TCP, source, destination); failure closes.
#[test]
fn c4_return_route_failure_closes() {
    let b = Fake { acquire_fails: true, ..Default::default() };
    let (r, logs, _, _) = run_tcp(&b);
    assert!(r.is_none());
    assert_eq!(b.calls.borrow()[1], format!("acquire {PROTOCOL_TCP} 10.0.0.2:4000 1.1.1.1:443"));
    assert_eq!(logs, vec!["retain TC eBPF TCP return route: bad file descriptor"]);
}

/// C5: tc_connection.go:52 — the return handle is released once (explicitly or on drop).
#[test]
fn c5_return_released_once() {
    let n = Arc::new(AtomicUsize::new(0));
    let c = n.clone();
    let mut r = OnceRelease::new(move || {
        c.fetch_add(1, Ordering::SeqCst);
    });
    r.release();
    r.release();
    drop(r);
    assert_eq!(n.load(Ordering::SeqCst), 1);
    let c = n.clone();
    drop(OnceRelease::new(move || {
        c.fetch_add(1, Ordering::SeqCst);
    }));
    assert_eq!(n.load(Ordering::SeqCst), 2);
    // an invalid (default) handle releases nothing and does not panic
    drop(OnceRelease::handle(crate::assignment_store::TcReturnHandle::default()));
}

/// C6: tc_connection.go:53-65 — cookie 0 → no owner; MAC only shared && valid.
#[test]
fn c6_route_meta_owner_and_mac() {
    let (s, d) = (addr("10.0.0.2:4000"), addr("1.1.1.1:443"));
    let mac = [1, 2, 3, 4, 5, 6];
    let local = TcAssignValue { socket_cookie: 9, source_mac: mac, source_mac_valid: 1, ..Default::default() };
    let m = tcp_route_meta(s, d, &local);
    assert_eq!((m.source, m.destination, m.process_socket_cookie, m.source_mac), (s, d, Some(9), None));
    let shared = TcAssignValue { path: PATH_SHARED, source_mac: mac, source_mac_valid: 1, ..Default::default() };
    let m = tcp_route_meta(s, d, &shared);
    assert_eq!((m.process_socket_cookie, m.source_mac), (None, Some(mac)));
    let invalid = TcAssignValue { path: PATH_SHARED, source_mac: mac, ..Default::default() };
    assert_eq!(tcp_route_meta(s, d, &invalid).source_mac, None);
    let b = Fake { lookup: RefCell::new(Some(Ok(shared))), ..Default::default() };
    let (r, _, _, _) = run_tcp(&b);
    assert_eq!(r.unwrap(), (m_with(s, d, None, Some(mac)), 7));
}

fn m_with(s: SocketAddr, d: SocketAddr, cookie: Option<u64>, mac: Option<[u8; 6]>) -> TcRouteMeta {
    TcRouteMeta { source: s, destination: d, process_socket_cookie: cookie, source_mac: mac }
}

// ---- U1 ----

fn cmsg(level: i32, kind: i32, data: &[u8]) -> Vec<u8> {
    let header = std::mem::size_of::<libc::cmsghdr>();
    let len = header + data.len();
    let mut v = Vec::new();
    v.extend_from_slice(&len.to_ne_bytes());
    v.extend_from_slice(&level.to_ne_bytes());
    v.extend_from_slice(&kind.to_ne_bytes());
    v.extend_from_slice(data);
    while v.len() % std::mem::size_of::<usize>() != 0 {
        v.push(0);
    }
    v
}

fn pktinfo4(ifindex: u32, addr: [u8; 4]) -> Vec<u8> {
    let mut d = ifindex.to_ne_bytes().to_vec();
    d.extend_from_slice(&[0, 0, 0, 0]);
    d.extend_from_slice(&addr);
    cmsg(libc::IPPROTO_IP, libc::IP_PKTINFO, &d)
}

fn orig4(a: [u8; 4], port: u16) -> Vec<u8> {
    let mut d = (libc::AF_INET as u16).to_ne_bytes().to_vec();
    d.extend_from_slice(&port.to_be_bytes());
    d.extend_from_slice(&a);
    d.extend_from_slice(&[0; 8]);
    cmsg(libc::SOL_IP, libc::IP_RECVORIGDSTADDR, &d)
}

fn orig6(a: Ipv6Addr, port: u16) -> Vec<u8> {
    let mut d = (libc::AF_INET6 as u16).to_ne_bytes().to_vec();
    d.extend_from_slice(&port.to_be_bytes());
    d.extend_from_slice(&[0; 4]);
    d.extend_from_slice(&a.octets());
    d.extend_from_slice(&[0; 4]);
    cmsg(libc::SOL_IPV6, libc::IPV6_RECVORIGDSTADDR, &d)
}

/// U1: inbound_connection.go:302-343 — packet info, original destination, ifindex.
#[test]
fn u1_oob_v4_and_v6() {
    let mut oob = pktinfo4(5, [127, 0, 0, 1]);
    oob.extend(orig4([8, 8, 8, 8], 53));
    let d = packet_destinations_from_oob(&oob).unwrap();
    assert_eq!(d.packet_address, IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(d.original_destination, Some(addr("8.8.8.8:53")));
    assert_eq!(d.interface_index, 5);

    let mut p6 = Ipv6Addr::LOCALHOST.octets().to_vec();
    p6.extend_from_slice(&9u32.to_ne_bytes());
    let mut oob = cmsg(libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, &p6);
    let dst: Ipv6Addr = "2001:db8::1".parse().unwrap();
    oob.extend(orig6(dst, 443));
    let d = packet_destinations_from_oob(&oob).unwrap();
    assert_eq!(d.packet_address, IpAddr::V6(Ipv6Addr::LOCALHOST));
    assert_eq!(d.original_destination, Some(SocketAddr::new(IpAddr::V6(dst), 443)));
    assert_eq!(d.interface_index, 9);
}

/// U1: errors — short packet info, bad header, missing packet info; a short original
/// destination is ignored (no original destination).
#[test]
fn u1_oob_errors() {
    let short = cmsg(libc::IPPROTO_IP, libc::IP_PKTINFO, &[0; 8]);
    assert_eq!(packet_destinations_from_oob(&short).unwrap_err(), "invalid IPv4 packet info length: 8");
    let short6 = cmsg(libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, &[0; 16]);
    assert_eq!(packet_destinations_from_oob(&short6).unwrap_err(), "invalid IPv6 packet info length: 16");
    let mut bad = pktinfo4(1, [1, 2, 3, 4]);
    bad[0] = 0xff; // length beyond the buffer
    assert_eq!(packet_destinations_from_oob(&bad).unwrap_err(), "parse IP packet info: invalid argument");
    assert_eq!(packet_destinations_from_oob(&orig4([1, 1, 1, 1], 1)).unwrap_err(), "IP packet info is missing");
    let mut oob = pktinfo4(1, [127, 0, 0, 1]);
    oob.extend(cmsg(libc::SOL_IP, libc::IP_RECVORIGDSTADDR, &[0; 4]));
    assert_eq!(packet_destinations_from_oob(&oob).unwrap().original_destination, None);
    assert_eq!(packet_destinations_from_oob(&[]).unwrap_err(), "IP packet info is missing");
}

/// U1 over a real socket: IP_PKTINFO + IP_RECVORIGDSTADDR on a loopback UDP socket give the
/// packet address and (without tproxy) the socket's own address as the original destination.
#[test]
fn u1_oob_from_kernel() {
    // SAFETY: plain socket calls on descriptors this test owns.
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        assert!(fd >= 0);
        let fd = OwnedFd::from_raw_fd(fd);
        let one: i32 = 1;
        for opt in [libc::IP_PKTINFO, libc::IP_RECVORIGDSTADDR] {
            libc::setsockopt(fd.as_raw_fd(), libc::IPPROTO_IP, opt, (&one as *const i32).cast(), 4);
        }
        let mut sin: libc::sockaddr_in = std::mem::zeroed();
        sin.sin_family = libc::AF_INET as u16;
        sin.sin_addr.s_addr = u32::from(Ipv4Addr::LOCALHOST).to_be();
        assert_eq!(libc::bind(fd.as_raw_fd(), (&sin as *const libc::sockaddr_in).cast(), 16), 0);
        let mut len = 16u32;
        libc::getsockname(fd.as_raw_fd(), (&mut sin as *mut libc::sockaddr_in).cast(), &mut len);
        let port = u16::from_be(sin.sin_port);
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.send_to(b"hi", ("127.0.0.1", port)).unwrap();
        let mut buf = [0u8; 16];
        let mut oob = [0u8; 1024];
        let mut iov = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = oob.as_mut_ptr().cast();
        msg.msg_controllen = oob.len() as _;
        let n = libc::recvmsg(fd.as_raw_fd(), &mut msg, 0);
        assert_eq!(n, 2);
        let d = packet_destinations_from_oob(&oob[..msg.msg_controllen as usize]).unwrap();
        assert_eq!(d.packet_address, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(d.original_destination, Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)));
        assert!(d.interface_index > 0);
    }
}

// ---- U2-U6 ----

#[derive(Default)]
struct Env {
    counters: AssignmentLookupCounters,
    warnings: TcConnWarnings,
    maintenance: AtomicUsize,
    warns: RefCell<Vec<String>>,
    binds: RefCell<Vec<(UdpSessionKey, SocketAddr, SocketAddr)>>,
    bind_fails: bool,
}

impl TcPacketEnv for Env {
    fn request_maintenance(&self) {
        self.maintenance.fetch_add(1, Ordering::SeqCst);
    }
    fn counters(&self) -> &AssignmentLookupCounters {
        &self.counters
    }
    fn warnings(&self) -> &TcConnWarnings {
        &self.warnings
    }
    fn warn(&self, line: String) {
        self.warns.borrow_mut().push(line);
    }
    fn bind_tc_assignment(
        &self,
        key: &UdpSessionKey,
        client: SocketAddr,
        destination: SocketAddr,
        _assignment: &TcAssignValue,
    ) -> Result<(), String> {
        self.binds.borrow_mut().push((*key, client, destination));
        if self.bind_fails {
            return Err("TC UDP session is closed".into());
        }
        Ok(())
    }
}

fn oob_to(dst: [u8; 4], port: u16) -> Vec<u8> {
    let mut oob = pktinfo4(3, [127, 0, 0, 1]);
    oob.extend(orig4(dst, port));
    oob
}

/// U2: tc_connection.go:103-111 — OOB error and missing original destination warn and drop,
/// without a lookup.
#[test]
fn u2_bad_oob_drops_without_lookup() {
    let b = Fake::default();
    let env = Env::default();
    assert!(prepare_tc_packet(&b, &env, &[], addr("10.0.0.2:5000"), true).is_none());
    let env2 = Env::default();
    assert!(prepare_tc_packet(&b, &env2, &pktinfo4(1, [127, 0, 0, 1]), addr("10.0.0.2:5000"), true).is_none());
    assert!(b.calls.borrow().is_empty());
    assert_eq!(*env.warns.borrow(), vec!["read TC eBPF UDP destination: IP packet info is missing"]);
    assert_eq!(*env2.warns.borrow(), vec!["TC eBPF UDP original destination is missing"]);
    assert_eq!(env.maintenance.load(Ordering::SeqCst), 0);
}

/// U3: tc_connection.go:112-124 — UDP lookup with ifindex 0 and no removal; maintenance only when
/// asked; a failure counts and warns.
#[test]
fn u3_udp_lookup_and_failure() {
    let b = Fake::default();
    let env = Env::default();
    assert!(prepare_tc_packet(&b, &env, &oob_to([8, 8, 8, 8], 53), addr("10.0.0.2:5000"), false).is_some());
    assert_eq!(b.calls.borrow()[0], format!("lookup {PROTOCOL_UDP} 10.0.0.2:5000 8.8.8.8:53 0 false"));
    assert_eq!(env.maintenance.load(Ordering::SeqCst), 0);
    prepare_tc_packet(&b, &env, &oob_to([8, 8, 8, 8], 53), addr("10.0.0.2:5000"), true);
    assert_eq!(env.maintenance.load(Ordering::SeqCst), 1);

    let b = Fake { lookup: RefCell::new(Some(Err(AssignmentError::Stale))), ..Default::default() };
    let env = Env::default();
    assert!(prepare_tc_packet(&b, &env, &oob_to([8, 8, 8, 8], 53), addr("10.0.0.2:5000"), true).is_none());
    assert_eq!(env.maintenance.load(Ordering::SeqCst), 1);
    assert_eq!(env.counters.snapshot(), (1, 0, 1));
    assert_eq!(
        *env.warns.borrow(),
        vec!["lookup TC eBPF UDP assignment: TC eBPF assignment is stale: no such file or directory"]
    );
    assert!(env.binds.borrow().is_empty());
}

/// U4: tc_connection.go:125-141 — key scope by path, cookie and ifindex from the assignment;
/// the state bound; a bind failure warns and drops.
#[test]
fn u4_session_key_and_bind() {
    let a = TcAssignValue { socket_cookie: 77, ifindex: 4, path: PATH_SHARED, ..Default::default() };
    let b = Fake { lookup: RefCell::new(Some(Ok(a))), ..Default::default() };
    let env = Env::default();
    let (key, dst) = prepare_tc_packet(&b, &env, &oob_to([1, 1, 1, 1], 443), addr("10.0.0.2:5000"), false).unwrap();
    let want = UdpSessionKey {
        source: addr("10.0.0.2:5000"),
        scope: UdpSessionScope::SharedTc,
        socket_cookie: 77,
        interface_index: 4,
    };
    assert_eq!((key, dst), (want, addr("1.1.1.1:443")));
    assert_eq!(env.binds.borrow()[0], (want, addr("10.0.0.2:5000"), addr("1.1.1.1:443")));

    let b = Fake::default();
    let (key, _) = prepare_tc_packet(&b, &env, &oob_to([1, 1, 1, 1], 443), addr("10.0.0.2:5000"), false).unwrap();
    assert_eq!(key.scope, UdpSessionScope::LocalTc);

    let env = Env { bind_fails: true, ..Default::default() };
    assert!(prepare_tc_packet(&b, &env, &oob_to([1, 1, 1, 1], 443), addr("10.0.0.2:5000"), false).is_none());
    assert_eq!(*env.warns.borrow(), vec!["retain TC eBPF UDP return route: TC UDP session is closed"]);
}

/// U5: tc_listener.go:28-32 — no backend: nothing; otherwise prepared with maintenance and handed
/// on with the payload.
#[test]
fn u5_new_packet() {
    let env = Env::default();
    let mut got = Vec::new();
    tc_listener_new_packet::<Fake>(
        None,
        &env,
        b"x",
        &oob_to([1, 1, 1, 1], 1),
        addr("10.0.0.2:1"),
        &mut |_, _, _, _| got.push(()),
    );
    assert!(got.is_empty());
    let b = Fake::default();
    let mut got = Vec::new();
    tc_listener_new_packet(Some(&b), &env, b"x", &oob_to([1, 1, 1, 1], 9), addr("10.0.0.2:1"), &mut |_, p, s, d| {
        got.push((p.to_vec(), s, d))
    });
    assert_eq!(got, vec![(b"x".to_vec(), addr("10.0.0.2:1"), addr("1.1.1.1:9"))]);
    assert_eq!(env.maintenance.load(Ordering::SeqCst), 1);
}

/// U6: tc_listener.go:33-80 — grouping by consecutive key, dropped datagrams left out, one
/// maintenance request at the end, none without a backend.
#[test]
fn u6_oob_batch_groups() {
    let d = |payload: &str, dst: [u8; 4], src: &str| OobDatagram {
        payload: payload.as_bytes().to_vec(),
        oob: oob_to(dst, 53),
        source: addr(src),
    };
    let bad = OobDatagram { payload: b"bad".to_vec(), oob: vec![], source: addr("10.0.0.2:1") };
    let batch = vec![
        d("a", [1, 1, 1, 1], "10.0.0.2:1"),
        d("b", [2, 2, 2, 2], "10.0.0.2:1"),
        bad,
        d("c", [3, 3, 3, 3], "10.0.0.3:1"),
        d("e", [4, 4, 4, 4], "10.0.0.2:1"),
    ];
    let b = Fake::default();
    let env = Env::default();
    let mut groups = Vec::new();
    tc_listener_new_oob_packet_batch(Some(&b), &env, batch.clone(), &mut |k, s, p| groups.push((k.source, s, p)));
    let p = |x: &str, dst: &str| (x.as_bytes().to_vec(), addr(dst));
    assert_eq!(
        groups,
        vec![
            (addr("10.0.0.2:1"), addr("10.0.0.2:1"), vec![p("a", "1.1.1.1:53"), p("b", "2.2.2.2:53")]),
            (addr("10.0.0.3:1"), addr("10.0.0.3:1"), vec![p("c", "3.3.3.3:53")]),
            (addr("10.0.0.2:1"), addr("10.0.0.2:1"), vec![p("e", "4.4.4.4:53")]),
        ]
    );
    assert_eq!(env.maintenance.load(Ordering::SeqCst), 1);
    let env = Env::default();
    let mut n = 0;
    tc_listener_new_oob_packet_batch::<Fake>(None, &env, batch, &mut |_, _, _| n += 1);
    assert_eq!((n, env.maintenance.load(Ordering::SeqCst)), (0, 0));
}

#[derive(Default)]
struct Nat {
    owned: Vec<(UdpSessionKey, Vec<u8>, SocketAddr, SocketAddr)>,
    copied: Vec<(UdpSessionKey, Vec<u8>, SocketAddr, SocketAddr)>,
}

impl TcUdpNatSink for Nat {
    fn new_packet_buffer(&mut self, key: UdpSessionKey, buffer: Vec<u8>, source: SocketAddr, destination: SocketAddr) {
        self.owned.push((key, buffer, source, destination));
    }
    fn new_packet(&mut self, key: UdpSessionKey, payload: &[u8], source: SocketAddr, destination: SocketAddr) {
        self.copied.push((key, payload.to_vec(), source, destination));
    }
}

/// U7: tc_connection.go:77-92 `newTCPacket0` — takeOwnership hands the buffer to
/// `NewPacketBuffer` and reports it taken (true); without it `NewPacket` gets a copy and the
/// buffer stays the caller's (false); a dropped datagram is never taken; `newTCPacket`
/// (tc_connection.go:67-75) requests maintenance, `newTCPacket0(…, false)` does not.
#[test]
fn u7_take_ownership_branch() {
    let b = Fake::default();
    let src = addr("10.0.0.2:5000");
    let dst = addr("9.9.9.9:53");
    let env = Env::default();
    let mut nat = Nat::default();
    assert_eq!(new_tc_packet(&b, &env, b"own".to_vec(), &oob_to([9, 9, 9, 9], 53), src, true, &mut nat), None);
    assert_eq!(nat.owned.len(), 1);
    assert!(nat.copied.is_empty());
    assert_eq!((nat.owned[0].1.as_slice(), nat.owned[0].2, nat.owned[0].3), (&b"own"[..], src, dst));
    assert_eq!(env.maintenance.load(Ordering::SeqCst), 1);

    let mut nat = Nat::default();
    let back = new_tc_packet(&b, &env, b"copy".to_vec(), &oob_to([9, 9, 9, 9], 53), src, false, &mut nat);
    assert_eq!(back.as_deref(), Some(&b"copy"[..]), "not taken: the caller releases it");
    assert!(nat.owned.is_empty());
    assert_eq!((nat.copied[0].1.as_slice(), nat.copied[0].2, nat.copied[0].3), (&b"copy"[..], src, dst));
    assert_eq!(env.maintenance.load(Ordering::SeqCst), 2);

    let mut nat = Nat::default();
    let back = new_tc_packet0(&b, &env, b"drop".to_vec(), &[], src, true, false, &mut nat);
    assert_eq!(back.as_deref(), Some(&b"drop"[..]), "a dropped datagram is not taken");
    assert!(nat.owned.is_empty() && nat.copied.is_empty());
    let back = new_tc_packet0(&b, &env, b"x".to_vec(), &oob_to([9, 9, 9, 9], 53), src, true, false, &mut nat);
    assert_eq!(back, None);
    assert_eq!(env.maintenance.load(Ordering::SeqCst), 2, "newTCPacket0(requestMaintenance=false)");
}

/// LC1 — sing-box 8fcc403 protocol/ebpf/tc_listener.go:35-38 (also inbound_connection.go:114-117,
/// shared_rewrite_connection.go:119-122): mismatched lengths drop the whole batch; matching ones
/// become one datagram each, in read order.
#[test]
fn lc1_oob_batch_datagrams_checks_lengths() {
    use crate::udp_oob_batch::OobPacketBatch;
    let a: SocketAddr = "10.0.0.2:5000".parse().unwrap();
    let b: SocketAddr = "[fd00::2]:5001".parse().unwrap();
    let batch = OobPacketBatch {
        buffers: vec![b"one".to_vec(), b"two".to_vec()],
        oobs: vec![vec![1], vec![2, 2]],
        sources: vec![a, b],
    };
    assert_eq!(
        oob_batch_datagrams(batch),
        Some(vec![
            OobDatagram { payload: b"one".to_vec(), oob: vec![1], source: a },
            OobDatagram { payload: b"two".to_vec(), oob: vec![2, 2], source: b },
        ])
    );
    let short_oobs = OobPacketBatch { buffers: vec![b"x".to_vec()], oobs: vec![], sources: vec![a] };
    assert_eq!(oob_batch_datagrams(short_oobs), None);
    let short_sources = OobPacketBatch { buffers: vec![b"x".to_vec()], oobs: vec![vec![]], sources: vec![] };
    assert_eq!(oob_batch_datagrams(short_sources), None);
    assert_eq!(oob_batch_datagrams(OobPacketBatch::default()), Some(vec![]));
}

// diagnostics_snapshot.go:181-185 (e04d310): the listener's TCP and UDP limiters in the order
// `Recovery.LastError` walks them; a clone of one `Arc` is the same limiter (the cgroup path's).
#[test]
fn conn_warnings_limiters_in_last_error_order() {
    let w = TcConnWarnings::default();
    let now = std::time::Instant::now();
    let names = ["tcp", "packet_info", "original_destination", "cleanup", "reply_socket_capacity"];
    for (limiter, name) in w.limiters().into_iter().zip(names) {
        limiter.record(now, name);
    }
    let got: Vec<String> = w.limiters().iter().map(|l| l.last().0).collect();
    assert_eq!(got, names);
    let cgroup_cleanup = w.cleanup.clone();
    cgroup_cleanup.record(now, "delete cgroup eBPF UDP redirect: x");
    assert_eq!(w.cleanup.last().0, "delete cgroup eBPF UDP redirect: x");
}
