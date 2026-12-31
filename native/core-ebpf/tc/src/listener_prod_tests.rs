//! LP1-LP4 of [`super`] (sing-ebpf @57b271b `internal/core/tc.go`).

use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex};

use super::*;
use crate::assignment_store::tests::FakeMap;
use crate::backend::{LoadedTc, TcBackend, TcObjects};
use crate::delivery_backend_prod::tests::{prepared, Controls};
use crate::listener::{ListenerMode, TC_LISTENER_TCP4, TC_LISTENER_UDP4};
use crate::TcError;

#[derive(Default)]
struct MapState {
    log: Vec<String>,
    fail_update: Option<i32>,
}

#[derive(Clone, Default)]
struct Sockets(Arc<Mutex<MapState>>);

impl ListenerMap for Sockets {
    fn update(&mut self, key: u32, fd: u32) -> Result<(), KernelError> {
        let mut s = self.0.lock().unwrap();
        s.log.push(format!("update {key}={fd}"));
        s.fail_update.map_or(Ok(()), |e| Err(KernelError::errno(e)))
    }
    fn delete(&mut self, key: u32) -> Result<(), KernelError> {
        self.0.lock().unwrap().log.push(format!("delete {key}"));
        Ok(())
    }
}

impl Sockets {
    fn log(&self) -> Vec<String> {
        self.0.lock().unwrap().log.clone()
    }
}

struct Nop;

impl TcObjects for Nop {
    fn close(&mut self, _: bool, _: bool) -> Result<(), TcError> {
        Ok(())
    }
}

fn backend(sockets: Option<&Sockets>) -> TcBackend {
    let loaded = LoadedTc {
        objects: Box::new(Nop),
        control_maps: Box::new(Controls::default()),
        assignment: Box::new(FakeMap::new()),
        udp_lookup: Box::new(FakeMap::new()),
        claim: None,
        returns: None,
        return_fragments: None,
        peer_redirect_available: false,
        shared_redirect: Default::default(),
        tcp_listener_map: true,
        udp_listener_map: true,
        self_map_external: false,
        self_storage_external: false,
        host_addresses: Box::new(crate::host_policy::tests::FakeHost::default()),
        listener_sockets: sockets.map(|s| Box::new(s.clone()) as Box<dyn ListenerMap + Send>),
    };
    TcBackend::assemble(&prepared(true, true), loaded, || Ok(())).unwrap()
}

/// LP1: tc.go:795-811, 834, 1351-1366
#[test]
fn lp1_tcp_listener_into_the_sockmap() {
    let s = Sockets::default();
    let b = backend(Some(&s));
    let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    assert!(!b.private_lookup_ready());
    b.register_tcp_listener(false, tcp.as_raw_fd()).unwrap();
    assert_eq!(s.log(), vec![format!("update {TC_LISTENER_TCP4}={}", tcp.as_raw_fd())]);
    assert_eq!(b.listener_state().tcp_modes[0], ListenerMode::InSockmap);
    // UDP too: every enabled family (IPv4 only here) is in the SOCKMAP
    b.register_udp_listener(false, udp.as_raw_fd()).unwrap();
    assert!(b.private_lookup_ready());
    assert_eq!(b.udp_listener_lookup_mode(), "sockmap");
    // an invalid fd, then a closed backend
    assert_eq!(b.register_tcp_listener(false, -1).unwrap_err().message, "invalid TC eBPF listener socket");
    b.close().unwrap();
    assert_eq!(b.register_tcp_listener(false, tcp.as_raw_fd()).unwrap_err().message, TcError::closed().message);
    assert!(!b.private_lookup_ready());
}

/// LP2: tc.go:812-833, 954-980
#[test]
fn lp2_tcp_failures() {
    let s = Sockets::default();
    let b = backend(Some(&s));
    let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    s.0.lock().unwrap().fail_update = Some(libc::EPERM);
    let e = b.register_tcp_listener(false, tcp.as_raw_fd()).unwrap_err();
    assert_eq!(e.message, "register TC eBPF TCP listener: operation not permitted");
    // EOPNOTSUPP with no program handed out and the backend disabled: the reload is tried
    s.0.lock().unwrap().fail_update = Some(libc::EOPNOTSUPP);
    let e = b.register_tcp_listener(false, tcp.as_raw_fd()).unwrap_err();
    assert!(e.message.contains("register TC eBPF TCP listener: operation not supported"), "{}", e.message);
    assert!(e.message.contains(DIRECT_RELOAD_UNAVAILABLE), "{}", e.message);
    // once enabled, no reload: the register error alone
    b.enable().unwrap();
    let e = b.register_tcp_listener(false, tcp.as_raw_fd()).unwrap_err();
    assert_eq!(e.message, "register TC eBPF TCP listener: operation not supported");
    // an MPTCP listener (where the kernel has MPTCP) is found by port
    let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, libc::IPPROTO_MPTCP) };
    if raw >= 0 {
        let fd = unsafe { <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(raw) };
        let b = backend(Some(&s));
        b.register_tcp_listener(true, fd.as_raw_fd()).unwrap();
        assert_eq!(b.listener_state().tcp_modes[1], ListenerMode::ByPort);
        assert!(b.selections().contains_key("tcp_listener"));
    } else {
        eprintln!("no MPTCP on this kernel: the MPTCP branch is covered by listener_tests L3");
    }
}

/// LP3: tc.go:843-880
#[test]
fn lp3_udp_failures_are_not_fatal() {
    let s = Sockets::default();
    s.0.lock().unwrap().fail_update = Some(libc::EOPNOTSUPP);
    let b = backend(Some(&s));
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    b.register_udp_listener(false, udp.as_raw_fd()).unwrap();
    assert_eq!(
        s.log(),
        vec![format!("update {TC_LISTENER_UDP4}={}", udp.as_raw_fd()), format!("delete {TC_LISTENER_UDP4}")]
    );
    assert_eq!(b.listener_state().udp_modes[0], ListenerMode::ByPort);
    assert!(b.selections().contains_key("udp_listener"));
    // no map in the object: the UDP map is off
    let b = backend(None);
    b.register_udp_listener(false, udp.as_raw_fd()).unwrap();
    assert!(!b.listener_state().udp_map);
    assert_eq!(b.listener_state().udp_modes[0], ListenerMode::ByPort);
}

/// LP4: tc.go:812
#[test]
fn lp4_socket_protocol() {
    let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    assert_eq!(socket_protocol(tcp.as_raw_fd()), Some(libc::IPPROTO_TCP));
    assert_eq!(socket_protocol(udp.as_raw_fd()), Some(libc::IPPROTO_UDP));
    assert_eq!(socket_protocol(-1), None);
    let mut m = MissingListenerMap;
    assert_eq!(m.update(0, 3).unwrap_err().message, "eBPF object is missing map tc_listener_sockets");
}

/// B6 decision: once every enabled family is in the SOCKMAP, `PrivateLookupReady` is true as in Go
/// (tc.go:1351-1366) and is not held false; the native netkit loads then fail with
/// `NATIVE_NETKIT_UNAVAILABLE` until B7 (tc.go:1325-1349, 1376-1411), which the delivery hooks
/// fall back from (`delivery_hooks_tests::b6_private_lookup_ready_without_loader_falls_back_like_not_ready`).
#[test]
fn b6_private_lookup_ready_with_interim_native_loads() {
    use crate::delivery_backend_prod::NATIVE_NETKIT_UNAVAILABLE;
    use crate::delivery_hooks::HookBackend;
    let s = Sockets::default();
    let mut b = backend(Some(&s));
    let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    b.register_tcp_listener(false, tcp.as_raw_fd()).unwrap();
    b.register_udp_listener(false, udp.as_raw_fd()).unwrap();
    assert!(HookBackend::private_lookup_ready(&b));
    let generation = b.network_generation();
    let e = HookBackend::load_private_lookup(&mut b, 21, generation).err().unwrap();
    assert_eq!(e.message, NATIVE_NETKIT_UNAVAILABLE);
    let e = HookBackend::load_netkit_delivery_programs(&mut b, false, false).err().unwrap();
    assert_eq!(e.message, NATIVE_NETKIT_UNAVAILABLE);
}

/// LP4 over the kernel (review §107): `FdListenerMap` on a real SOCKMAP (`tc_listener_sockets`'s
/// type, abi 4-byte key / value): a listening TCP socket and a bound UDP socket go in
/// (tc.go:833, 856-860), `SO_PROTOCOL` reads them; a TCP socket that is not listening is refused
/// with EOPNOTSUPP, the errno `RegisterTCPListener` turns into the direct-listener reload
/// (tc.go:823-831); deleting an empty slot is ENOENT or EINVAL (tc.go:815-816). `#[ignore]`d,
/// root: `KITE_EBPF_PRIV=1 cargo test -p core-ebpf-tc listener_prod -- --ignored`; run by the
/// core-ebpf-privileged-tc job's `--ignored` step.
#[test]
#[ignore]
fn lp4_sockmap_by_fd_over_the_kernel() {
    if std::env::var("KITE_EBPF_PRIV").as_deref() != Ok("1") {
        eprintln!("skipped: set KITE_EBPF_PRIV=1 (root)");
        return;
    }
    const BPF_MAP_TYPE_SOCKMAP: u32 = 15;
    let map = core_ebpf_maps::MapFd::create(BPF_MAP_TYPE_SOCKMAP, 4, 4, 4, 0).expect("SOCKMAP create");
    let mut m = FdListenerMap(map);
    let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    assert_eq!(socket_protocol(tcp.as_raw_fd()), Some(libc::IPPROTO_TCP));
    assert_eq!(socket_protocol(udp.as_raw_fd()), Some(libc::IPPROTO_UDP));
    m.update(TC_LISTENER_TCP4, tcp.as_raw_fd() as u32).unwrap();
    m.update(TC_LISTENER_UDP4, udp.as_raw_fd() as u32).unwrap();
    // replaced in place (BPF_ANY)
    let tcp2 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    m.update(TC_LISTENER_TCP4, tcp2.as_raw_fd() as u32).unwrap();
    m.delete(TC_LISTENER_TCP4).unwrap();
    let e = m.delete(TC_LISTENER_TCP4).unwrap_err();
    assert!(matches!(e.errno, Some(libc::ENOENT | libc::EINVAL)), "{e:?}");
    // a TCP socket that is neither listening nor established
    // SAFETY: a fresh socket, closed below
    let idle = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
    assert!(idle >= 0);
    let e = m.update(TC_LISTENER_TCP4, idle as u32).unwrap_err();
    // SAFETY: our descriptor
    unsafe { libc::close(idle) };
    assert_eq!(e.errno, Some(libc::EOPNOTSUPP), "{e:?}");
    assert_eq!(e.message, core_ebpf_probe::go_errno::go_errno_text(libc::EOPNOTSUPP as i64));
    m.delete(TC_LISTENER_UDP4).unwrap();
}
