//! R1-R4 of `udp_reply_socket.rs` (sing-box e04d310 protocol/ebpf/tc_connection.go:373-447).

use super::*;

fn a(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

/// R1 — tc_connection.go:374-377
#[test]
fn r1_network_by_family() {
    assert_eq!(reply_network(&a("1.1.1.1:53")), "udp4");
    assert_eq!(reply_network(&a("[2001:db8::1]:53")), "udp6");
}

/// R2 — tc_connection.go:378-404 with sing's control functions and Go's datagram default.
#[test]
fn r2_options_in_order() {
    let names = |v: Vec<SockOpt>| v.iter().map(|o| (o.level, o.option, o.value)).collect::<Vec<_>>();
    let size = UDP_SOCKET_BUFFER_SIZE;
    let head = vec![
        (libc::SOL_SOCKET, libc::SO_BROADCAST, 1),
        (libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, size),
        (libc::SOL_SOCKET, libc::SO_RCVBUF, size),
        (libc::SOL_SOCKET, libc::SO_SNDBUFFORCE, size),
        (libc::SOL_SOCKET, libc::SO_SNDBUF, size),
    ];
    let mut v4 = head.clone();
    v4.extend([
        (libc::IPPROTO_IP, libc::IP_MTU_DISCOVER, libc::IP_PMTUDISC_DO),
        (libc::SOL_SOCKET, libc::SO_REUSEADDR, 1),
        (libc::SOL_IP, libc::IP_TRANSPARENT, 1),
    ]);
    assert_eq!(names(reply_socket_options(&a("1.1.1.1:53"), false)), v4);
    let mut v6 = head.clone();
    v6.extend([
        (libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER, libc::IPV6_PMTUDISC_DONT),
        (libc::SOL_SOCKET, libc::SO_REUSEADDR, 1),
        (libc::SOL_IPV6, libc::IPV6_TRANSPARENT, 1),
        (libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 1),
    ]);
    assert_eq!(names(reply_socket_options(&a("[2001:db8::1]:53"), true)), v6);
    // the fragment option's failure handling: EOPNOTSUPP ignored only for IPv4 DO
    let frag = |s: &str, f: bool| reply_socket_options(&a(s), f)[5].on_error;
    assert_eq!(
        frag("1.1.1.1:53", false),
        OnError::IgnoreErrno(libc::EOPNOTSUPP, "SETSOCKOPT IP_MTU_DISCOVER IP_PMTUDISC_DO")
    );
    assert_eq!(frag("1.1.1.1:53", true), OnError::Fail(Some("SETSOCKOPT IP_MTU_DISCOVER IP_PMTUDISC_DONT")));
    assert_eq!(frag("[::1]:53", false), OnError::Fail(Some("SETSOCKOPT IPV6_MTU_DISCOVER IP_PMTUDISC_DO")));
    // the buffer options never fail the open
    let o = reply_socket_options(&a("1.1.1.1:53"), false);
    assert_eq!((o[1].on_error, o[2].on_error), (OnError::Fallback, OnError::Ignore));
}

/// R3 — tc_connection.go:405-409: no namespace, or a closed one.
#[test]
fn r3_namespace_closed() {
    let e = new_tc_udp_reply_socket(None, a("1.1.1.1:53"), false).unwrap_err();
    assert_eq!(e.message, ERR_NAMESPACE_CLOSED);
    let fd: OwnedFd = std::fs::File::open("/dev/null").unwrap().into();
    let ns = TcNamespace::from_handle(fd);
    ns.close().unwrap();
    let e = new_tc_udp_reply_socket(Some(&ns), a("1.1.1.1:53"), false).unwrap_err();
    assert_eq!(e.message, ERR_NAMESPACE_CLOSED);
}

/// R4 — tc_connection.go:410-415, net/dial.go ListenPacket's `*OpError`
#[test]
fn r4_error_text() {
    let e = reply_socket_error(&a("1.1.1.1:53"), "bind: address already in use");
    assert_eq!(
        e.message,
        "bind TC eBPF UDP reply socket to 1.1.1.1:53: listen udp4 1.1.1.1:53: bind: address already in use"
    );
    let e = reply_socket_error(&a("[2001:db8::1]:53"), "operation not permitted");
    assert_eq!(
        e.message,
        "bind TC eBPF UDP reply socket to [2001:db8::1]:53: listen udp6 [2001:db8::1]:53: operation not permitted"
    );
    // without CAP_NET_ADMIN the transparent option is refused with the bare errno
    match open_reply_socket(a("127.0.0.1:0"), false) {
        Ok(s) => assert!(s.local_addr().unwrap().ip().is_loopback()),
        Err(e) => assert_eq!(
            e.message,
            "bind TC eBPF UDP reply socket to 127.0.0.1:0: listen udp4 127.0.0.1:0: operation not permitted"
        ),
    }
}

fn getsockopt(s: &UdpSocket, level: i32, option: i32) -> i32 {
    let mut v: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `v` and `len` outlive the call.
    let rc = unsafe { libc::getsockopt(s.as_raw_fd(), level, option, (&mut v as *mut libc::c_int).cast(), &mut len) };
    assert_eq!(rc, 0);
    v
}

/// R1-R3 on the real kernel (root, throwaway namespaces): a transparent bind to an address the
/// namespace does not own, with the options of R2 in place.
#[test]
#[ignore]
fn r_privileged_transparent_bind_in_namespace() {
    use crate::delivery_hook_prod::tests::{isolated, privileged};
    if !privileged() {
        return;
    }
    isolated(|| {
        let ns = TcNamespace::new().unwrap();
        let s = new_tc_udp_reply_socket(Some(&ns), a("192.0.2.1:53"), false).unwrap();
        assert_eq!(s.local_addr().unwrap(), a("192.0.2.1:53"));
        assert_eq!(getsockopt(&s, libc::SOL_IP, libc::IP_TRANSPARENT), 1);
        assert_eq!(getsockopt(&s, libc::SOL_SOCKET, libc::SO_REUSEADDR), 1);
        assert_eq!(getsockopt(&s, libc::SOL_SOCKET, libc::SO_BROADCAST), 1);
        assert_eq!(getsockopt(&s, libc::IPPROTO_IP, libc::IP_MTU_DISCOVER), libc::IP_PMTUDISC_DO);
        assert!(getsockopt(&s, libc::SOL_SOCKET, libc::SO_RCVBUF) >= UDP_SOCKET_BUFFER_SIZE);
        // a second socket of the same address (SO_REUSEADDR on both)
        let t = new_tc_udp_reply_socket(Some(&ns), a("192.0.2.1:53"), true).unwrap();
        assert_eq!(getsockopt(&t, libc::IPPROTO_IP, libc::IP_MTU_DISCOVER), libc::IP_PMTUDISC_DONT);
        let s6 = new_tc_udp_reply_socket(Some(&ns), a("[2001:db8::1]:53"), false).unwrap();
        assert_eq!(s6.local_addr().unwrap(), a("[2001:db8::1]:53"));
        assert_eq!(getsockopt(&s6, libc::SOL_IPV6, libc::IPV6_TRANSPARENT), 1);
        assert_eq!(getsockopt(&s6, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY), 1);
        ns.close().unwrap();
        // R3 once closed
        assert!(new_tc_udp_reply_socket(Some(&ns), a("192.0.2.1:53"), false).is_err());
    });
}

struct Registry {
    fail: Option<i32>,
    cookie: u64,
    log: std::sync::Mutex<Vec<String>>,
}

impl SocketRegistry for Registry {
    fn needs_userspace_registration(&self) -> bool {
        false
    }
    fn needs_userspace_unregister(&self) -> bool {
        false
    }
    fn register_socket(&self, socket: RawSock) -> std::io::Result<core_ebpf_selfbypass::SocketRegistration> {
        self.log.lock().unwrap().push(format!("register {}", socket >= 0));
        if let Some(errno) = self.fail {
            return Err(std::io::Error::from_raw_os_error(errno));
        }
        Ok(core_ebpf_selfbypass::SocketRegistration { cookie: self.cookie })
    }
    fn socket_cookie(&self, _socket: RawSock) -> std::io::Result<u64> {
        Ok(self.cookie)
    }
    fn unregister_cookie(&self, cookie: u64) -> std::io::Result<()> {
        self.log.lock().unwrap().push(format!("unregister {cookie}"));
        Err(std::io::Error::from_raw_os_error(libc::ENOENT))
    }
}

fn reg(fail: Option<i32>, cookie: u64) -> Arc<Registry> {
    Arc::new(Registry { fail, cookie, log: Default::default() })
}

fn loopback() -> UdpSocket {
    UdpSocket::bind("127.0.0.1:0").unwrap()
}

/// S1 — tc_connection.go:431-432, :446
#[test]
fn s1_no_registry_no_cleanup() {
    let (_s, cleanup) = register_reply_socket::<Registry>(None, loopback()).unwrap();
    assert!(cleanup.is_none());
}

/// S2 — tc_connection.go:433-441: registered even when the registry needs no userspace
/// registration; an error closes the socket and is wrapped.
#[test]
fn s2_register_error_closes_and_wraps() {
    let r = reg(Some(libc::EPERM), 7);
    let e = register_reply_socket(Some(&r), loopback()).err().unwrap();
    assert_eq!(e.message, format!("register TC eBPF UDP reply socket: {}", KernelError::errno(libc::EPERM).message));
    assert_eq!(*r.log.lock().unwrap(), vec!["register true".to_string()]);
}

/// S3 — tc_connection.go:442
#[test]
fn s3_inactive_registration_no_cleanup() {
    let r = reg(None, 0);
    let (_s, cleanup) = register_reply_socket(Some(&r), loopback()).unwrap();
    assert!(cleanup.is_none());
    assert_eq!(*r.log.lock().unwrap(), vec!["register true".to_string()]);
}

/// S4 — tc_connection.go:442-444: the cleanup unregisters the cookie and ignores its error.
#[test]
fn s4_active_registration_cleanup_unregisters() {
    let r = reg(None, 42);
    let (_s, cleanup) = register_reply_socket(Some(&r), loopback()).unwrap();
    assert_eq!(r.log.lock().unwrap().len(), 1);
    cleanup.expect("active registration has a cleanup")();
    assert_eq!(*r.log.lock().unwrap(), vec!["register true".to_string(), "unregister 42".to_string()]);
}
