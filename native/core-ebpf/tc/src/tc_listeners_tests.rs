use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Mutex;

use core_ebpf_selfbypass::{RawSock, SocketRegistration, SocketRegistry};

use super::*;

type Log = Rc<RefCell<Vec<String>>>;

struct Fake {
    name: String,
    port: u16,
    fd: i32,
    close_err: Option<&'static str>,
    log: Log,
}

impl InternalListener for Fake {
    fn local_port(&self) -> Result<u16, TcError> {
        Ok(self.port)
    }
    fn fd(&self) -> i32 {
        self.fd
    }
    fn close(&mut self) -> Result<(), TcError> {
        self.log.borrow_mut().push(format!("close {}", self.name));
        self.close_err.map_or(Ok(()), |e| Err(TcError::kernel(e)))
    }
}

fn name(network: ListenerNetwork, ipv6: bool) -> String {
    format!("{}{}", if network == ListenerNetwork::Tcp { "tcp" } else { "udp" }, if ipv6 { 6 } else { 4 })
}

fn factory(log: &Log, picked: u16) -> impl FnMut(ListenerNetwork, bool, u16) -> Result<Fake, TcError> {
    let log = log.clone();
    let mut fd = 10;
    move |network, ipv6, port| {
        let n = name(network, ipv6);
        log.borrow_mut().push(format!("new {n} port={port}"));
        fd += 1;
        Ok(Fake { name: n, port: if port == 0 { picked } else { port }, fd, close_err: None, log: log.clone() })
    }
}

const ALL: ListenerPlan = ListenerPlan { enable_tcp: true, enable_udp: true, enable_ipv4: true, enable_ipv6: true };

// L3: listener.go:124-147, 172-184 — order tcp4, udp4, tcp6, udp6; the first port is reused.
#[test]
fn l3_order_and_port_reuse() {
    let log: Log = Rc::default();
    let mut set = InternalListenerSet::default();
    set.start(ALL, &mut factory(&log, 4321), None).unwrap();
    assert_eq!(*log.borrow(), ["new tcp4 port=0", "new udp4 port=4321", "new tcp6 port=4321", "new udp6 port=4321"]);
    assert_eq!(set.selected_port(), 4321);
    assert!(set.tcp4.is_some() && set.udp4.is_some() && set.tcp6.is_some() && set.udp6.is_some());
}

// L3: listener.go:121-123 — a second start is refused.
#[test]
fn l3_already_started() {
    let log: Log = Rc::default();
    let mut set = InternalListenerSet::default();
    set.start(ALL, &mut factory(&log, 1), None).unwrap();
    let e = set.start(ALL, &mut factory(&log, 1), None).unwrap_err();
    assert_eq!(e.message, "internal eBPF listeners are already started");
}

// L4: listener.go:148-160 — a failed registration closes that listener, joins its close error and
// leaves its slot empty; the listeners already started stay published.
#[test]
fn l4_register_failure_closes_and_does_not_publish() {
    let log: Log = Rc::default();
    let mut set = InternalListenerSet::default();
    let mut new = factory(&log, 7);
    let mut new = |n, v6, p| {
        let mut l = new(n, v6, p)?;
        if l.name == "udp4" {
            l.close_err = Some("close boom");
        }
        Ok(l)
    };
    let mut register = |l: &Fake| if l.name == "udp4" { Err(TcError::kernel("register boom")) } else { Ok(()) };
    let e = set.start(ALL, &mut new, Some(&mut register)).unwrap_err();
    assert_eq!(e.message, "(register boom | close boom)");
    assert!(set.tcp4.is_some());
    assert!(set.udp4.is_none() && set.tcp6.is_none());
    assert!(log.borrow().contains(&"close udp4".to_string()));
}

// L4: a listener that fails to start is returned as is, nothing else is created.
#[test]
fn l4_start_failure() {
    let mut set: InternalListenerSet<Fake> = InternalListenerSet::default();
    let e = set.start(ALL, &mut |_, _, _| Err(TcError::kernel("bind: address in use")), None).unwrap_err();
    assert_eq!(e.message, "bind: address in use");
    assert!(set.is_closed());
}

// L5: listener.go:179-187.
#[test]
fn l5_invalid_and_missing_port() {
    let log: Log = Rc::default();
    let mut set = InternalListenerSet::default();
    let e = set.start(ALL, &mut factory(&log, 0), None).unwrap_err();
    assert_eq!(e.message, "internal eBPF listener selected an invalid port");
    let mut set: InternalListenerSet<Fake> = InternalListenerSet::default();
    let none = ListenerPlan { enable_tcp: false, enable_udp: false, enable_ipv4: true, enable_ipv6: true };
    let e = set.start(none, &mut factory(&log, 1), None).unwrap_err();
    assert_eq!(e.message, "internal eBPF listener has no enabled address family or protocol");
}

// L9: listener.go:194-215 — every slot cleared, port 0, all closed, errors joined.
#[test]
fn l9_close_clears_and_joins() {
    let log: Log = Rc::default();
    let mut set = InternalListenerSet::default();
    let mut new = factory(&log, 9);
    let mut new = |n, v6, p| {
        let mut l = new(n, v6, p)?;
        l.close_err = match l.name.as_str() {
            "tcp4" => Some("a"),
            "udp6" => Some("b"),
            _ => None,
        };
        Ok(l)
    };
    set.start(ALL, &mut new, None).unwrap();
    log.borrow_mut().clear();
    let e = set.close().unwrap_err();
    assert_eq!(e.message, "(a | b)");
    assert!(set.is_closed());
    assert_eq!(set.selected_port(), 0);
    assert_eq!(*log.borrow(), ["close tcp4", "close tcp6", "close udp4", "close udp6"]);
    // a closed set starts again
    set.start(ALL, &mut factory(&log, 3), None).unwrap();
}

struct Registrar {
    calls: Mutex<Vec<String>>,
    fail: Option<&'static str>,
}

impl TcListenerRegistrar for Registrar {
    fn register_tcp_listener(&self, ipv6: bool, fd: i32) -> Result<(), TcError> {
        self.calls.lock().unwrap().push(format!("tcp ipv6={ipv6} fd={fd}"));
        if self.fail == Some("tcp6") && ipv6 {
            return Err(TcError::kernel("tcp6 refused"));
        }
        Ok(())
    }
    fn register_udp_listener(&self, ipv6: bool, fd: i32) -> Result<(), TcError> {
        self.calls.lock().unwrap().push(format!("udp ipv6={ipv6} fd={fd}"));
        Ok(())
    }
}

// L10: listener.go:267-323 — TCP (4, 6) before UDP (4, 6); the first error stops it.
#[test]
fn l10_register_tc_listeners_order_and_first_error() {
    let log: Log = Rc::default();
    let mut set = InternalListenerSet::default();
    set.start(ALL, &mut factory(&log, 5), None).unwrap();
    let r = Registrar { calls: Mutex::default(), fail: None };
    set.register_tc_listeners(&r).unwrap();
    // fds: tcp4=11, udp4=12, tcp6=13, udp6=14
    assert_eq!(
        *r.calls.lock().unwrap(),
        ["tcp ipv6=false fd=11", "tcp ipv6=true fd=13", "udp ipv6=false fd=12", "udp ipv6=true fd=14"]
    );
    let r = Registrar { calls: Mutex::default(), fail: Some("tcp6") };
    assert_eq!(set.register_tc_listeners(&r).unwrap_err().message, "tcp6 refused");
    assert_eq!(r.calls.lock().unwrap().len(), 2);
}

struct Registry {
    needs: bool,
    fail_on: Option<RawSock>,
    log: Mutex<Vec<String>>,
}

impl SocketRegistry for Registry {
    fn needs_userspace_registration(&self) -> bool {
        self.needs
    }
    fn needs_userspace_unregister(&self) -> bool {
        true
    }
    fn register_socket(&self, socket: RawSock) -> std::io::Result<SocketRegistration> {
        self.log.lock().unwrap().push(format!("register {socket}"));
        if self.fail_on == Some(socket) {
            return Err(std::io::Error::from_raw_os_error(libc::EPERM));
        }
        Ok(SocketRegistration { cookie: socket as u64 + 100 })
    }
    fn socket_cookie(&self, _socket: RawSock) -> std::io::Result<u64> {
        Ok(0)
    }
    fn unregister_cookie(&self, cookie: u64) -> std::io::Result<()> {
        self.log.lock().unwrap().push(format!("unregister {cookie}"));
        Ok(())
    }
}

// L8: inbound_connection.go:250-288 — skipped without userspace registration; on an error the
// sockets already registered are unregistered in reverse.
#[test]
fn l8_register_listener_socket() {
    let r = Registry { needs: false, fail_on: None, log: Mutex::default() };
    register_listener_socket(&r, &[3]).unwrap();
    assert!(r.log.lock().unwrap().is_empty());
    let r = Registry { needs: true, fail_on: Some(5), log: Mutex::default() };
    let e = register_listener_socket(&r, &[3, 4, 5]).unwrap_err();
    assert_eq!(e.message, "operation not permitted");
    assert_eq!(*r.log.lock().unwrap(), ["register 3", "register 4", "register 5", "unregister 104", "unregister 103"]);
}

// L6: listener.go:41-50.
#[test]
fn l6_listen_addresses() {
    assert_eq!(listen_address(ListenerNetwork::Tcp, false).to_string(), "0.0.0.0");
    assert_eq!(listen_address(ListenerNetwork::Tcp, true).to_string(), "::");
    assert_eq!(listen_address(ListenerNetwork::Udp, false).to_string(), "127.0.0.1");
    assert_eq!(listen_address(ListenerNetwork::Udp, true).to_string(), "::1");
}

// L7: inbound_connection.go:207-247 (+ Go's SO_REUSEADDR on TCP listeners).
#[test]
fn l7_socket_options() {
    use ListenerNetwork::*;
    assert_eq!(
        socket_options(Tcp, false),
        [(libc::SOL_SOCKET, libc::SO_REUSEADDR), (libc::SOL_IP, libc::IP_TRANSPARENT)]
    );
    assert_eq!(
        socket_options(Udp, false),
        [
            (libc::SOL_IP, libc::IP_TRANSPARENT),
            (libc::IPPROTO_IP, libc::IP_PKTINFO),
            (libc::IPPROTO_IP, libc::IP_RECVORIGDSTADDR)
        ]
    );
    assert_eq!(
        socket_options(Tcp, true),
        [
            (libc::SOL_SOCKET, libc::SO_REUSEADDR),
            (libc::SOL_IPV6, libc::IPV6_TRANSPARENT),
            (libc::IPPROTO_IPV6, libc::IPV6_V6ONLY)
        ]
    );
    assert_eq!(
        socket_options(Udp, true),
        [
            (libc::SOL_IPV6, libc::IPV6_TRANSPARENT),
            (libc::IPPROTO_IPV6, libc::IPV6_V6ONLY),
            (libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO),
            (libc::IPPROTO_IPV6, libc::IPV6_RECVORIGDSTADDR)
        ]
    );
}

// L6/L7 over the kernel: needs CAP_NET_ADMIN for IP_TRANSPARENT (CI privileged job).
#[test]
#[ignore]
fn l6_l7_prod_listener_binds_and_reports_its_port() {
    if std::env::var("KITE_EBPF_PRIV").as_deref() != Ok("1") {
        eprintln!("skipped: set KITE_EBPF_PRIV=1 (needs root)");
        return;
    }
    let mut set = InternalListenerSet::default();
    let plan = ListenerPlan { enable_tcp: true, enable_udp: true, enable_ipv4: true, enable_ipv6: false };
    set.start(plan, &mut ProdListener::open, None).unwrap();
    assert_ne!(set.selected_port(), 0);
    assert!(set.tcp4.as_ref().unwrap().fd() >= 0);
    assert_eq!(set.udp4.as_ref().unwrap().local_port().unwrap(), set.selected_port());
    set.close().unwrap();
}

// L9a: listener.go:194-215 `closeWithCleanup` — per listener the cleanup runs before its close, in
// slot order tcp4, tcp6, udp4, udp6; cleanup and close errors are all joined and none stops the
// rest; slots cleared, port 0 (closeListeners, inbound_connection.go:26-31).
#[test]
fn l9a_close_with_cleanup_runs_before_each_close_and_joins() {
    let log: Log = Rc::default();
    let mut set = InternalListenerSet::default();
    let mut new = factory(&log, 9);
    let mut new = |n, v6, p| {
        let mut l = new(n, v6, p)?;
        l.close_err = (l.name == "udp4").then_some("c");
        Ok(l)
    };
    set.start(ALL, &mut new, None).unwrap();
    log.borrow_mut().clear();
    let log2 = log.clone();
    let mut cleanup = |l: &Fake| {
        log2.borrow_mut().push(format!("cleanup {}", l.name));
        if l.name == "tcp6" {
            Err(TcError::kernel("u"))
        } else {
            Ok(())
        }
    };
    let e = set.close_with_cleanup(Some(&mut cleanup)).unwrap_err();
    assert_eq!(e.message, "(u | c)");
    assert!(set.is_closed());
    assert_eq!(set.selected_port(), 0);
    assert_eq!(
        *log.borrow(),
        [
            "cleanup tcp4",
            "close tcp4",
            "cleanup tcp6",
            "close tcp6",
            "cleanup udp4",
            "close udp4",
            "cleanup udp6",
            "close udp6"
        ]
    );
    // an empty set runs no cleanup
    let mut never = |_: &Fake| -> Result<(), TcError> { panic!("no listener") };
    set.close_with_cleanup(Some(&mut never)).unwrap();
}

struct Unregistry {
    needs_unregister: bool,
    cookie_fails: bool,
    log: Mutex<Vec<String>>,
}

impl SocketRegistry for Unregistry {
    fn needs_userspace_registration(&self) -> bool {
        true
    }
    fn needs_userspace_unregister(&self) -> bool {
        self.needs_unregister
    }
    fn register_socket(&self, _socket: RawSock) -> std::io::Result<SocketRegistration> {
        unreachable!()
    }
    fn socket_cookie(&self, socket: RawSock) -> std::io::Result<u64> {
        self.log.lock().unwrap().push(format!("cookie {socket}"));
        if self.cookie_fails {
            return Err(std::io::Error::from_raw_os_error(libc::EBADF));
        }
        Ok(socket as u64 + 100)
    }
    fn unregister_cookie(&self, cookie: u64) -> std::io::Result<()> {
        self.log.lock().unwrap().push(format!("unregister {cookie}"));
        Ok(())
    }
}

// L9b: inbound_connection.go:33-59 `unregisterListenerSockets` — nothing without a userspace
// unregister (34-36); otherwise SocketCookie then UnregisterSocket{Cookie} (44-49); a cookie error
// is returned and nothing is unregistered (45-47).
#[test]
fn l9b_unregister_listener_socket() {
    let r = Unregistry { needs_unregister: false, cookie_fails: false, log: Mutex::default() };
    unregister_listener_socket(&r, 7).unwrap();
    assert!(r.log.lock().unwrap().is_empty());
    let r = Unregistry { needs_unregister: true, cookie_fails: false, log: Mutex::default() };
    unregister_listener_socket(&r, 7).unwrap();
    assert_eq!(*r.log.lock().unwrap(), ["cookie 7", "unregister 107"]);
    let r = Unregistry { needs_unregister: true, cookie_fails: true, log: Mutex::default() };
    let e = unregister_listener_socket(&r, 7).unwrap_err();
    assert_eq!(e.message, "bad file descriptor");
    assert_eq!(*r.log.lock().unwrap(), ["cookie 7"]);
}

// ---- L11: the TCP accept loop ----

/// A scripted accept socket: each `accept` takes the next result; `shut_down` is what
/// `is_shut_down` answers once the script is past `shut_after` entries.
struct Script {
    results: RefCell<std::collections::VecDeque<Result<(), Option<i32>>>>,
    taken: std::cell::Cell<usize>,
    shut_after: usize,
    closed: std::cell::Cell<usize>,
}

const LOCAL: &str = "0.0.0.0:1";

impl Script {
    fn new(results: Vec<Result<(), Option<i32>>>, shut_after: usize) -> Self {
        Self {
            results: RefCell::new(results.into()),
            taken: Default::default(),
            shut_after,
            closed: Default::default(),
        }
    }
}

fn pipe_fd() -> OwnedFd {
    let mut fds = [0; 2];
    // SAFETY: pipe2 fills two fresh descriptors.
    assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    // SAFETY: both are fresh and owned here.
    unsafe {
        drop(OwnedFd::from_raw_fd(fds[1]));
        OwnedFd::from_raw_fd(fds[0])
    }
}

impl AcceptSocket for Script {
    fn accept(&self) -> Result<AcceptedConn, AcceptFailure> {
        self.taken.set(self.taken.get() + 1);
        let next = self.results.borrow_mut().pop_front().expect("the loop stopped in time");
        match next {
            Ok(()) => Ok(AcceptedConn {
                fd: pipe_fd(),
                source: "10.0.0.1:2".parse().unwrap(),
                origin_destination: "10.0.0.2:3".parse().unwrap(),
            }),
            Err(errno) => Err(AcceptFailure::new("tcp4", LOCAL.parse().unwrap(), errno)),
        }
    }
    fn is_shut_down(&self) -> bool {
        self.taken.get() > self.shut_after
    }
    fn close(&self) {
        self.closed.set(self.closed.get() + 1);
    }
}

fn run(s: &Script) -> (Vec<Duration>, Vec<String>, usize) {
    let (mut sleeps, mut logs, mut handled) = (Vec::new(), Vec::new(), 0);
    accept_loop(s, &mut |d| sleeps.push(d), &mut |l| logs.push(l), &mut |_| handled += 1);
    (sleeps, logs, handled)
}

// L11a: listener.go:104-111; listener_tcp.go:106-107, 128 — every accepted connection is handed
// on and the loop keeps accepting.
#[test]
fn l11a_each_accepted_connection_is_handed_on() {
    let s = Script::new(vec![Ok(()), Ok(()), Ok(()), Err(None)], 3);
    let (sleeps, logs, handled) = run(&s);
    assert_eq!((handled, sleeps.len(), logs.len(), s.closed.get()), (3, 0, 0, 0));
}

// L11b: listener_tcp.go:109-111; sing common/exceptions/error.go:54-67 — once shut down, a
// closed-class error (ErrClosed, ECONNRESET, EPIPE, ENOTCONN) ends the loop silently.
#[test]
fn l11b_closed_error_after_shutdown_ends_silently() {
    for errno in [None, Some(libc::ECONNRESET), Some(libc::EPIPE), Some(libc::ENOTCONN)] {
        let s = Script::new(vec![Err(errno)], 0);
        assert_eq!(run(&s), (vec![], vec![], 0), "{errno:?}");
        assert_eq!(s.closed.get(), 0);
    }
    // shut down but not a closed-class error: not silent (EINVAL is fatal, L11e)
    let s = Script::new(vec![Err(Some(libc::EINVAL))], 0);
    let (_, logs, _) = run(&s);
    assert_eq!(logs, vec!["tcp listener closed: accept tcp4 0.0.0.0:1: accept4: invalid argument".to_string()]);
}

// L11c: listener_tcp.go:113-121; net.go:547-560; syscall_unix.go:134-140 — temporary errors back
// off 5ms doubling to 1s, each logged, then accept again.
#[test]
fn l11c_temporary_errors_back_off_to_one_second() {
    let mut script = vec![Err(Some(libc::EMFILE)); 10];
    script.push(Err(None));
    let s = Script::new(script, 10);
    let (sleeps, logs, handled) = run(&s);
    let ms: Vec<u64> = sleeps.iter().map(|d| d.as_millis() as u64).collect();
    assert_eq!(ms, vec![5, 10, 20, 40, 80, 160, 320, 640, 1000, 1000]);
    assert_eq!(logs[0], "accept tcp4 0.0.0.0:1: accept4: too many open files, retrying in 5ms");
    assert_eq!(logs[8], "accept tcp4 0.0.0.0:1: accept4: too many open files, retrying in 1s");
    assert_eq!((handled, s.closed.get()), (0, 0));
    for e in
        [libc::ECONNRESET, libc::ECONNABORTED, libc::EINTR, libc::EMFILE, libc::ENFILE, libc::EAGAIN, libc::ETIMEDOUT]
    {
        assert!(AcceptFailure::new("tcp4", LOCAL.parse().unwrap(), Some(e)).is_temporary(), "{e}");
    }
    for e in [libc::EINVAL, libc::EBADF, libc::ENOTSOCK, libc::ENOBUFS, libc::ENOMEM, libc::EPERM] {
        assert!(!AcceptFailure::new("tcp4", LOCAL.parse().unwrap(), Some(e)).is_temporary(), "{e}");
    }
    assert!(!AcceptFailure::new("tcp4", LOCAL.parse().unwrap(), None).is_temporary());
}

// L11d: listener_tcp.go:127 — a successful accept resets the delay.
#[test]
fn l11d_success_resets_the_delay() {
    let e = Err(Some(libc::ENFILE));
    let s = Script::new(vec![e.clone(), e.clone(), Ok(()), e, Err(None)], 4);
    let (sleeps, _, handled) = run(&s);
    let ms: Vec<u64> = sleeps.iter().map(|d| d.as_millis() as u64).collect();
    assert_eq!((ms, handled), (vec![5, 10, 5], 1));
}

// L11e: listener_tcp.go:123-125 — any other error (also a closed one while not shut down) closes
// the listener, logs `tcp listener closed: <err>` and ends the loop.
#[test]
fn l11e_other_errors_close_the_listener() {
    let s = Script::new(vec![Ok(()), Err(Some(libc::EBADF))], 9);
    let (sleeps, logs, handled) = run(&s);
    assert_eq!((sleeps.len(), handled, s.closed.get()), (0, 1, 1));
    assert_eq!(logs, vec!["tcp listener closed: accept tcp4 0.0.0.0:1: accept4: bad file descriptor".to_string()]);
    let s = Script::new(vec![Err(None)], 9);
    let (_, logs, _) = run(&s);
    assert_eq!(s.closed.get(), 1);
    assert_eq!(logs, vec!["tcp listener closed: accept tcp4 0.0.0.0:1: use of closed network connection".to_string()]);
}

// L11f: net.go:496-517; fd_unix.go:171-177 — the *net.OpError text.
#[test]
fn l11f_error_text_is_the_op_error() {
    let v6: SocketAddr = "[::]:4321".parse().unwrap();
    let v4: SocketAddr = "0.0.0.0:80".parse().unwrap();
    // sing metadata/network.go:5-9: only the IPv4 unspecified address gets `tcp4`
    assert_eq!(listen_network(&v4), "tcp4");
    assert_eq!(listen_network(&v6), "tcp");
    assert_eq!(listen_network(&"127.0.0.1:80".parse().unwrap()), "tcp");
    assert_eq!((TcpAcceptor::new(pipe_fd(), v4).network, TcpAcceptor::new(pipe_fd(), v6).network), ("tcp4", "tcp"));
    assert_eq!(
        AcceptFailure::new(listen_network(&v6), v6, Some(libc::EMFILE)).text,
        "accept tcp [::]:4321: accept4: too many open files"
    );
    assert_eq!(
        AcceptFailure::new(listen_network(&v4), v4, None).text,
        "accept tcp4 0.0.0.0:80: use of closed network connection"
    );
    assert_eq!(go_delay_text(Duration::from_millis(640)), "640ms");
    assert_eq!(go_delay_text(Duration::from_secs(1)), "1s");
    assert_eq!(next_accept_delay(Duration::ZERO), Duration::from_millis(5));
    assert_eq!(next_accept_delay(Duration::from_millis(640)), Duration::from_secs(1));
}

// L11g: internal/poll/fd_unix.go:610-631 — EINTR, ECONNABORTED, EAGAIN are retried inside Accept.
#[test]
fn l11g_poll_retries_eintr_econnaborted_eagain() {
    for e in [libc::EINTR, libc::ECONNABORTED, libc::EAGAIN] {
        assert!(accept_retries_itself(e), "{e}");
    }
    for e in [libc::EMFILE, libc::ENFILE, libc::ECONNRESET, libc::ETIMEDOUT, libc::EINVAL] {
        assert!(!accept_retries_itself(e), "{e}");
    }
}

fn loopback_acceptor(v6: bool) -> Option<(TcpAcceptor, SocketAddr)> {
    let l = std::net::TcpListener::bind(if v6 { "[::1]:0" } else { "127.0.0.1:0" }).ok()?;
    let local = l.local_addr().unwrap();
    Some((TcpAcceptor::new(OwnedFd::from(l), local), local))
}

fn int_opt(fd: &OwnedFd, level: i32, option: i32) -> i32 {
    let mut v: libc::c_int = -1;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `v` and `len` outlive the call.
    assert_eq!(unsafe { libc::getsockopt(fd.as_raw_fd(), level, option, (&mut v as *mut i32).cast(), &mut len) }, 0);
    v
}

// L11h: net/tcpsock.go:289-308, tcpsock_unix.go:12-31, tcpsockopt_unix.go:15-53, dial.go:19-26;
// listener_tcp.go:42-61; sing-box constant/timeout.go:6-7 — the accepted socket's options.
// L11i: listener_tcp.go:132-142 — source = peer, origin destination = local address.
#[test]
fn l11h_l11i_accepted_socket_options_and_metadata() {
    let (acceptor, local) = loopback_acceptor(false).expect("loopback TCP");
    let client = std::net::TcpStream::connect(local).unwrap();
    let conn = acceptor.accept().unwrap();
    assert_eq!(conn.source, client.local_addr().unwrap());
    assert_eq!(conn.origin_destination, local);
    for (level, option, value) in ACCEPTED_SOCKET_OPTIONS {
        assert_eq!(int_opt(&conn.fd, level, option), value, "({level}, {option})");
    }
    // SAFETY: F_GETFD on an owned descriptor.
    let flags = unsafe { libc::fcntl(conn.fd.as_raw_fd(), libc::F_GETFD) };
    assert_ne!(flags & libc::FD_CLOEXEC, 0);
    assert_eq!(
        unwrap_socket_addr("[::ffff:10.0.0.1]:80".parse().unwrap()),
        "10.0.0.1:80".parse::<SocketAddr>().unwrap()
    );
    assert_eq!(unwrap_socket_addr("[2001:db8::1]:80".parse().unwrap()), "[2001:db8::1]:80".parse().unwrap());
    if let Some((acceptor, local)) = loopback_acceptor(true) {
        let _client = std::net::TcpStream::connect(local).unwrap();
        let conn = acceptor.accept().unwrap();
        assert_eq!(conn.origin_destination, local);
        assert!(conn.source.is_ipv6());
    }
}

// L11a + L11j: listener.go:146-168 — a real loop on its own thread hands both connections on;
// shutting down wakes the blocked accept and the loop ends with nothing logged.
#[test]
fn l11j_shutdown_wakes_the_blocked_loop_silently() {
    let (acceptor, local) = loopback_acceptor(false).expect("loopback TCP");
    let (tx, rx) = std::sync::mpsc::channel();
    let logs = Arc::new(Mutex::new(Vec::new()));
    let logs2 = logs.clone();
    let handle =
        spawn_accept_loop(acceptor.clone(), move |l| logs2.lock().unwrap().push(l), move |c| tx.send(c).unwrap())
            .unwrap();
    let _a = std::net::TcpStream::connect(local).unwrap();
    let _b = std::net::TcpStream::connect(local).unwrap();
    let timeout = Duration::from_secs(10);
    rx.recv_timeout(timeout).unwrap();
    rx.recv_timeout(timeout).unwrap();
    // let the loop block in accept again, then close
    std::thread::sleep(Duration::from_millis(50));
    acceptor.shut_down();
    handle.join().unwrap();
    assert!(logs.lock().unwrap().is_empty(), "{:?}", logs.lock().unwrap());
    assert!(acceptor.is_shut_down());
    assert_eq!(acceptor.accept().unwrap_err(), AcceptFailure::new(listen_network(&local), local, None));
}

// L11k: tc_listener.go:19-26 — no backend closes the connection; a backend gets it.
#[test]
fn l11k_no_backend_closes_the_connection() {
    use std::io::Read;
    let (acceptor, local) = loopback_acceptor(false).expect("loopback TCP");
    let mut client = std::net::TcpStream::connect(local).unwrap();
    let conn = acceptor.accept().unwrap();
    let mut called = false;
    tc_listener_new_connection(None::<()>, conn, |_, _| called = true);
    assert!(!called);
    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut buf = [0u8; 1];
    assert_eq!(client.read(&mut buf).unwrap(), 0, "the server side was closed");
    let _client = std::net::TcpStream::connect(local).unwrap();
    let conn = acceptor.accept().unwrap();
    let mut got = None;
    tc_listener_new_connection(Some(7u8), conn, |b, c| got = Some((b, c.origin_destination)));
    assert_eq!(got, Some((7, local)));
}

// L11j over the production listener: needs CAP_NET_ADMIN for IP_TRANSPARENT (CI privileged job).
#[test]
#[ignore]
fn l11j_prod_listener_close_ends_its_accept_loop() {
    if std::env::var("KITE_EBPF_PRIV").as_deref() != Ok("1") {
        eprintln!("skipped: set KITE_EBPF_PRIV=1 (needs root)");
        return;
    }
    let mut l = ProdListener::open(ListenerNetwork::Tcp, false, 0).unwrap();
    assert!(ProdListener::open(ListenerNetwork::Udp, false, 0).unwrap().acceptor().is_none());
    let acceptor = l.acceptor().unwrap();
    let port = l.local_port().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let logs = Arc::new(Mutex::new(Vec::new()));
    let logs2 = logs.clone();
    let handle =
        spawn_accept_loop(acceptor, move |m| logs2.lock().unwrap().push(m), move |c| tx.send(c).unwrap()).unwrap();
    let _c = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    let conn = rx.recv_timeout(Duration::from_secs(10)).unwrap();
    assert_eq!(conn.origin_destination, SocketAddr::from(([127, 0, 0, 1], port)));
    std::thread::sleep(Duration::from_millis(50));
    l.close().unwrap();
    handle.join().unwrap();
    assert!(logs.lock().unwrap().is_empty(), "{:?}", logs.lock().unwrap());
}

// ---- R26 ②c LC7 (sing-box 8fcc403 protocol/ebpf/listener.go:233-265) ----

struct DiagFake(Option<crate::udp_oob_batch::OobPacketBatchReadDiagnostics>);

impl UdpReadDiagnosticsSource for DiagFake {
    fn udp_read_diagnostics(&self) -> Option<crate::udp_oob_batch::OobPacketBatchReadDiagnostics> {
        self.0
    }
}

fn read_diag(seed: u64) -> crate::udp_oob_batch::OobPacketBatchReadDiagnostics {
    crate::udp_oob_batch::OobPacketBatchReadDiagnostics {
        gro_enabled: seed % 2 == 1,
        batch_size: 64,
        read_buffer: 212992,
        kernel_drops: seed,
        read_batches: seed + 1,
        full_batches: seed + 2,
        max_batch: seed + 3,
        partial_batches: seed + 4,
        received_messages: seed + 5,
        datagrams: seed + 6,
        gro_packets: seed + 7,
        gro_segments: seed + 8,
        truncated: seed + 9,
    }
}

/// LC7 — listener.go:246-260: every counter copied, the listener named as given.
#[test]
fn lc7_udp_receive_entry_copies_every_counter() {
    let e = udp_receive_entry("cgroup/udp4".into(), &read_diag(11));
    assert_eq!(e.listener, "cgroup/udp4");
    assert!(e.gro_enabled);
    assert_eq!((e.batch_size, e.read_buffer, e.kernel_drops), (64, 212992, 11));
    assert_eq!((e.read_batches, e.full_batches, e.max_batch, e.partial_batches), (12, 13, 14, 15));
    assert_eq!((e.received_messages, e.datagrams, e.gro_packets, e.gro_segments, e.truncated), (16, 17, 18, 19, 20));
}

/// LC7 — listener.go:233-265: udp4 then udp6; TCP slots, missing listeners and listeners without
/// a batch reader (`loaded == false`) give no entry.
#[test]
fn lc7_set_udp_read_diagnostics_order_and_skips() {
    let mut set: InternalListenerSet<DiagFake> = InternalListenerSet::default();
    assert!(set.udp_read_diagnostics("socket_assign").is_empty());
    set.tcp4 = Some(DiagFake(Some(read_diag(1))));
    set.udp6 = Some(DiagFake(Some(read_diag(2))));
    set.udp4 = Some(DiagFake(Some(read_diag(4))));
    let got = set.udp_read_diagnostics("socket_assign");
    let names: Vec<&str> = got.iter().map(|e| e.listener.as_str()).collect();
    assert_eq!(names, ["socket_assign/udp4", "socket_assign/udp6"]);
    assert_eq!((got[0].kernel_drops, got[1].kernel_drops), (4, 2));
    set.udp4 = Some(DiagFake(None));
    let got = set.udp_read_diagnostics("packet_rewrite");
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].listener, "packet_rewrite/udp6");
}

/// LC7 over production listeners (`ProdListener::udp_from_bound`, unprivileged): a started UDP
/// listener reports nothing until its read loop publishes a batch reader
/// (common/listener/listener_udp.go:221-229), then its reader's counters.
#[test]
fn lc7_prod_set_reports_only_published_batch_readers() {
    let mut set: InternalListenerSet<ProdListener> = InternalListenerSet::default();
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    set.udp4 = Some(ProdListener::udp_from_bound(socket).unwrap());
    // the listener over the bound socket reports its port and gives a read side
    assert_eq!(set.udp4.as_ref().unwrap().local_port().unwrap(), port);
    assert_eq!(set.udp4.as_ref().unwrap().udp_receiver().unwrap().local().port(), port);
    assert!(set.udp_read_diagnostics("cgroup").is_empty());
    let slot = set.udp4.as_ref().unwrap().udp_receiver().unwrap().batch_slot();
    *slot.lock().unwrap() = Some(Arc::new(crate::udp_oob_batch::OobPacketBatchCounters::default()));
    let got = set.udp_read_diagnostics("cgroup");
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].listener, "cgroup/udp4");
    assert_eq!(got[0].read_batches, 0);
    set.udp4.as_mut().unwrap().close().unwrap();
}

/// LW1 — listener.go:161-169: a UDP listener gets a batch writer with the given GSO policy, a
/// TCP one none.
#[test]
fn lw1_udp_batch_writer_for() {
    let fd = Arc::new(OwnedFd::from(std::net::UdpSocket::bind("127.0.0.1:0").unwrap()));
    assert!(udp_batch_writer_for(ListenerNetwork::Tcp, false, &fd, false).is_none());
    for disabled in [false, true] {
        let w = udp_batch_writer_for(ListenerNetwork::Udp, false, &fd, disabled).unwrap();
        assert_eq!(w.disable_gso(), disabled);
    }
}

/// LW1 — listener.go:161-169, :386-388: the production UDP listener carries its batch writer
/// (GSO per `udpgso.Disabled(nil)`), which sends from the listener's socket, and drops it on close.
#[test]
fn lw1_prod_listener_batch_writer_sends_and_closes() {
    let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    receiver.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let client = receiver.local_addr().unwrap();
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let from = socket.local_addr().unwrap();
    let mut l = ProdListener::udp_from_bound(socket).unwrap();
    let w = l.udp_batch_writer().expect("UDP listener batch writer");
    assert_eq!(w.disable_gso(), crate::udp_oob_batch::gso_disabled(None));
    w.write_oob_packet_batch(&[b"l-a", b"l-b"], &[], &[client, client]).unwrap();
    let mut buf = [0u8; 16];
    for want in [&b"l-a"[..], b"l-b"] {
        let (n, src) = receiver.recv_from(&mut buf).unwrap();
        assert_eq!((&buf[..n], src), (want, from));
    }
    l.close().unwrap();
    assert!(l.udp_batch_writer().is_none());
}
