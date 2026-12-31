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
