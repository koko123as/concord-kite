use std::sync::Mutex;

use core_ebpf_selfbypass::{RawSock, SocketRegistration, SocketRegistry};
use core_ebpf_tc::interfaces::NetworkGeneration;
use core_ebpf_tc::tc_listeners::{InternalListener, InternalListenerSet, ListenerNetwork, ListenerPlan};
use core_ebpf_tc::TcError;

use super::{close_tc_listeners, tc_start_network_generation};

// D2 (§118③): lifecycle_start.go:310 `tcNetworkGeneration(i.ensureNetworkGeneration())` — the
// start writes 0 back as 1 (interface_events.go:81-89) and leaves a set generation alone.
#[test]
fn d2_start_ensures_the_network_generation() {
    let g = NetworkGeneration::default();
    assert_eq!(g.current(), 0);
    assert_eq!(tc_start_network_generation(&g), 1);
    assert_eq!(g.current(), 1);
    let g = NetworkGeneration::with_value(7);
    assert_eq!(tc_start_network_generation(&g), 7);
    assert_eq!(g.current(), 7);
}

struct Fake {
    fd: i32,
    log: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
}

impl InternalListener for Fake {
    fn local_port(&self) -> Result<u16, TcError> {
        Ok(40000)
    }
    fn fd(&self) -> i32 {
        self.fd
    }
    fn close(&mut self) -> Result<(), TcError> {
        self.log.borrow_mut().push(format!("close {}", self.fd));
        Ok(())
    }
}

struct Registry {
    needs_unregister: bool,
    log: Mutex<Vec<String>>,
}

impl SocketRegistry for Registry {
    fn needs_userspace_registration(&self) -> bool {
        true
    }
    fn needs_userspace_unregister(&self) -> bool {
        self.needs_unregister
    }
    fn register_socket(&self, socket: RawSock) -> std::io::Result<SocketRegistration> {
        Ok(SocketRegistration { cookie: socket as u64 + 100 })
    }
    fn socket_cookie(&self, socket: RawSock) -> std::io::Result<u64> {
        Ok(socket as u64 + 100)
    }
    fn unregister_cookie(&self, cookie: u64) -> std::io::Result<()> {
        self.log.lock().unwrap().push(format!("unregister {cookie}"));
        Ok(())
    }
}

fn started(log: &std::rc::Rc<std::cell::RefCell<Vec<String>>>) -> InternalListenerSet<Fake> {
    let mut set = InternalListenerSet::default();
    let plan = ListenerPlan { enable_tcp: true, enable_udp: true, enable_ipv4: true, enable_ipv6: false };
    let mut new = |n: ListenerNetwork, _v6: bool, _p: u16| {
        Ok(Fake { fd: if n == ListenerNetwork::Tcp { 3 } else { 4 }, log: log.clone() })
    };
    set.start(plan, &mut new, None).unwrap();
    set
}

// §118②: inbound_connection.go:26-31 `closeListeners` →
// `tcListeners.closeWithCleanup(unregisterListenerSockets)`: each TC listener's socket cookie is
// unregistered from the self-bypass before it closes (inbound_connection.go:33-59), so a kernel
// without sk_release cleanup does not keep the cookies; without a self-bypass, or when it needs no
// userspace unregister, the listeners just close.
#[test]
fn closing_the_tc_hook_unregisters_listener_sockets() {
    let log = std::rc::Rc::default();
    let r = Registry { needs_unregister: true, log: Mutex::default() };
    let mut set = started(&log);
    close_tc_listeners(&mut set, Some(&r)).unwrap();
    assert!(set.is_closed());
    assert_eq!(*r.log.lock().unwrap(), ["unregister 103", "unregister 104"]);
    assert_eq!(*log.borrow(), ["close 3", "close 4"]);

    let log = std::rc::Rc::default();
    let r = Registry { needs_unregister: false, log: Mutex::default() };
    let mut set = started(&log);
    close_tc_listeners(&mut set, Some(&r)).unwrap();
    assert!(r.log.lock().unwrap().is_empty());
    assert_eq!(*log.borrow(), ["close 3", "close 4"]);

    let log = std::rc::Rc::default();
    let mut set = started(&log);
    close_tc_listeners(&mut set, None).unwrap();
    assert!(set.is_closed());
    assert_eq!(*log.borrow(), ["close 3", "close 4"]);
}
