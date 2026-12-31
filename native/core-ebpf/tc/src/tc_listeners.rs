//! The internal TC listeners (B2d wiring, docs/next-gaps/06 L2–L10): sing-box e04d310
//! `protocol/ebpf/listener.go::{startTCListeners, internalListenerSet.{start, closeWithCleanup,
//! selectedPort, registerTCListeners}, newInternalListenerInNamespace}` and
//! `inbound_connection.go::{socketControl, registerListenerSocket}`.
//!
//! The set is generic over the listener ([`InternalListener`]) so its rules are tested without a
//! kernel; [`ProdListener`] is the socket the production set holds, created inside the TC private
//! namespace. Accepting and reading on these sockets is b.4 (`tcListenerHandler`, L11), not here.
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | L3 | already started → `internal eBPF listeners are already started`; order tcp4, udp4, tcp6, udp6; the first listener's port is reused by the rest | listener.go:113-147, 172-184 |
//! | L4 | a listener that fails to start or register is closed and its error returned, never published | listener.go:148-160 |
//! | L5 | port 0 → `internal eBPF listener selected an invalid port`; nothing enabled → `internal eBPF listener has no enabled address family or protocol` | listener.go:172-187 |
//! | L6 | TCP on the unspecified address, UDP on loopback, inside the private namespace | listener.go:41-50 |
//! | L7 | socket options before bind per family / protocol | inbound_connection.go:207-247 |
//! | L8 | self-bypass registration only when it needs userspace registration; rollback in reverse | inbound_connection.go:250-295 |
//! | L9 | close: every slot cleared, port 0, each closed, errors joined | listener.go:190-215 |
//! | L10 | `registerTCListeners`: tcp4, tcp6 then udp4, udp6; the first error is returned | listener.go:267-323 |

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use core_ebpf_selfbypass::{RawSock, SocketRegistry};

use crate::error::join;
use crate::TcError;

/// `N.NetworkTCP` / `N.NetworkUDP`
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListenerNetwork {
    Tcp,
    Udp,
}

/// One started internal listener (`*listener.Listener` with one network).
pub trait InternalListener {
    /// The port it is bound to (`TCPListener().Addr()` / `UDPConn().LocalAddr()`).
    fn local_port(&self) -> Result<u16, TcError>;
    /// The socket (`SyscallConn().Control`'s fd).
    fn fd(&self) -> i32;
    /// `common.Close(current)`
    fn close(&mut self) -> Result<(), TcError>;
}

/// The part of `*commonEBPF.TCBackend` `registerTCListeners` calls.
pub trait TcListenerRegistrar {
    fn register_tcp_listener(&self, ipv6: bool, fd: i32) -> Result<(), TcError>;
    fn register_udp_listener(&self, ipv6: bool, fd: i32) -> Result<(), TcError>;
}

impl TcListenerRegistrar for crate::backend::TcBackend {
    fn register_tcp_listener(&self, ipv6: bool, fd: i32) -> Result<(), TcError> {
        crate::backend::TcBackend::register_tcp_listener(self, ipv6, fd)
    }
    fn register_udp_listener(&self, ipv6: bool, fd: i32) -> Result<(), TcError> {
        crate::backend::TcBackend::register_udp_listener(self, ipv6, fd)
    }
}

/// `internalListenerSet`
#[derive(Debug)]
pub struct InternalListenerSet<L> {
    pub tcp4: Option<L>,
    pub tcp6: Option<L>,
    pub udp4: Option<L>,
    pub udp6: Option<L>,
    port: u16,
}

impl<L> Default for InternalListenerSet<L> {
    fn default() -> Self {
        Self { tcp4: None, tcp6: None, udp4: None, udp6: None, port: 0 }
    }
}

/// What [`InternalListenerSet::start`] starts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ListenerPlan {
    pub enable_tcp: bool,
    pub enable_udp: bool,
    pub enable_ipv4: bool,
    pub enable_ipv6: bool,
}

/// A started listener's registration (`registerListenerSocket`), `None` for none.
pub type Register<'a, L> = Option<&'a mut dyn FnMut(&L) -> Result<(), TcError>>;

/// What [`InternalListenerSet::close_with_cleanup`] runs on each listener before closing it
/// (`unregisterListenerSockets`), `None` for none.
pub type Cleanup<'a, L> = Option<&'a mut dyn FnMut(&L) -> Result<(), TcError>>;

impl<L: InternalListener> InternalListenerSet<L> {
    /// `isClosedLocked`
    pub fn is_closed(&self) -> bool {
        self.tcp4.is_none() && self.tcp6.is_none() && self.udp4.is_none() && self.udp6.is_none()
    }

    /// `selectedPort`
    pub fn selected_port(&self) -> u16 {
        self.port
    }

    /// L3–L5: listener.go:113-188 `start`. `new_listener(network, ipv6, port)` creates and starts
    /// one listener (Go's `newListener` + `Start`); an error there has nothing left to close.
    pub fn start(
        &mut self,
        plan: ListenerPlan,
        new_listener: &mut dyn FnMut(ListenerNetwork, bool, u16) -> Result<L, TcError>,
        mut register: Register<'_, L>,
    ) -> Result<(), TcError> {
        if !self.is_closed() || self.port != 0 {
            return Err(TcError::invalid("internal eBPF listeners are already started"));
        }
        let mut specs = Vec::with_capacity(4);
        if plan.enable_ipv4 {
            if plan.enable_tcp {
                specs.push((ListenerNetwork::Tcp, false));
            }
            if plan.enable_udp {
                specs.push((ListenerNetwork::Udp, false));
            }
        }
        if plan.enable_ipv6 {
            if plan.enable_tcp {
                specs.push((ListenerNetwork::Tcp, true));
            }
            if plan.enable_udp {
                specs.push((ListenerNetwork::Udp, true));
            }
        }
        for (network, ipv6) in specs {
            let mut current = new_listener(network, ipv6, self.port)?;
            if let Some(register) = register.as_mut() {
                if let Err(e) = register(&current) {
                    // E.Errors(err, common.Close(current))
                    return Err(join([Some(e), current.close().err()]).expect("the error is present"));
                }
            }
            let port = if self.port == 0 { Some(current.local_port()) } else { None };
            // publish only a started and registered listener (listener.go:158-160)
            *self.slot(network, ipv6) = Some(current);
            if let Some(port) = port {
                self.port = port?;
                if self.port == 0 {
                    return Err(TcError::invalid("internal eBPF listener selected an invalid port"));
                }
            }
        }
        if self.port == 0 {
            return Err(TcError::invalid("internal eBPF listener has no enabled address family or protocol"));
        }
        Ok(())
    }

    fn slot(&mut self, network: ListenerNetwork, ipv6: bool) -> &mut Option<L> {
        match (network, ipv6) {
            (ListenerNetwork::Tcp, false) => &mut self.tcp4,
            (ListenerNetwork::Tcp, true) => &mut self.tcp6,
            (ListenerNetwork::Udp, false) => &mut self.udp4,
            (ListenerNetwork::Udp, true) => &mut self.udp6,
        }
    }

    /// L9: listener.go:190-192 `close` = `closeWithCleanup(nil)`.
    pub fn close(&mut self) -> Result<(), TcError> {
        self.close_with_cleanup(None)
    }

    /// L9/L9a: listener.go:194-215 `closeWithCleanup`: every slot cleared and the port reset first,
    /// then for each listener (tcp4, tcp6, udp4, udp6) the cleanup before its close; every error
    /// joined, none stops the rest.
    pub fn close_with_cleanup(&mut self, mut cleanup: Cleanup<'_, L>) -> Result<(), TcError> {
        let listeners = [self.tcp4.take(), self.tcp6.take(), self.udp4.take(), self.udp6.take()];
        self.port = 0;
        let mut errors = Vec::new();
        for mut current in listeners.into_iter().flatten() {
            if let Some(cleanup) = cleanup.as_mut() {
                errors.push(cleanup(&current).err());
            }
            errors.push(current.close().err());
        }
        join(errors).map_or(Ok(()), Err)
    }

    /// L10: listener.go:267-323 `registerTCListeners`.
    pub fn register_tc_listeners(&self, backend: &dyn TcListenerRegistrar) -> Result<(), TcError> {
        for (ipv6, l) in [(false, &self.tcp4), (true, &self.tcp6)] {
            if let Some(l) = l {
                backend.register_tcp_listener(ipv6, l.fd())?;
            }
        }
        for (ipv6, l) in [(false, &self.udp4), (true, &self.udp6)] {
            if let Some(l) = l {
                backend.register_udp_listener(ipv6, l.fd())?;
            }
        }
        Ok(())
    }
}

fn io_error(e: std::io::Error) -> TcError {
    TcError::kernel(crate::error::KernelError::errno(e.raw_os_error().unwrap_or(0)).message)
}

/// L8: inbound_connection.go:250-288 `registerListenerSocket` for one listener's socket.
pub fn register_listener_socket(registry: &dyn SocketRegistry, fds: &[i32]) -> Result<(), TcError> {
    if !registry.needs_userspace_registration() {
        return Ok(());
    }
    let mut registered = Vec::new();
    let mut failed = None;
    for fd in fds {
        match registry.register_socket(*fd as RawSock) {
            Ok(r) if r.active() => registered.push(r.cookie),
            Ok(_) => {}
            Err(e) => {
                failed = Some(io_error(e));
                break;
            }
        }
    }
    let Some(e) = failed else { return Ok(()) };
    let mut errors = vec![Some(e)];
    for cookie in registered.into_iter().rev() {
        errors.push(registry.unregister_cookie(cookie).err().map(io_error));
    }
    Err(join(errors).expect("the error is present"))
}

/// L9b: inbound_connection.go:33-59 `unregisterListenerSockets` for one listener's socket: nothing
/// unless the self-bypass needs a userspace unregister; otherwise the socket's cookie, then
/// `UnregisterSocket` of that cookie; a cookie error is returned (nothing unregistered).
pub fn unregister_listener_socket(registry: &dyn SocketRegistry, fd: i32) -> Result<(), TcError> {
    if !registry.needs_userspace_unregister() {
        return Ok(());
    }
    let cookie = registry.socket_cookie(fd as RawSock).map_err(io_error)?;
    registry.unregister_cookie(cookie).map_err(io_error)
}

/// L6: listener.go:41-50: TCP on the unspecified address, UDP on loopback (the namespace is
/// always given for the TC listeners).
pub fn listen_address(network: ListenerNetwork, ipv6: bool) -> IpAddr {
    match (network, ipv6) {
        (ListenerNetwork::Tcp, false) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        (ListenerNetwork::Tcp, true) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        (ListenerNetwork::Udp, false) => IpAddr::V4(Ipv4Addr::LOCALHOST),
        (ListenerNetwork::Udp, true) => IpAddr::V6(Ipv6Addr::LOCALHOST),
    }
}

/// L7: inbound_connection.go:207-247 `socketControl`, plus Go's own listener default
/// (`SO_REUSEADDR` on a TCP listener, net/sockopt_posix.go `setDefaultListenerSockopts`):
/// `(level, option)` set to 1 before bind, in order.
pub fn socket_options(network: ListenerNetwork, ipv6: bool) -> Vec<(i32, i32)> {
    let mut v = Vec::new();
    if network == ListenerNetwork::Tcp {
        v.push((libc::SOL_SOCKET, libc::SO_REUSEADDR));
    }
    match (network, ipv6) {
        (_, true) => {
            v.push((libc::SOL_IPV6, libc::IPV6_TRANSPARENT));
            v.push((libc::IPPROTO_IPV6, libc::IPV6_V6ONLY));
            if network == ListenerNetwork::Udp {
                v.push((libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO));
                v.push((libc::IPPROTO_IPV6, libc::IPV6_RECVORIGDSTADDR));
            }
        }
        (ListenerNetwork::Udp, false) => {
            v.push((libc::SOL_IP, libc::IP_TRANSPARENT));
            v.push((libc::IPPROTO_IP, libc::IP_PKTINFO));
            v.push((libc::IPPROTO_IP, libc::IP_RECVORIGDSTADDR));
        }
        (ListenerNetwork::Tcp, false) => v.push((libc::SOL_IP, libc::IP_TRANSPARENT)),
    }
    v
}

/// The listener backlog Go uses (net/sock_linux.go `maxListenerBacklog`): somaxconn, capped at
/// 65535, `SOMAXCONN` when unreadable.
fn listener_backlog() -> i32 {
    std::fs::read_to_string("/proc/sys/net/core/somaxconn")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|n| *n != 0)
        .map_or(libc::SOMAXCONN, |n| n.min(65535) as i32)
}

/// A production internal listener: one socket created in the calling thread's namespace.
#[derive(Debug)]
pub struct ProdListener {
    pub network: ListenerNetwork,
    pub ipv6: bool,
    fd: Option<OwnedFd>,
}

impl ProdListener {
    /// Create, configure (L7), bind to [`listen_address`] and `port`, and for TCP listen.
    pub fn open(network: ListenerNetwork, ipv6: bool, port: u16) -> Result<Self, TcError> {
        let family = if ipv6 { libc::AF_INET6 } else { libc::AF_INET };
        let kind = match network {
            ListenerNetwork::Tcp => libc::SOCK_STREAM,
            ListenerNetwork::Udp => libc::SOCK_DGRAM,
        };
        // SAFETY: plain socket(2); the descriptor is owned below.
        let raw = unsafe { libc::socket(family, kind | libc::SOCK_CLOEXEC, 0) };
        if raw < 0 {
            return Err(io_error(std::io::Error::last_os_error()));
        }
        // SAFETY: `raw` is a fresh descriptor nobody else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let one: libc::c_int = 1;
        for (level, option) in socket_options(network, ipv6) {
            // SAFETY: `one` outlives the call and has the size given.
            let rc = unsafe {
                libc::setsockopt(
                    fd.as_raw_fd(),
                    level,
                    option,
                    (&one as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            if rc != 0 {
                return Err(io_error(std::io::Error::last_os_error()));
            }
        }
        let addr = std::net::SocketAddr::new(listen_address(network, ipv6), port);
        let (storage, len) = sockaddr(&addr);
        // SAFETY: `storage` holds a sockaddr of `len` bytes for this family.
        if unsafe { libc::bind(fd.as_raw_fd(), (&storage as *const libc::sockaddr_storage).cast(), len) } != 0 {
            return Err(io_error(std::io::Error::last_os_error()));
        }
        if network == ListenerNetwork::Tcp {
            // SAFETY: a bound stream socket.
            if unsafe { libc::listen(fd.as_raw_fd(), listener_backlog()) } != 0 {
                return Err(io_error(std::io::Error::last_os_error()));
            }
        }
        Ok(Self { network, ipv6, fd: Some(fd) })
    }

    /// The socket, for the accept / read loop (b.4).
    pub fn socket(&self) -> Option<&OwnedFd> {
        self.fd.as_ref()
    }
}

fn sockaddr(addr: &std::net::SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: an all-zero sockaddr_storage is valid.
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let len = match addr {
        std::net::SocketAddr::V4(a) => {
            // SAFETY: sockaddr_storage is large and aligned enough for sockaddr_in.
            let sin = unsafe { &mut *(&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in>() };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_port = a.port().to_be();
            sin.sin_addr.s_addr = u32::from(*a.ip()).to_be();
            std::mem::size_of::<libc::sockaddr_in>()
        }
        std::net::SocketAddr::V6(a) => {
            // SAFETY: sockaddr_storage is large and aligned enough for sockaddr_in6.
            let sin6 = unsafe { &mut *(&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in6>() };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_port = a.port().to_be();
            sin6.sin6_addr.s6_addr = a.ip().octets();
            std::mem::size_of::<libc::sockaddr_in6>()
        }
    };
    (storage, len as libc::socklen_t)
}

impl InternalListener for ProdListener {
    fn local_port(&self) -> Result<u16, TcError> {
        let fd = self.fd.as_ref().ok_or_else(TcError::closed)?;
        // SAFETY: an all-zero sockaddr_storage is valid; getsockname fills at most `len` bytes.
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        if unsafe { libc::getsockname(fd.as_raw_fd(), (&mut storage as *mut libc::sockaddr_storage).cast(), &mut len) }
            != 0
        {
            return Err(io_error(std::io::Error::last_os_error()));
        }
        // sin_port and sin6_port sit at the same offset
        // SAFETY: the kernel wrote a sockaddr_in or sockaddr_in6.
        let sin = unsafe { &*(&storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>() };
        Ok(u16::from_be(sin.sin_port))
    }
    fn fd(&self) -> i32 {
        self.fd.as_ref().map_or(-1, |f| f.as_raw_fd())
    }
    fn close(&mut self) -> Result<(), TcError> {
        drop(self.fd.take());
        Ok(())
    }
}

#[cfg(test)]
#[path = "tc_listeners_tests.rs"]
mod tests;
