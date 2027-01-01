//! The internal TC listeners (B2d wiring, docs/next-gaps/06 L2–L10): sing-box e04d310
//! `protocol/ebpf/listener.go::{startTCListeners, internalListenerSet.{start, closeWithCleanup,
//! selectedPort, registerTCListeners}, newInternalListenerInNamespace}` and
//! `inbound_connection.go::{socketControl, registerListenerSocket}`.
//!
//! The set is generic over the listener ([`InternalListener`]) so its rules are tested without a
//! kernel; [`ProdListener`] is the socket the production set holds, created inside the TC private
//! namespace. L11 (b.4) is the TCP accept loop over a started TCP listener ([`accept_loop`],
//! [`TcpAcceptor`], [`spawn_accept_loop`]) and `tcListenerHandler.NewConnection`
//! ([`tc_listener_new_connection`]); the connection itself (`newTCConnection`) and the UDP read
//! loop (`loopUDPIn`, `NewOOBPacketBatch`) stay with ext.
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
//! | LC7 | `udpReadDiagnostics(prefix)` (R26 ②c, sing-box 8fcc403): udp4 then udp6; a missing listener or one without a batch reader is skipped; each entry is `<prefix>/<udp4|udp6>` with the reader's 13 counters | protocol/ebpf/listener.go:233-265 |
//!
//! L11 — the TCP accept loop (sing-box e04d310 `common/listener/listener_tcp.go::{loopTCPIn,
//! handleTCPConnection}`, `listener.go::{Start, Close}`, `protocol/ebpf/tc_listener.go`; Go
//! 1.24 `net`/`internal/poll` for what `Accept` itself does). One test each in
//! `tc_listeners_tests.rs`:
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | L11a | `Start` runs the loop for a TCP listener only after it listens; each accepted socket is handed on at once (`go handleTCPConnection`), the loop goes on accepting | listener.go:104-111; listener_tcp.go:106-107, 128 |
//! | L11b | an accept error once the listener is shut down and of the closed class (`net.ErrClosed`, ECONNRESET, EPIPE, ENOTCONN) ends the loop silently | listener_tcp.go:109-111; sing common/exceptions/error.go:54-67 |
//! | L11c | a temporary error (EINTR, EMFILE, ENFILE, EAGAIN, ETIMEDOUT, and for accept ECONNRESET / ECONNABORTED) waits 5ms, doubling to at most 1s, logged `<err>, retrying in <delay>`, then accepts again | listener_tcp.go:113-121; net/net.go:547-560, error_unix.go:11-16; syscall/syscall_unix.go:134-140 |
//! | L11d | a successful accept resets the delay | listener_tcp.go:127 |
//! | L11e | any other error (also a closed error while not shut down) closes the listener, logs `tcp listener closed: <err>` and ends the loop | listener_tcp.go:123-125 |
//! | L11f | the error text is the `*net.OpError` one: `accept <net> <listen addr>: accept4: <errno>` (`net.ErrClosed`: `use of closed network connection`); `<net>` is the network the listener was opened with, `tcp4` for `0.0.0.0` and `tcp` otherwise (so `accept tcp4 0.0.0.0:<p>` / `accept tcp [::]:<p>`) | net/net.go:496-517, fd_unix.go:171-177, tcpsock_posix.go:158-161, tcpsock.go:382; sing common/metadata/network.go:5-9; listener_tcp.go:78-80 |
//! | L11g | EINTR, ECONNABORTED and EAGAIN never reach the loop: `poll.FD.Accept` accepts again itself | internal/poll/fd_unix.go:610-631 |
//! | L11h | the accepted socket: close-on-exec, TCP_NODELAY on, SO_KEEPALIVE on with TCP_KEEPIDLE 300s, TCP_KEEPINTVL 75s, TCP_KEEPCNT 9 (sing-box `TCPKeepAliveInitial` / `TCPKeepAliveInterval`, Go's default count); a failed option is ignored | listener_tcp.go:42-61; net/tcpsock.go:289-308, tcpsock_unix.go:12-31, tcpsockopt_unix.go:15-53, dial.go:19-26; sing-box constant/timeout.go:6-7 |
//! | L11i | the connection's metadata: source = the peer address, origin destination = the socket's local address, each with an IPv4-mapped address unmapped | listener_tcp.go:132-142 |
//! | L11j | `Close` marks the listener shut down before it closes the socket, so the loop blocked in accept ends silently (L11b) | listener.go:146-168 |
//! | L11k | `tcListenerHandler.NewConnection`: no TC backend → the connection is closed; otherwise it is the backend's `newTCConnection` | tc_listener.go:17-26 |
//!
//! Port decisions (推断): a blocking `accept4` is woken for `Close` by `shutdown(SHUT_RDWR)`
//! (Linux returns EINVAL to the blocked call), read as `net.ErrClosed` once shut down; the socket
//! stays open (shared by `Arc`) until the loop has returned, as Go's fd reference count keeps it.
//! The accepted socket is left blocking (Go makes it non-blocking for its poller); the consumer
//! (ext's `newTCConnection`) sets its own mode.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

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

/// LC7: a listener's `UDPReadDiagnostics` (common/listener/listener_udp.go:221-229 at 8fcc403).
pub trait UdpReadDiagnosticsSource {
    fn udp_read_diagnostics(&self) -> Option<crate::udp_oob_batch::OobPacketBatchReadDiagnostics>;
}

/// LC7: one `adapter.EBPFUDPReceiveDiagnostics` entry (protocol/ebpf/listener.go:246-260 at
/// 8fcc403): `listener` as given, the reader's counters copied field by field.
pub fn udp_receive_entry(
    listener: String,
    d: &crate::udp_oob_batch::OobPacketBatchReadDiagnostics,
) -> core_ebpf_config::runtime_diagnostics::EbpfUdpReceiveDiagnostics {
    core_ebpf_config::runtime_diagnostics::EbpfUdpReceiveDiagnostics {
        listener,
        gro_enabled: d.gro_enabled,
        batch_size: d.batch_size as i64,
        read_buffer: d.read_buffer,
        kernel_drops: d.kernel_drops,
        read_batches: d.read_batches,
        full_batches: d.full_batches,
        max_batch: d.max_batch,
        partial_batches: d.partial_batches,
        received_messages: d.received_messages,
        datagrams: d.datagrams,
        gro_packets: d.gro_packets,
        gro_segments: d.gro_segments,
        truncated: d.truncated,
    }
}

impl<L: UdpReadDiagnosticsSource> InternalListenerSet<L> {
    /// LC7: protocol/ebpf/listener.go:233-265 `udpReadDiagnostics` (8fcc403), under the caller's
    /// lock of the set.
    pub fn udp_read_diagnostics(
        &self,
        prefix: &str,
    ) -> Vec<core_ebpf_config::runtime_diagnostics::EbpfUdpReceiveDiagnostics> {
        let mut result = Vec::with_capacity(2);
        for (family, current) in [("udp4", &self.udp4), ("udp6", &self.udp6)] {
            let Some(listener) = current else { continue };
            let Some(d) = listener.udp_read_diagnostics() else { continue };
            result.push(udp_receive_entry(format!("{prefix}/{family}"), &d));
        }
        result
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
    fd: Option<Arc<OwnedFd>>,
    /// L11j: `Listener.shutdown`, shared with the accept loop
    shutdown: Arc<AtomicBool>,
    /// the bound address ([`listen_address`], or [`host_listen_address`] for the cgroup set)
    listen: IpAddr,
    /// LB7: `Listener.udpBatchReader` (listener.go:52-53), set by the UDP read loop
    udp_batch: crate::tc_udp_loop::UdpBatchSlot,
    /// LW1: `internalListenerSet.udp4Batch` / `udp6Batch` (listener.go:161-169): the UDP
    /// listener's OOB batch writer, `NewOOBPacketBatchWriterWithOptions(conn, ipv6,
    /// udpgso.Disabled(nil))`; dropped with the socket on close.
    udp_batch_writer: Option<Arc<crate::udp_oob_batch::OobPacketBatchWriter>>,
}

/// LW1: listener.go:161-169 — a UDP listener's batch writer over its socket, GSO per
/// `udpgso.Disabled(nil)`; none for TCP.
pub fn udp_batch_writer_for(
    network: ListenerNetwork,
    ipv6: bool,
    fd: &Arc<OwnedFd>,
    disable_gso: bool,
) -> Option<Arc<crate::udp_oob_batch::OobPacketBatchWriter>> {
    (network == ListenerNetwork::Udp)
        .then(|| Arc::new(crate::udp_oob_batch::OobPacketBatchWriter::new(fd.clone(), ipv6, disable_gso)))
}

/// A3 CL1: listener.go:41-50 without a namespace (the cgroup data plane's listeners in the host
/// network namespace): TCP and UDP both on the unspecified address.
pub fn host_listen_address(ipv6: bool) -> IpAddr {
    if ipv6 {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    }
}

impl ProdListener {
    /// Create, configure (L7), bind to [`listen_address`] and `port`, and for TCP listen.
    pub fn open(network: ListenerNetwork, ipv6: bool, port: u16) -> Result<Self, TcError> {
        Self::open_at(network, ipv6, port, listen_address(network, ipv6))
    }

    /// [`ProdListener::open`] bound to `listen` (A3 CL1: [`host_listen_address`]).
    pub fn open_at(network: ListenerNetwork, ipv6: bool, port: u16, listen: IpAddr) -> Result<Self, TcError> {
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
        let addr = std::net::SocketAddr::new(listen, port);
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
        let fd = Arc::new(fd);
        let udp_batch_writer = udp_batch_writer_for(network, ipv6, &fd, crate::udp_oob_batch::gso_disabled(None));
        Ok(Self {
            network,
            ipv6,
            fd: Some(fd),
            shutdown: Arc::new(AtomicBool::new(false)),
            listen,
            udp_batch: Default::default(),
            udp_batch_writer,
        })
    }

    /// A UDP listener over an already bound datagram socket, without the listener options (L7 needs
    /// CAP_NET_ADMIN): tests of what reads the listener (LC7/LC8) run unprivileged over it.
    ///
    /// Test-only (M-204-1, review §204): it skips every L7 option (IP(V6)_TRANSPARENT,
    /// IP(V6)_RECVORIGDSTADDR, IPV6_RECVPKTINFO, IPV6_V6ONLY), so a product listener made here would
    /// drop every datagram for want of packet info; it has no upstream counterpart. Decision:
    /// `#[cfg(test)]`, not a `test-listener` feature for ext's tests (the udp-nat `test-clock`
    /// precedent): ext is tested as a path dependency outside the concord core workspace, and cargo
    /// refuses to test a non-member with dev-dependencies (run 53104609915), so ext's LC8 test reads
    /// a generic `UdpReceiveListeners` over a fake listener instead.
    #[cfg(test)]
    pub fn udp_from_bound(socket: std::net::UdpSocket) -> std::io::Result<Self> {
        let local = socket.local_addr()?;
        let fd = Arc::new(OwnedFd::from(socket));
        let udp_batch_writer =
            udp_batch_writer_for(ListenerNetwork::Udp, local.is_ipv6(), &fd, crate::udp_oob_batch::gso_disabled(None));
        Ok(Self {
            network: ListenerNetwork::Udp,
            ipv6: local.is_ipv6(),
            fd: Some(fd),
            shutdown: Arc::new(AtomicBool::new(false)),
            listen: local.ip(),
            udp_batch: Default::default(),
            udp_batch_writer,
        })
    }

    /// LW1: listener.go:386-388 — the batch writer `writeUDPBatch` uses (`None` for TCP or once
    /// closed).
    pub fn udp_batch_writer(&self) -> Option<&crate::udp_oob_batch::OobPacketBatchWriter> {
        self.udp_batch_writer.as_deref()
    }

    /// The socket, for the accept / read loop (b.4).
    pub fn socket(&self) -> Option<&OwnedFd> {
        self.fd.as_deref()
    }

    /// L11u: the read side of a started UDP listener (`None` for TCP or once closed), sharing the
    /// socket and the shut-down mark with this listener.
    pub fn udp_receiver(&self) -> Option<crate::tc_udp_loop::UdpReceiver> {
        if self.network != ListenerNetwork::Udp {
            return None;
        }
        let fd = self.fd.clone()?;
        let local = SocketAddr::new(self.listen, self.local_port().ok()?);
        Some(crate::tc_udp_loop::UdpReceiver::from_parts(fd, local, self.shutdown.clone(), self.udp_batch.clone()))
    }

    /// LB7: common/listener/listener_udp.go:221-229 `UDPReadDiagnostics` — the batch reader's counters once the
    /// read loop runs one (`None`: reading one datagram at a time, or never started).
    pub fn udp_read_diagnostics(&self) -> Option<crate::udp_oob_batch::OobPacketBatchReadDiagnostics> {
        crate::tc_udp_loop::udp_read_diagnostics(&self.udp_batch)
    }

    /// L11a: the accept side of a started TCP listener (`None` for UDP or once closed), sharing
    /// the socket and the shut-down mark with this listener.
    pub fn acceptor(&self) -> Option<TcpAcceptor> {
        if self.network != ListenerNetwork::Tcp {
            return None;
        }
        let fd = self.fd.clone()?;
        let local = SocketAddr::new(self.listen, self.local_port().ok()?);
        Some(TcpAcceptor { fd, network: listen_network(&local), local, shutdown: self.shutdown.clone() })
    }
}

pub(crate) fn sockaddr(addr: &std::net::SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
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

impl UdpReadDiagnosticsSource for ProdListener {
    fn udp_read_diagnostics(&self) -> Option<crate::udp_oob_batch::OobPacketBatchReadDiagnostics> {
        ProdListener::udp_read_diagnostics(self)
    }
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
        // L11j: listener.go:147 `l.shutdown.Store(true)` before the socket is closed
        self.shutdown.store(true, Ordering::SeqCst);
        self.udp_batch_writer = None;
        if let Some(fd) = self.fd.take() {
            // L11j / L11u5: wakes the accept loop (EINVAL) or the UDP read loop (recvmsg returns)
            wake_accept(&fd);
        }
        Ok(())
    }
}

// ---- L11: the TCP accept loop ----

/// One accepted connection with its L11i metadata (`adapter.InboundContext.{Source,
/// OriginDestination}`).
#[derive(Debug)]
pub struct AcceptedConn {
    pub fd: OwnedFd,
    pub source: SocketAddr,
    pub origin_destination: SocketAddr,
}

/// A failed accept as the loop sees it: `errno` `None` is `net.ErrClosed`; `text` is the
/// `*net.OpError` text (L11f).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcceptFailure {
    pub errno: Option<i32>,
    pub text: String,
}

/// L11f: the network `listenTCP` opens the listener with, `M.NetworkFromNetAddr(N.NetworkTCP,
/// bindAddr.Addr)` (sing common/metadata/network.go:5-9; listener_tcp.go:78-80): `tcp4` for the
/// IPv4 unspecified address, `tcp` for anything else. Go keeps it as `l.fd.net`, the OpError's
/// `Net` (tcpsock.go:382).
pub fn listen_network(local: &SocketAddr) -> &'static str {
    if local.ip() == IpAddr::V4(Ipv4Addr::UNSPECIFIED) {
        "tcp4"
    } else {
        "tcp"
    }
}

impl AcceptFailure {
    /// L11f: `accept <net> <addr>: accept4: <errno>` / `accept <net> <addr>: use of closed network connection`
    pub fn new(network: &str, local: SocketAddr, errno: Option<i32>) -> Self {
        let cause = match errno {
            Some(e) => format!("accept4: {}", crate::error::KernelError::errno(e).message),
            None => "use of closed network connection".to_string(),
        };
        Self { errno, text: format!("accept {network} {local}: {cause}") }
    }

    /// L11b: `E.IsClosed` (sing common/exceptions/error.go:54-67) over an accept error.
    pub fn is_closed(&self) -> bool {
        matches!(self.errno, None | Some(libc::ECONNRESET) | Some(libc::EPIPE) | Some(libc::ENOTCONN))
    }

    /// L11c: `net.Error.Temporary()` of an accept `*net.OpError` (net.go:547-560).
    pub fn is_temporary(&self) -> bool {
        matches!(
            self.errno,
            Some(libc::ECONNRESET)
                | Some(libc::ECONNABORTED)
                | Some(libc::EINTR)
                | Some(libc::EMFILE)
                | Some(libc::ENFILE)
                | Some(libc::EAGAIN)
                | Some(libc::ETIMEDOUT)
        )
    }
}

/// L11g: the errors `poll.FD.Accept` answers by accepting again (internal/poll/fd_unix.go:615-629;
/// EAGAIN through the poller), so they never reach `loopTCPIn`.
pub fn accept_retries_itself(errno: i32) -> bool {
    matches!(errno, libc::EINTR | libc::ECONNABORTED | libc::EAGAIN)
}

/// The listener the loop accepts on (`net.Listener` as `loopTCPIn` uses it).
pub trait AcceptSocket {
    fn accept(&self) -> Result<AcceptedConn, AcceptFailure>;
    /// `l.shutdown.Load()`
    fn is_shut_down(&self) -> bool;
    /// `l.tcpListener.Close()` after a fatal error (L11e).
    fn close(&self);
}

/// L11c: the next retry delay (listener_tcp.go:114-118).
pub fn next_accept_delay(delay: Duration) -> Duration {
    if delay.is_zero() {
        Duration::from_millis(5)
    } else {
        (delay * 2).min(Duration::from_secs(1))
    }
}

/// Go's `time.Duration.String` for the delays L11c produces (whole milliseconds up to 1s).
pub fn go_delay_text(delay: Duration) -> String {
    let ms = delay.as_millis();
    if ms >= 1000 && ms % 1000 == 0 {
        format!("{}s", ms / 1000)
    } else if ms >= 1000 {
        format!("{}s", delay.as_secs_f64())
    } else {
        format!("{ms}ms")
    }
}

/// L11a-L11e: listener_tcp.go:103-130 `loopTCPIn`. `sleep` is `time.Sleep`, `log` the logger's
/// `Error`, `handle` the per-connection `go handleTCPConnection`.
pub fn accept_loop(
    socket: &dyn AcceptSocket,
    sleep: &mut dyn FnMut(Duration),
    log: &mut dyn FnMut(String),
    handle: &mut dyn FnMut(AcceptedConn),
) {
    let mut delay = Duration::ZERO;
    loop {
        match socket.accept() {
            Ok(conn) => {
                delay = Duration::ZERO;
                handle(conn);
            }
            Err(e) => {
                if socket.is_shut_down() && e.is_closed() {
                    return;
                }
                if e.is_temporary() {
                    delay = next_accept_delay(delay);
                    log(format!("{}, retrying in {}", e.text, go_delay_text(delay)));
                    sleep(delay);
                    continue;
                }
                socket.close();
                log(format!("tcp listener closed: {}", e.text));
                return;
            }
        }
    }
}

/// L11i: `M.SocksaddrFromNet(addr).Unwrap()`
pub fn unwrap_socket_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(a) => match a.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), a.port()),
            None => addr,
        },
        v4 => v4,
    }
}

/// L11h: `(level, option, value)` set on every accepted socket, in order (TCP_NODELAY, then
/// `SetKeepAliveConfig`).
pub const ACCEPTED_SOCKET_OPTIONS: [(i32, i32, i32); 5] = [
    (libc::IPPROTO_TCP, libc::TCP_NODELAY, 1),
    (libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1),
    (libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, 300),
    (libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, 75),
    (libc::IPPROTO_TCP, libc::TCP_KEEPCNT, 9),
];

/// L11j: wake a thread blocked in `accept4` on this socket (it returns EINVAL).
pub(crate) fn wake_accept(fd: &OwnedFd) {
    // SAFETY: shutdown(2) on a socket this process owns.
    unsafe { libc::shutdown(fd.as_raw_fd(), libc::SHUT_RDWR) };
}

/// The accept side of a production TCP listener (or any listening stream socket).
#[derive(Clone, Debug)]
pub struct TcpAcceptor {
    fd: Arc<OwnedFd>,
    /// L11f: [`listen_network`] of `local`
    network: &'static str,
    local: SocketAddr,
    shutdown: Arc<AtomicBool>,
}

impl TcpAcceptor {
    /// Over a listening stream socket bound to `local` (tests, and [`ProdListener::acceptor`]).
    pub fn new(fd: OwnedFd, local: SocketAddr) -> Self {
        Self { fd: Arc::new(fd), network: listen_network(&local), local, shutdown: Arc::new(AtomicBool::new(false)) }
    }

    /// L11j: what [`ProdListener`]'s close does: mark shut down, then wake the loop.
    pub fn shut_down(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        wake_accept(&self.fd);
    }

    fn addr(storage: &libc::sockaddr_storage) -> Option<SocketAddr> {
        match storage.ss_family as i32 {
            libc::AF_INET => {
                // SAFETY: the kernel wrote a sockaddr_in.
                let sin = unsafe { &*(storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>() };
                Some(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr))),
                    u16::from_be(sin.sin_port),
                ))
            }
            libc::AF_INET6 => {
                // SAFETY: the kernel wrote a sockaddr_in6.
                let sin6 = unsafe { &*(storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>() };
                Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)), u16::from_be(sin6.sin6_port)))
            }
            _ => None,
        }
    }

    fn local_of(fd: &OwnedFd) -> Option<SocketAddr> {
        // SAFETY: an all-zero sockaddr_storage is valid; getsockname fills at most `len` bytes.
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        if unsafe { libc::getsockname(fd.as_raw_fd(), (&mut storage as *mut libc::sockaddr_storage).cast(), &mut len) }
            != 0
        {
            return None;
        }
        Self::addr(&storage)
    }
}

impl AcceptSocket for TcpAcceptor {
    /// L11g/L11h/L11i over `accept4(SOCK_CLOEXEC)`.
    fn accept(&self) -> Result<AcceptedConn, AcceptFailure> {
        loop {
            if self.shutdown.load(Ordering::SeqCst) {
                return Err(AcceptFailure::new(self.network, self.local, None));
            }
            // SAFETY: an all-zero sockaddr_storage is valid; accept4 fills at most `len` bytes.
            let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            let raw = unsafe {
                libc::accept4(
                    self.fd.as_raw_fd(),
                    (&mut storage as *mut libc::sockaddr_storage).cast(),
                    &mut len,
                    libc::SOCK_CLOEXEC,
                )
            };
            if raw < 0 {
                let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if self.shutdown.load(Ordering::SeqCst) {
                    // L11j: woken by Close (EINVAL after shutdown) reads as net.ErrClosed
                    return Err(AcceptFailure::new(self.network, self.local, None));
                }
                if accept_retries_itself(errno) {
                    continue;
                }
                return Err(AcceptFailure::new(self.network, self.local, Some(errno)));
            }
            // SAFETY: `raw` is a fresh descriptor nobody else owns.
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            for (level, option, value) in ACCEPTED_SOCKET_OPTIONS {
                // SAFETY: `value` outlives the call and has the size given; errors are ignored
                // as newTCPConn ignores them.
                unsafe {
                    libc::setsockopt(
                        fd.as_raw_fd(),
                        level,
                        option,
                        (&value as *const i32).cast(),
                        std::mem::size_of::<i32>() as libc::socklen_t,
                    )
                };
            }
            let unspecified = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
            let source = Self::addr(&storage).unwrap_or(unspecified);
            let origin = Self::local_of(&fd).unwrap_or(unspecified);
            return Ok(AcceptedConn {
                fd,
                source: unwrap_socket_addr(source),
                origin_destination: unwrap_socket_addr(origin),
            });
        }
    }
    fn is_shut_down(&self) -> bool {
        self.shutdown.load(Ordering::SeqCst)
    }
    fn close(&self) {
        wake_accept(&self.fd);
    }
}

/// L11a: `go l.loopTCPIn()` over `acceptor` on its own thread; `handle` runs for each accepted
/// connection (it spawns or queues the work itself, as `go handleTCPConnection` does).
pub fn spawn_accept_loop(
    acceptor: TcpAcceptor,
    mut log: impl FnMut(String) + Send + 'static,
    mut handle: impl FnMut(AcceptedConn) + Send + 'static,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new().name("tc-accept".into()).spawn(move || {
        accept_loop(&acceptor, &mut std::thread::sleep, &mut log, &mut handle);
    })
}

/// L11k: tc_listener.go:19-26 `tcListenerHandler.NewConnection`: without a TC backend the
/// connection is closed (dropped); with one it is `newTCConnection`'s.
pub fn tc_listener_new_connection<B>(
    backend: Option<B>,
    conn: AcceptedConn,
    new_tc_connection: impl FnOnce(B, AcceptedConn),
) {
    match backend {
        Some(b) => new_tc_connection(b, conn),
        None => drop(conn),
    }
}

#[cfg(test)]
#[path = "tc_listeners_tests.rs"]
mod tests;
