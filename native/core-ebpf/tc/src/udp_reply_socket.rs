//! B1d: the shared UDP reply socket of one reply source address, sing-box e04d310
//! `protocol/ebpf/tc_connection.go::newTCUDPReplySocket` (:373-447), opened in the TC network
//! namespace and bound transparently to the address the reply comes from, then registered with
//! the eBPF self-bypass (:425-445, [`register_reply_socket`]).
//!
//! Behaviour list (one test each in `udp_reply_socket_tests.rs`):
//! | id | behaviour | upstream |
//! |----|-----------|----------|
//! | R1 | the network is `udp4` for an IPv4 source, `udp6` otherwise | :374-377 |
//! | R2 | before bind, in order: Go's datagram default `SO_BROADCAST`; the socket buffers (`SO_RCVBUFFORCE` else `SO_RCVBUF`, `SO_SNDBUFFORCE` else `SO_SNDBUF`, 8 MiB, errors ignored); the fragment option of the family (`udp_fragment`: `PMTUDISC_DONT`, otherwise `PMTUDISC_DO`, whose `EOPNOTSUPP` is ignored on IPv4); `SO_REUSEADDR`; `IP_TRANSPARENT`, or `IPV6_TRANSPARENT` and `IPV6_V6ONLY` | :378-404; sing common/control/{socket_buffer.go, socket_buffer_linux.go, frag_linux.go}; sing-box constant/network.go:8; net/sockopt_linux.go setDefaultSockopts |
//! | R3 | without an open namespace: `TC eBPF network namespace is closed` | :405-409; tc_namespace.go:50-59 |
//! | R4 | a failed option or bind is `bind TC eBPF UDP reply socket to <source>: listen <network> <source>: <cause>` (the option's syscall name or `bind:` before the errno) | :410-415; net/dial.go ListenPacket `*OpError` |
//! | S1 | without a self-bypass registry the socket is returned with no cleanup | :431-432, :446 |
//! | S2 | `RegisterSocket` is called for every socket (its own `needs_userspace_registration` decides inside); an error closes the socket and is `register TC eBPF UDP reply socket: <cause>` | :433-441 |
//! | S3 | an inactive registration (cookie 0) gives no cleanup | :442 |
//! | S4 | an active one gives a cleanup that unregisters its cookie once, ignoring the error | :442-444 |
//! | P1 | the pool entry carries the reply batch writer `newUDPReplyBatchWriter(socket, source.Addr().Is6(), udpgso.Disabled(nil))`: the OOB sender (no control data), its UDP_SEGMENT offload on unless `SING_BOX_DISABLE_GSO` is set ([`UdpReplyBatchSocket::for_source`]) | udp_reply_socket_pool.go:78-87, 108-116; common/udpgso/gso.go:9-13 |
//! | P2 | the writer keeps the GSO policy it was built with (`N.IsGSODisabled(writer)`) | udp_reply_socket_pool.go:108-110; common/udpio/oob_batch_linux.go:426-428 |
//! | P3 | a single reply is `entry.conn.WriteToUDPAddrPort` on the same socket | tc_connection.go:246-248 |
//! | P4 | a batch is `entry.writer.WritePacketBatch` (sendmmsg with the offload; drops and the fatal error as the OOB writer reports them) | tc_connection.go:310; common/udpio/oob_batch_linux.go:526-529 |
//!
//! Decision (确认, reading udp_reply_socket_pool.go:108-116): the Go fallback to sing's
//! `bufio` writer only runs when `udpio.NewOOBPacketBatchWriterWithOptions` cannot reach the
//! raw descriptor; a Rust `UdpSocket` always has one, so the fallback has no Rust counterpart.
//!
//! Decision (推断): the socket stays blocking. Go's is non-blocking under its netpoller, so a
//! `WriteToUDPAddrPort` waits for room exactly as a blocking `sendto` does; no deadline is set
//! on it upstream.

use std::io;
use std::mem::ManuallyDrop;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use std::sync::Arc;

use core_ebpf_selfbypass::{RawSock, SocketRegistry};

use crate::delivery_prod::TcNamespace;
use crate::error::KernelError;
use crate::udp_oob_batch::{gso_disabled, BatchWriteError, OobPacketBatchWriter};
use crate::TcError;

/// sing-box `C.UDPSocketBufferSize` (constant/network.go:8)
pub const UDP_SOCKET_BUFFER_SIZE: i32 = 8 << 20;

/// R3
pub const ERR_NAMESPACE_CLOSED: &str = "TC eBPF network namespace is closed";

/// What a failing option does (R2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnError {
    /// the error ends the open with this syscall name (`os.NewSyscallError`), `None`: the bare errno
    Fail(Option<&'static str>),
    /// ignored (`setSocketBuffer`)
    Ignore,
    /// try the next option instead (`SO_RCVBUFFORCE` → `SO_RCVBUF`)
    Fallback,
    /// ignored for this errno, otherwise `Fail`
    IgnoreErrno(i32, &'static str),
}

/// One `setsockopt(fd, level, option, value)` of R2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockOpt {
    pub level: i32,
    pub option: i32,
    pub value: i32,
    pub on_error: OnError,
}

const fn opt(level: i32, option: i32, value: i32, on_error: OnError) -> SockOpt {
    SockOpt { level, option, value, on_error }
}

/// R1
pub fn reply_network(source: &SocketAddr) -> &'static str {
    if source.is_ipv4() {
        "udp4"
    } else {
        "udp6"
    }
}

/// R2: the options in the order Go sets them.
pub fn reply_socket_options(source: &SocketAddr, udp_fragment: bool) -> Vec<SockOpt> {
    let size = UDP_SOCKET_BUFFER_SIZE;
    let mut v = vec![
        opt(libc::SOL_SOCKET, libc::SO_BROADCAST, 1, OnError::Fail(Some("setsockopt"))),
        opt(libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, size, OnError::Fallback),
        opt(libc::SOL_SOCKET, libc::SO_RCVBUF, size, OnError::Ignore),
        opt(libc::SOL_SOCKET, libc::SO_SNDBUFFORCE, size, OnError::Fallback),
        opt(libc::SOL_SOCKET, libc::SO_SNDBUF, size, OnError::Ignore),
    ];
    let v4 = source.is_ipv4();
    v.push(match (v4, udp_fragment) {
        (true, false) => opt(
            libc::IPPROTO_IP,
            libc::IP_MTU_DISCOVER,
            libc::IP_PMTUDISC_DO,
            OnError::IgnoreErrno(libc::EOPNOTSUPP, "SETSOCKOPT IP_MTU_DISCOVER IP_PMTUDISC_DO"),
        ),
        (true, true) => opt(
            libc::IPPROTO_IP,
            libc::IP_MTU_DISCOVER,
            libc::IP_PMTUDISC_DONT,
            OnError::Fail(Some("SETSOCKOPT IP_MTU_DISCOVER IP_PMTUDISC_DONT")),
        ),
        (false, false) => opt(
            libc::IPPROTO_IPV6,
            libc::IPV6_MTU_DISCOVER,
            libc::IP_PMTUDISC_DO,
            OnError::Fail(Some("SETSOCKOPT IPV6_MTU_DISCOVER IP_PMTUDISC_DO")),
        ),
        (false, true) => opt(
            libc::IPPROTO_IPV6,
            libc::IPV6_MTU_DISCOVER,
            libc::IPV6_PMTUDISC_DONT,
            OnError::Fail(Some("SETSOCKOPT IPV6_MTU_DISCOVER IPV6_PMTUDISC_DONT")),
        ),
    });
    v.push(opt(libc::SOL_SOCKET, libc::SO_REUSEADDR, 1, OnError::Fail(None)));
    if v4 {
        v.push(opt(libc::SOL_IP, libc::IP_TRANSPARENT, 1, OnError::Fail(None)));
    } else {
        v.push(opt(libc::SOL_IPV6, libc::IPV6_TRANSPARENT, 1, OnError::Fail(None)));
        v.push(opt(libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 1, OnError::Fail(None)));
    }
    v
}

/// R4: the error text of a failed step (`cause`: `<syscall>: <errno>`, `bind: <errno>`, or the
/// bare errno).
pub fn reply_socket_error(source: &SocketAddr, cause: &str) -> TcError {
    TcError::kernel(format!("listen {} {source}: {cause}", reply_network(source)))
        .cause(&format!("bind TC eBPF UDP reply socket to {source}"))
}

fn errno_text(errno: i32) -> String {
    KernelError::errno(errno).message
}

fn last_errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)
}

/// R1, R2, R4: open the socket in the current namespace and bind it to `source`.
pub fn open_reply_socket(source: SocketAddr, udp_fragment: bool) -> Result<UdpSocket, TcError> {
    let family = if source.is_ipv4() { libc::AF_INET } else { libc::AF_INET6 };
    // SAFETY: plain socket(2); the descriptor is owned below.
    let raw = unsafe { libc::socket(family, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(reply_socket_error(&source, &format!("socket: {}", errno_text(last_errno()))));
    }
    // SAFETY: `raw` is a fresh descriptor nobody else owns.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut skip_fallback = false;
    for o in reply_socket_options(&source, udp_fragment) {
        if skip_fallback {
            skip_fallback = false;
            continue;
        }
        // SAFETY: `o.value` outlives the call and has the size given.
        let rc = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                o.level,
                o.option,
                (&o.value as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc == 0 {
            // the FORCE variant took: its plain fallback is not tried
            skip_fallback = o.on_error == OnError::Fallback;
            continue;
        }
        let errno = last_errno();
        match o.on_error {
            OnError::Ignore | OnError::Fallback => {}
            OnError::IgnoreErrno(e, _) if e == errno => {}
            OnError::IgnoreErrno(_, name) | OnError::Fail(Some(name)) => {
                return Err(reply_socket_error(&source, &format!("{name}: {}", errno_text(errno))));
            }
            OnError::Fail(None) => return Err(reply_socket_error(&source, &errno_text(errno))),
        }
    }
    let (storage, len) = crate::tc_listeners::sockaddr(&source);
    // SAFETY: `storage` holds a sockaddr of `len` bytes for this family.
    if unsafe { libc::bind(fd.as_raw_fd(), (&storage as *const libc::sockaddr_storage).cast(), len) } != 0 {
        return Err(reply_socket_error(&source, &format!("bind: {}", errno_text(last_errno()))));
    }
    Ok(UdpSocket::from(fd))
}

/// R3 + the open inside the namespace (`listener.ListenNetworkNamespace(i.tcNamespace.Path(), …)`).
pub fn new_tc_udp_reply_socket(
    namespace: Option<&TcNamespace>,
    source: SocketAddr,
    udp_fragment: bool,
) -> Result<UdpSocket, TcError> {
    let Some(namespace) = namespace.filter(|n| n.is_open()) else {
        return Err(TcError::kernel(ERR_NAMESPACE_CLOSED));
    };
    namespace.with(move || open_reply_socket(source, udp_fragment))
}

/// What the pool runs when it drops the socket (S4).
pub type ReplySocketCleanup = Box<dyn FnOnce() + Send>;

/// S2: `E.Cause(registerErr, "register TC eBPF UDP reply socket")`.
pub fn register_error(e: &std::io::Error) -> TcError {
    let cause = match e.raw_os_error() {
        Some(errno) => errno_text(errno),
        None => e.to_string(),
    };
    TcError::kernel(cause).cause("register TC eBPF UDP reply socket")
}

/// S1-S4: tc_connection.go:425-446, the self-bypass registration after the bind.
pub fn register_reply_socket<R: SocketRegistry + ?Sized + 'static>(
    registry: Option<&Arc<R>>,
    socket: UdpSocket,
) -> Result<(UdpSocket, Option<ReplySocketCleanup>), TcError> {
    // S1
    let Some(registry) = registry else { return Ok((socket, None)) };
    // S2: on an error `socket` is dropped (closed) here
    let registration = registry.register_socket(socket.as_raw_fd() as RawSock).map_err(|e| register_error(&e))?;
    // S3
    if !registration.active() {
        return Ok((socket, None));
    }
    // S4
    let (registry, cookie) = (registry.clone(), registration.cookie);
    let cleanup: ReplySocketCleanup = Box::new(move || {
        let _ = registry.unregister_cookie(cookie);
    });
    Ok((socket, Some(cleanup)))
}

/// P1-P4: a pooled reply socket with its batch writer (`udpReplySocketEntry{conn, writer}`,
/// udp_reply_socket_pool.go:28-32). The writer shares the socket's descriptor, as Go's
/// `syscall.RawConn` does; the descriptor closes when the entry is dropped.
#[derive(Debug)]
pub struct UdpReplyBatchSocket {
    fd: Arc<OwnedFd>,
    writer: OobPacketBatchWriter,
}

impl UdpReplyBatchSocket {
    /// P1/P2: udp_reply_socket_pool.go:108-116 `newUDPReplyBatchWriter(socket, ipv6, disableGSO)`.
    pub fn new(socket: UdpSocket, ipv6: bool, disable_gso: bool) -> Self {
        let fd = Arc::new(OwnedFd::from(socket));
        let writer = OobPacketBatchWriter::new(fd.clone(), ipv6, disable_gso);
        Self { fd, writer }
    }

    /// P1: udp_reply_socket_pool.go:81 `newUDPReplyBatchWriter(socket, source.Addr().Is6(),
    /// udpgso.Disabled(nil))`.
    pub fn for_source(socket: UdpSocket, source: SocketAddr) -> Self {
        Self::new(socket, source.is_ipv6(), gso_disabled(None))
    }

    /// P2: `N.IsGSODisabled(entry.writer)` (oob_batch_linux.go:426-428).
    pub fn disable_gso(&self) -> bool {
        self.writer.disable_gso()
    }

    /// P3: tc_connection.go:246 `entry.conn.WriteToUDPAddrPort`.
    pub fn send_to(&self, data: &[u8], destination: SocketAddr) -> io::Result<()> {
        // SAFETY: a borrowed view of the entry's descriptor; ManuallyDrop keeps it from closing it.
        let socket = ManuallyDrop::new(unsafe { UdpSocket::from_raw_fd(self.fd.as_raw_fd()) });
        socket.send_to(data, destination).map(|_| ())
    }

    /// P4: tc_connection.go:310 `entry.writer.WritePacketBatch` (oob_batch_linux.go:526-529).
    pub fn write_packet_batch(&self, buffers: &[&[u8]], destinations: &[SocketAddr]) -> Result<(), BatchWriteError> {
        self.writer.write_oob_packet_batch(buffers, &[], destinations)
    }
}

#[cfg(test)]
#[path = "udp_reply_socket_tests.rs"]
mod tests;
