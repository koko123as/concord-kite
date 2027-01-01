//! L11u: the UDP read loop of a TC listener (sing-box e04d310 `common/listener/listener_udp.go::
//! loopUDPIn`, the OOB branch, :140-167; `listener.go::{Start, Close}`). Each datagram goes to
//! `tcListenerHandler.NewPacket` with its control messages (`core_ebpf_tc::tc_conn` U5). One test
//! each in `tc_udp_loop_tests.rs`:
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | L11u1 | each read: a 16 KiB buffer (`buf.NewPacket`, `UDPBufferSize` without `with_low_memory`) and a 1024-byte OOB buffer; the datagram, `oob[:oobN]` and the unwrapped source go to the handler, then the loop reads again | listener_udp.go:140-161; sing common/buf/buffer_standard.go:7 |
//! | L11u2 | a read error once shut down and of the closed class ends the loop silently | listener_udp.go:153-155 |
//! | L11u3 | any other error closes the socket, logs `udp listener closed: <err>` and ends the loop (no retry: Go has no temporary-error branch here) | listener_udp.go:156-158 |
//! | L11u4 | the error text is the `*net.OpError` one: `read udp <listen addr>: recvmsg: <errno>` (`udp`: the loopback listen address is not the IPv4 unspecified one); closed: `use of closed network connection` | net/udpsock_posix.go readMsg, net.go:496-517 (`Source` only); sing common/metadata/network.go:5-9 |
//! | L11u5 | `Close` marks the listener shut down and wakes a blocked read, which ends silently (L11u2) | listener.go:146-168 |
//! | L11u6 | a 0-byte read is an empty datagram, handed on (only the shut-down mark ends the loop); EINTR and EAGAIN never reach the loop (`poll.FD.ReadMsg` reads again; not testable without signals) | internal/poll/fd_unix.go ReadMsg |
//!
//! Decisions (推断): NetProxy builds sing-box without `with_low_memory`
//! (.github/resources.json `singBox.buildTags`), so the buffer is 16 KiB; a datagram longer than
//! it is truncated as Go's `ReadMsgUDPAddrPort` truncates it. Linux does not wake a blocked
//! `recvmsg` when the descriptor is closed, so `Close` first `shutdown(SHUT_RDWR)`s the socket
//! (recvmsg then returns 0), which reads as `net.ErrClosed` once shut down. Upstream's batch
//! reader (`udpio.NewOOBPacketBatchReadWaiter`, recvmmsg + GRO, oob_batch_linux.go) is not
//! ported: it is the fast path of the same loop (`loopUDPInOOBBatch`), and the single-read path
//! here is what upstream uses whenever that reader is not created (listener_udp.go:110-120).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::tc_listeners::unwrap_socket_addr;

/// sing `buf.UDPBufferSize` (buffer_standard.go:7)
pub const UDP_READ_BUFFER: usize = 16 * 1024;
/// listener_udp.go:141 `make([]byte, 1024)`
pub const UDP_OOB_BUFFER: usize = 1024;

/// A failed read: `errno` `None` is `net.ErrClosed`; `text` the `*net.OpError` text (L11u4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadFailure {
    pub errno: Option<i32>,
    pub text: String,
}

impl ReadFailure {
    /// L11u4
    pub fn new(local: SocketAddr, errno: Option<i32>) -> Self {
        let network = if local.ip() == IpAddr::V4(Ipv4Addr::UNSPECIFIED) { "udp4" } else { "udp" };
        let cause = match errno {
            Some(e) => format!("recvmsg: {}", crate::error::KernelError::errno(e).message),
            None => "use of closed network connection".to_string(),
        };
        Self { errno, text: format!("read {network} {local}: {cause}") }
    }

    /// L11u2: `E.IsClosed` (sing common/exceptions/error.go:54-67)
    pub fn is_closed(&self) -> bool {
        matches!(self.errno, None | Some(libc::ECONNRESET) | Some(libc::EPIPE) | Some(libc::ENOTCONN))
    }
}

/// The socket `loopUDPIn` reads (`l.udpConn` as it uses it).
pub trait OobReadSocket {
    /// `ReadMsgUDPAddrPort(buffer, oob)`: `(n, oobN, source)`.
    fn read(&self, buffer: &mut [u8], oob: &mut [u8]) -> Result<(usize, usize, SocketAddr), ReadFailure>;
    /// `l.shutdown.Load()`
    fn is_shut_down(&self) -> bool;
    /// `l.udpConn.Close()` after a fatal error (L11u3).
    fn close(&self);
}

/// L11u1-L11u3: listener_udp.go:140-167. `handle` is `oobPacketHandler.NewPacket(buffer,
/// oob, source)`; `log` the logger's `Error`.
pub fn udp_read_loop(
    socket: &dyn OobReadSocket,
    log: &mut dyn FnMut(String),
    handle: &mut dyn FnMut(&[u8], &[u8], SocketAddr),
) {
    let mut buffer = vec![0u8; UDP_READ_BUFFER];
    let mut oob = vec![0u8; UDP_OOB_BUFFER];
    loop {
        match socket.read(&mut buffer, &mut oob) {
            Ok((n, oob_n, source)) => handle(&buffer[..n], &oob[..oob_n], unwrap_socket_addr(source)),
            Err(e) => {
                if socket.is_shut_down() && e.is_closed() {
                    return;
                }
                socket.close();
                log(format!("udp listener closed: {}", e.text));
                return;
            }
        }
    }
}

/// The read side of a production UDP listener.
#[derive(Clone, Debug)]
pub struct UdpReceiver {
    fd: Arc<OwnedFd>,
    local: SocketAddr,
    shutdown: Arc<AtomicBool>,
}

impl UdpReceiver {
    pub(crate) fn from_parts(fd: Arc<OwnedFd>, local: SocketAddr, shutdown: Arc<AtomicBool>) -> Self {
        Self { fd, local, shutdown }
    }

    /// Over a bound datagram socket (tests).
    pub fn new(fd: OwnedFd, local: SocketAddr) -> Self {
        Self::from_parts(Arc::new(fd), local, Arc::new(AtomicBool::new(false)))
    }

    /// R26 ②a: the descriptor and shutdown mark a batch reader reads through
    /// (`udpio.NewOOBPacketBatchReadWaiter(l.udpConn, ...)`, listener_udp.go:135 at 8fcc403).
    pub(crate) fn batch_parts(&self) -> (Arc<OwnedFd>, Arc<AtomicBool>) {
        (self.fd.clone(), self.shutdown.clone())
    }

    /// L11u5: what the listener's close does: mark shut down, then wake the loop.
    pub fn shut_down(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        crate::tc_listeners::wake_accept(&self.fd);
    }
}

pub(crate) fn source_of(storage: &libc::sockaddr_storage) -> SocketAddr {
    match storage.ss_family as i32 {
        libc::AF_INET6 => {
            // SAFETY: the kernel wrote a sockaddr_in6.
            let sin6 = unsafe { &*(storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>() };
            SocketAddr::new(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)), u16::from_be(sin6.sin6_port))
        }
        libc::AF_INET => {
            // SAFETY: the kernel wrote a sockaddr_in.
            let sin = unsafe { &*(storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>() };
            SocketAddr::new(IpAddr::V4(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr))), u16::from_be(sin.sin_port))
        }
        _ => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
    }
}

impl OobReadSocket for UdpReceiver {
    /// L11u5/L11u6 over a blocking `recvmsg`.
    fn read(&self, buffer: &mut [u8], oob: &mut [u8]) -> Result<(usize, usize, SocketAddr), ReadFailure> {
        loop {
            if self.shutdown.load(Ordering::SeqCst) {
                return Err(ReadFailure::new(self.local, None));
            }
            // SAFETY: zeroed msghdr / sockaddr_storage are valid; recvmsg writes within the
            // lengths given.
            let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            let mut iov = libc::iovec { iov_base: buffer.as_mut_ptr().cast(), iov_len: buffer.len() };
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_name = (&mut storage as *mut libc::sockaddr_storage).cast();
            msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = oob.as_mut_ptr().cast();
            msg.msg_controllen = oob.len() as _;
            let n = unsafe { libc::recvmsg(self.fd.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) };
            if self.shutdown.load(Ordering::SeqCst) {
                // L11u5: woken by Close (recvmsg returns 0 after shutdown)
                return Err(ReadFailure::new(self.local, None));
            }
            if n < 0 {
                let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if errno == libc::EINTR || errno == libc::EAGAIN {
                    continue;
                }
                return Err(ReadFailure::new(self.local, Some(errno)));
            }
            return Ok((n as usize, msg.msg_controllen as usize, source_of(&storage)));
        }
    }
    fn is_shut_down(&self) -> bool {
        self.shutdown.load(Ordering::SeqCst)
    }
    fn close(&self) {
        crate::tc_listeners::wake_accept(&self.fd);
    }
}

/// L11u: `go l.loopUDPIn()` over `receiver` on its own thread.
pub fn spawn_udp_read_loop(
    receiver: UdpReceiver,
    mut log: impl FnMut(String) + Send + 'static,
    mut handle: impl FnMut(&[u8], &[u8], SocketAddr) + Send + 'static,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new().name("tc-udp-read".into()).spawn(move || {
        udp_read_loop(&receiver, &mut log, &mut handle);
    })
}

#[cfg(test)]
#[path = "tc_udp_loop_tests.rs"]
mod tests;
