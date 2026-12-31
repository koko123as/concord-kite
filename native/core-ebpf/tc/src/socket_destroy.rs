//! A3 SD: the namespace-wide UDP destroy reader, sing-ebpf c897f17 `internal/core/socket_destroy.go`
//! (`UDPDestroyReader` 25-31, `OpenUDPDestroyReader` 40-56, `newUDPDestroyReader` 58-126,
//! `Close` / `Read` 128-167, `parseUDPDestroyMessage` 169-217), as the
//! `core_ebpf_config::udp_recovery::UdpDestroyReader` the recovery scheduler's destroy source
//! reads (`runtime/udp_destroy.go:28-82`, ported in `core_ebpf_config::udp_recovery` UR17).
//!
//! Behaviour list (one test each, in `socket_destroy_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | SD1 | a destroy message: header length checked (EBADMSG), the next message from the aligned length, `NLMSG_OVERRUN` is ENOBUFS; only `SOCK_DIAG_BY_FAMILY` with sequence 0, flags 0, pid 0; an inet_diag_msg of at least 72 bytes of AF_INET / AF_INET6; attributes walked (aligned), `INET_DIAG_PROTOCOL` must be one byte `IPPROTO_UDP` and present; the cookie at offset 44 (two native u32), 0 and all-ones rejected | socket_destroy.go:169-217 |
//! | SD2 | the subscription groups: UDP destroy (group 2), with IPv6 also UDP6 destroy (group 4) | :71-74 |
//! | SD3 | a received datagram is accepted only from the kernel (pid 0) to a group, non-empty; a truncated one is EMSGSIZE | :160-166 |
//! | SD4 | `Read` parses what is pending first (an error drops the rest); otherwise one non-blocking `recvmsg` (EINTR retried, EAGAIN waits for the socket), its error returned with its errno | :132-167 |
//! | SD5 | `Close` makes a blocked `Read` return and every later `Read` fail (`use of closed file`) | :128, socket_destroy_integration_test.go:51-68 |
//! | SD6 | a read deadline (the verification's 2 s) ends a waiting `Read` with `i/o timeout` | :88-90, :121-123 |
//! | SD7 | `newUDPDestroyReader`: a non-blocking `NETLINK_SOCK_DIAG` socket, `SO_RCVBUF` 256 KiB, bound to the groups; each family's probe socket (127.0.0.1, with IPv6 also ::1) is opened, its cookie read and closed, and the reader must see that cookie before the deadline; any failure closes the reader | :58-126 |
//! | SD8 | `OpenUDPDestroyReader` on the backend: closed is `errBackendClosed`; a UDP cleanup mode other than `lru_fallback` is EOPNOTSUPP; else a reader for the backend's IPv6 setting | :44-56 |
//! | SD9 | the backend closed while the probe ran (Go's read lock, :48-49, keeps a close from landing inside `OpenUDPDestroyReader`): the open is answered as if the close came first, `errBackendClosed`, with a verified reader closed and a probe failure replaced; a backend still open keeps the reader or the probe's own error | :44-56 |
//!
//! Decisions (推断):
//! - Go's `file.Close` wakes the poller; here `close` marks the reader closed and signals an
//!   eventfd the wait polls with the socket, and the descriptors are released when the reader is
//!   dropped (no descriptor reuse under a concurrent read).
//! - `OpenUDPDestroyReader` holds the backend's read lock across the probe; this build reads the
//!   cleanup mode and the IPv6 setting under the backend's lock and probes after releasing it, so
//!   the backend's other users are not held for up to the 2 s deadline. After the probe the
//!   backend is checked again (SD9), so a close in between orders before the open, as one of the
//!   two orders Go's lock allows, and never leaves a reader of a closed backend.
//! - The probe socket's open error reads `listen <network> <address>: bind: <errno>` (Go's
//!   `net.OpError` text; std does not say whether socket(2) or bind(2) failed). Go also checks
//!   the probe socket's `Close`; std's drop cannot fail visibly.
//! - Go locks the OS thread so the subscription and the probe share a network namespace; a Rust
//!   thread never changes namespace here, so nothing to lock.

use std::net::{SocketAddr, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use core_ebpf_config::udp_recovery::{ReadError, UdpDestroyReader};
use core_ebpf_probe::go_errno::go_errno_text;

use crate::cgroup_lifecycle::CgroupBackend;
use crate::cgroup_runtime_prod::ProdCgroupRuntime;
use crate::cgroup_udp_reclaim::CGROUP_UDP_CLEANUP_LRU_FALLBACK;
use crate::TcError;

/// `socketDiagUDPDestroyGroup`
pub const SOCKET_DIAG_UDP_DESTROY_GROUP: u32 = 2;
/// `socketDiagUDP6DestroyGroup`
pub const SOCKET_DIAG_UDP6_DESTROY_GROUP: u32 = 4;
/// `inetDiagProtocol` (`INET_DIAG_PROTOCOL`)
pub const INET_DIAG_PROTOCOL: u16 = 10;
/// socket_diag.go `socketDiagReceiveBufferSize`
pub const RECEIVE_BUFFER_SIZE: usize = 64 << 10;
/// socket_diag.go `socketDiagDumpTimeout`
pub const VERIFY_TIMEOUT: Duration = Duration::from_secs(2);
/// `SO_RCVBUF` of the subscription
pub const SUBSCRIPTION_RCVBUF: libc::c_int = 256 << 10;
/// `os.ErrClosed` / `poll.ErrFileClosing` as a read error's text
pub const ERR_CLOSED: &str = "use of closed file";
/// `os.ErrDeadlineExceeded`
pub const ERR_TIMEOUT: &str = "i/o timeout";

const NLMSG_HDRLEN: usize = 16;
const NLMSG_OVERRUN: u16 = 4;
const NLA_HDRLEN: usize = 4;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const INET_DIAG_MESSAGE_MINIMUM_SIZE: usize = 72;
const INET_DIAG_MESSAGE_COOKIE_OFFSET: usize = 44;
/// `SO_COOKIE`
const SO_COOKIE: libc::c_int = 57;

fn u16_at(d: &[u8], at: usize) -> u16 {
    u16::from_ne_bytes([d[at], d[at + 1]])
}
fn u32_at(d: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes([d[at], d[at + 1], d[at + 2], d[at + 3]])
}
fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// SD1: socket_destroy.go:169-217 `parseUDPDestroyMessage`: the cookie and the bytes after this
/// message, or the errno (EBADMSG, ENOBUFS).
pub fn parse_udp_destroy_message(data: &[u8]) -> Result<(u64, &[u8]), i32> {
    if data.len() < NLMSG_HDRLEN {
        return Err(libc::EBADMSG);
    }
    let length = u32_at(data, 0) as usize;
    if length < NLMSG_HDRLEN || length > data.len() {
        return Err(libc::EBADMSG);
    }
    let rest = &data[align4(length).min(data.len())..];
    let kind = u16_at(data, 4);
    if kind == NLMSG_OVERRUN {
        return Err(libc::ENOBUFS);
    }
    if kind != SOCK_DIAG_BY_FAMILY || u32_at(data, 8) != 0 || u16_at(data, 6) != 0 || u32_at(data, 12) != 0 {
        return Err(libc::EBADMSG);
    }
    let payload = &data[NLMSG_HDRLEN..length];
    if payload.len() < INET_DIAG_MESSAGE_MINIMUM_SIZE
        || (payload[0] != libc::AF_INET as u8 && payload[0] != libc::AF_INET6 as u8)
    {
        return Err(libc::EBADMSG);
    }
    let mut udp = false;
    let mut attrs = &payload[INET_DIAG_MESSAGE_MINIMUM_SIZE..];
    while !attrs.is_empty() {
        if attrs.len() < NLA_HDRLEN {
            return Err(libc::EBADMSG);
        }
        let size = u16_at(attrs, 0) as usize;
        if size < NLA_HDRLEN || size > attrs.len() {
            return Err(libc::EBADMSG);
        }
        if u16_at(attrs, 2) == INET_DIAG_PROTOCOL {
            if size != NLA_HDRLEN + 1 || attrs[4] != libc::IPPROTO_UDP as u8 {
                return Err(libc::EBADMSG);
            }
            udp = true;
        }
        attrs = &attrs[align4(size).min(attrs.len())..];
    }
    if !udp {
        return Err(libc::EBADMSG);
    }
    let cookie = u64::from(u32_at(payload, INET_DIAG_MESSAGE_COOKIE_OFFSET))
        | (u64::from(u32_at(payload, INET_DIAG_MESSAGE_COOKIE_OFFSET + 4)) << 32);
    if cookie == 0 || cookie == u64::MAX {
        return Err(libc::EBADMSG);
    }
    Ok((cookie, rest))
}

/// SD2: socket_destroy.go:71-74, the multicast group mask.
pub fn destroy_groups(ipv6: bool) -> u32 {
    let mut groups = 1u32 << (SOCKET_DIAG_UDP_DESTROY_GROUP - 1);
    if ipv6 {
        groups |= 1 << (SOCKET_DIAG_UDP6_DESTROY_GROUP - 1);
    }
    groups
}

/// SD3: socket_destroy.go:160-166, the sender and size checks of one received datagram.
pub fn check_received(n: usize, msg_flags: i32, sender_pid: u32, sender_groups: u32) -> Result<(), i32> {
    if sender_pid != 0 || sender_groups == 0 || n == 0 {
        return Err(libc::EBADMSG);
    }
    if msg_flags & libc::MSG_TRUNC != 0 {
        return Err(libc::EMSGSIZE);
    }
    Ok(())
}

/// SD8: socket_destroy.go:53-55, only the LRU fallback cleanup mode takes a destroy reader.
pub fn destroy_reader_mode_check(cleanup_mode: &str) -> Result<(), TcError> {
    if cleanup_mode != CGROUP_UDP_CLEANUP_LRU_FALLBACK {
        return Err(TcError::kernel(go_errno_text(libc::EOPNOTSUPP as i64)).with_errno(Some(libc::EOPNOTSUPP)));
    }
    Ok(())
}

fn errno_error(errno: i32) -> ReadError {
    ReadError { errno: Some(errno), text: go_errno_text(errno as i64) }
}

fn last_errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)
}

struct ReadState {
    buffer: Vec<u8>,
    pending: Vec<u8>,
    position: usize,
    deadline: Option<Instant>,
}

/// SD3–SD6: `udpDestroyReader`.
pub struct ProdUdpDestroyReader {
    socket: OwnedFd,
    wake: OwnedFd,
    closed: AtomicBool,
    state: Mutex<ReadState>,
}

/// What the wait saw.
enum Wait {
    Readable,
    Closed,
    Timeout,
}

impl ProdUdpDestroyReader {
    /// A reader over an open non-blocking netlink socket (no subscription or probe of its own).
    pub fn from_socket(socket: OwnedFd) -> Result<Self, ReadError> {
        // SAFETY: eventfd(2) with flags only.
        let wake = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if wake < 0 {
            return Err(errno_error(last_errno()));
        }
        Ok(ProdUdpDestroyReader {
            socket,
            // SAFETY: the new eventfd is ours.
            wake: unsafe { OwnedFd::from_raw_fd(wake) },
            closed: AtomicBool::new(false),
            state: Mutex::new(ReadState {
                buffer: vec![0u8; RECEIVE_BUFFER_SIZE],
                pending: Vec::new(),
                position: 0,
                deadline: None,
            }),
        })
    }

    /// SD6: `file.SetReadDeadline` (`None` clears it).
    pub fn set_read_deadline(&self, deadline: Option<Instant>) {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).deadline = deadline;
    }

    fn closed_error() -> ReadError {
        ReadError { errno: None, text: ERR_CLOSED.into() }
    }

    /// SD5/SD6: wait for the socket, the close or the deadline.
    fn wait(&self, deadline: Option<Instant>) -> Result<Wait, ReadError> {
        loop {
            if self.closed.load(Ordering::Acquire) {
                return Ok(Wait::Closed);
            }
            let timeout = match deadline {
                None => -1,
                Some(d) => {
                    let left = d.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return Ok(Wait::Timeout);
                    }
                    left.as_millis().clamp(1, i32::MAX as u128) as i32
                }
            };
            let mut fds = [
                libc::pollfd { fd: self.socket.as_raw_fd(), events: libc::POLLIN, revents: 0 },
                libc::pollfd { fd: self.wake.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            ];
            // SAFETY: two valid pollfd entries.
            let r = unsafe { libc::poll(fds.as_mut_ptr(), 2, timeout) };
            if r < 0 {
                let e = last_errno();
                if e == libc::EINTR {
                    continue;
                }
                return Err(errno_error(e));
            }
            if fds[1].revents != 0 || self.closed.load(Ordering::Acquire) {
                return Ok(Wait::Closed);
            }
            if fds[0].revents != 0 {
                return Ok(Wait::Readable);
            }
        }
    }

    /// SD4: one non-blocking `recvmsg`: `(n, msg_flags, sender pid, sender groups)`; `Ok(None)`
    /// is EAGAIN.
    fn receive(fd: RawFd, buffer: &mut [u8]) -> Result<Option<(usize, i32, u32, u32)>, i32> {
        loop {
            // SAFETY: a zeroed sockaddr_nl for the sender.
            let mut from: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            let mut iov = libc::iovec { iov_base: buffer.as_mut_ptr().cast(), iov_len: buffer.len() };
            // SAFETY: a zeroed msghdr pointing at the buffers above.
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_name = (&mut from as *mut libc::sockaddr_nl).cast();
            msg.msg_namelen = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            // SAFETY: every pointer in msg is valid for the call.
            let n = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_DONTWAIT) };
            if n < 0 {
                match last_errno() {
                    libc::EINTR => continue,
                    e if e == libc::EAGAIN || e == libc::EWOULDBLOCK => return Ok(None),
                    e => return Err(e),
                }
            }
            if msg.msg_namelen == 0 || from.nl_family != libc::AF_NETLINK as libc::sa_family_t {
                // not a netlink sender (`sender.(*unix.SockaddrNetlink)` fails)
                return Ok(Some((n as usize, msg.msg_flags, u32::MAX, 0)));
            }
            return Ok(Some((n as usize, msg.msg_flags, from.nl_pid, from.nl_groups)));
        }
    }

    /// SD4–SD6: `Read`.
    pub fn read_cookie(&self) -> Result<u64, ReadError> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let state = &mut *guard;
        loop {
            if state.position < state.pending.len() {
                let total = state.pending.len();
                match parse_udp_destroy_message(&state.pending[state.position..]) {
                    Ok((cookie, rest)) => {
                        state.position = total - rest.len();
                        if cookie != 0 {
                            return Ok(cookie);
                        }
                        continue;
                    }
                    Err(e) => {
                        state.pending.clear();
                        state.position = 0;
                        return Err(errno_error(e));
                    }
                }
            }
            if self.closed.load(Ordering::Acquire) {
                return Err(Self::closed_error());
            }
            let received = Self::receive(self.socket.as_raw_fd(), &mut state.buffer).map_err(errno_error)?;
            let Some((n, flags, pid, groups)) = received else {
                match self.wait(state.deadline)? {
                    Wait::Readable => continue,
                    Wait::Closed => return Err(Self::closed_error()),
                    Wait::Timeout => return Err(ReadError { errno: None, text: ERR_TIMEOUT.into() }),
                }
            };
            check_received(n, flags, pid, groups).map_err(errno_error)?;
            state.pending.clear();
            state.pending.extend_from_slice(&state.buffer[..n]);
            state.position = 0;
        }
    }

    /// SD5: `Close`.
    pub fn close_reader(&self) {
        self.closed.store(true, Ordering::Release);
        let one = 1u64;
        // SAFETY: an 8-byte write to the eventfd this reader owns.
        let _ = unsafe { libc::write(self.wake.as_raw_fd(), (&one as *const u64).cast(), 8) };
    }
}

impl UdpDestroyReader for ProdUdpDestroyReader {
    fn read(&self) -> Result<u64, ReadError> {
        self.read_cookie()
    }
    fn close(&self) {
        self.close_reader()
    }
}

/// `SO_COOKIE` of a socket.
pub fn socket_cookie(fd: RawFd) -> Result<u64, i32> {
    let mut cookie = 0u64;
    let mut len = std::mem::size_of::<u64>() as libc::socklen_t;
    // SAFETY: getsockopt into a u64 with its size.
    let r = unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, SO_COOKIE, (&mut cookie as *mut u64).cast(), &mut len) };
    if r != 0 {
        return Err(last_errno());
    }
    Ok(cookie)
}

fn open_error(errno: i32) -> TcError {
    TcError::kernel(go_errno_text(errno as i64)).with_errno(Some(errno))
}

fn read_error(e: ReadError) -> TcError {
    TcError::kernel(e.text).with_errno(e.errno)
}

/// SD7: socket_destroy.go:58-126 `newUDPDestroyReader`.
pub fn new_udp_destroy_reader(ipv6: bool) -> Result<ProdUdpDestroyReader, TcError> {
    // SAFETY: plain socket(2).
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            libc::NETLINK_SOCK_DIAG,
        )
    };
    if raw < 0 {
        return Err(open_error(last_errno()));
    }
    // SAFETY: the new socket is ours (closed on every failure below by the drop).
    let socket = unsafe { OwnedFd::from_raw_fd(raw) };
    let rcvbuf = SUBSCRIPTION_RCVBUF;
    // SAFETY: setsockopt(SO_RCVBUF) with an int.
    if unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&rcvbuf as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    } != 0
    {
        return Err(open_error(last_errno()));
    }
    // SAFETY: a zeroed sockaddr_nl with the groups.
    let mut local: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    local.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    local.nl_groups = destroy_groups(ipv6);
    // SAFETY: the address outlives the call.
    if unsafe {
        libc::bind(
            socket.as_raw_fd(),
            (&local as *const libc::sockaddr_nl).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    } != 0
    {
        return Err(open_error(last_errno()));
    }
    let reader = ProdUdpDestroyReader::from_socket(socket).map_err(read_error)?;
    reader.set_read_deadline(Some(Instant::now() + VERIFY_TIMEOUT));
    let mut networks = vec![("udp4", SocketAddr::from(([127, 0, 0, 1], 0)))];
    if ipv6 {
        networks.push(("udp6", SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 0))));
    }
    for (network, address) in networks {
        let probe = UdpSocket::bind(address).map_err(|e| {
            let errno = e.raw_os_error().unwrap_or(libc::EIO);
            TcError::kernel(format!("listen {network} {address}: bind: {}", go_errno_text(errno as i64)))
                .with_errno(Some(errno))
        })?;
        let cookie = socket_cookie(probe.as_raw_fd()).map_err(open_error)?;
        drop(probe);
        loop {
            let got = reader.read_cookie().map_err(read_error)?;
            if got == cookie {
                break;
            }
        }
    }
    reader.set_read_deadline(None);
    Ok(reader)
}

impl CgroupBackend<ProdCgroupRuntime> {
    /// SD8: socket_destroy.go:44-56 `OpenUDPDestroyReader`.
    pub fn open_udp_destroy_reader(&self) -> Result<ProdUdpDestroyReader, TcError> {
        let ipv6 = self.with_state(|s| {
            let rt = s.network.runtime.as_ref().ok_or_else(TcError::closed)?;
            destroy_reader_mode_check(rt.udp_cleanup_mode())?;
            Ok::<bool, TcError>(rt.load.enable_ipv6)
        })?;
        let opened = new_udp_destroy_reader(ipv6);
        recheck_backend_closed(opened, || self.with_state(|s| s.network.runtime.is_none()))
    }
}

/// SD9: socket_destroy.go:44-56 with the backend's read lock released for the probe — closed by
/// now, the open answers `errBackendClosed` (a verified reader is closed first); still open, the
/// probe's result stands.
pub fn recheck_backend_closed<R: UdpDestroyReader>(
    opened: Result<R, TcError>,
    closed: impl FnOnce() -> bool,
) -> Result<R, TcError> {
    if !closed() {
        return opened;
    }
    if let Ok(reader) = &opened {
        reader.close();
    }
    Err(TcError::closed())
}

#[cfg(test)]
#[path = "socket_destroy_tests.rs"]
mod tests;
