//! L11u: the UDP read loop of a TC listener (sing-box e04d310 `common/listener/listener_udp.go::
//! loopUDPIn`, the OOB branch, :140-167; `listener.go::{Start, Close}`). Each datagram goes to
//! `tcListenerHandler.NewPacket` with its control messages (`core_ebpf_tc::tc_conn` U5). One test
//! each in `tc_udp_loop_tests.rs`:
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | L11u1 | each read: a 16 KiB buffer (`buf.NewPacket`, `UDPBufferSize` without `with_low_memory`) and a 1024-byte OOB buffer; the datagram, `oob[:oobN]` and the unwrapped source go to the handler, then the loop reads again | common/listener/listener_udp.go:140-161; sing common/buf/buffer_standard.go:7 |
//! | L11u2 | a read error once shut down and of the closed class ends the loop silently | common/listener/listener_udp.go:153-155 |
//! | L11u3 | any other error closes the socket, logs `udp listener closed: <err>` and ends the loop (no retry: Go has no temporary-error branch here) | common/listener/listener_udp.go:156-158 |
//! | L11u4 | the error text is the `*net.OpError` one: `read udp <listen addr>: recvmsg: <errno>` (`udp`: the loopback listen address is not the IPv4 unspecified one); closed: `use of closed network connection` | net/udpsock_posix.go readMsg, net.go:496-517 (`Source` only); sing common/metadata/network.go:5-9 |
//! | L11u5 | `Close` marks the listener shut down and wakes a blocked read, which ends silently (L11u2) | listener.go:146-168 |
//! | L11u6 | a 0-byte read is an empty datagram, handed on (only the shut-down mark ends the loop); EINTR and EAGAIN never reach the loop (`poll.FD.ReadMsg` reads again; not testable without signals) | internal/poll/fd_unix.go ReadMsg |
//!
//! R26 ②b: the batch branch of the same loop (sing-box 8fcc403 common/listener/listener_udp.go:131-143,
//! :221-251). One test each in `tc_udp_loop_tests.rs`:
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | LB1 | a handler with the batch interface gets a batch reader over the listener's socket (oob size 1024, batch size 64); the reader is published for `UDPReadDiagnostics` before the first read | common/listener/listener_udp.go:133-140; sing common/bufio/copy.go:19 |
//! | LB2 | no batch interface, or no reader, falls back to the single-read loop (L11u1-L11u6) with the handler's `NewPacket` | common/listener/listener_udp.go:134-135, :153-190 |
//! | LB3 | each batch goes whole to `NewOOBPacketBatch`; after a full batch (at least the batch size, or the reader's full-batch count moved) the loop yields | common/listener/listener_udp.go:231-250 |
//! | LB4 | an error once shut down and of the closed class ends the loop silently | common/listener/listener_udp.go:236-240 |
//! | LB5 | any other error closes the socket, logs `UDP listener closed: <err>` (capital UDP, unlike L11u3) and ends the loop | common/listener/listener_udp.go:241-243 |
//! | LB6 | the error text: `raw read: recvmmsg: <errno>` / `EOF` as the reader gives them; a closed or timed-out wait is the `*net.OpError` of `rawConn.Read`: `raw-read <net> <local>: <cause>` | oob_batch_linux.go:221-224; net/rawconn.go Read, net.go:496-517 |
//! | LB7 | `UDPReadDiagnostics`: the published reader's snapshot, or none when the listener reads one datagram at a time | common/listener/listener_udp.go:221-229 |
//!
//! Decisions (推断): NetProxy builds sing-box without `with_low_memory`
//! (.github/resources.json `singBox.buildTags`), so the buffer is 16 KiB; a datagram longer than
//! it is truncated as Go's `ReadMsgUDPAddrPort` truncates it. Linux does not wake a blocked
//! `recvmsg` when the descriptor is closed, so `Close` first `shutdown(SHUT_RDWR)`s the socket
//! (recvmsg then returns 0), which reads as `net.ErrClosed` once shut down. Upstream's batch
//! reader (`udpio.NewOOBPacketBatchReadWaiter`, recvmmsg + GRO) is `crate::udp_oob_batch`
//! (R26 ②a); [`spawn_udp_read_loop`] is the loop for handlers without the batch interface and
//! [`spawn_udp_in_loop`] the one that picks (LB1/LB2).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::tc_listeners::unwrap_socket_addr;
use crate::udp_oob_batch::{
    BatchReadError, OobPacketBatch, OobPacketBatchCounters, OobPacketBatchReadDiagnostics, OobPacketBatchReader,
    ReadWaitOptions, DEFAULT_PACKET_READ_BATCH_SIZE,
};

/// sing `buf.UDPBufferSize` (buffer_standard.go:7)
pub const UDP_READ_BUFFER: usize = 16 * 1024;
/// common/listener/listener_udp.go:141 `make([]byte, 1024)`
pub const UDP_OOB_BUFFER: usize = 1024;

/// LB1/LB7: `Listener.udpBatchReader` behind `udpReadAccess` (listener.go:52-53), holding the
/// reader's counters once the batch loop started.
pub type UdpBatchSlot = Arc<Mutex<Option<Arc<OobPacketBatchCounters>>>>;

/// LB7: common/listener/listener_udp.go:221-229 `UDPReadDiagnostics`.
pub fn udp_read_diagnostics(slot: &UdpBatchSlot) -> Option<OobPacketBatchReadDiagnostics> {
    let counters = slot.lock().unwrap_or_else(|p| p.into_inner()).clone();
    counters.map(|c| c.snapshot())
}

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

/// L11u1-L11u3: common/listener/listener_udp.go:140-167. `handle` is `oobPacketHandler.NewPacket(buffer,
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
    batch: UdpBatchSlot,
}

impl UdpReceiver {
    pub(crate) fn from_parts(
        fd: Arc<OwnedFd>,
        local: SocketAddr,
        shutdown: Arc<AtomicBool>,
        batch: UdpBatchSlot,
    ) -> Self {
        Self { fd, local, shutdown, batch }
    }

    /// Over a bound datagram socket (tests).
    pub fn new(fd: OwnedFd, local: SocketAddr) -> Self {
        Self::from_parts(Arc::new(fd), local, Arc::new(AtomicBool::new(false)), UdpBatchSlot::default())
    }

    /// LB7: the listener's batch slot (shared with the listener that made this receiver).
    /// Test-only, behind the same gate as `ProdListener::udp_from_bound` (M-204-1): product code
    /// publishes the slot through the batch read loop and reads it through `udp_read_diagnostics`.
    #[cfg(any(test, feature = "test-listener"))]
    pub fn batch_slot(&self) -> UdpBatchSlot {
        self.batch.clone()
    }

    /// The bound address (LB6 error text).
    pub fn local(&self) -> SocketAddr {
        self.local
    }

    /// R26 ②a: the descriptor and shutdown mark a batch reader reads through
    /// (`udpio.NewOOBPacketBatchReadWaiter(l.udpConn, ...)`, common/listener/listener_udp.go:135 at 8fcc403).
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

/// LB6: the `*net.OpError` network of `local` (as L11u4).
fn op_network(local: SocketAddr) -> &'static str {
    if local.ip() == IpAddr::V4(Ipv4Addr::UNSPECIFIED) {
        "udp4"
    } else {
        "udp"
    }
}

/// LB6: the text `loopUDPInOOBBatch` logs for a failed wait.
pub fn batch_failure_text(local: SocketAddr, e: BatchReadError) -> String {
    match e {
        BatchReadError::Closed | BatchReadError::Timeout => {
            format!("raw-read {} {local}: {}", op_network(local), e.text())
        }
        other => other.text(),
    }
}

/// The wait `loopUDPInOOBBatch` drives (`udpio.OOBPacketBatchReadWaiter`).
pub trait OobBatchSource {
    /// `WaitReadOOBPackets`
    fn wait(&mut self) -> Result<OobPacketBatch, BatchReadError>;
    /// `Diagnostics().FullBatches`
    fn full_batches(&self) -> u64;
}

impl OobBatchSource for OobPacketBatchReader {
    fn wait(&mut self) -> Result<OobPacketBatch, BatchReadError> {
        self.wait_read_oob_packets()
    }
    fn full_batches(&self) -> u64 {
        self.diagnostics().full_batches
    }
}

/// LB3: common/listener/listener_udp.go:245 — the batch filled the configured size, or the reader counted a full
/// window while producing it.
pub fn is_full_batch(len: usize, batch_size: usize, full_before: u64, full_after: u64) -> bool {
    len >= batch_size || full_after > full_before
}

/// LB3-LB6: common/listener/listener_udp.go:231-251 `loopUDPInOOBBatch`. `handle` is
/// `NewOOBPacketBatch(buffers, oobs, sources)`; `yield_now` the `runtime.Gosched` after a full
/// batch.
pub fn udp_batch_read_loop(
    source: &mut dyn OobBatchSource,
    socket: &dyn OobReadSocket,
    local: SocketAddr,
    log: &mut dyn FnMut(String),
    handle: &mut dyn FnMut(OobPacketBatch),
    yield_now: &mut dyn FnMut(),
) {
    let batch_size = DEFAULT_PACKET_READ_BATCH_SIZE;
    loop {
        let before = source.full_batches();
        match source.wait() {
            Ok(batch) => {
                let full = is_full_batch(batch.len(), batch_size, before, source.full_batches());
                handle(batch);
                if full {
                    yield_now();
                }
            }
            Err(e) => {
                if socket.is_shut_down() && e.is_closed() {
                    return;
                }
                socket.close();
                log(format!("UDP listener closed: {}", batch_failure_text(local, e)));
                return;
            }
        }
    }
}

/// LB1/LB2: common/listener/listener_udp.go:131-152 `loopUDPIn` over `receiver`. `batch` is the handler's
/// `NewOOBPacketBatch` when it has the batch interface; `reader` the batch reader the caller
/// made for it (`None`: not created). Without either, the single-read loop runs with `single`.
pub fn udp_in_loop(
    receiver: &UdpReceiver,
    reader: Option<OobPacketBatchReader>,
    log: &mut dyn FnMut(String),
    single: &mut dyn FnMut(&[u8], &[u8], SocketAddr),
    batch: Option<&mut dyn FnMut(OobPacketBatch)>,
) {
    if let (Some(handle), Some(mut reader)) = (batch, reader) {
        reader.initialize_read_waiter(ReadWaitOptions { batch_size: DEFAULT_PACKET_READ_BATCH_SIZE, mtu: 0 });
        *receiver.batch.lock().unwrap_or_else(|p| p.into_inner()) = Some(reader.counters());
        udp_batch_read_loop(&mut reader, receiver, receiver.local, log, handle, &mut std::thread::yield_now);
        return;
    }
    udp_read_loop(receiver, log, single);
}

/// LB1: `udpio.NewOOBPacketBatchReadWaiter(l.udpConn, 1024)` (common/listener/listener_udp.go:135).
pub fn new_listener_batch_reader(receiver: &UdpReceiver) -> Option<OobPacketBatchReader> {
    OobPacketBatchReader::for_receiver(receiver, UDP_OOB_BUFFER)
}

/// LB1/LB2: `go l.loopUDPIn()` for a handler with the batch interface (`batch`, with `single` its
/// `NewPacket` for the fallback), on its own thread.
pub fn spawn_udp_in_loop(
    receiver: UdpReceiver,
    mut log: impl FnMut(String) + Send + 'static,
    mut single: impl FnMut(&[u8], &[u8], SocketAddr) + Send + 'static,
    mut batch: impl FnMut(OobPacketBatch) + Send + 'static,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new().name("tc-udp-read".into()).spawn(move || {
        let reader = new_listener_batch_reader(&receiver);
        udp_in_loop(&receiver, reader, &mut log, &mut single, Some(&mut batch));
    })
}

#[cfg(test)]
#[path = "tc_udp_loop_tests.rs"]
mod tests;
