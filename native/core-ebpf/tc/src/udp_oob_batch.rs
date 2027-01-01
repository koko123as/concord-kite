//! R26 ②a: the batched UDP reader / writer with per-packet control messages (sing-box 8fcc403
//! `common/udpio/oob_batch.go` and `oob_batch_linux.go`, with `write_error.go`'s
//! `DatagramWriteDrops`). One `recvmmsg` returns up to a window of datagrams with their ancillary
//! data (original destination, `IP_PKTINFO`, UDP GRO segment size, `SO_RXQ_OVFL`); kernel UDP GRO
//! super-packets are split back into datagrams; the reader keeps lock-free counters that the
//! listener reports as the `udp.receive` diagnostics entry. One test each in
//! `udp_oob_batch_tests.rs`:
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | OB1 | the 13-field diagnostics snapshot, read without a lock | oob_batch.go:22-39, oob_batch_linux.go:367-383 |
//! | OB2 | creation: no reader for `oobSize <= 0`; `UDP_GRO=1` sets `gro` only on success; `SO_RXQ_OVFL=1` errors ignored; `SO_RCVBUF` read (0 on error) | oob_batch_linux.go:69-84 |
//! | OB3 | `InitializeReadWaiter`: pending buffers released; batch size <= 0 is 1; window `min(4, batch)` | :86-96 |
//! | OB4 | each read fills every slot's name / iovec (the buffer's free capacity) / control and calls `recvmmsg` once | :96-117 |
//! | OB5 | EINTR retried; EAGAIN hands back to the wait; anything else is `raw read: recvmmsg: <errno>` | :115-136, :224 |
//! | OB6 | `recvmmsg` returning 0 is `io.EOF` | :137-141, :221-222 |
//! | OB7 | a `MSG_TRUNC` / `MSG_CTRUNC` message is dropped and counted as truncated; the rest of the batch goes on | :145-150 |
//! | OB8 | per-packet oob `control[:min(controllen, len)]`; invalid control messages drop the packet (truncated) | :154-161 |
//! | OB9 | a non-zero `SO_RXQ_OVFL` stores the latest kernel drop count | :162-164 |
//! | OB10 | the source is `SocksaddrFromRawSockaddrAny` (4in6 unwrapped) | :165; sing metadata/addr_unix.go:53-55 |
//! | OB11 | per-batch counters; full window → full batch (+ `lastFullBatch`), else partial; max batch | :142-192 |
//! | OB12 | a batch that kept nothing waits again, yielding once after a full batch | :193-198, :226-232 |
//! | OB13 | `adaptWindow`: double after a full window (capped); halve (floor 4) after `read*4 <= window`, freeing the slots' buffers past it | :245-257 |
//! | OB14 | `sizeWindow` / `resizeKeep` keep existing slots; new control slots get `oobSize` bytes | :259-279 |
//! | OB15 | read buffer: 65535 with GRO and no MTU, else `NewPacketBuffer` (MTU, or 16 KiB) | :281-286; sing network/direct.go:84-101 |
//! | OB16 | `appendDatagrams`: one datagram (a GRO buffer compacted) or `ceil(len/seg)` segments sharing oob and source | :288-334 |
//! | OB17 | `udpAncillaryReadInfo` | :336-365 |
//! | OB18 | `WaitReadOOBPackets` before initialization is `os.ErrInvalid`; returned buffers belong to the caller | :204-240 |
//! | OB19 | `DatagramWriteDrops.Add` / text | write_error.go:14-42 |
//! | OB20 | `writeMMsgBatch` | oob_batch_linux.go:492-524 |
//! | OB21 | `WriteOOBPacketBatch` (argument check, per-packet name / oob / iovec, drops joined) | :430-484; sing metadata/addr_linux.go:11-25 |
//! | OB22 | the `mmsghdr` ABI | :32-35 |
//! | G1-G8 | `datagramBatchOffload.sendWith`: UDP_SEGMENT grouping of the pending datagrams, fallback to the plain batch | batch_offload_linux.go:59-138 (e04d310) |
//! | G9 | `validMessageControl` | batch_offload_linux.go:36-53 |
//! | G10 | the writer's offload starts disabled iff `disableGSO`; it sends every `sendmmsg` window through the offload | oob_batch_linux.go:393-424, :486-490 |
//! | G11 | `udpgso.Disabled`: process-wide `SING_BOX_DISABLE_GSO`, then the per-writer option | sing-box common/udpgso/gso.go:9-13 |
//!
//! Deviations (decision + NetProxy + reason, 推断 where marked):
//! - D1: the listener sockets here are blocking (L11u5 wakes them with `shutdown`), so `recvmmsg`
//!   runs with `MSG_WAITFORONE`: block for one datagram, then take what is queued, which is what a
//!   non-blocking fd plus netpoll gives Go. EAGAIN can then only come from `SO_RCVTIMEO` and reads
//!   as Go's deadline error (`i/o timeout`). Once the shutdown mark is set a read is
//!   `net.ErrClosed` (as L11u5). NetProxy ships upstream's reader unchanged; only the wait differs.
//! - D2: Go returns unused slot buffers to `sync.Pool` after each wait; here they stay in their
//!   slots for the next read (the same reuse), and so does a GRO slot buffer after its compacted
//!   copy. A shrinking window still frees the buffers past it (OB13).
//! - D3: the oob of each packet is returned as a copy (Go returns a view into the control slot,
//!   valid until the next wait).
//! - D4: `ReadWaitOptions` carries only `BatchSize` and `MTU`; the listener sets neither headroom
//!   nor read overhead on this path.
//! - D5 (retired, r27-c3): the writer now ports e04d310 `batch_offload_linux.go` (UDP_SEGMENT
//!   grouping, G1-G10). NetProxy's shipped core creates every reply writer with
//!   `udpgso.Disabled(nil)` (listener.go:162, udp_reply_socket_pool.go:81), i.e. GSO on unless
//!   `SING_BOX_DISABLE_GSO` is set, so plain `sendmmsg` was a deviation. The TC / shared reply
//!   paths still send one datagram per call (udp-nat `tc_packet_writer`, ext `shared_udp`,
//!   review §193 / SH9); wiring them onto this writer is separate work.

use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use crate::tc_listeners::unwrap_socket_addr;
use crate::tc_udp_loop::{source_of, UdpReceiver, UDP_READ_BUFFER};

/// oob_batch_linux.go:25
pub const UDP_GRO_RECEIVE_BUFFER_SIZE: usize = 65535;
/// oob_batch_linux.go:30
pub const INITIAL_OOB_READ_WINDOW: usize = 4;
/// sing common/bufio/copy.go:19 `DefaultPacketReadBatchSize`
pub const DEFAULT_PACKET_READ_BATCH_SIZE: usize = 64;
/// linux/udp.h
pub const UDP_SEGMENT: i32 = 103;
/// linux/udp.h
pub const UDP_GRO: i32 = 104;
/// asm-generic/socket.h
pub const SO_RXQ_OVFL: i32 = 40;

fn cmsg_align(n: usize) -> usize {
    let a = std::mem::size_of::<usize>();
    (n + a - 1) & !(a - 1)
}

/// `unix.CmsgLen` (kernel ABI: `size_t cmsg_len; int level; int type;`, aligned to `long`).
pub fn cmsg_len(data: usize) -> usize {
    cmsg_align(std::mem::size_of::<usize>() + 8) + data
}

/// `unix.CmsgSpace`
pub fn cmsg_space(data: usize) -> usize {
    cmsg_align(std::mem::size_of::<usize>() + 8) + cmsg_align(data)
}

/// `(cmsg_len, level, type)` of the control message at the start of `control`.
fn cmsg_header(control: &[u8]) -> (usize, i32, i32) {
    let w = std::mem::size_of::<usize>();
    let mut len = [0u8; std::mem::size_of::<usize>()];
    len.copy_from_slice(&control[..w]);
    let level = i32::from_ne_bytes(control[w..w + 4].try_into().unwrap());
    let kind = i32::from_ne_bytes(control[w + 4..w + 8].try_into().unwrap());
    (usize::from_ne_bytes(len), level, kind)
}

/// One control message `(level, type, data)` in the kernel layout (tests and callers building oob).
pub fn marshal_cmsg(level: i32, kind: i32, data: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; cmsg_space(data.len())];
    let w = std::mem::size_of::<usize>();
    out[..w].copy_from_slice(&cmsg_len(data.len()).to_ne_bytes());
    out[w..w + 4].copy_from_slice(&level.to_ne_bytes());
    out[w + 4..w + 8].copy_from_slice(&kind.to_ne_bytes());
    let start = cmsg_len(0);
    out[start..start + data.len()].copy_from_slice(data);
    out
}

/// OB17: oob_batch_linux.go:336-365 `udpAncillaryReadInfo`: `(segment size, overflow, valid)`.
pub fn udp_ancillary_read_info(mut control: &[u8], gro_enabled: bool) -> (usize, u32, bool) {
    let mut segment_size = 0usize;
    let mut overflow = 0u32;
    let header = cmsg_len(0);
    while control.len() >= header {
        let (length, level, kind) = cmsg_header(control);
        if length < header || length > control.len() {
            return (0, 0, false);
        }
        if gro_enabled && level == libc::IPPROTO_UDP && kind == UDP_GRO {
            if length < cmsg_len(4) {
                return (0, 0, false);
            }
            let v = u32::from_ne_bytes(control[header..header + 4].try_into().unwrap());
            if v == 0 || v > 65535 {
                return (0, 0, false);
            }
            segment_size = v as usize;
        } else if level == libc::SOL_SOCKET && kind == SO_RXQ_OVFL {
            if length < cmsg_len(4) {
                return (0, 0, false);
            }
            overflow = u32::from_ne_bytes(control[header..header + 4].try_into().unwrap());
        }
        let space = cmsg_space(length - header);
        if space > control.len() {
            break;
        }
        control = &control[space..];
    }
    (segment_size, overflow, true)
}

/// sing `N.ReadWaitOptions`, the fields this path uses (D4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReadWaitOptions {
    pub batch_size: usize,
    pub mtu: usize,
}

impl ReadWaitOptions {
    /// sing network/direct.go:84-101 `NewPacketBuffer` size (no headroom / read overhead, D4).
    pub fn packet_buffer_size(&self) -> usize {
        if self.mtu > 0 {
            self.mtu.max(1)
        } else {
            UDP_READ_BUFFER
        }
    }
}

/// OB1: oob_batch.go:22-39 `OOBPacketBatchReadDiagnostics`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OobPacketBatchReadDiagnostics {
    pub gro_enabled: bool,
    pub batch_size: usize,
    pub read_buffer: i64,
    pub kernel_drops: u64,
    pub read_batches: u64,
    pub full_batches: u64,
    pub max_batch: u64,
    pub partial_batches: u64,
    pub received_messages: u64,
    pub datagrams: u64,
    pub gro_packets: u64,
    pub gro_segments: u64,
    pub truncated: u64,
}

/// The reader's counters, shared with whoever reports them (`Listener.UDPReadDiagnostics`).
#[derive(Debug, Default)]
pub struct OobPacketBatchCounters {
    gro: AtomicBool,
    batch_size: AtomicUsize,
    read_buffer: AtomicI64,
    kernel_drops: AtomicU64,
    read_batches: AtomicU64,
    full_batches: AtomicU64,
    max_batch: AtomicU64,
    partial_batches: AtomicU64,
    received_messages: AtomicU64,
    datagrams: AtomicU64,
    gro_packets: AtomicU64,
    gro_segments: AtomicU64,
    truncated: AtomicU64,
}

impl OobPacketBatchCounters {
    /// OB1: oob_batch_linux.go:367-383 `Diagnostics`.
    pub fn snapshot(&self) -> OobPacketBatchReadDiagnostics {
        let r = Ordering::Relaxed;
        OobPacketBatchReadDiagnostics {
            gro_enabled: self.gro.load(r),
            batch_size: self.batch_size.load(r),
            read_buffer: self.read_buffer.load(r),
            kernel_drops: self.kernel_drops.load(r),
            read_batches: self.read_batches.load(r),
            full_batches: self.full_batches.load(r),
            max_batch: self.max_batch.load(r),
            partial_batches: self.partial_batches.load(r),
            received_messages: self.received_messages.load(r),
            datagrams: self.datagrams.load(r),
            gro_packets: self.gro_packets.load(r),
            gro_segments: self.gro_segments.load(r),
            truncated: self.truncated.load(r),
        }
    }

    /// OB11: oob_batch_linux.go:187-192, the max-batch CAS loop.
    pub fn observe_batch(&self, read: u64) {
        self.max_batch.fetch_max(read, Ordering::Relaxed);
    }
}

/// A failed batch read (OB5, OB6, OB18, D1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatchReadError {
    /// `net.ErrClosed` (the listener's shutdown mark, D1)
    Closed,
    /// `io.EOF` (OB6)
    Eof,
    /// `os.ErrInvalid` (OB18)
    Invalid,
    /// `os.ErrDeadlineExceeded` (EAGAIN under `SO_RCVTIMEO`, D1)
    Timeout,
    /// `E.Cause(os.NewSyscallError("recvmmsg", errno), "raw read")` (OB5)
    Errno(i32),
}

impl BatchReadError {
    /// The Go error text.
    pub fn text(&self) -> String {
        match self {
            Self::Closed => "use of closed network connection".into(),
            Self::Eof => "EOF".into(),
            Self::Invalid => "invalid argument".into(),
            Self::Timeout => "i/o timeout".into(),
            Self::Errno(e) => format!("raw read: recvmmsg: {}", crate::error::KernelError::errno(*e).message),
        }
    }

    /// `E.IsClosed` (sing common/exceptions/error.go:54-67)
    pub fn is_closed(&self) -> bool {
        matches!(
            self,
            Self::Closed
                | Self::Eof
                | Self::Errno(libc::ECONNRESET)
                | Self::Errno(libc::EPIPE)
                | Self::Errno(libc::ENOTCONN)
        )
    }
}

/// What `recvmmsg` reported for one message (OB7-OB10 input).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecvResult {
    pub msg_len: usize,
    pub flags: i32,
    pub controllen: usize,
    pub source: SocketAddr,
}

/// One batch handed to the caller: `buffers[i]` came from `sources[i]` with `oobs[i]`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OobPacketBatch {
    pub buffers: Vec<Vec<u8>>,
    pub oobs: Vec<Vec<u8>>,
    pub sources: Vec<SocketAddr>,
}

impl OobPacketBatch {
    pub fn len(&self) -> usize {
        self.buffers.len()
    }
    pub fn is_empty(&self) -> bool {
        self.buffers.is_empty()
    }
}

/// oob_batch_linux.go:37-67 `oobPacketBatchReadWaiter`.
pub struct OobPacketBatchReader {
    fd: Option<Arc<OwnedFd>>,
    shutdown: Arc<AtomicBool>,
    gro: bool,
    read_err: Option<BatchReadError>,
    read_n: usize,
    last_full_batch: bool,
    oob_size: usize,
    initialized: bool,
    returned: OobPacketBatch,
    buffers: Vec<Option<Vec<u8>>>,
    control: Vec<Vec<u8>>,
    names: Vec<libc::sockaddr_storage>,
    iovecs: Vec<libc::iovec>,
    messages: Vec<libc::mmsghdr>,
    options: ReadWaitOptions,
    batch_size: usize,
    window: usize,
    counters: Arc<OobPacketBatchCounters>,
}

// SAFETY: the raw pointers in `iovecs` / `messages` point into this reader's own vectors and are
// rewritten before every `recvmmsg`; they are never dereferenced outside that call.
unsafe impl Send for OobPacketBatchReader {}

fn set_int(fd: i32, level: i32, name: i32, value: i32) -> bool {
    // SAFETY: setsockopt with a c_int value on a descriptor the caller owns.
    unsafe {
        libc::setsockopt(fd, level, name, (&value as *const i32).cast(), std::mem::size_of::<i32>() as libc::socklen_t)
            == 0
    }
}

fn get_int(fd: i32, level: i32, name: i32) -> Option<i32> {
    let mut value: i32 = 0;
    let mut len = std::mem::size_of::<i32>() as libc::socklen_t;
    // SAFETY: getsockopt into a c_int.
    let rc = unsafe { libc::getsockopt(fd, level, name, (&mut value as *mut i32).cast(), &mut len) };
    (rc == 0).then_some(value)
}

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

impl OobPacketBatchReader {
    /// OB2: oob_batch_linux.go:69-84 `newOOBPacketBatchReadWaiter` (oob_batch.go:50-52).
    pub fn new(fd: Arc<OwnedFd>, shutdown: Arc<AtomicBool>, oob_size: usize) -> Option<Self> {
        if oob_size == 0 {
            return None;
        }
        let raw = fd.as_raw_fd();
        let mut reader = Self::detached(oob_size);
        reader.gro = set_int(raw, libc::IPPROTO_UDP, UDP_GRO, 1);
        let _ = set_int(raw, libc::SOL_SOCKET, SO_RXQ_OVFL, 1);
        let read_buffer = get_int(raw, libc::SOL_SOCKET, libc::SO_RCVBUF).unwrap_or(0);
        reader.counters.gro.store(reader.gro, Ordering::Relaxed);
        reader.counters.read_buffer.store(read_buffer as i64, Ordering::Relaxed);
        reader.fd = Some(fd);
        reader.shutdown = shutdown;
        Some(reader)
    }

    /// OB2 over a listener's read side.
    pub fn for_receiver(receiver: &UdpReceiver, oob_size: usize) -> Option<Self> {
        let (fd, shutdown) = receiver.batch_parts();
        Self::new(fd, shutdown, oob_size)
    }

    /// A reader with no socket (the window / segmentation logic alone; tests).
    pub fn detached(oob_size: usize) -> Self {
        Self {
            fd: None,
            shutdown: Arc::new(AtomicBool::new(false)),
            gro: false,
            read_err: None,
            read_n: 0,
            last_full_batch: false,
            oob_size,
            initialized: false,
            returned: OobPacketBatch::default(),
            buffers: Vec::new(),
            control: Vec::new(),
            names: Vec::new(),
            iovecs: Vec::new(),
            messages: Vec::new(),
            options: ReadWaitOptions::default(),
            batch_size: 0,
            window: 0,
            counters: Arc::new(OobPacketBatchCounters::default()),
        }
    }

    /// OB2: `w.gro` (tests turn it off to read the plain path).
    pub fn set_gro(&mut self, gro: bool) {
        self.gro = gro;
        self.counters.gro.store(gro, Ordering::Relaxed);
    }

    pub fn window(&self) -> usize {
        self.window
    }

    /// The slots holding a buffer (tests).
    pub fn allocated(&self) -> usize {
        self.buffers.iter().filter(|b| b.is_some()).count()
    }

    /// The slot vector lengths `(buffers, messages, control)` (tests).
    pub fn slot_lengths(&self) -> (usize, usize, usize) {
        (self.buffers.len(), self.messages.len(), self.control.len())
    }

    /// OB1
    pub fn diagnostics(&self) -> OobPacketBatchReadDiagnostics {
        self.counters.snapshot()
    }

    /// OB1: the counters, for a reporter on another thread.
    pub fn counters(&self) -> Arc<OobPacketBatchCounters> {
        self.counters.clone()
    }

    /// OB3: oob_batch_linux.go:86-96 `InitializeReadWaiter`.
    pub fn initialize_read_waiter(&mut self, mut options: ReadWaitOptions) -> bool {
        self.release_buffers();
        if options.batch_size == 0 {
            options.batch_size = 1;
        }
        self.options = options;
        self.batch_size = options.batch_size;
        self.counters.batch_size.store(options.batch_size, Ordering::Relaxed);
        self.window = INITIAL_OOB_READ_WINDOW.min(options.batch_size);
        self.buffers.clear();
        self.control.clear();
        self.names.clear();
        self.iovecs.clear();
        self.messages.clear();
        self.size_window();
        self.initialized = true;
        true
    }

    /// Set the batch size and window directly (Go tests build the struct by hand).
    pub fn set_window_for_test(&mut self, batch_size: usize, window: usize) {
        self.batch_size = batch_size;
        self.window = window;
        self.size_window();
    }

    /// OB14: oob_batch_linux.go:259-279 `sizeWindow` / `resizeKeep`.
    fn size_window(&mut self) {
        let w = self.window;
        self.buffers.resize_with(w, || None);
        // SAFETY: an all-zero sockaddr_storage / iovec / mmsghdr is a valid value.
        self.names.resize_with(w, || unsafe { std::mem::zeroed() });
        self.iovecs.resize_with(w, || unsafe { std::mem::zeroed() });
        self.messages.resize_with(w, || unsafe { std::mem::zeroed() });
        let size = self.oob_size;
        self.control.resize_with(w, || vec![0u8; size]);
    }

    /// OB13: oob_batch_linux.go:245-257 `adaptWindow`.
    pub fn adapt_window(&mut self, read: usize) {
        if read == self.window && self.window < self.batch_size {
            self.window = (self.window * 2).min(self.batch_size);
            self.size_window();
        } else if read * 4 <= self.window && self.window > INITIAL_OOB_READ_WINDOW {
            let shrunk = (self.window / 2).max(INITIAL_OOB_READ_WINDOW);
            for slot in &mut self.buffers[shrunk..self.window] {
                *slot = None;
            }
            self.window = shrunk;
            self.size_window();
        }
    }

    /// OB15: oob_batch_linux.go:281-286 `newReadBuffer` (capacity; the length is what was read).
    pub fn read_buffer_size(&self) -> usize {
        if self.gro && self.options.mtu == 0 {
            UDP_GRO_RECEIVE_BUFFER_SIZE
        } else {
            self.options.packet_buffer_size()
        }
    }

    fn push(&mut self, buffer: Vec<u8>, oob: &[u8], source: SocketAddr) {
        self.returned.buffers.push(buffer);
        self.returned.oobs.push(oob.to_vec());
        self.returned.sources.push(source);
    }

    /// OB16: oob_batch_linux.go:288-334 `appendDatagrams`: the datagram count, and the slot
    /// buffer to keep for the next read (D2) when the datagrams were copied out of it.
    pub fn append_datagrams(
        &mut self,
        mut buffer: Vec<u8>,
        oob: &[u8],
        source: SocketAddr,
        segment_size: usize,
    ) -> (u64, Option<Vec<u8>>) {
        let length = buffer.len();
        let release_gro_buffer = self.gro && self.options.mtu == 0;
        if segment_size == 0 || segment_size >= length {
            if release_gro_buffer {
                let compact = buffer.clone();
                self.push(compact, oob, source);
                buffer.clear();
                return (1, Some(buffer));
            }
            self.push(buffer, oob, source);
            return (1, None);
        }
        let segment_count = length.div_ceil(segment_size) as u64;
        let rest: Vec<Vec<u8>> = buffer[segment_size..].chunks(segment_size).map(|c| c.to_vec()).collect();
        if release_gro_buffer {
            let first = buffer[..segment_size].to_vec();
            self.push(first, oob, source);
            for segment in rest {
                self.push(segment, oob, source);
            }
            buffer.clear();
            return (segment_count, Some(buffer));
        }
        buffer.truncate(segment_size);
        self.push(buffer, oob, source);
        for segment in rest {
            self.push(segment, oob, source);
        }
        (segment_count, None)
    }

    /// OB7-OB13: oob_batch_linux.go:142-198, the part of `readFunc` after `recvmmsg` returned
    /// `results.len() > 0` messages whose payloads sit in the first slots' buffers.
    pub fn complete_batch(&mut self, results: &[RecvResult]) {
        let raw_n = results.len();
        let (mut datagrams, mut gro_packets, mut gro_segments, mut truncated) = (0u64, 0u64, 0u64, 0u64);
        for (index, result) in results.iter().enumerate() {
            if result.flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0 {
                truncated += 1;
                if let Some(b) = self.buffers[index].as_mut() {
                    b.clear();
                }
                continue;
            }
            let Some(mut buffer) = self.buffers[index].take() else { continue };
            // SAFETY: the kernel wrote `msg_len` bytes into the buffer's spare capacity (OB4);
            // a fake result never exceeds the capacity (clamped).
            let len = result.msg_len.min(buffer.capacity());
            unsafe { buffer.set_len(len) };
            let oob_len = result.controllen.min(self.control[index].len());
            let oob = self.control[index][..oob_len].to_vec();
            let (segment_size, overflow, valid) = udp_ancillary_read_info(&oob, self.gro);
            if !valid {
                truncated += 1;
                buffer.clear();
                self.buffers[index] = Some(buffer);
                continue;
            }
            if overflow != 0 {
                self.counters.kernel_drops.store(overflow as u64, Ordering::Relaxed);
            }
            let (segments, keep) = self.append_datagrams(buffer, &oob, unwrap_socket_addr(result.source), segment_size);
            self.buffers[index] = keep;
            datagrams += segments;
            if segments > 1 {
                gro_packets += 1;
                gro_segments += segments;
            }
        }
        let c = &self.counters;
        let r = Ordering::Relaxed;
        c.read_batches.fetch_add(1, r);
        c.received_messages.fetch_add(raw_n as u64, r);
        c.datagrams.fetch_add(datagrams, r);
        c.gro_packets.fetch_add(gro_packets, r);
        c.gro_segments.fetch_add(gro_segments, r);
        c.truncated.fetch_add(truncated, r);
        if raw_n == self.messages.len() {
            c.full_batches.fetch_add(1, r);
            self.last_full_batch = true;
        } else {
            c.partial_batches.fetch_add(1, r);
            self.last_full_batch = false;
        }
        self.adapt_window(raw_n);
        self.counters.observe_batch(raw_n as u64);
        self.read_n = self.returned.buffers.len();
    }

    /// OB4-OB6: one `readFunc` call. `false`: EAGAIN (hand back to the wait).
    fn read_once(&mut self, fd: i32) -> bool {
        let size = self.read_buffer_size();
        for index in 0..self.messages.len() {
            let buffer = self.buffers[index].get_or_insert_with(|| Vec::with_capacity(size));
            buffer.clear();
            // SAFETY: an all-zero sockaddr_storage / mmsghdr is valid.
            self.names[index] = unsafe { std::mem::zeroed() };
            self.iovecs[index] = libc::iovec { iov_base: buffer.as_mut_ptr().cast(), iov_len: buffer.capacity() };
            self.messages[index] = unsafe { std::mem::zeroed() };
            let hdr = &mut self.messages[index].msg_hdr;
            hdr.msg_name = (&mut self.names[index] as *mut libc::sockaddr_storage).cast();
            hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            hdr.msg_iov = &mut self.iovecs[index];
            hdr.msg_iovlen = 1 as _;
            hdr.msg_control = self.control[index].as_mut_ptr().cast();
            hdr.msg_controllen = self.control[index].len() as _;
        }
        let raw_n = loop {
            // SAFETY: every message points at live buffers of the lengths given (above).
            let n = unsafe {
                libc::recvmmsg(
                    fd,
                    self.messages.as_mut_ptr(),
                    self.messages.len() as _,
                    (libc::MSG_WAITFORONE | libc::MSG_CMSG_CLOEXEC) as _,
                    std::ptr::null_mut(),
                )
            };
            if n >= 0 {
                self.read_err = None;
                break n as usize;
            }
            match errno() {
                libc::EINTR => continue,
                libc::EAGAIN => return false,
                #[allow(unreachable_patterns)]
                libc::EWOULDBLOCK => return false,
                e => {
                    self.read_err = Some(BatchReadError::Errno(e));
                    self.read_n = 0;
                    return true;
                }
            }
        };
        if raw_n == 0 {
            self.read_n = 0;
            self.read_err = Some(BatchReadError::Eof);
            return true;
        }
        let results: Vec<RecvResult> = self.messages[..raw_n]
            .iter()
            .zip(&self.names)
            .map(|(m, name)| RecvResult {
                msg_len: m.msg_len as usize,
                flags: m.msg_hdr.msg_flags,
                controllen: m.msg_hdr.msg_controllen as usize,
                source: source_of(name),
            })
            .collect();
        self.complete_batch(&results);
        true
    }

    /// `rawConn.Read(w.readFunc)` over the blocking socket (D1).
    fn raw_read(&mut self) -> Result<(), BatchReadError> {
        let Some(fd) = self.fd.clone() else { return Err(BatchReadError::Invalid) };
        if self.shutdown.load(Ordering::SeqCst) {
            return Err(BatchReadError::Closed);
        }
        let done = self.read_once(fd.as_raw_fd());
        if self.shutdown.load(Ordering::SeqCst) {
            // woken by Close, L11u5: a shut-down socket's empty read counts as one 0-length
            // message (not `recvmmsg` returning 0, so OB6's EOF is not reached on Linux; 推断
            // from net/socket.c do_recvmmsg, test ob6), and the listener's mark decides
            self.read_err = None;
            self.returned = OobPacketBatch::default();
            self.read_n = 0;
            return Err(BatchReadError::Closed);
        }
        if !done {
            return Err(BatchReadError::Timeout);
        }
        Ok(())
    }

    /// OB12, OB18: oob_batch_linux.go:204-240 `WaitReadOOBPackets`.
    pub fn wait_read_oob_packets(&mut self) -> Result<OobPacketBatch, BatchReadError> {
        if !self.initialized {
            return Err(BatchReadError::Invalid);
        }
        self.returned = OobPacketBatch::default();
        loop {
            self.raw_read()?;
            if let Some(e) = self.read_err.take() {
                self.read_n = 0;
                return Err(e);
            }
            if self.read_n == 0 {
                if self.last_full_batch {
                    self.last_full_batch = false;
                    std::thread::yield_now();
                }
                continue;
            }
            break;
        }
        self.read_n = 0;
        Ok(std::mem::take(&mut self.returned))
    }

    /// oob_batch_linux.go:385-391 `releaseBuffers`.
    pub fn release_buffers(&mut self) {
        for slot in &mut self.buffers {
            *slot = None;
        }
        self.read_n = 0;
    }

    /// OB16 input for tests: put `payload` in slot `index` as if `recvmmsg` had written it.
    pub fn fill_slot_for_test(&mut self, index: usize, payload: &[u8], oob: &[u8]) {
        let size = self.read_buffer_size().max(payload.len());
        let buffer = self.buffers[index].get_or_insert_with(|| Vec::with_capacity(size));
        buffer.clear();
        buffer.extend_from_slice(payload);
        self.control[index][..oob.len()].copy_from_slice(oob);
    }

    /// Take the batch `complete_batch` left (tests).
    pub fn take_returned(&mut self) -> OobPacketBatch {
        self.read_n = 0;
        std::mem::take(&mut self.returned)
    }
}

/// OB19: write_error.go:14-42 `DatagramWriteDrops`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DatagramWriteDrops {
    pub busy: usize,
    pub too_large: usize,
}

impl DatagramWriteDrops {
    /// write_error.go:25-35 `Add` (`N.IsPacketTooBig` is EMSGSIZE, sing network/packet_errno_posix.go:7).
    pub fn add(&mut self, errno: i32) -> bool {
        match errno {
            libc::EMSGSIZE => self.too_large += 1,
            libc::ENOBUFS | libc::ENOMEM => self.busy += 1,
            _ => return false,
        }
        true
    }

    /// write_error.go:19-21
    pub fn text(&self) -> String {
        format!("UDP write drops: busy={}, too_large={}", self.busy, self.too_large)
    }

    /// write_error.go:37-42 `Err`
    pub fn is_empty(&self) -> bool {
        self.busy == 0 && self.too_large == 0
    }
}

/// OB20: oob_batch_linux.go:492-524 `writeMMsgBatch`: `(errno, done)`; `send` is `sendmmsg` over
/// the pending messages, `(written, errno)` with `written` 0 on error.
pub fn write_mmsg_batch<M>(
    pending: &mut &[M],
    drops: &mut DatagramWriteDrops,
    send: &mut dyn FnMut(&[M]) -> (usize, i32),
) -> (i32, bool) {
    while !pending.is_empty() {
        let (written, errno) = send(*pending);
        if written > 0 {
            if written > pending.len() {
                return (libc::EIO, true);
            }
            *pending = &pending[written..];
        }
        match errno {
            0 => {}
            libc::EINTR => continue,
            libc::EAGAIN => return (0, false),
            #[allow(unreachable_patterns)]
            libc::EWOULDBLOCK => return (0, false),
            e => {
                if drops.add(e) {
                    *pending = &pending[1..];
                    continue;
                }
                return (e, true);
            }
        }
        if written == 0 {
            return (libc::EIO, true);
        }
    }
    (0, true)
}

/// OB21: sing metadata/addr_linux.go:11-25 `AddrPortToRawSockaddr` (`forceInet6` maps IPv4).
pub fn socket_addr_to_raw(addr: SocketAddr, force_inet6: bool) -> (libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: an all-zero sockaddr_storage is valid; the casts write within it.
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    match (addr.ip(), force_inet6) {
        (IpAddr::V4(v4), false) => {
            let sin = unsafe { &mut *(&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in>() };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_port = addr.port().to_be();
            sin.sin_addr = libc::in_addr { s_addr: u32::from(v4).to_be() };
            (storage, std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t)
        }
        (ip, _) => {
            let v6 = match ip {
                IpAddr::V4(v4) => v4.to_ipv6_mapped(),
                IpAddr::V6(v6) => v6,
            };
            let sin6 = unsafe { &mut *(&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in6>() };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_port = addr.port().to_be();
            sin6.sin6_addr = libc::in6_addr { s6_addr: v6.octets() };
            (storage, std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t)
        }
    }
}

/// batch_offload_linux.go:26-27 `offloadControlSpace`: fits IPV6_PKTINFO followed by UDP_SEGMENT.
pub const OFFLOAD_CONTROL_SPACE: usize = 64;
/// batch_offload_linux.go:80: at most 64 datagrams per UDP_SEGMENT group.
pub const OFFLOAD_MAX_SEGMENTS: usize = 64;
/// batch_offload_linux.go:82: a group's payload fits one UDP datagram (65507 bytes).
pub const OFFLOAD_MAX_PAYLOAD: usize = 65507;

/// G9: batch_offload_linux.go:36-53 `validMessageControl`: every control message has a whole
/// header, a length within the rest, and its `CmsgSpace` fits.
pub fn valid_message_control(mut control: &[u8]) -> bool {
    while !control.is_empty() {
        if control.len() < cmsg_len(0) {
            return false;
        }
        let (length, _, _) = cmsg_header(control);
        if length < cmsg_len(0) || length > control.len() {
            return false;
        }
        let space = cmsg_space(length - cmsg_len(0));
        if space > control.len() {
            return false;
        }
        control = &control[space..];
    }
    true
}

/// One pending datagram as the offload sees its `msghdr`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OffloadDatagram<'a> {
    /// `Iov.Len` when `Iovlen == 1` (an empty buffer has no iovec: `None`).
    pub iov_len: Option<usize>,
    /// The raw destination (`RawSockaddrAny` bytes), `None` for a nil `Name`.
    pub name: Option<&'a [u8]>,
    pub namelen: u32,
    /// `messageControl(header)`: empty without control data.
    pub control: &'a [u8],
}

/// One message the offload sends: `count` original datagrams from `start`; `segment_size` is the
/// UDP_SEGMENT size when `count > 1`, else 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OffloadGroup {
    pub start: usize,
    pub count: usize,
    pub segment_size: usize,
}

/// G2-G5: the grouping loop of batch_offload_linux.go:72-116 over `datagrams`.
pub fn plan_offload_groups(datagrams: &[OffloadDatagram<'_>]) -> Vec<OffloadGroup> {
    let segment_control_space = cmsg_space(2);
    let mut groups = Vec::new();
    let mut start = 0;
    while start < datagrams.len() {
        let first = datagrams[start];
        let mut end = start + 1;
        let mut segment_size = 0;
        let groupable = valid_message_control(first.control)
            && first.control.len() + segment_control_space <= OFFLOAD_CONTROL_SPACE;
        if let (true, Some(size)) = (groupable, first.iov_len.filter(|l| *l > 0)) {
            let mut length = size;
            while end < datagrams.len() && end - start < OFFLOAD_MAX_SEGMENTS {
                let next = datagrams[end];
                let next_len = match next.iov_len {
                    Some(l) if l > 0 && l <= size && length + l <= OFFLOAD_MAX_PAYLOAD => l,
                    _ => break,
                };
                if next.namelen != first.namelen {
                    break;
                }
                if let Some(name) = first.name {
                    if next.name != Some(name) {
                        break;
                    }
                }
                if next.control != first.control {
                    break;
                }
                length += next_len;
                end += 1;
                if next_len < size {
                    break;
                }
            }
            if end - start > 1 {
                segment_size = size;
            }
        }
        groups.push(OffloadGroup { start, count: end - start, segment_size });
        start = end;
    }
    groups
}

/// G5: the group's control data, batch_offload_linux.go:98-106: the first datagram's control
/// followed by a `UDP_SEGMENT` message (`IPPROTO_UDP`, native-endian u16 segment size).
pub fn offload_group_control(first_control: &[u8], segment_size: usize) -> Vec<u8> {
    let mut control = first_control.to_vec();
    control.extend(marshal_cmsg(libc::IPPROTO_UDP, UDP_SEGMENT, &(segment_size as u16).to_ne_bytes()));
    control
}

/// G1, G6-G8: batch_offload_linux.go:63-138 `sendWith`. `send_original` sends the datagrams as
/// they are; `send_grouped` sends one message per group (with each group's control from
/// [`offload_group_control`], empty for a single datagram). Both return `(sent, errno)`.
pub fn datagram_batch_offload_send(
    disabled: &mut bool,
    datagrams: &[OffloadDatagram<'_>],
    send_original: &mut dyn FnMut() -> (usize, i32),
    send_grouped: &mut dyn FnMut(&[OffloadGroup], &[Vec<u8>]) -> (usize, i32),
) -> (usize, i32) {
    if *disabled || datagrams.len() < 2 {
        return send_original();
    }
    let groups = plan_offload_groups(datagrams);
    if groups.len() == datagrams.len() {
        return send_original();
    }
    let controls: Vec<Vec<u8>> =
        groups
            .iter()
            .map(|g| {
                if g.count > 1 {
                    offload_group_control(datagrams[g.start].control, g.segment_size)
                } else {
                    Vec::new()
                }
            })
            .collect();
    let (count, errno) = send_grouped(&groups, &controls);
    if errno != 0 {
        match errno {
            libc::EINVAL | libc::EIO | libc::ENOPROTOOPT | libc::EOPNOTSUPP => *disabled = true,
            // No group was sent: retry the original datagrams to isolate a too-large packet or
            // account for individual drops (:125-127).
            libc::EMSGSIZE | libc::ENOBUFS | libc::ENOMEM => {}
            _ => return (0, errno),
        }
        return send_original();
    }
    (groups.iter().take(count).map(|g| g.count).sum(), 0)
}

/// G5: the grouped `msghdr`s for `window` (the pending original messages): each group is its
/// first message with `msg_iovlen = count` (the iovecs are contiguous) and, for a real group, the
/// group's control data.
pub fn grouped_messages(window: &[libc::mmsghdr], groups: &[OffloadGroup], controls: &[Vec<u8>]) -> Vec<libc::mmsghdr> {
    groups
        .iter()
        .zip(controls)
        .map(|(g, control)| {
            let mut message = window[g.start];
            message.msg_len = 0;
            if g.count > 1 {
                message.msg_hdr.msg_control = control.as_ptr() as *mut libc::c_void;
                message.msg_hdr.msg_controllen = control.len() as _;
                message.msg_hdr.msg_iovlen = g.count as _;
            }
            message
        })
        .collect()
}

/// The bytes of a raw destination (the offload compares whole `RawSockaddrAny`s, :85).
fn sockaddr_bytes(storage: &libc::sockaddr_storage) -> &[u8] {
    // SAFETY: a plain-old-data struct viewed as its bytes.
    unsafe {
        std::slice::from_raw_parts(
            (storage as *const libc::sockaddr_storage).cast::<u8>(),
            std::mem::size_of::<libc::sockaddr_storage>(),
        )
    }
}

/// sing-box common/udpgso/gso.go:9 reads `strconv.ParseBool(os.Getenv(...))`: the accepted
/// spellings; anything else is an error (`None`).
pub fn parse_go_bool(s: &str) -> Option<bool> {
    match s {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

/// G11: gso.go:12-14 `Disabled` with the process-wide prohibition given.
pub fn gso_disabled_with(global: bool, enabled: Option<bool>) -> bool {
    global || enabled == Some(false)
}

/// G11: gso.go:9-14 `Disabled`: `SING_BOX_DISABLE_GSO` (read once, a parse error is false)
/// takes precedence over the per-writer option.
pub fn gso_disabled(enabled: Option<bool>) -> bool {
    static GLOBAL: OnceLock<bool> = OnceLock::new();
    let global = *GLOBAL
        .get_or_init(|| std::env::var("SING_BOX_DISABLE_GSO").ok().and_then(|v| parse_go_bool(&v)).unwrap_or(false));
    gso_disabled_with(global, enabled)
}

/// A failed batch write (OB21).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BatchWriteError {
    /// `os.ErrInvalid` (argument lengths)
    pub invalid: bool,
    /// the fatal `sendmmsg` errno, if any
    pub errno: Option<i32>,
    /// packet-local drops (joined before the fatal error, OB21)
    pub drops: DatagramWriteDrops,
}

impl BatchWriteError {
    /// `errors.Join(drops, err)` text.
    pub fn text(&self) -> String {
        if self.invalid {
            return "invalid argument".into();
        }
        let mut parts = Vec::new();
        if !self.drops.is_empty() {
            parts.push(self.drops.text());
        }
        if let Some(e) = self.errno {
            parts.push(format!("sendmmsg: {}", crate::error::KernelError::errno(e).message));
        }
        parts.join("\n")
    }
}

/// oob_batch_linux.go:393-406 `oobPacketBatchWriter` (G10: with the UDP_SEGMENT offload).
#[derive(Debug)]
pub struct OobPacketBatchWriter {
    fd: Arc<OwnedFd>,
    ipv6: bool,
    disable_gso: bool,
    /// `offload.disabled`: starts as `disable_gso`; a kernel that refuses UDP_SEGMENT sets it
    /// (batch_offload_linux.go:123-124) for the writer's life.
    offload_disabled: AtomicBool,
}

impl OobPacketBatchWriter {
    /// oob_batch_linux.go:408-424 `newOOBPacketBatchWriter` (oob_batch.go:54-60):
    /// `offload: datagramBatchOffload{disabled: disableGSO}`.
    pub fn new(fd: Arc<OwnedFd>, ipv6: bool, disable_gso: bool) -> Self {
        Self { fd, ipv6, disable_gso, offload_disabled: AtomicBool::new(disable_gso) }
    }

    /// Whether the offload is off now (`disableGSO`, or the kernel refused UDP_SEGMENT).
    /// Test-only (M-206-1): no upstream accessor; the tests read the offload state.
    #[cfg(test)]
    pub(crate) fn offload_disabled(&self) -> bool {
        self.offload_disabled.load(Ordering::Relaxed)
    }

    /// oob_batch_linux.go:426-428
    pub fn disable_gso(&self) -> bool {
        self.disable_gso
    }

    /// OB21: oob_batch_linux.go:430-484 `WriteOOBPacketBatch` (an empty `oobs` sends plain
    /// datagrams, :526-529 `WritePacketBatch`).
    pub fn write_oob_packet_batch(
        &self,
        buffers: &[&[u8]],
        oobs: &[&[u8]],
        destinations: &[SocketAddr],
    ) -> Result<(), BatchWriteError> {
        if buffers.is_empty()
            || (!oobs.is_empty() && buffers.len() != oobs.len())
            || buffers.len() != destinations.len()
        {
            return Err(BatchWriteError { invalid: true, ..Default::default() });
        }
        let (mut names, lens): (Vec<libc::sockaddr_storage>, Vec<libc::socklen_t>) =
            destinations.iter().map(|d| socket_addr_to_raw(*d, self.ipv6)).unzip();
        let mut iovecs: Vec<libc::iovec> = buffers
            .iter()
            .map(|b| libc::iovec { iov_base: b.as_ptr() as *mut libc::c_void, iov_len: b.len() })
            .collect();
        // SAFETY: zeroed mmsghdrs, then pointers into `names`, `iovecs`, `oobs`, which outlive
        // every sendmmsg below.
        let mut messages: Vec<libc::mmsghdr> = (0..buffers.len()).map(|_| unsafe { std::mem::zeroed() }).collect();
        for (index, message) in messages.iter_mut().enumerate() {
            let hdr = &mut message.msg_hdr;
            hdr.msg_name = (&mut names[index] as *mut libc::sockaddr_storage).cast();
            hdr.msg_namelen = lens[index];
            if !buffers[index].is_empty() {
                hdr.msg_iov = &mut iovecs[index];
                hdr.msg_iovlen = 1 as _;
            }
            if !oobs.is_empty() && !oobs[index].is_empty() {
                hdr.msg_control = oobs[index].as_ptr() as *mut libc::c_void;
                hdr.msg_controllen = oobs[index].len() as _;
            }
        }
        let fd = self.fd.as_raw_fd();
        let mut drops = DatagramWriteDrops::default();
        // The pending window is tracked as message indices, and the pointer handed to
        // `sendmmsg` (which writes `msg_len`) is derived from `messages.as_mut_ptr()` (review §203).
        let base: *mut libc::mmsghdr = messages.as_mut_ptr();
        let indices: Vec<usize> = (0..messages.len()).collect();
        let mut pending: &[usize] = &indices;
        let errno = loop {
            let (errno, done) = write_mmsg_batch(&mut pending, &mut drops, &mut |m: &[usize]| {
                let start = m[0];
                // oob_batch_linux.go:486-490: every window goes through `w.offload.send`.
                let datagrams: Vec<OffloadDatagram<'_>> = (start..start + m.len())
                    .map(|i| OffloadDatagram {
                        iov_len: (!buffers[i].is_empty()).then_some(buffers[i].len()),
                        name: Some(sockaddr_bytes(&names[i])),
                        namelen: lens[i],
                        control: if oobs.is_empty() { &[] } else { oobs[i] },
                    })
                    .collect();
                let mut disabled = self.offload_disabled.load(Ordering::Relaxed);
                let result = datagram_batch_offload_send(
                    &mut disabled,
                    &datagrams,
                    &mut || {
                        // SAFETY: `m` is a non-empty window of indices into `messages`, which
                        // outlives this loop; the messages point at live buffers (above).
                        let n = unsafe { libc::sendmmsg(fd, base.add(start), m.len() as _, 0 as _) };
                        if n < 0 {
                            (0, errno())
                        } else {
                            (n as usize, 0)
                        }
                    },
                    &mut |groups: &[OffloadGroup], controls: &[Vec<u8>]| {
                        // SAFETY: `base.add(start)..+m.len()` are initialised messages of `messages`.
                        let window = unsafe { std::slice::from_raw_parts(base.add(start), m.len()) };
                        let mut grouped = grouped_messages(window, groups, controls);
                        // SAFETY: each grouped header points at `names` / `iovecs` (contiguous, so
                        // `iovlen = count` covers the group's buffers) and at `controls`, all live.
                        let n = unsafe { libc::sendmmsg(fd, grouped.as_mut_ptr(), grouped.len() as _, 0 as _) };
                        if n < 0 {
                            (0, errno())
                        } else {
                            (n as usize, 0)
                        }
                    },
                );
                if disabled {
                    self.offload_disabled.store(true, Ordering::Relaxed);
                }
                result
            });
            if done {
                break errno;
            }
            // EAGAIN (SO_SNDTIMEO on a blocking socket): wait for room, as netpoll does.
            let mut pfd = libc::pollfd { fd, events: libc::POLLOUT, revents: 0 };
            // SAFETY: one pollfd.
            unsafe { libc::poll(&mut pfd, 1, -1) };
        };
        drop(messages);
        if errno == 0 && drops.is_empty() {
            return Ok(());
        }
        Err(BatchWriteError { invalid: false, errno: (errno != 0).then_some(errno), drops })
    }
}

#[cfg(test)]
#[path = "udp_oob_batch_tests.rs"]
mod tests;
