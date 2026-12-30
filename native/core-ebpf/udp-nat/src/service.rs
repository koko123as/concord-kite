//! The UDP NAT service: sing-box `protocol/ebpf/udp_nat.go` (`udpNATService`, `udpNATConn`) and
//! `udp_nat_cleanup.go` (`cleanupLoop`, `cleanupEntry`).
//!
//! A session is keyed by its kernel flow identity ([`UdpSessionKey`]). The first datagram of a
//! key runs `prepare` (the inbound builds the reply writer and the state-retiring close
//! callback), then hands the new [`UdpNatConn`] to the downstream handler; datagrams queue in the
//! connection (byte-bounded per session and per service) until the downstream installs its
//! packet handler or reads them. Sessions expire after their idle lifetime, refreshed by uplink
//! datagrams and by downlink writes that delivered at least one packet; the cleanup task closes
//! them without waiting for another packet. Local-cgroup sessions also close when the kernel
//! reports their socket released.
//!
//! Port notes (the trade-offs are recorded in the branch's progress notes):
//! - goroutines → one std thread for the cleanup loop (`cleanupLoop`), started by
//!   [`UdpNatService::start`]; channels → `Mutex` + `Condvar`.
//! - `go handler.NewPacketConnectionEx(...)` → the `on_session` callback runs on the calling
//!   thread after the cache lock is released; it must not block (spawn if it needs to).
//! - `handlerAccess` + `packetAccess` → one mutex per connection; the packet handler is called
//!   outside it, as Go calls it outside both.
//! - `context.Context` cancellation of reads → read deadlines ([`UdpNatConn::set_read_deadline`]
//!   and the per-call deadline) and close.
//! - buffers are owned `Vec<u8>`; a packet's queue cost is its retained capacity plus Go's record
//!   and `buf.Buffer` header (`udpNATPacket.memoryCost`, via
//!   `core_ebpf_config::udp::packet_memory_cost`); copied datagrams get sing's pool-class capacity.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use core_ebpf_config::runtime_diagnostics::EbpfUdpNatDiagnostics;
use core_ebpf_config::udp::{
    packet_memory_cost, ReleaseOutcome, SocketReleaseRegistry, UdpNatQueueBudget, UdpSessionKey, UDP_NAT_CACHE_SIZE,
    UDP_NAT_RETAINED_QUEUE_SLOTS, UDP_NAT_SERVICE_QUEUE_LIMIT, UDP_NAT_SESSION_QUEUE_LIMIT,
};
use core_ebpf_config::udp_session::UdpNatCleanupQueue;

use crate::lru::{instant_at, LifetimeLru, Removed};

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

// ---------------------------------------------------------------------------------------------
// packets, writers, handlers
// ---------------------------------------------------------------------------------------------

/// `udpNATPacket`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpNatPacket {
    pub data: Vec<u8>,
    pub destination: SocketAddr,
}

/// `unsafe.Sizeof(udpNATPacket{})` + `unsafe.Sizeof(buf.Buffer{})` on 64-bit Go (56 + 56; checked
/// with Go 1.26 against sagernet/sing @36ef201): the per-packet bookkeeping `memoryCost` adds (U8).
pub const GO_PACKET_OVERHEAD: usize = 112;

/// sing `buf.NewSize(n)` (sagernet/sing @36ef201 `common/buf/buffer.go`:40-56, `alloc.go`:40-80):
/// the backing array a packet of `n` bytes gets — none for 0, the pool's power-of-two class from
/// 64 bytes up to 64 KiB, the 72 KiB class up to `MaxPooledBufferSize`, an exact allocation above.
pub fn sing_buffer_capacity(n: usize) -> usize {
    const MAX_POOLED: usize = (1 << 16) + (1 << 13);
    match n {
        0 => 0,
        1..=64 => 64,
        65..=65536 => n.next_power_of_two(),
        65537..=MAX_POOLED => MAX_POOLED,
        _ => n,
    }
}

impl UdpNatPacket {
    /// `udpNATPacket.memoryCost` (udp_nat.go:414-420): the retained allocation plus Go's record
    /// and `buf.Buffer` header (zero-length packets still cost their bookkeeping).
    pub fn memory_cost(&self) -> i64 {
        packet_memory_cost(0, self.data.capacity(), self.data.capacity(), GO_PACKET_OVERHEAD)
    }
}

/// Recoverable per-packet drops a writer reports (`udpio.DatagramWriteDrops` and
/// `udpReplyRejected`): the session stays up and the counters record them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WriteDrops {
    /// the socket was congested (`EAGAIN` / `ENOBUFS` on send)
    pub busy: usize,
    /// larger than the path allows (`EMSGSIZE`)
    pub too_large: usize,
    /// the reply could not be routed back (`udpReplyRejected`)
    pub rejected: usize,
}

impl WriteDrops {
    fn total(&self) -> usize {
        self.busy + self.too_large + self.rejected
    }
}

/// A writer's error: recoverable drops, a fatal error, or several joined (`errors.Join`).
#[derive(Debug)]
pub enum WriteError {
    Drops(WriteDrops),
    Fatal(io::Error),
    Joined(Vec<WriteError>),
}

/// `collectUDPWriteDrops`: sums the drops of `err` into `drops` and returns what is fatal. Only
/// explicit drop reports are recoverable; any other error, including one joined with drops, is
/// fatal.
pub fn collect_write_drops(err: Option<WriteError>, drops: &mut WriteDrops) -> Option<io::Error> {
    match err? {
        WriteError::Drops(d) => {
            drops.busy += d.busy;
            drops.too_large += d.too_large;
            drops.rejected += d.rejected;
            None
        }
        WriteError::Fatal(e) => Some(e),
        WriteError::Joined(errs) => {
            let mut fatal: Vec<io::Error> = Vec::new();
            for e in errs {
                if let Some(f) = collect_write_drops(Some(e), drops) {
                    fatal.push(f);
                }
            }
            match fatal.len() {
                0 => None,
                1 => fatal.pop(),
                _ => Some(io::Error::other(fatal.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("; "))),
            }
        }
    }
}

/// The reply path a session writes to (`N.PacketWriter` / `N.PacketBatchWriter`). Writers report
/// recoverable drops as [`WriteError::Drops`] so one congested packet does not end the session.
pub trait UdpNatWriter: Send + Sync {
    fn write_packet(&self, data: &[u8], destination: SocketAddr) -> Result<(), WriteError>;

    /// The batch path; the default writes each packet and joins what failed.
    fn write_packets(&self, packets: &[(&[u8], SocketAddr)]) -> Result<(), WriteError> {
        let mut errs: Vec<WriteError> = packets.iter().filter_map(|(d, a)| self.write_packet(d, *a).err()).collect();
        match errs.len() {
            0 => Ok(()),
            1 => Err(errs.pop().unwrap()),
            _ => Err(WriteError::Joined(errs)),
        }
    }
}

/// The downstream's packet handler (`N.UDPHandlerEx`), installed with
/// [`UdpNatConn::set_handler`]: datagrams are pushed to it instead of queueing.
pub trait UdpNatPacketHandler: Send + Sync {
    fn new_packet(&self, data: Vec<u8>, destination: SocketAddr);
    /// `common.Close(handler)` when the connection closes (or was closed before installing).
    fn close(&self) {}
}

/// Why a session's close callback ran: `None` is the NAT's own close (eviction, expiry, socket
/// release, service close: Go `net.ErrClosed`); `Some` is the downstream's error.
pub type CloseCause = Option<io::Error>;
pub type OnClose = Box<dyn FnOnce(CloseCause) + Send>;

/// What `prepare` builds for a new session (`udpNATPrepareFunc`'s results).
pub struct Prepared<C> {
    pub context: C,
    pub writer: Arc<dyn UdpNatWriter>,
    pub on_close: Option<OnClose>,
}

/// A new session for the downstream (`NewPacketConnectionEx(ctx, conn, source, destination,
/// conn.handleClose)`): the downstream ends it with [`UdpNatConn::handle_close`].
pub struct NewSession<C> {
    pub context: C,
    pub conn: Arc<UdpNatConn>,
    pub source: SocketAddr,
    pub destination: SocketAddr,
}

/// Read errors (`os.ErrDeadlineExceeded`, `io.ErrClosedPipe`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadError {
    DeadlineExceeded,
    Closed,
}

/// What [`UdpNatConn::read_packet_into`] did with the datagram it took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketRead {
    /// Copied (what fit) into the buffer.
    Read(SocketAddr),
    /// The buffer was full: `io.ErrShortBuffer`, the datagram dropped.
    ShortBuffer(SocketAddr),
}

// ---------------------------------------------------------------------------------------------
// shared service state
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct Counters {
    queue_drops: AtomicU64,
    queue_depth: AtomicI64,
    write_calls: AtomicU64,
    write_batches: AtomicU64,
    write_packets: AtomicU64,
    created_sessions: AtomicU64,
    send_busy_drops: AtomicU64,
    send_too_large_drops: AtomicU64,
    reply_rejected_drops: AtomicU64,
}

/// `udp_nat_cleanup.go::udpNATCleanupQueue` with its wake channel and the entries it points at.
struct CleanupState {
    queue: UdpNatCleanupQueue<u64>,
    entries: HashMap<u64, Arc<UdpNatConn>>,
    wake: bool,
    done: bool,
}

#[derive(Clone)]
struct ConnRef(Arc<UdpNatConn>);

impl PartialEq for ConnRef {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

struct Shared {
    cache: Mutex<LifetimeLru<UdpSessionKey, Arc<UdpNatConn>>>,
    timeout: Duration,
    cleanup: Mutex<CleanupState>,
    cleanup_wake: Condvar,
    release: Mutex<SocketReleaseRegistry<ConnRef>>,
    budget: UdpNatQueueBudget,
    counters: Counters,
    closed: AtomicBool,
    next_id: AtomicU64,
}

impl Shared {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// `cache.SetOnEvict(closeFromCache)`: runs with the cache lock held, as in Go.
    fn evicted(&self, removed: Removed<UdpSessionKey, Arc<UdpNatConn>>) {
        for (_, conn, _) in removed {
            conn.close_from_cache();
        }
    }

    // udpNATCleanupQueue::addOrUpdate
    fn cleanup_add_or_update(&self, conn: &Arc<UdpNatConn>, deadline: Instant) {
        if self.is_closed() {
            return;
        }
        let mut c = lock(&self.cleanup);
        c.queue.add_or_update(conn.id, deadline, conn.is_closed(), Instant::now());
        c.entries.insert(conn.id, conn.clone());
        c.wake = true;
        drop(c);
        self.cleanup_wake.notify_all();
    }

    // udpNATCleanupQueue::remove
    fn cleanup_remove(&self, conn: &UdpNatConn) {
        let mut c = lock(&self.cleanup);
        c.queue.remove(conn.id);
        c.entries.remove(&conn.id);
        c.wake = true;
        drop(c);
        self.cleanup_wake.notify_all();
    }

    // udpNATCleanupQueue::popDue
    fn cleanup_pop_due(&self, now: Instant) -> Option<Arc<UdpNatConn>> {
        let mut c = lock(&self.cleanup);
        let id = c.queue.pop_due(now)?;
        c.entries.remove(&id)
    }

    // udpNATCleanupQueue::clear
    fn cleanup_clear(&self) {
        let mut c = lock(&self.cleanup);
        c.queue.clear();
        c.entries.clear();
        c.wake = true;
        drop(c);
        self.cleanup_wake.notify_all();
    }

    /// `cleanupLoop`: sleeps until the earliest deadline or a wake, then retires what is due.
    fn cleanup_loop(&self) {
        loop {
            {
                let mut c = lock(&self.cleanup);
                c.wake = false;
                if c.done {
                    return;
                }
                match c.queue.next() {
                    None => {
                        while !c.wake && !c.done {
                            c = self.cleanup_wake.wait(c).unwrap_or_else(|e| e.into_inner());
                        }
                        continue;
                    }
                    Some(deadline) => {
                        let now = Instant::now();
                        if deadline > now {
                            let (g, _) = self
                                .cleanup_wake
                                .wait_timeout_while(c, deadline - now, |c| !c.wake && !c.done)
                                .unwrap_or_else(|e| e.into_inner());
                            if g.wake || g.done {
                                continue;
                            }
                        }
                    }
                }
            }
            while let Some(conn) = self.cleanup_pop_due(Instant::now()) {
                self.cleanup_entry(&conn);
            }
        }
    }

    /// `cleanupEntry`: an entry whose deadline passed is either removed from the cache (expired
    /// or closed) or rescheduled at the lifetime its activity extended.
    fn cleanup_entry(&self, conn: &Arc<UdpNatConn>) {
        let mut cache = lock(&self.cache);
        let mut removed = Vec::new();
        let found = cache.peek_with_lifetime(&conn.key, Instant::now(), |c| !c.is_closed(), &mut removed);
        self.evicted(removed);
        // Go also returns on `lifetime.IsZero()`, which `time.UnixMilli(expire)` never is: a session
        // whose timeout was disabled (expire 0 = 1970) is re-queued already due, and the cleanup
        // loop keeps re-queuing it until it closes or gets a timeout again (U7, as NetProxy does)
        let Some((current, expire)) = found else {
            return;
        };
        if !Arc::ptr_eq(&current, conn) {
            return;
        }
        if conn.is_closed() {
            if let Some(r) = cache.remove(&conn.key) {
                self.evicted(vec![r]);
            }
            return;
        }
        self.cleanup_add_or_update(conn, instant_at(expire));
    }

    /// `registerReleaseConnection`
    fn register_release(&self, conn: &Arc<UdpNatConn>) -> bool {
        lock(&self.release).register(&conn.key, ConnRef(conn.clone()), Instant::now())
    }

    /// `unregisterReleaseConnection`
    fn unregister_release(&self, conn: &Arc<UdpNatConn>) {
        lock(&self.release).unregister(&conn.key, &ConnRef(conn.clone()));
    }
}

// ---------------------------------------------------------------------------------------------
// the service
// ---------------------------------------------------------------------------------------------

type PrepareFn<U, C> = dyn Fn(&UdpSessionKey, SocketAddr, SocketAddr, &U) -> Option<Prepared<C>> + Send + Sync;
type SessionFn<C> = dyn Fn(NewSession<C>) + Send + Sync;

/// `udpNATService`. Dropping it closes it (`Close`).
pub struct UdpNatService<U, C> {
    shared: Arc<Shared>,
    prepare: Box<PrepareFn<U, C>>,
    on_session: Box<SessionFn<C>>,
    start: Mutex<Option<JoinHandle<()>>>,
    started: AtomicBool,
    close_once: std::sync::Once,
}

impl<U, C> UdpNatService<U, C> {
    /// `newUDPNATService`: built and started.
    pub fn new(
        on_session: impl Fn(NewSession<C>) + Send + Sync + 'static,
        prepare: impl Fn(&UdpSessionKey, SocketAddr, SocketAddr, &U) -> Option<Prepared<C>> + Send + Sync + 'static,
        timeout: Duration,
    ) -> Self {
        let s = Self::new_idle(on_session, prepare, timeout);
        s.start();
        s
    }

    /// `newIdleUDPNATService`: without its cleanup task, so an inbound can be built and closed (a
    /// configuration check) without leaving a thread behind. Panics on a zero timeout, as Go does.
    pub fn new_idle(
        on_session: impl Fn(NewSession<C>) + Send + Sync + 'static,
        prepare: impl Fn(&UdpSessionKey, SocketAddr, SocketAddr, &U) -> Option<Prepared<C>> + Send + Sync + 'static,
        timeout: Duration,
    ) -> Self {
        assert!(!timeout.is_zero(), "invalid timeout");
        UdpNatService {
            shared: Arc::new(Shared {
                cache: Mutex::new(LifetimeLru::new(UDP_NAT_CACHE_SIZE, timeout)),
                timeout,
                cleanup: Mutex::new(CleanupState {
                    queue: UdpNatCleanupQueue::new(),
                    entries: HashMap::new(),
                    wake: false,
                    done: false,
                }),
                cleanup_wake: Condvar::new(),
                release: Mutex::new(SocketReleaseRegistry::default()),
                budget: UdpNatQueueBudget::default(),
                counters: Counters::default(),
                closed: AtomicBool::new(false),
                next_id: AtomicU64::new(1),
            }),
            prepare: Box::new(prepare),
            on_session: Box::new(on_session),
            start: Mutex::new(None),
            started: AtomicBool::new(false),
            close_once: std::sync::Once::new(),
        }
    }

    /// `start`: launches the cleanup task once, never after close.
    pub fn start(&self) {
        let mut start = lock(&self.start);
        if self.started.load(Ordering::Acquire) || self.shared.is_closed() {
            return;
        }
        self.started.store(true, Ordering::Release);
        let shared = self.shared.clone();
        *start = Some(
            std::thread::Builder::new()
                .name("kite-udp-nat-cleanup".into())
                .spawn(move || shared.cleanup_loop())
                .expect("spawn the UDP NAT cleanup thread"),
        );
    }

    pub fn timeout(&self) -> Duration {
        self.shared.timeout
    }

    /// `NewPacket`: the datagram arrives as slices (copied into one buffer).
    pub fn new_packet(
        &self,
        key: UdpSessionKey,
        slices: &[&[u8]],
        source: SocketAddr,
        destination: SocketAddr,
        user: &U,
    ) {
        let Some(conn) = self.connection(key, source, destination, user) else {
            return;
        };
        // `readWaitOptions.NewBufferSize(dataLen)` (udp_nat.go:271): a sing pool-class buffer
        let mut data = Vec::with_capacity(sing_buffer_capacity(slices.iter().map(|s| s.len()).sum()));
        for s in slices {
            data.extend_from_slice(s);
        }
        conn.new_packets(vec![UdpNatPacket { data, destination }]);
    }

    /// `NewPacketBuffer`: takes ownership of `data`, also when the session cannot be prepared.
    pub fn new_packet_buffer(
        &self,
        key: UdpSessionKey,
        data: Vec<u8>,
        source: SocketAddr,
        destination: SocketAddr,
        user: &U,
    ) {
        if let Some(conn) = self.connection(key, source, destination, user) {
            conn.new_packets(vec![UdpNatPacket { data, destination }]);
        }
    }

    /// `NewPacketBufferBatch`: one lookup and one set of connection locks for a contiguous batch of
    /// one kernel flow identity, each datagram keeping its destination. Mismatched lengths drop
    /// the batch.
    pub fn new_packet_buffer_batch(
        &self,
        key: UdpSessionKey,
        buffers: Vec<Vec<u8>>,
        source: SocketAddr,
        destinations: &[SocketAddr],
        user: &U,
    ) {
        if buffers.is_empty() || buffers.len() != destinations.len() {
            return;
        }
        if let Some(conn) = self.connection(key, source, destinations[0], user) {
            conn.new_packets(
                buffers.into_iter().zip(destinations).map(|(data, d)| UdpNatPacket { data, destination: *d }).collect(),
            );
        }
    }

    /// `connection`: the live session of `key`, creating it (prepare → register → schedule →
    /// hand to the downstream) on the first datagram.
    fn connection(
        &self,
        key: UdpSessionKey,
        source: SocketAddr,
        destination: SocketAddr,
        user: &U,
    ) -> Option<Arc<UdpNatConn>> {
        let shared = &self.shared;
        let mut cache = lock(&shared.cache);
        if shared.is_closed() {
            return None;
        }
        let mut new_context = None;
        let mut removed = Vec::new();
        let now = Instant::now();
        let got = cache.get_and_refresh_or_add(
            key,
            now,
            |c| !c.is_closed(),
            || {
                let prepared = (self.prepare)(&key, source, destination, user)?;
                new_context = Some(prepared.context);
                Some(Arc::new(UdpNatConn {
                    id: shared.next_id.fetch_add(1, Ordering::Relaxed),
                    shared: shared.clone(),
                    key,
                    writer: prepared.writer,
                    timeout: AtomicU64::new(shared.timeout.as_nanos() as u64),
                    local_addr: source,
                    state: Mutex::new(ConnState::default()),
                    signal: Condvar::new(),
                    read_deadline: Mutex::new(None),
                    closed: AtomicBool::new(false),
                    cleaned: AtomicBool::new(false),
                    on_close: Mutex::new(prepared.on_close),
                }))
            },
            &mut removed,
        );
        shared.evicted(removed);
        let (conn, updated) = got?;
        if shared.is_closed() {
            if let Some(r) = cache.remove(&key) {
                shared.evicted(vec![r]);
            }
            if !updated {
                conn.handle_close(None);
            }
            return None;
        }
        if updated {
            return Some(conn);
        }
        shared.counters.created_sessions.fetch_add(1, Ordering::Relaxed);
        if !shared.register_release(&conn) {
            if let Some(r) = cache.remove(&key) {
                shared.evicted(vec![r]);
            }
            conn.handle_close(None);
            return None;
        }
        shared.cleanup_add_or_update(&conn, now + shared.timeout);
        if conn.is_closed() {
            if let Some(r) = cache.remove(&key) {
                shared.evicted(vec![r]);
            }
            conn.handle_close(None);
            return None;
        }
        drop(cache);
        if let Some(context) = new_context {
            (self.on_session)(NewSession { context, conn: conn.clone(), source, destination });
        }
        Some(conn)
    }

    /// `Purge`: closes every session (network change).
    pub fn purge(&self) {
        let cache = &mut *lock(&self.shared.cache);
        let removed = cache.purge();
        self.shared.evicted(removed);
    }

    /// `ReleaseSocket`: the kernel released a local socket; its local-cgroup session closes, or the
    /// release is remembered briefly for a session its first datagram has not created yet. TC and
    /// shared sessions never register (deadline cleanup only).
    pub fn release_socket(&self, socket_cookie: u64) {
        if self.shared.is_closed() {
            return;
        }
        let outcome = lock(&self.shared.release).release_socket(socket_cookie, Instant::now());
        if let ReleaseOutcome::Close(ConnRef(conn)) = outcome {
            conn.close();
        }
    }

    /// `diagnostics`
    pub fn diagnostics(&self) -> EbpfUdpNatDiagnostics {
        let s = &self.shared;
        let (active, evictions) = {
            let cache = lock(&s.cache);
            (cache.len() as i64, cache.metrics().evictions)
        };
        let release = lock(&s.release);
        let c = &s.counters;
        EbpfUdpNatDiagnostics {
            active_sessions: active,
            created_sessions: c.created_sessions.load(Ordering::Relaxed),
            capacity_evictions: evictions,
            queue_drops: c.queue_drops.load(Ordering::Relaxed),
            queue_depth: c.queue_depth.load(Ordering::Relaxed).max(0),
            // retained for wire compatibility; admission is byte-based
            queue_capacity: 0,
            queue_bytes: s.budget.queued(),
            queue_byte_capacity: UDP_NAT_SERVICE_QUEUE_LIMIT,
            write_calls: c.write_calls.load(Ordering::Relaxed),
            write_batches: c.write_batches.load(Ordering::Relaxed),
            write_packets: c.write_packets.load(Ordering::Relaxed),
            send_busy_drops: c.send_busy_drops.load(Ordering::Relaxed),
            send_too_large_drops: c.send_too_large_drops.load(Ordering::Relaxed),
            reply_rejected_drops: c.reply_rejected_drops.load(Ordering::Relaxed),
            socket_release_events: release.events,
            socket_release_matched: release.matched,
            pending_release_capacity_rejected: release.capacity_rejected,
            ..Default::default()
        }
    }

    /// The cached session of `key` (`cache.Peek`), without refreshing it.
    pub fn peek(&self, key: &UdpSessionKey) -> Option<Arc<UdpNatConn>> {
        let mut cache = lock(&self.shared.cache);
        let mut removed = Vec::new();
        let v = cache.peek(key, Instant::now(), |c| !c.is_closed(), &mut removed);
        self.shared.evicted(removed);
        v
    }

    /// Its expiry (`PeekWithLifetime`; `Some(None)` = never).
    pub fn peek_lifetime(&self, key: &UdpSessionKey) -> Option<Option<Instant>> {
        let mut cache = lock(&self.shared.cache);
        let mut removed = Vec::new();
        let v = cache.peek_with_lifetime(key, Instant::now(), |c| !c.is_closed(), &mut removed);
        self.shared.evicted(removed);
        v.map(|(_, e)| (e != 0).then(|| instant_at(e)))
    }

    /// The earliest cleanup deadline (`cleanup.next`).
    pub fn next_cleanup(&self) -> Option<Instant> {
        lock(&self.shared.cleanup).queue.next()
    }

    /// `cache.Remove(key)` (closes the session through the eviction path).
    pub fn remove(&self, key: &UdpSessionKey) {
        let mut cache = lock(&self.shared.cache);
        if let Some(r) = cache.remove(key) {
            self.shared.evicted(vec![r]);
        }
    }

    pub fn is_closed(&self) -> bool {
        self.shared.is_closed()
    }

    /// `Close`: stops the cleanup task, closes every session, forgets pending releases.
    pub fn close(&self) {
        self.close_once.call_once(|| {
            {
                let _start = lock(&self.start);
                self.shared.closed.store(true, Ordering::Release);
            }
            {
                let mut c = lock(&self.shared.cleanup);
                c.done = true;
            }
            self.shared.cleanup_wake.notify_all();
            if let Some(t) = lock(&self.start).take() {
                let _ = t.join();
            }
            self.purge();
            self.shared.cleanup_clear();
            lock(&self.shared.release).close();
        });
    }
}

impl<U, C> Drop for UdpNatService<U, C> {
    fn drop(&mut self) {
        self.close();
    }
}

// ---------------------------------------------------------------------------------------------
// the connection
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct ConnState {
    handler: Option<Arc<dyn UdpNatPacketHandler>>,
    queue: Vec<UdpNatPacket>,
    head: usize,
    queued_bytes: i64,
    /// `doneChan` closed (set under this lock so admission and close are ordered)
    done: bool,
}

/// `udpNATConn`: one session, a packet connection for the downstream.
pub struct UdpNatConn {
    id: u64,
    shared: Arc<Shared>,
    key: UdpSessionKey,
    writer: Arc<dyn UdpNatWriter>,
    /// the configured idle interval in ns (0 = no expiry); changed under the cache lock
    timeout: AtomicU64,
    local_addr: SocketAddr,
    state: Mutex<ConnState>,
    signal: Condvar,
    read_deadline: Mutex<Option<Instant>>,
    closed: AtomicBool,
    cleaned: AtomicBool,
    on_close: Mutex<Option<OnClose>>,
}

impl std::fmt::Debug for UdpNatConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdpNatConn").field("id", &self.id).field("key", &self.key).finish()
    }
}

impl UdpNatConn {
    pub fn key(&self) -> &UdpSessionKey {
        &self.key
    }

    /// `LocalAddr`: the client's source address.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// `Upstream`
    pub fn writer(&self) -> &Arc<dyn UdpNatWriter> {
        &self.writer
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// `newPacket` / `newPacketBuffer` / `newPacketBufferBatch`: to the handler when installed,
    /// otherwise into the byte-bounded queue; dropped once closed.
    fn new_packets(&self, packets: Vec<UdpNatPacket>) {
        let mut st = lock(&self.state);
        if let Some(handler) = st.handler.clone() {
            drop(st);
            if self.is_closed() {
                return;
            }
            for p in packets {
                handler.new_packet(p.data, p.destination);
            }
            return;
        }
        if st.done {
            return;
        }
        for p in packets {
            self.enqueue_locked(&mut st, p);
        }
    }

    /// `enqueuePacketLocked`: per-session limit, then the service budget; a refused packet is a
    /// queue drop.
    fn enqueue_locked(&self, st: &mut ConnState, packet: UdpNatPacket) {
        let cost = packet.memory_cost();
        if st.queued_bytes + cost > UDP_NAT_SESSION_QUEUE_LIMIT || !self.shared.budget.reserve(cost) {
            self.shared.counters.queue_drops.fetch_add(1, Ordering::Relaxed);
            return;
        }
        st.queued_bytes += cost;
        st.queue.push(packet);
        self.shared.counters.queue_depth.fetch_add(1, Ordering::Relaxed);
        self.signal.notify_all();
    }

    /// `dequeuePacketLocked`: releases the reservation as the packet leaves; the backing storage
    /// is compacted when half consumed and dropped past the retained slots once empty.
    fn dequeue_locked(&self, st: &mut ConnState) -> Option<UdpNatPacket> {
        if st.head == st.queue.len() {
            return None;
        }
        let packet =
            std::mem::replace(&mut st.queue[st.head], UdpNatPacket { data: Vec::new(), destination: self.local_addr });
        st.head += 1;
        if st.head == st.queue.len() {
            if st.queue.capacity() > UDP_NAT_RETAINED_QUEUE_SLOTS {
                st.queue = Vec::new();
            } else {
                st.queue.clear();
            }
            st.head = 0;
        } else if st.head >= st.queue.len() / 2 {
            st.queue.drain(..st.head);
            st.head = 0;
        }
        let cost = packet.memory_cost();
        st.queued_bytes -= cost;
        self.shared.budget.release(cost);
        self.shared.counters.queue_depth.fetch_sub(1, Ordering::Relaxed);
        Some(packet)
    }

    /// Queued datagrams (tests and diagnostics).
    pub fn queued(&self) -> (usize, i64) {
        let st = lock(&self.state);
        (st.queue.len() - st.head, st.queued_bytes)
    }

    /// `waitPacket` (reF1nd/sing-box beta.6-reF1nd.1 protocol/ebpf/udp_nat.go:422-443): the read
    /// deadline is checked first, then the queue; with nothing queued it waits for a packet, the
    /// close or the deadline. There is no per-call deadline or context (the pinned version has no
    /// `ReadPacketContext`; docs/open-questions.md D1).
    pub fn read_packet(&self) -> Result<UdpNatPacket, ReadError> {
        let mut st = lock(&self.state);
        loop {
            let now = Instant::now();
            let deadline = *lock(&self.read_deadline);
            if deadline.is_some_and(|d| now >= d) {
                return Err(ReadError::DeadlineExceeded);
            }
            if let Some(p) = self.dequeue_locked(&mut st) {
                return Ok(p);
            }
            if st.done {
                return Err(ReadError::Closed);
            }
            st = match deadline {
                Some(d) => self.signal.wait_timeout(st, d - now).unwrap_or_else(|e| e.into_inner()).0,
                None => self.signal.wait(st).unwrap_or_else(|e| e.into_inner()),
            };
        }
    }

    /// `ReadPacket` (udp_nat.go:614-626): the next datagram into the free part of `buffer` (up to
    /// `capacity` bytes in all). A full buffer is `io.ErrShortBuffer` ([`PacketRead::ShortBuffer`])
    /// and the datagram is dropped; otherwise what fits is copied (sing `buf.Buffer.Write` copies
    /// without an error). The destination is returned either way.
    pub fn read_packet_into(&self, buffer: &mut Vec<u8>, capacity: usize) -> Result<PacketRead, ReadError> {
        let packet = self.read_packet()?;
        if buffer.len() >= capacity {
            return Ok(PacketRead::ShortBuffer(packet.destination));
        }
        let n = packet.data.len().min(capacity - buffer.len());
        buffer.extend_from_slice(&packet.data[..n]);
        Ok(PacketRead::Read(packet.destination))
    }

    /// `WaitReadPackets`: the first datagram as [`read_packet`](Self::read_packet), then up to
    /// `batch_size` already queued ones.
    pub fn read_packets(&self, batch_size: usize) -> Result<Vec<UdpNatPacket>, ReadError> {
        let first = self.read_packet()?;
        let batch_size = batch_size.max(1);
        let mut st = lock(&self.state);
        let count = batch_size.min(1 + st.queue.len() - st.head);
        let mut out = Vec::with_capacity(count);
        out.push(first);
        while out.len() < count {
            match self.dequeue_locked(&mut st) {
                Some(p) => out.push(p),
                None => break,
            }
        }
        Ok(out)
    }

    /// `SetReadDeadline` (`None` clears it); wakes a waiting reader.
    pub fn set_read_deadline(&self, deadline: Option<Instant>) {
        *lock(&self.read_deadline) = deadline;
        let _st = lock(&self.state);
        self.signal.notify_all();
    }

    /// `SetHandler`: installs the push handler and hands it the queued datagrams (outside the lock,
    /// skipping them once the connection closed). On a closed connection the handler is closed.
    pub fn set_handler(&self, handler: Arc<dyn UdpNatPacketHandler>) {
        let mut st = lock(&self.state);
        if st.done {
            drop(st);
            handler.close();
            return;
        }
        st.handler = Some(handler.clone());
        let head = st.head;
        let queued: Vec<UdpNatPacket> = std::mem::take(&mut st.queue).into_iter().skip(head).collect();
        self.shared.budget.release(st.queued_bytes);
        self.shared.counters.queue_depth.fetch_sub(queued.len() as i64, Ordering::Relaxed);
        st.queued_bytes = 0;
        st.head = 0;
        drop(st);
        for p in queued {
            if self.is_closed() {
                continue;
            }
            handler.new_packet(p.data, p.destination);
        }
    }

    /// `WritePacket`: a reply to the client through the session's writer.
    pub fn write_packet(&self, data: &[u8], destination: SocketAddr) -> io::Result<()> {
        if self.is_closed() {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "use of closed network connection"));
        }
        let r = self.writer.write_packet(data, destination).err();
        self.write_result(r, 1, false)
    }

    /// `udpNATBatchWriter.WritePacketBatch`
    pub fn write_packet_batch(&self, packets: &[(&[u8], SocketAddr)]) -> io::Result<()> {
        if self.is_closed() {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "use of closed network connection"));
        }
        let r = self.writer.write_packets(packets).err();
        self.write_result(r, packets.len(), true)
    }

    /// `writeResult`: counts the write and its drops; a write that delivered at least one packet
    /// and failed nothing fatally refreshes the session.
    fn write_result(&self, err: Option<WriteError>, packets: usize, batch: bool) -> io::Result<()> {
        let c = &self.shared.counters;
        c.write_calls.fetch_add(1, Ordering::Relaxed);
        c.write_packets.fetch_add(packets as u64, Ordering::Relaxed);
        if batch {
            c.write_batches.fetch_add(1, Ordering::Relaxed);
        }
        let mut drops = WriteDrops::default();
        let fatal = collect_write_drops(err, &mut drops);
        c.send_busy_drops.fetch_add(drops.busy as u64, Ordering::Relaxed);
        c.send_too_large_drops.fetch_add(drops.too_large as u64, Ordering::Relaxed);
        c.reply_rejected_drops.fetch_add(drops.rejected as u64, Ordering::Relaxed);
        match fatal {
            Some(e) => Err(e),
            None => {
                if packets > drops.total() {
                    self.refresh();
                }
                Ok(())
            }
        }
    }

    fn timeout_locked(&self) -> Duration {
        Duration::from_nanos(self.timeout.load(Ordering::Acquire))
    }

    /// `refresh`: renews this generation's lifetime and LRU position; the cleanup heap is left
    /// alone (its next check sees the new lifetime). A late write of a replaced generation
    /// refreshes nothing.
    fn refresh(self: &UdpNatConn) {
        let mut cache = lock(&self.shared.cache);
        if self.shared.is_closed() || self.is_closed() {
            return;
        }
        let mut removed = Vec::new();
        let me = self as *const UdpNatConn;
        cache.update_lifetime(
            &self.key,
            |c| std::ptr::eq(Arc::as_ptr(c), me),
            self.timeout_locked(),
            Instant::now(),
            &mut removed,
        );
        self.shared.evicted(removed);
    }

    /// `Timeout`
    pub fn timeout(&self) -> Duration {
        let _cache = lock(&self.shared.cache);
        self.timeout_locked()
    }

    /// `SetTimeout`: a new idle interval for this generation (0 disables expiry); reschedules the
    /// cleanup. `false` once closed or replaced.
    pub fn set_timeout(self: &Arc<Self>, timeout: Duration) -> bool {
        let mut cache = lock(&self.shared.cache);
        if self.shared.is_closed() || self.is_closed() {
            return false;
        }
        let mut removed = Vec::new();
        let updated = cache.update_lifetime(&self.key, |c| Arc::ptr_eq(c, self), timeout, Instant::now(), &mut removed);
        self.shared.evicted(removed);
        if !updated {
            return false;
        }
        self.timeout.store(timeout.as_nanos() as u64, Ordering::Release);
        if timeout.is_zero() {
            self.shared.cleanup_remove(self);
        } else {
            self.shared.cleanup_add_or_update(self, Instant::now() + timeout);
        }
        true
    }

    /// `Close`: stops admission now; the cleanup task removes the session from the cache.
    pub fn close(self: &Arc<Self>) {
        self.close_inner();
        if !self.shared.is_closed() {
            let _cache = lock(&self.shared.cache);
            self.shared.cleanup_add_or_update(self, Instant::now());
        }
    }

    /// `close`: once — unregisters the socket release, drops the queue, closes the handler.
    fn close_inner(self: &Arc<Self>) {
        let handler = {
            let mut st = lock(&self.state);
            if st.done {
                return;
            }
            drop(st);
            self.shared.unregister_release(self);
            st = lock(&self.state);
            if st.done {
                return;
            }
            while self.dequeue_locked(&mut st).is_some() {}
            st.queue = Vec::new();
            st.done = true;
            self.closed.store(true, Ordering::Release);
            self.signal.notify_all();
            st.handler.clone()
        };
        if let Some(h) = handler {
            h.close();
        }
    }

    /// `closeFromCache`: the eviction callback.
    fn close_from_cache(self: &Arc<Self>) {
        self.close_inner();
        self.shared.cleanup_remove(self);
        self.handle_close(None);
    }

    /// `handleClose`: the close callback handed to the downstream; eviction runs it too. Once:
    /// admission stops before the inbound's state is retired, so a packet cannot recreate client
    /// state in between.
    pub fn handle_close(self: &Arc<Self>, cause: CloseCause) {
        if self.cleaned.swap(true, Ordering::AcqRel) {
            return;
        }
        self.close_inner();
        if let Some(f) = lock(&self.on_close).take() {
            f(cause);
        }
    }
}

#[cfg(test)]
#[path = "service_tests.rs"]
mod tests;
