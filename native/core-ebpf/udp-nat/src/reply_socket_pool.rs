//! The UDP reply socket pool: sing-box `protocol/ebpf/udp_reply_socket_pool.go`. Replies to a
//! TC-redirected client leave from a socket bound to the address the client sent to (the
//! original destination); one socket per such address is shared by every client talking to it
//! and kept in a [`DeadlinePool`] (4096 sockets, closed after 5 minutes idle, sharded by
//! `shardIndexForAddrPort`).
//!
//! The socket type is generic: ext pools the reply sockets together with their batch writer
//! (`newUDPReplyBatchWriter(socket, is6, udpgso.Disabled(nil))`, udp_reply_socket_pool.go:81,
//! 108-116: the OOB sendmmsg sender, so congestion drops one datagram and keeps the rest, with the
//! UDP_SEGMENT offload unless `SING_BOX_DISABLE_GSO`) — `core_ebpf_tc::udp_reply_socket::
//! UdpReplyBatchSocket`, which depends on the kernel's UDP I/O and is not here.
//!
//! Closing an entry runs its cleanup (the inbound's route/assignment release) and drops the
//! pool's handle to the socket; a write already holding the socket finishes on it (Go closes the
//! descriptor under it — Rust keeps it alive until that write returns).

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Duration;

use core_ebpf_config::runtime_diagnostics::EbpfUdpReplySocketDiagnostics;
use core_ebpf_config::udp_session::{shard_index_for_addr_port, UDP_SESSION_SHARD_COUNT};

use crate::deadline_pool::{Config, DeadlinePool, Lease, PoolError};

/// `udpReplySocketCapacity`
pub const UDP_REPLY_SOCKET_CAPACITY: i64 = 4096;
/// `udpReplySocketIdleTimeout`
pub const UDP_REPLY_SOCKET_IDLE_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// `udpReplySocketInUseRetry`
pub const UDP_REPLY_SOCKET_IN_USE_RETRY: Duration = Duration::from_secs(1);

pub type Cleanup = Box<dyn FnOnce() + Send>;

/// `udpReplySocketEntry`
pub struct UdpReplySocketEntry<S> {
    socket: RwLock<Option<Arc<S>>>,
    cleanup: Mutex<Option<Cleanup>>,
}

impl<S> UdpReplySocketEntry<S> {
    /// The socket, `None` once the pool closed the entry.
    pub fn socket(&self) -> Option<Arc<S>> {
        self.socket.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn close(&self) {
        if let Some(f) = self.cleanup.lock().unwrap_or_else(|e| e.into_inner()).take() {
            f();
        }
        self.socket.write().unwrap_or_else(|e| e.into_inner()).take();
    }
}

pub type UdpReplySocketLease<S> = Lease<SocketAddr, UdpReplySocketEntry<S>>;

/// `udpReplySocketPool`: built on first use with its configured (or default) capacity and idle
/// timeout.
pub struct UdpReplySocketPool<S> {
    capacity: i64,
    idle_timeout: Duration,
    pool: OnceLock<DeadlinePool<SocketAddr, UdpReplySocketEntry<S>>>,
}

impl<S: Send + Sync + 'static> Default for UdpReplySocketPool<S> {
    fn default() -> Self {
        Self::new(0, Duration::ZERO)
    }
}

/// `errUDPReplySocketCapacity` (= sing-ebpf `runtime.ErrDeadlinePoolCapacity`, "deadline pool is
/// at capacity"): the error `get` wraps in an `io::Error` when the pool is full, so a caller can
/// tell it apart from a socket error the way Go's `errors.Is` does (RS-E).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpReplySocketCapacity;

impl std::fmt::Display for UdpReplySocketCapacity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("deadline pool is at capacity")
    }
}

impl std::error::Error for UdpReplySocketCapacity {}

/// `errors.Is(err, errUDPReplySocketCapacity)` (tc_connection.go:239, 308, 324)
pub fn is_reply_socket_capacity(err: &io::Error) -> bool {
    err.get_ref().is_some_and(|e| e.is::<UdpReplySocketCapacity>())
}

fn closed_error() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "use of closed network connection")
}

impl<S: Send + Sync + 'static> UdpReplySocketPool<S> {
    /// Zero values take the defaults.
    pub fn new(capacity: i64, idle_timeout: Duration) -> Self {
        UdpReplySocketPool { capacity, idle_timeout, pool: OnceLock::new() }
    }

    /// `initialize`
    fn pool(&self) -> &DeadlinePool<SocketAddr, UdpReplySocketEntry<S>> {
        self.pool.get_or_init(|| {
            let idle = if self.idle_timeout.is_zero() { UDP_REPLY_SOCKET_IDLE_TIMEOUT } else { self.idle_timeout };
            DeadlinePool::new(Config {
                capacity: self.socket_capacity(),
                shards: UDP_SESSION_SHARD_COUNT,
                idle_timeout: idle,
                in_use_retry: idle.min(UDP_REPLY_SOCKET_IN_USE_RETRY),
                shard: Some(Box::new(|a: &SocketAddr, n| shard_index_for_addr_port(*a, n))),
                close: Some(Box::new(|e: &UdpReplySocketEntry<S>| e.close())),
            })
        })
    }

    /// `socketCapacity`
    pub fn socket_capacity(&self) -> i64 {
        if self.capacity > 0 {
            self.capacity
        } else {
            UDP_REPLY_SOCKET_CAPACITY
        }
    }

    /// `get`: the shared reply socket of `source` (the address replies come from), created by
    /// `create` with its cleanup. Holding the lease keeps it from idle and pressure eviction.
    /// A closed pool answers `NotConnected`, a full one the pool's capacity error.
    pub fn get(
        &self,
        source: SocketAddr,
        create: impl FnOnce(SocketAddr) -> io::Result<(S, Option<Cleanup>)>,
    ) -> io::Result<UdpReplySocketLease<S>> {
        let r = self.pool().acquire(&source, |a| {
            let (socket, cleanup) = create(*a)?;
            Ok::<_, io::Error>(UdpReplySocketEntry {
                socket: RwLock::new(Some(Arc::new(socket))),
                cleanup: Mutex::new(cleanup),
            })
        });
        match r {
            Ok(l) => Ok(l),
            Err(PoolError::Closed) => Err(closed_error()),
            Err(PoolError::Capacity) => Err(io::Error::other(UdpReplySocketCapacity)),
            Err(PoolError::Create(e)) => Err(e),
        }
    }

    /// `snapshot`
    pub fn snapshot(&self) -> EbpfUdpReplySocketDiagnostics {
        let s = self.pool().snapshot();
        EbpfUdpReplySocketDiagnostics {
            count: s.count,
            peak: s.peak,
            evicted: s.evicted,
            capacity_rejected: s.capacity_rejected,
        }
    }

    /// `startSweeper`
    pub fn start_sweeper(&self) {
        self.pool().start();
    }

    /// `stopSweeper`
    pub fn stop_sweeper(&self) {
        self.pool().stop();
    }

    /// `reset`: closes every socket (network change).
    pub fn reset(&self) {
        self.pool().reset();
    }

    /// `close`
    pub fn close(&self) {
        self.pool().close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn bind(cleanups: &Arc<AtomicUsize>) -> impl FnOnce(SocketAddr) -> io::Result<(UdpSocket, Option<Cleanup>)> {
        let c = cleanups.clone();
        move |_| {
            let s = UdpSocket::bind("127.0.0.1:0")?;
            Ok((
                s,
                Some(Box::new(move || {
                    c.fetch_add(1, Ordering::SeqCst);
                }) as Cleanup),
            ))
        }
    }

    // TestUDPReplySocketPoolReusesWriterAndRunsCleanup
    #[test]
    fn test_udp_reply_socket_pool_reuses_socket_and_runs_cleanup() {
        let cleanups = Arc::new(AtomicUsize::new(0));
        let pool = UdpReplySocketPool::<UdpSocket>::default();
        let src: SocketAddr = "198.51.100.1:443".parse().unwrap();
        let a = pool.get(src, bind(&cleanups)).unwrap();
        let b = pool.get(src, |_| -> io::Result<(UdpSocket, Option<Cleanup>)> { panic!("created twice") }).unwrap();
        let sa = a.value().socket().unwrap();
        assert!(Arc::ptr_eq(&sa, &b.value().socket().unwrap()));
        assert_eq!(pool.snapshot().count, 1);
        drop((a, b));
        pool.close();
        assert_eq!(cleanups.load(Ordering::SeqCst), 1);
        assert!(pool.get(src, bind(&cleanups)).is_err_and(|e| e.kind() == io::ErrorKind::NotConnected));
        // the pool dropped its handle; this one is the last
        assert_eq!(Arc::strong_count(&sa), 1);
    }

    // TestUDPReplySocketPoolPreservesCapacityPolicy
    #[test]
    fn test_udp_reply_socket_pool_preserves_capacity_policy() {
        let cleanups = Arc::new(AtomicUsize::new(0));
        let pool = UdpReplySocketPool::<UdpSocket>::new(1, Duration::from_secs(60));
        assert_eq!(pool.socket_capacity(), 1);
        assert_eq!(UdpReplySocketPool::<UdpSocket>::default().socket_capacity(), UDP_REPLY_SOCKET_CAPACITY);
        let held = pool.get("198.51.100.1:443".parse().unwrap(), bind(&cleanups)).unwrap();
        let err = pool.get("198.51.100.2:443".parse().unwrap(), bind(&cleanups)).err().unwrap();
        assert_eq!(err.to_string(), "deadline pool is at capacity");
        // RS-E: errors.Is(err, errUDPReplySocketCapacity) (udp_reply_socket_pool_test.go:70)
        assert!(is_reply_socket_capacity(&err));
        assert_eq!(pool.snapshot().capacity_rejected, 1);
        drop(held);
        // an idle socket is evicted for a new address
        pool.get("198.51.100.2:443".parse().unwrap(), bind(&cleanups)).unwrap();
        let s = pool.snapshot();
        assert_eq!((s.count, s.evicted, s.peak), (1, 1, 1));
        assert_eq!(cleanups.load(Ordering::SeqCst), 1);
    }

    // udp_state_test.go::TestUDPReplySocketPoolResetsForNetworkChange
    #[test]
    fn test_udp_reply_socket_pool_resets_for_network_change() {
        let cleanups = Arc::new(AtomicUsize::new(0));
        let pool = UdpReplySocketPool::<UdpSocket>::default();
        let src: SocketAddr = "[2001:db8::1]:53".parse().unwrap();
        let held = pool.get(src, bind(&cleanups)).unwrap();
        pool.reset();
        assert!(held.value().socket().is_none(), "reset closes leased sockets");
        assert_eq!((cleanups.load(Ordering::SeqCst), pool.snapshot().count), (1, 0));
        let fresh = pool.get(src, bind(&cleanups)).unwrap();
        assert!(fresh.value().socket().is_some());
    }

    // udp_state_test.go::TestUDPReplySocketPoolShardsSpreadAcrossDestinationPort
    #[test]
    fn test_udp_reply_socket_pool_shards_spread_across_destination_port() {
        // many addresses on one well-known port spread over the shards (a port-only key would not)
        let shards: std::collections::HashSet<usize> = (0..64)
            .map(|i| shard_index_for_addr_port(SocketAddr::new(format!("203.0.113.{i}").parse().unwrap(), 443), 16))
            .collect();
        assert!(shards.len() > 8, "one destination port collapsed onto {} shards", shards.len());
    }

    /// RS-E — only the pool's own capacity error matches (`errors.Is` on the sentinel,
    /// sing-box beta.6-reF1nd.1 udp_reply_socket_pool.go:27, tc_connection.go:239/308/324): a closed
    /// pool (`net.ErrClosed`, :88-90) or the creator's error do not, even with the same text.
    #[test]
    fn rs_e_capacity_error_is_distinguishable() {
        let cleanups = Arc::new(AtomicUsize::new(0));
        let pool = UdpReplySocketPool::<UdpSocket>::new(1, Duration::from_secs(60));
        let created = pool.get("198.51.100.1:443".parse().unwrap(), |_| {
            Err::<(UdpSocket, Option<Cleanup>), _>(io::Error::other("deadline pool is at capacity"))
        });
        assert!(created.as_ref().is_err_and(|e| !is_reply_socket_capacity(e)), "same text, not the sentinel");
        let _held = pool.get("198.51.100.1:443".parse().unwrap(), bind(&cleanups)).unwrap();
        let full = pool.get("198.51.100.2:443".parse().unwrap(), bind(&cleanups)).err().unwrap();
        assert!(is_reply_socket_capacity(&full));
        pool.close();
        let closed = pool.get("198.51.100.3:443".parse().unwrap(), bind(&cleanups)).err().unwrap();
        assert!(!is_reply_socket_capacity(&closed) && closed.kind() == io::ErrorKind::NotConnected);
    }
}

#[cfg(test)]
#[path = "reply_socket_pool_parity_tests.rs"]
mod parity;
