//! Behaviour inventory of the reply socket pool against reF1nd/sing-box @ 8fcc403
//! `protocol/ebpf/udp_reply_socket_pool.go` (docs/port-review-udp-nat-2.md, items RS*) and the
//! upstream tests of `udp_state_test.go` not already ported in `tests` above. The GSO cases of
//! `udp_reply_socket_pool_test.go:82-159` test `newUDPReplyBatchWriter`, which lives in ext with
//! the core's UDP I/O, not here.

use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

/// A socket that records when it is dropped (Go: `conn.Close()`).
struct Sock {
    id: usize,
    log: Arc<Mutex<Vec<String>>>,
}

impl Drop for Sock {
    fn drop(&mut self) {
        self.log.lock().unwrap().push(format!("close {}", self.id));
    }
}

fn maker(
    log: &Arc<Mutex<Vec<String>>>,
    created: &Arc<AtomicUsize>,
) -> impl Fn(SocketAddr) -> io::Result<(Sock, Option<Cleanup>)> {
    let log = log.clone();
    let created = created.clone();
    move |_| {
        let id = created.fetch_add(1, Ordering::SeqCst) + 1;
        let l = log.clone();
        Ok((
            Sock { id, log: log.clone() },
            Some(Box::new(move || l.lock().unwrap().push(format!("cleanup {id}"))) as Cleanup),
        ))
    }
}

fn fixture() -> (Arc<Mutex<Vec<String>>>, Arc<AtomicUsize>) {
    (Arc::new(Mutex::new(Vec::new())), Arc::new(AtomicUsize::new(0)))
}

// RS1 — udp_reply_socket_pool.go:21-25, 42-51, 118-123: zero / unset values take 4096 sockets and
// 5 minutes idle.
#[test]
fn rs1_defaults() {
    let p = UdpReplySocketPool::<Sock>::new(0, Duration::ZERO);
    assert_eq!(p.socket_capacity(), 4096);
    assert_eq!(UdpReplySocketPool::<Sock>::new(-3, Duration::ZERO).socket_capacity(), 4096);
    assert_eq!(
        (UDP_REPLY_SOCKET_IDLE_TIMEOUT, UDP_REPLY_SOCKET_IN_USE_RETRY),
        (Duration::from_secs(300), Duration::from_secs(1))
    );
}

// RS2 — udp_reply_socket_pool.go:68-95: one entry per source address, created once.
#[test]
fn rs2_one_socket_per_source() {
    let (log, created) = fixture();
    let p = UdpReplySocketPool::<Sock>::default();
    let m = maker(&log, &created);
    let a = p.get("198.51.100.1:53".parse().unwrap(), &m).unwrap();
    let b = p.get("198.51.100.1:53".parse().unwrap(), &m).unwrap();
    let c = p.get("198.51.100.1:54".parse().unwrap(), &m).unwrap();
    assert!(Arc::ptr_eq(a.value(), b.value()) && !Arc::ptr_eq(a.value(), c.value()));
    assert_eq!(created.load(Ordering::SeqCst), 2);
}

// RS3 — udp_reply_socket_pool.go:88-90: a closed pool answers net.ErrClosed.
#[test]
fn rs3_closed_pool_is_err_closed() {
    let (log, created) = fixture();
    let p = UdpReplySocketPool::<Sock>::default();
    p.close();
    let e = p.get("198.51.100.1:53".parse().unwrap(), maker(&log, &created)).err().unwrap();
    assert_eq!(
        (e.kind(), e.to_string()),
        (io::ErrorKind::NotConnected, "use of closed network connection".to_string())
    );
    assert_eq!(created.load(Ordering::SeqCst), 0);
}

// RS4 / RS5 — udp_reply_socket_pool.go:27, 74-77, 91-93: the capacity error is the deadline
// pool's; a create error is returned as is.
#[test]
fn rs4_rs5_capacity_and_create_errors() {
    let (log, created) = fixture();
    let p = UdpReplySocketPool::<Sock>::new(1, Duration::from_secs(60));
    let _held = p.get("198.51.100.1:53".parse().unwrap(), maker(&log, &created)).unwrap();
    let e = p.get("198.51.100.2:53".parse().unwrap(), maker(&log, &created)).err().unwrap();
    assert_eq!(e.to_string(), "deadline pool is at capacity");
    drop(_held);
    let e = p
        .get("198.51.100.3:53".parse().unwrap(), |_| -> io::Result<(Sock, Option<Cleanup>)> {
            Err(io::Error::new(io::ErrorKind::AddrInUse, "bind failed"))
        })
        .err()
        .unwrap();
    assert_eq!(e.kind(), io::ErrorKind::AddrInUse);
}

// RS6 — udp_reply_socket_pool.go:58-63: closing an entry runs its cleanup, then closes the socket.
#[test]
fn rs6_cleanup_then_close() {
    let (log, created) = fixture();
    let p = UdpReplySocketPool::<Sock>::default();
    drop(p.get("198.51.100.1:53".parse().unwrap(), maker(&log, &created)).unwrap());
    p.reset();
    assert_eq!(*log.lock().unwrap(), vec!["cleanup 1", "close 1"]);
}

// RS7 — udp_reply_socket_pool.go:97-106: the snapshot is the deadline pool's four counters.
#[test]
fn rs7_snapshot_fields() {
    let (log, created) = fixture();
    let p = UdpReplySocketPool::<Sock>::new(1, Duration::from_secs(60));
    drop(p.get("198.51.100.1:53".parse().unwrap(), maker(&log, &created)).unwrap());
    let held = p.get("198.51.100.2:53".parse().unwrap(), maker(&log, &created)).unwrap();
    assert!(p.get("198.51.100.3:53".parse().unwrap(), maker(&log, &created)).is_err());
    let s = p.snapshot();
    assert_eq!((s.count, s.peak, s.evicted, s.capacity_rejected), (1, 1, 1, 1));
    drop(held);
}

// RS8 — udp_reply_socket_pool.go:135-143: reset closes every socket (leased ones too) and keeps
// the pool; close closes them and refuses further gets.
#[test]
fn rs8_reset_and_close() {
    let (log, created) = fixture();
    let p = UdpReplySocketPool::<Sock>::default();
    let held = p.get("198.51.100.1:53".parse().unwrap(), maker(&log, &created)).unwrap();
    p.reset();
    assert!(held.value().socket().is_none());
    assert_eq!(log.lock().unwrap().as_slice(), ["cleanup 1", "close 1"]);
    assert!(p.get("198.51.100.1:53".parse().unwrap(), maker(&log, &created)).is_ok());
    p.close();
    assert!(p.get("198.51.100.1:53".parse().unwrap(), maker(&log, &created)).is_err());
    assert_eq!(created.load(Ordering::SeqCst), 2);
}

// RS9 — udp_reply_socket_pool.go:54-57: 16 shards picked by shardIndexForAddrPort
// (udp_client_state.go:244-258: FNV-1a over the 16-byte address and both port bytes).
#[test]
fn rs9_shard_function() {
    // the pinned value of the Go function for 203.0.113.1:443 over 16 shards, hashed by hand from
    // the constants at udp_client_state.go:245-246
    let mut h: u64 = 14695981039346656037;
    for b in std::net::Ipv4Addr::new(203, 0, 113, 1).to_ipv6_mapped().octets() {
        h ^= u64::from(b);
        h = h.wrapping_mul(1099511628211);
    }
    h ^= 443;
    h = h.wrapping_mul(1099511628211);
    h ^= 443 >> 8;
    h = h.wrapping_mul(1099511628211);
    assert_eq!(
        shard_index_for_addr_port("203.0.113.1:443".parse().unwrap(), UDP_SESSION_SHARD_COUNT),
        (h & 15) as usize
    );
}

// udp_state_test.go:187-218 TestUDPReplySocketLifecycle
#[test]
fn test_udp_reply_socket_lifecycle() {
    let (log, created) = fixture();
    let p = UdpReplySocketPool::<Sock>::default();
    let d: SocketAddr = "1.1.1.1:53".parse().unwrap();
    let first = p.get(d, maker(&log, &created)).unwrap();
    first.release();
    let second = p.get(d, maker(&log, &created)).unwrap();
    second.release();
    assert!(Arc::ptr_eq(first.value(), second.value()) && created.load(Ordering::SeqCst) == 1);
    p.close();
    assert!(p.get(d, maker(&log, &created)).is_err(), "closed inbound accepted a reply socket");
    drop((first, second));
    assert!(log.lock().unwrap().contains(&"close 1".to_string()), "reply socket remained open after closure");
}

// udp_state_test.go:220-243 TestUDPReplySocketPoolSharesAcrossClients
#[test]
fn test_udp_reply_socket_pool_shares_across_clients() {
    let (log, created) = fixture();
    let p = UdpReplySocketPool::<Sock>::default();
    let d: SocketAddr = "1.1.1.1:53".parse().unwrap();
    let a = p.get(d, maker(&log, &created)).unwrap();
    let b = p.get(d, maker(&log, &created)).unwrap();
    assert!(Arc::ptr_eq(a.value(), b.value()) && created.load(Ordering::SeqCst) == 1);
    p.close();
}

// udp_reply_socket_pool_test.go:58-80 TestUDPReplySocketPoolPreservesCapacityPolicy (capacity 2)
#[test]
fn test_udp_reply_socket_pool_preserves_capacity_policy_two() {
    let (log, created) = fixture();
    let p = UdpReplySocketPool::<Sock>::new(2, Duration::ZERO);
    let leases: Vec<_> = (1..=2u16)
        .map(|port| p.get(SocketAddr::new("203.0.113.1".parse().unwrap(), port), maker(&log, &created)).unwrap())
        .collect();
    let e = p.get("203.0.113.1:3".parse().unwrap(), maker(&log, &created)).err().unwrap();
    assert_eq!(e.to_string(), "deadline pool is at capacity");
    drop(leases);
    let s = p.snapshot();
    assert_eq!((s.count, s.peak, s.capacity_rejected), (2, 2, 1));
    p.close();
}
