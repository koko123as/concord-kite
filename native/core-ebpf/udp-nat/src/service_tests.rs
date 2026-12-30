//! sing-box `protocol/ebpf/udp_nat_test.go` and `udp_nat_activity_test.go`, one Rust test per Go
//! test (same name in snake case). Go-only cases are noted where they are left out.

use super::*;
use core_ebpf_config::udp::{UdpSessionScope, UDP_NAT_PENDING_RELEASE_CAPACITY};
use std::sync::atomic::AtomicUsize;
use std::sync::mpsc::{channel, Receiver, Sender};

type Svc = UdpNatService<(), UdpSessionKey>;

struct NopWriter;
impl UdpNatWriter for NopWriter {
    fn write_packet(&self, _: &[u8], _: SocketAddr) -> Result<(), WriteError> {
        Ok(())
    }
}

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn key(scope: UdpSessionScope, cookie: u64) -> UdpSessionKey {
    UdpSessionKey { source: addr("192.0.2.10:53000"), scope, socket_cookie: cookie, interface_index: 0 }
}

/// A service whose downstream reports each new session on a channel, with an optional close
/// counter and writer.
fn service_with(
    timeout: Duration,
    writer: Arc<dyn UdpNatWriter>,
    closes: Option<Arc<AtomicUsize>>,
) -> (Svc, Receiver<(UdpSessionKey, Arc<UdpNatConn>)>) {
    let (tx, rx): (Sender<_>, _) = channel();
    let tx = Mutex::new(tx);
    let s = UdpNatService::new(
        move |n: NewSession<UdpSessionKey>| {
            let _ = lock(&tx).send((n.context, n.conn));
        },
        move |k: &UdpSessionKey, _, _, _: &()| {
            let closes = closes.clone();
            Some(Prepared {
                context: *k,
                writer: writer.clone(),
                on_close: closes.map(|c| {
                    Box::new(move |_: CloseCause| {
                        c.fetch_add(1, Ordering::SeqCst);
                    }) as OnClose
                }),
            })
        },
        timeout,
    );
    (s, rx)
}

fn service(timeout: Duration) -> (Svc, Receiver<(UdpSessionKey, Arc<UdpNatConn>)>) {
    service_with(timeout, Arc::new(NopWriter), None)
}

fn recv(rx: &Receiver<(UdpSessionKey, Arc<UdpNatConn>)>) -> (UdpSessionKey, Arc<UdpNatConn>) {
    rx.recv_timeout(Duration::from_secs(1)).expect("timed out waiting for UDP NAT connection")
}

fn wait_closed(c: &UdpNatConn, within: Duration) -> bool {
    let end = Instant::now() + within;
    while Instant::now() < end {
        if c.is_closed() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    c.is_closed()
}

const SRC: &str = "192.0.2.10:53000";
const DST: &str = "1.1.1.1:53";

#[test]
fn test_udp_nat_eviction_owns_cleanup_callback() {
    let closes = Arc::new(AtomicUsize::new(0));
    let (s, rx) = service_with(Duration::from_secs(3600), Arc::new(NopWriter), Some(closes.clone()));
    s.new_packet(key(UdpSessionScope::LocalTc, 7), &[b"packet"], addr(SRC), addr(DST), &());
    let (_, conn) = recv(&rx);
    conn.close_from_cache();
    conn.handle_close(None);
    assert_eq!(closes.load(Ordering::SeqCst), 1);
}

#[test]
fn test_udp_nat_separates_equal_sources_by_kernel_identity() {
    let (s, rx) = service(Duration::from_secs(60));
    let (k1, k2) = (key(UdpSessionScope::LocalTc, 1), key(UdpSessionScope::LocalTc, 2));
    s.new_packet(k1, &[b"first"], addr(SRC), addr(DST), &());
    s.new_packet(k2, &[b"second"], addr(SRC), addr(DST), &());
    let (a, ca) = recv(&rx);
    let (b, cb) = recv(&rx);
    assert!(!Arc::ptr_eq(&ca, &cb), "different kernel flow identities shared one connection");
    assert_eq!([a, b].iter().filter(|k| **k == k1 || **k == k2).count(), 2);
    assert_ne!(a, b);
    for c in [ca, cb] {
        c.read_packet().unwrap();
        assert!(c.set_timeout(Duration::from_secs(60)) && c.timeout() > Duration::ZERO);
    }
}

#[test]
fn test_udp_nat_buffer_batch_preserves_datagrams() {
    let (s, rx) = service(Duration::from_secs(60));
    let dests = [addr("1.1.1.1:53"), addr("8.8.8.8:53"), addr("1.1.1.1:53")];
    s.new_packet_buffer_batch(
        key(UdpSessionScope::LocalTc, 7),
        vec![b"first".to_vec(), b"second".to_vec(), b"third".to_vec()],
        addr(SRC),
        &dests,
        &(),
    );
    let (_, conn) = recv(&rx);
    let got = conn.read_packets(8).unwrap();
    assert_eq!(got.len(), 3);
    for (i, want) in ["first", "second", "third"].iter().enumerate() {
        assert_eq!((got[i].data.as_slice(), got[i].destination), (want.as_bytes(), dests[i]));
    }
    // mismatched lengths drop the batch
    s.new_packet_buffer_batch(key(UdpSessionScope::LocalTc, 8), vec![vec![1]], addr(SRC), &[], &());
    assert!(rx.recv_timeout(Duration::from_millis(30)).is_err());
}

#[test]
fn test_udp_nat_owned_packet_released_when_prepare_rejects() {
    let s: Svc = UdpNatService::new(|_| panic!("no session"), |_, _, _, _| None, Duration::from_secs(60));
    s.new_packet_buffer(key(UdpSessionScope::LocalTc, 0), b"rejected".to_vec(), addr(SRC), addr(DST), &());
    let d = s.diagnostics();
    assert_eq!((d.active_sessions, d.created_sessions, d.queue_bytes), (0, 0, 0));
}

// TestUDPNATOwnedPacketReusesCompatibleBuffer / TestUDPNATQueuedOwnedPacketAddsRequiredHeadroom are
// sing buffer-headroom behaviours (`ReadWaitOptions.Copy`); owned `Vec<u8>` datagrams move to the
// handler as they are. The move itself:
#[test]
fn handler_receives_owned_packets_in_order() {
    struct H(Mutex<Vec<(Vec<u8>, SocketAddr)>>);
    impl UdpNatPacketHandler for H {
        fn new_packet(&self, data: Vec<u8>, destination: SocketAddr) {
            lock(&self.0).push((data, destination));
        }
    }
    let (s, rx) = service(Duration::from_secs(60));
    let k = key(UdpSessionScope::LocalTc, 0);
    s.new_packet(k, &[b"ini", b"tial"], addr(SRC), addr(DST), &());
    let (_, conn) = recv(&rx);
    let h = Arc::new(H(Mutex::new(Vec::new())));
    conn.set_handler(h.clone());
    s.new_packet_buffer(k, b"owned".to_vec(), addr(SRC), addr(DST), &());
    let got = lock(&h.0).clone();
    assert_eq!(got, vec![(b"initial".to_vec(), addr(DST)), (b"owned".to_vec(), addr(DST))]);
    assert_eq!(s.diagnostics().queue_depth, 0);
}

#[test]
fn test_udp_nat_owned_packet_released_when_queue_is_full() {
    let (s, rx) = service(Duration::from_secs(60));
    let k = key(UdpSessionScope::LocalTc, 0);
    for _ in 0..100 {
        s.new_packet_buffer(k, vec![0u8; 4096], addr(SRC), addr(DST), &());
    }
    let (_, conn) = recv(&rx);
    let queued = s.diagnostics().queue_depth;
    assert!(queued > 0 && queued < 100, "byte-bounded partial queue, got {queued}");
    // sing's buf.NewPacket is a 64 KiB allocation
    let mut overflow = Vec::with_capacity(65535);
    overflow.extend_from_slice(b"overflow");
    s.new_packet_buffer(k, overflow, addr(SRC), addr(DST), &());
    let d = s.diagnostics();
    assert!(d.queue_drops > 0);
    assert_eq!(d.queue_depth, queued);
    assert!(d.queue_bytes <= UDP_NAT_SESSION_QUEUE_LIMIT);
    while conn.queued().0 > 0 {
        conn.read_packet().unwrap();
    }
    let d = s.diagnostics();
    assert_eq!((d.queue_depth, d.queue_bytes), (0, 0));
}

#[test]
fn test_udp_nat_byte_budget_counts_backing_capacity() {
    let (s, rx) = service(Duration::from_secs(3600));
    let k = key(UdpSessionScope::LocalTc, 0);
    // 1200 bytes in a 2048-byte allocation: the queue holds the allocation
    let mut first = Vec::with_capacity(2048);
    first.resize(1200, 0);
    s.new_packet_buffer(k, first, addr(SRC), addr(DST), &());
    let (_, conn) = recv(&rx);
    assert!(s.diagnostics().queue_bytes >= 2048);
    for _ in 0..150 {
        let mut b = Vec::with_capacity(2048);
        b.resize(1200, 0);
        s.new_packet_buffer(k, b, addr(SRC), addr(DST), &());
    }
    let d = s.diagnostics();
    assert!(d.queue_drops > 0);
    assert!(d.queue_bytes <= UDP_NAT_SESSION_QUEUE_LIMIT);
    assert!(d.queue_depth <= UDP_NAT_SESSION_QUEUE_LIMIT / 2048);
    conn.close();
    let d = s.diagnostics();
    assert_eq!((d.queue_depth, d.queue_bytes), (0, 0), "close releases the queue");
}

#[test]
fn test_udp_nat_diagnostics_track_creation_and_eviction() {
    let (s, _rx) = service(Duration::from_secs(3600));
    for cookie in 1..=1025 {
        s.new_packet(key(UdpSessionScope::LocalTc, cookie), &[b"packet"], addr(SRC), addr("223.5.5.5:53"), &());
    }
    let d = s.diagnostics();
    assert_eq!((d.active_sessions, d.created_sessions, d.capacity_evictions), (1024, 1025, 1));
    // the evicted session is closed
    assert!(s.peek(&key(UdpSessionScope::LocalTc, 1)).is_none());
}

#[test]
fn test_udp_nat_handler_can_close_while_queued_packets_drain() {
    struct Closing {
        conn: Mutex<Option<Arc<UdpNatConn>>>,
        calls: AtomicUsize,
    }
    impl UdpNatPacketHandler for Closing {
        fn new_packet(&self, _: Vec<u8>, _: SocketAddr) {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if let Some(c) = lock(&self.conn).clone() {
                c.close();
            }
        }
    }
    let (s, rx) = service(Duration::from_secs(60));
    let k = key(UdpSessionScope::LocalTc, 0);
    s.new_packet_buffer(k, b"queued".to_vec(), addr(SRC), addr(DST), &());
    s.new_packet_buffer(k, b"also queued".to_vec(), addr(SRC), addr(DST), &());
    let (_, conn) = recv(&rx);
    let h = Arc::new(Closing { conn: Mutex::new(Some(conn.clone())), calls: AtomicUsize::new(0) });
    let (done_tx, done_rx) = channel();
    let c2 = conn.clone();
    let h2 = h.clone();
    std::thread::spawn(move || {
        c2.set_handler(h2);
        let _ = done_tx.send(());
    });
    done_rx.recv_timeout(Duration::from_secs(2)).expect("closing handler deadlocked queue draining");
    assert_eq!(h.calls.load(Ordering::SeqCst), 1);
    assert_eq!(s.diagnostics().queue_bytes, 0);
    *lock(&h.conn) = None;
}

#[test]
fn test_udp_nat_expires_without_another_packet() {
    let (s, rx) = service(Duration::from_millis(30));
    let k = key(UdpSessionScope::LocalCgroup, 42);
    s.new_packet_buffer(k, b"queued".to_vec(), addr(SRC), addr(DST), &());
    let (_, conn) = recv(&rx);
    assert!(wait_closed(&conn, Duration::from_secs(2)), "did not expire without another packet");
    assert_eq!(conn.queued(), (0, 0), "queued packet released on expiry");
    assert!(s.peek(&k).is_none(), "expired connection remains cached");
}

#[test]
fn test_udp_nat_refresh_postpones_cleanup() {
    let (s, rx) = service(Duration::from_millis(200));
    let k = key(UdpSessionScope::LocalTc, 7);
    s.new_packet(k, &[b"first"], addr(SRC), addr(DST), &());
    let (_, conn) = recv(&rx);
    std::thread::sleep(Duration::from_millis(120));
    s.new_packet(k, &[b"refresh"], addr(SRC), addr(DST), &());
    std::thread::sleep(Duration::from_millis(120));
    assert!(!conn.is_closed(), "cleanup ignored the refreshed lifetime");
    assert!(wait_closed(&conn, Duration::from_secs(2)), "refreshed connection did not eventually expire");
}

#[test]
fn test_udp_nat_set_timeout_reschedules_cleanup() {
    let (s, rx) = service(Duration::from_secs(60));
    let k = UdpSessionKey { interface_index: 12, ..key(UdpSessionScope::SharedTc, 0) };
    s.new_packet(k, &[b"packet"], addr(SRC), addr(DST), &());
    let (_, conn) = recv(&rx);
    assert!(conn.set_timeout(Duration::from_millis(30)));
    assert!(wait_closed(&conn, Duration::from_secs(2)), "shortened timeout did not wake cleanup");
}

#[test]
fn test_udp_nat_close_removes_connection_immediately() {
    let (s, rx) = service(Duration::from_secs(3600));
    let k = key(UdpSessionScope::LocalCgroup, 99);
    s.new_packet(k, &[b"packet"], addr(SRC), addr(DST), &());
    let (_, conn) = recv(&rx);
    conn.close();
    let end = Instant::now() + Duration::from_secs(2);
    while s.peek(&k).is_some() {
        assert!(Instant::now() < end, "closed connection remains cached");
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(s.next_cleanup().is_none(), "closed connection remains scheduled");
}

#[test]
fn test_udp_nat_socket_release_closes_local_cgroup_connection() {
    let (s, rx) = service(Duration::from_secs(3600));
    let k = key(UdpSessionScope::LocalCgroup, 42);
    s.new_packet(k, &[b"packet"], addr(SRC), addr("223.5.5.5:53"), &());
    let (_, conn) = recv(&rx);
    s.release_socket(42);
    assert!(wait_closed(&conn, Duration::from_secs(1)));
    let d = s.diagnostics();
    assert_eq!((d.socket_release_events, d.socket_release_matched), (1, 1));
}

#[test]
fn test_udp_nat_socket_release_before_session() {
    let (s, rx) = service(Duration::from_secs(3600));
    let k = key(UdpSessionScope::LocalCgroup, 43);
    s.release_socket(43);
    s.new_packet(k, &[b"packet"], addr(SRC), addr("223.5.5.5:53"), &());
    assert!(rx.recv_timeout(Duration::from_millis(50)).is_err(), "session started after its socket was released");
    assert!(s.peek(&k).is_none());
    let d = s.diagnostics();
    assert_eq!((d.socket_release_events, d.socket_release_matched, d.created_sessions), (1, 0, 1));
}

#[test]
fn test_udp_nat_pending_socket_release_capacity_is_reported() {
    let s: Svc = UdpNatService::new(|_| {}, |_, _, _, _| None, Duration::from_secs(3600));
    for cookie in 1..=UDP_NAT_PENDING_RELEASE_CAPACITY as u64 + 1 {
        s.release_socket(cookie);
    }
    let d = s.diagnostics();
    assert_eq!(d.socket_release_events, UDP_NAT_PENDING_RELEASE_CAPACITY as u64 + 1);
    assert_eq!(d.pending_release_capacity_rejected, 1);
}

#[test]
fn test_udp_nat_socket_release_does_not_close_tc_connection() {
    let (s, rx) = service(Duration::from_secs(3600));
    s.new_packet(key(UdpSessionScope::LocalTc, 44), &[b"packet"], addr(SRC), addr("223.5.5.5:53"), &());
    let (_, conn) = recv(&rx);
    s.release_socket(44);
    std::thread::sleep(Duration::from_millis(50));
    assert!(!conn.is_closed(), "socket release closed a local TC session");
}

#[test]
fn test_udp_nat_read_packet_empty_datagram() {
    let (s, rx) = service(Duration::from_secs(3600));
    let k = key(UdpSessionScope::LocalTc, 45);
    s.new_packet(k, &[&[]], addr(SRC), addr(DST), &());
    let (_, conn) = recv(&rx);
    let p = conn.read_packet().unwrap();
    assert_eq!((p.data.len(), p.destination), (0, addr(DST)));
    s.new_packet(k, &[b"ping"], addr(SRC), addr(DST), &());
    assert_eq!(conn.read_packet().unwrap().data, b"ping");
}

#[test]
fn read_deadlines_and_close_wake_readers() {
    let (s, rx) = service(Duration::from_secs(3600));
    s.new_packet(key(UdpSessionScope::LocalTc, 1), &[b"x"], addr(SRC), addr(DST), &());
    let (_, conn) = recv(&rx);
    conn.read_packet().unwrap();
    let t = Instant::now();
    conn.set_read_deadline(Some(t + Duration::from_millis(20)));
    assert_eq!(conn.read_packet(), Err(ReadError::DeadlineExceeded));
    assert!(t.elapsed() >= Duration::from_millis(20));
    conn.set_read_deadline(Some(Instant::now()));
    assert_eq!(conn.read_packet(), Err(ReadError::DeadlineExceeded));
    conn.set_read_deadline(None);
    let c2 = conn.clone();
    let reader = std::thread::spawn(move || c2.read_packet());
    std::thread::sleep(Duration::from_millis(20));
    conn.close();
    assert_eq!(reader.join().unwrap(), Err(ReadError::Closed));
}

// ---- udp_nat_activity_test.go ----

#[derive(Default)]
struct ActivityWriter {
    fail: Mutex<Option<Box<dyn Fn() -> WriteError + Send + Sync>>>,
    gate: Mutex<Option<(Sender<()>, Receiver<()>)>>,
}

impl UdpNatWriter for ActivityWriter {
    fn write_packet(&self, _: &[u8], _: SocketAddr) -> Result<(), WriteError> {
        self.write_packets(&[])
    }
    fn write_packets(&self, _: &[(&[u8], SocketAddr)]) -> Result<(), WriteError> {
        if let Some((entered, resume)) = lock(&self.gate).take() {
            let _ = entered.send(());
            let _ = resume.recv();
        }
        match &*lock(&self.fail) {
            Some(f) => Err(f()),
            None => Ok(()),
        }
    }
}

fn activity(scope: UdpSessionScope, w: Arc<ActivityWriter>) -> (Svc, Arc<UdpNatConn>) {
    let (s, rx) = service_with(Duration::from_secs(60), w, None);
    s.new_packet(key(scope, 42), &[b"request"], addr(SRC), addr(SRC), &());
    let (_, c) = recv(&rx);
    (s, c)
}

fn lifetime(s: &Svc, c: &UdpNatConn) -> Option<Instant> {
    s.peek_lifetime(c.key()).flatten()
}

#[test]
fn test_udp_nat_downlink_refreshes_lifetime() {
    for scope in [UdpSessionScope::LocalCgroup, UdpSessionScope::LocalTc, UdpSessionScope::SharedRewrite] {
        for batch in [false, true] {
            let (s, c) = activity(scope, Arc::default());
            let before = lifetime(&s, &c).unwrap();
            let cleanup_deadline = s.next_cleanup();
            std::thread::sleep(Duration::from_millis(5));
            if batch {
                c.write_packet_batch(&[(&[], c.local_addr())]).unwrap();
            } else {
                c.write_packet(&[], c.local_addr()).unwrap();
            }
            assert!(lifetime(&s, &c).unwrap() > before, "downlink failed to renew ({scope:?}, {batch})");
            assert_eq!((c.timeout(), s.diagnostics().created_sessions), (Duration::from_secs(60), 1));
            assert_eq!(s.next_cleanup(), cleanup_deadline, "a write rescheduled the cleanup heap");
        }
    }
}

// TestUDPNATTimeoutCooperatesWithSing: sing's canceler only ever shortens; concord has no
// canceler, so the part kept is the per-session timeout surviving uplink and SetTimeout(0).
#[test]
fn test_udp_nat_timeout_survives_uplink_and_zero_disables() {
    let (s, c) = activity(UdpSessionScope::LocalTc, Arc::default());
    assert!(c.set_timeout(Duration::from_secs(10)));
    let before = lifetime(&s, &c).unwrap();
    std::thread::sleep(Duration::from_millis(5));
    s.new_packet(*c.key(), &[b"uplink"], c.local_addr(), c.local_addr(), &());
    let after = lifetime(&s, &c).unwrap();
    assert!(after > before && after <= Instant::now() + Duration::from_secs(10), "uplink lost the override");
    assert!(c.set_timeout(Duration::ZERO) && c.timeout() == Duration::ZERO);
    c.write_packet(&[], c.local_addr()).unwrap();
    assert_eq!(s.peek_lifetime(c.key()), Some(None), "downlink re-enabled a disabled timeout");
}

#[test]
fn test_udp_nat_late_batch_cannot_refresh_replacement() {
    let w = Arc::new(ActivityWriter::default());
    let (entered_tx, entered_rx) = channel();
    let (resume_tx, resume_rx) = channel();
    let (s, c) = activity(UdpSessionScope::LocalTc, w.clone());
    *lock(&w.gate) = Some((entered_tx, resume_rx));
    let c2 = c.clone();
    let late = std::thread::spawn(move || c2.write_packet_batch(&[(&[], c2.local_addr())]));
    entered_rx.recv().unwrap();
    s.remove(c.key());
    s.new_packet(*c.key(), &[b"replacement"], c.local_addr(), c.local_addr(), &());
    let replacement = s.peek(c.key()).unwrap();
    assert!(!Arc::ptr_eq(&replacement, &c));
    let before = lifetime(&s, &replacement);
    std::thread::sleep(Duration::from_millis(5));
    resume_tx.send(()).unwrap();
    // the old generation is closed, so its late write reports closed or succeeds without effect
    let _ = late.join().unwrap();
    assert_eq!(lifetime(&s, &replacement), before, "late batch refreshed the replacement");
    assert!(!c.set_timeout(Duration::from_secs(3600)), "old generation changed the replacement");
}

#[test]
fn test_udp_nat_write_error_boundaries() {
    type Mk = fn() -> WriteError;
    let cases: [(&str, Mk, u64, u64, bool); 4] = [
        ("congestion", || WriteError::Drops(WriteDrops { busy: 2, ..Default::default() }), 2, 0, false),
        ("oversized", || WriteError::Drops(WriteDrops { too_large: 2, ..Default::default() }), 0, 2, false),
        (
            "mixed",
            || {
                WriteError::Joined(vec![
                    WriteError::Drops(WriteDrops { busy: 1, ..Default::default() }),
                    WriteError::Fatal(io::Error::new(io::ErrorKind::NotConnected, "closed")),
                ])
            },
            1,
            0,
            true,
        ),
        ("setup_enobufs", || WriteError::Fatal(io::Error::from_raw_os_error(105)), 0, 0, true),
    ];
    for (name, mk, busy, too_large, fatal) in cases {
        let w = Arc::new(ActivityWriter::default());
        *lock(&w.fail) = Some(Box::new(mk));
        let (s, c) = activity(UdpSessionScope::LocalTc, w);
        let before = lifetime(&s, &c);
        std::thread::sleep(Duration::from_millis(5));
        let r = c.write_packet_batch(&[(&[], c.local_addr()), (&[], c.local_addr())]);
        assert_eq!(r.is_err(), fatal, "{name}");
        assert_eq!(lifetime(&s, &c), before, "{name}: a dropped or failed batch refreshed the deadline");
        let d = s.diagnostics();
        assert_eq!((d.send_busy_drops, d.send_too_large_drops), (busy, too_large), "{name}");
    }
}

#[test]
fn test_udp_nat_concurrent_activity_and_close() {
    let (s, c) = activity(UdpSessionScope::LocalTc, Arc::default());
    let workers: Vec<_> = (0..4)
        .map(|_| {
            let c = c.clone();
            std::thread::spawn(move || {
                for _ in 0..100 {
                    let _ = c.write_packet(&[], c.local_addr());
                    c.set_timeout(Duration::from_secs(60));
                    let _ = c.timeout();
                }
            })
        })
        .collect();
    c.close();
    s.close();
    for w in workers {
        w.join().unwrap();
    }
    assert!(c.is_closed() && s.is_closed());
}

#[test]
fn test_udp_nat_downlink_only_stays_alive_until_idle() {
    for batch in [false, true] {
        let (_s, c) = activity(UdpSessionScope::LocalTc, Arc::default());
        assert!(c.set_timeout(Duration::from_millis(500)));
        for _ in 0..4 {
            std::thread::sleep(Duration::from_millis(150));
            let r = if batch {
                c.write_packet_batch(&[(&[], c.local_addr())])
            } else {
                c.write_packet(&[], c.local_addr())
            };
            assert!(r.is_ok() && !c.is_closed(), "downlink-only session expired while active");
        }
        assert!(wait_closed(&c, Duration::from_secs(2)), "downlink-only session did not expire once idle");
    }
}

#[test]
fn test_udp_nat_downlink_updates_eviction_order() {
    let (s, active) = activity(UdpSessionScope::LocalTc, Arc::default());
    for cookie in 43..1066 {
        s.new_packet(key(UdpSessionScope::LocalTc, cookie), &[b"request"], addr(SRC), addr(SRC), &());
    }
    active.write_packet(&[], active.local_addr()).unwrap();
    s.new_packet(key(UdpSessionScope::LocalTc, 1066), &[b"new"], addr(SRC), addr(SRC), &());
    assert!(!active.is_closed(), "capacity pressure evicted an active downlink session");
    let d = s.diagnostics();
    assert_eq!((d.created_sessions, d.capacity_evictions), (1025, 1));
}

#[test]
fn idle_service_starts_no_thread_and_closes() {
    let s: Svc = UdpNatService::new_idle(|_| {}, |_, _, _, _| None, Duration::from_secs(1));
    assert!(lock(&s.start).is_none());
    s.close();
    s.start();
    assert!(lock(&s.start).is_none(), "started after close");
    s.new_packet(key(UdpSessionScope::LocalTc, 1), &[b"x"], addr(SRC), addr(DST), &());
    assert_eq!(s.diagnostics().created_sessions, 0);
}

#[test]
fn service_close_closes_every_session_once() {
    let closes = Arc::new(AtomicUsize::new(0));
    let (s, rx) = service_with(Duration::from_secs(3600), Arc::new(NopWriter), Some(closes.clone()));
    for cookie in 1..=3 {
        s.new_packet(key(UdpSessionScope::LocalCgroup, cookie), &[b"x"], addr(SRC), addr(DST), &());
    }
    let conns: Vec<_> = (0..3).map(|_| recv(&rx).1).collect();
    s.close();
    s.close();
    assert!(conns.iter().all(|c| c.is_closed()));
    assert_eq!(closes.load(Ordering::SeqCst), 3);
    assert_eq!(s.diagnostics().active_sessions, 0);
    s.release_socket(1);
    assert_eq!(s.diagnostics().socket_release_events, 0, "release after close is ignored");
}

/// U7 — sing-box beta.6-reF1nd.1 `udp_nat_cleanup.go`:168-180 with freelru `PeekWithLifetime`
/// (sagernet/sing @36ef201 `contrab/freelru/lru.go`:718-728): the cleanup task popped the entry,
/// then `SetTimeout(0)` (udp_nat.go:839-856) ran before `cleanupEntry` took the cache lock. The
/// lifetime comes back as `time.UnixMilli(0)`, not the zero `time.Time`, so the entry is re-queued
/// already due, again on every pass, until the session closes.
#[test]
fn u7_cleanup_requeues_a_disabled_timeout_already_due() {
    let (tx, rx): (Sender<_>, _) = channel();
    let tx = Mutex::new(tx);
    let s: Svc = UdpNatService::new_idle(
        move |n: NewSession<UdpSessionKey>| {
            let _ = lock(&tx).send((n.context, n.conn));
        },
        |k: &UdpSessionKey, _, _, _: &()| Some(Prepared { context: *k, writer: Arc::new(NopWriter), on_close: None }),
        Duration::from_secs(60),
    );
    s.new_packet(key(UdpSessionScope::LocalTc, 0), &[b"x"], addr(SRC), addr(DST), &());
    let (_, c) = recv(&rx);
    let popped = s.shared.cleanup_pop_due(Instant::now() + Duration::from_secs(61)).expect("scheduled at creation");
    assert!(c.set_timeout(Duration::ZERO));
    assert!(s.next_cleanup().is_none(), "SetTimeout(0) found nothing left to remove");
    s.shared.cleanup_entry(&popped);
    let due = s.next_cleanup().expect("re-queued at UnixMilli(0)");
    assert!(due <= Instant::now(), "already due");
    for _ in 0..3 {
        let again = s.shared.cleanup_pop_due(Instant::now()).expect("due again");
        s.shared.cleanup_entry(&again);
        assert!(s.next_cleanup().is_some_and(|d| d <= Instant::now()), "every pass re-queues it");
    }
    assert!(!c.is_closed());
    // closing ends it: the closed session fails the health check and is removed
    c.close();
    while let Some(e) = s.shared.cleanup_pop_due(Instant::now()) {
        s.shared.cleanup_entry(&e);
    }
    assert!(s.next_cleanup().is_none());
    assert_eq!(s.peek_lifetime(c.key()), None);
}

/// U8 — sing-box beta.6-reF1nd.1 `udp_nat.go`:414-420 `memoryCost` on a `buf.NewSize(n)` buffer
/// (udp_nat.go:271): the expected costs are what Go 1.26 printed for sagernet/sing @36ef201.
#[test]
fn u8_copied_packet_cost_matches_go() {
    for (n, go) in [
        (0usize, 112i64),
        (1, 176),
        (63, 176),
        (64, 176),
        (65, 240),
        (128, 240),
        (129, 368),
        (1500, 2160),
        (2048, 2160),
        (2049, 4208),
        (65535, 65648),
        (65536, 65648),
        (65537, 73840),
        (73728, 73840),
        (73729, 73841),
        (100000, 100112),
    ] {
        let mut data = Vec::with_capacity(sing_buffer_capacity(n));
        data.resize(n, 0);
        assert_eq!(UdpNatPacket { data, destination: addr(DST) }.memory_cost(), go, "{n} bytes");
    }
}

/// U8 — the session queue limit (212992 bytes) admits as many packets as Go: 4096-byte buffers
/// cost 4208, so 50 fit (TestUDPNATOwnedPacketReleasedWhenQueueIsFull only asks for a partial
/// queue; the count is Go's arithmetic).
#[test]
fn u8_session_queue_admits_go_packet_count() {
    let (s, rx) = service(Duration::from_secs(60));
    let k = key(UdpSessionScope::LocalTc, 0);
    for _ in 0..100 {
        s.new_packet(k, &[&[0u8; 4096][..]], addr(SRC), addr(DST), &());
    }
    let _conn = recv(&rx);
    let d = s.diagnostics();
    assert_eq!(d.queue_depth, UDP_NAT_SESSION_QUEUE_LIMIT / 4208);
    assert_eq!(d.queue_bytes, 50 * 4208);
    assert_eq!(d.queue_drops, 50);
}

// udp_nat.go:422-428: the deadline is checked before the queue, so a passed deadline wins over a
// queued packet (the packet stays queued).
#[test]
fn d1_wait_packet_checks_the_deadline_before_the_queue() {
    let (s, rx) = service(Duration::from_secs(3600));
    s.new_packet(key(UdpSessionScope::LocalTc, 2), &[b"x"], addr(SRC), addr(DST), &());
    let (_, conn) = recv(&rx);
    conn.set_read_deadline(Some(Instant::now()));
    assert_eq!(conn.read_packet(), Err(ReadError::DeadlineExceeded));
    assert_eq!(conn.queued().0, 1);
    conn.set_read_deadline(None);
    assert_eq!(conn.read_packet().unwrap().data, b"x");
}

// udp_nat.go:868-885 close drops the queued packets, so waitPacket (:429-439) answers
// io.ErrClosedPipe at once.
#[test]
fn d1_wait_packet_after_close_is_closed() {
    let (s, rx) = service(Duration::from_secs(3600));
    s.new_packet(key(UdpSessionScope::LocalTc, 3), &[b"a"], addr(SRC), addr(DST), &());
    let (_, conn) = recv(&rx);
    conn.close();
    assert_eq!(conn.queued().0, 0);
    assert_eq!(conn.read_packet(), Err(ReadError::Closed));
}

// udp_nat.go:614-626: ReadPacket into a full buffer is io.ErrShortBuffer and drops the datagram;
// into a smaller free part it copies what fits.
#[test]
fn d1_read_packet_short_buffer() {
    let (s, rx) = service(Duration::from_secs(3600));
    let k = key(UdpSessionScope::LocalTc, 4);
    s.new_packet(k, &[b"hello"], addr(SRC), addr(DST), &());
    let (_, conn) = recv(&rx);
    let mut full = vec![0u8; 4];
    assert_eq!(conn.read_packet_into(&mut full, 4), Ok(PacketRead::ShortBuffer(addr(DST))));
    assert_eq!(conn.queued().0, 0, "the datagram is dropped");
    s.new_packet(k, &[b"hello"], addr(SRC), addr(DST), &());
    let mut part = vec![9u8];
    assert_eq!(conn.read_packet_into(&mut part, 4), Ok(PacketRead::Read(addr(DST))));
    assert_eq!(part, b"\x09hel");
}
