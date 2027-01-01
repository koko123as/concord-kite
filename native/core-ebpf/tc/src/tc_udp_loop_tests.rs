//! L11u1-L11u6 of `tc_udp_loop.rs` (sing-box e04d310 common/listener/listener_udp.go:140-167).

use std::cell::RefCell;
use std::collections::VecDeque;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::OwnedFd;
use std::sync::mpsc;
use std::time::Duration;

use super::*;

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

struct Script {
    reads: RefCell<VecDeque<Result<(Vec<u8>, Vec<u8>, SocketAddr), ReadFailure>>>,
    shut: bool,
    closed: RefCell<u32>,
    sizes: RefCell<Vec<(usize, usize)>>,
}

impl Script {
    fn new(reads: Vec<Result<(Vec<u8>, Vec<u8>, SocketAddr), ReadFailure>>, shut: bool) -> Self {
        Self { reads: RefCell::new(reads.into()), shut, closed: RefCell::new(0), sizes: RefCell::new(vec![]) }
    }
}

impl OobReadSocket for Script {
    fn read(&self, buffer: &mut [u8], oob: &mut [u8]) -> Result<(usize, usize, SocketAddr), ReadFailure> {
        self.sizes.borrow_mut().push((buffer.len(), oob.len()));
        let (p, o, s) = self.reads.borrow_mut().pop_front().expect("scripted read")?;
        buffer[..p.len()].copy_from_slice(&p);
        oob[..o.len()].copy_from_slice(&o);
        Ok((p.len(), o.len(), s))
    }
    fn is_shut_down(&self) -> bool {
        self.shut
    }
    fn close(&self) {
        *self.closed.borrow_mut() += 1;
    }
}

fn run(s: &Script) -> (Vec<(Vec<u8>, Vec<u8>, SocketAddr)>, Vec<String>) {
    let mut got = Vec::new();
    let mut logs = Vec::new();
    udp_read_loop(s, &mut |l| logs.push(l), &mut |p, o, src| got.push((p.to_vec(), o.to_vec(), src)));
    (got, logs)
}

fn closed() -> ReadFailure {
    ReadFailure::new(addr("127.0.0.1:7"), None)
}

/// L11u1: common/listener/listener_udp.go:140-161 — 16 KiB / 1024-byte buffers, payload + oob[:oobN] + the
/// unwrapped source handed on, then the next read.
#[test]
fn l11u1_reads_and_hands_on() {
    let s = Script::new(
        vec![
            Ok((b"a".to_vec(), vec![1, 2], addr("[::ffff:10.0.0.2]:5000"))),
            Ok((b"bc".to_vec(), vec![], addr("[2001:db8::1]:53"))),
            Err(closed()),
        ],
        true,
    );
    let (got, logs) = run(&s);
    assert_eq!(
        got,
        vec![(b"a".to_vec(), vec![1, 2], addr("10.0.0.2:5000")), (b"bc".to_vec(), vec![], addr("[2001:db8::1]:53"))]
    );
    assert!(logs.is_empty());
    assert_eq!(s.sizes.borrow()[0], (16 * 1024, 1024));
}

/// L11u2: common/listener/listener_udp.go:153-155 — closed class while shut down: silent, socket not closed again.
#[test]
fn l11u2_closed_after_shutdown_is_silent() {
    for errno in [None, Some(libc::ECONNRESET), Some(libc::EPIPE), Some(libc::ENOTCONN)] {
        let s = Script::new(vec![Err(ReadFailure::new(addr("127.0.0.1:7"), errno))], true);
        let (_, logs) = run(&s);
        assert!(logs.is_empty(), "{errno:?}");
        assert_eq!(*s.closed.borrow(), 0);
    }
}

/// L11u3: common/listener/listener_udp.go:156-158 — any other error (or closed while not shut down) closes and
/// logs once; no retry.
#[test]
fn l11u3_other_error_closes_and_logs() {
    let s = Script::new(vec![Err(ReadFailure::new(addr("127.0.0.1:7"), Some(libc::ENOMEM)))], true);
    let (_, logs) = run(&s);
    assert_eq!(logs, vec!["udp listener closed: read udp 127.0.0.1:7: recvmsg: cannot allocate memory"]);
    assert_eq!(*s.closed.borrow(), 1);
    let s = Script::new(vec![Err(closed())], false);
    let (_, logs) = run(&s);
    assert_eq!(logs, vec!["udp listener closed: read udp 127.0.0.1:7: use of closed network connection"]);
}

/// L11u4: the OpError text: `udp` for loopback (v4 and v6), `udp4` only for 0.0.0.0.
#[test]
fn l11u4_error_text() {
    assert_eq!(
        ReadFailure::new(addr("[::1]:9"), Some(libc::EBADF)).text,
        "read udp [::1]:9: recvmsg: bad file descriptor"
    );
    assert_eq!(ReadFailure::new(addr("0.0.0.0:9"), None).text, "read udp4 0.0.0.0:9: use of closed network connection");
}

fn loopback_receiver() -> (UdpReceiver, SocketAddr) {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let local = sock.local_addr().unwrap();
    (UdpReceiver::new(OwnedFd::from(sock), local), local)
}

/// L11u1 + L11u5 over a real socket: a datagram is read with its source; `shut_down` wakes the
/// blocked read and the loop ends silently.
#[test]
fn l11u5_real_socket_read_and_close() {
    let (receiver, local) = loopback_receiver();
    let (tx, rx) = mpsc::channel();
    let (ltx, lrx) = mpsc::channel();
    let r = receiver.clone();
    let h =
        spawn_udp_read_loop(r, move |l| ltx.send(l).unwrap(), move |p, _o, src| tx.send((p.to_vec(), src)).unwrap())
            .unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    sender.send_to(b"ping", local).unwrap();
    let (p, src) = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!((p, src), (b"ping".to_vec(), sender.local_addr().unwrap()));
    std::thread::sleep(Duration::from_millis(50));
    receiver.shut_down();
    let start = std::time::Instant::now();
    while !h.is_finished() {
        assert!(start.elapsed() < Duration::from_secs(5), "the read loop did not end after shut_down");
        std::thread::sleep(Duration::from_millis(10));
    }
    h.join().unwrap();
    assert!(lrx.try_recv().is_err(), "closing is silent");
}

/// L11u6: an empty datagram is a read of 0 bytes, not an end (only the shut-down mark ends it).
#[test]
fn l11u6_empty_datagram_is_delivered() {
    let (receiver, local) = loopback_receiver();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    sender.send_to(b"", local).unwrap();
    let mut buffer = vec![0u8; 16];
    let mut oob = vec![0u8; 64];
    let (n, _, src) = receiver.read(&mut buffer, &mut oob).unwrap();
    assert_eq!((n, src), (0, sender.local_addr().unwrap()));
}

// ---- R26 ②b: LB1-LB7 (sing-box 8fcc403 common/listener/listener_udp.go:131-152, :221-251) ----

struct Batches {
    waits: VecDeque<Result<(OobPacketBatch, u64), BatchReadError>>,
    full: u64,
}

impl OobBatchSource for Batches {
    fn wait(&mut self) -> Result<OobPacketBatch, BatchReadError> {
        let (batch, full_delta) = self.waits.pop_front().expect("scripted wait")?;
        self.full += full_delta;
        Ok(batch)
    }
    fn full_batches(&self) -> u64 {
        self.full
    }
}

fn batch_of(n: usize) -> OobPacketBatch {
    OobPacketBatch {
        buffers: (0..n).map(|i| vec![i as u8]).collect(),
        oobs: vec![Vec::new(); n],
        sources: vec![addr("127.0.0.1:1"); n],
    }
}

fn run_batches(
    waits: Vec<Result<(OobPacketBatch, u64), BatchReadError>>,
    shut: bool,
) -> (Vec<usize>, Vec<String>, u32, u32) {
    let mut b = Batches { waits: waits.into(), full: 0 };
    let s = Script::new(vec![], shut);
    let (mut sizes, mut logs, mut yields) = (Vec::new(), Vec::new(), 0u32);
    udp_batch_read_loop(
        &mut b,
        &s,
        addr("127.0.0.1:7"),
        &mut |l| logs.push(l),
        &mut |batch| sizes.push(batch.len()),
        &mut || yields += 1,
    );
    let closed = *s.closed.borrow();
    (sizes, logs, yields, closed)
}

/// LB3: common/listener/listener_udp.go:231-250 — every batch handed on whole; a yield after a batch of the batch
/// size (64) or one during which the reader counted a full window; none otherwise.
#[test]
fn lb3_batches_handed_on_and_full_batches_yield() {
    let (sizes, logs, yields, closed) = run_batches(
        vec![
            Ok((batch_of(3), 0)),
            Ok((batch_of(64), 0)),
            Ok((batch_of(4), 1)),
            Ok((batch_of(2), 0)),
            Err(BatchReadError::Closed),
        ],
        true,
    );
    assert_eq!((sizes, logs.len(), yields, closed), (vec![3, 64, 4, 2], 0, 2, 0));
    assert!(is_full_batch(64, 64, 0, 0) && is_full_batch(1, 64, 2, 3));
    assert!(!is_full_batch(63, 64, 5, 5));
}

/// LB4: common/listener/listener_udp.go:236-240 — closed-class errors while shut down end silently (no close).
#[test]
fn lb4_closed_after_shutdown_is_silent() {
    for e in [BatchReadError::Closed, BatchReadError::Eof, BatchReadError::Errno(libc::ECONNRESET)] {
        let (_, logs, _, closed) = run_batches(vec![Err(e)], true);
        assert!(logs.is_empty() && closed == 0, "{e:?}");
    }
}

/// LB5, LB6: common/listener/listener_udp.go:241-243 — other errors (or closed while not shut down) close the
/// socket and log `UDP listener closed: <err>` once.
#[test]
fn lb5_other_errors_close_and_log() {
    let (_, logs, _, closed) = run_batches(vec![Err(BatchReadError::Errno(libc::ENOMEM))], true);
    assert_eq!(logs, vec!["UDP listener closed: raw read: recvmmsg: cannot allocate memory"]);
    assert_eq!(closed, 1);
    let (_, logs, _, closed) = run_batches(vec![Ok((batch_of(1), 0)), Err(BatchReadError::Closed)], false);
    assert_eq!(logs, vec!["UDP listener closed: raw-read udp 127.0.0.1:7: use of closed network connection"]);
    assert_eq!(closed, 1);
    let (_, logs, _, _) = run_batches(vec![Err(BatchReadError::Timeout)], true);
    assert_eq!(logs, vec!["UDP listener closed: raw-read udp 127.0.0.1:7: i/o timeout"]);
}

/// LB6: oob_batch_linux.go:221-224; net/rawconn.go Read — reader errors as the reader words them,
/// `rawConn.Read` errors as `raw-read <net> <local>: ...` (`udp4` only for 0.0.0.0).
#[test]
fn lb6_batch_failure_text() {
    assert_eq!(
        batch_failure_text(addr("0.0.0.0:9"), BatchReadError::Closed),
        "raw-read udp4 0.0.0.0:9: use of closed network connection"
    );
    assert_eq!(batch_failure_text(addr("[::1]:9"), BatchReadError::Timeout), "raw-read udp [::1]:9: i/o timeout");
    assert_eq!(batch_failure_text(addr("[::1]:9"), BatchReadError::Eof), "EOF");
    assert_eq!(
        batch_failure_text(addr("[::1]:9"), BatchReadError::Errno(libc::EBADF)),
        "raw read: recvmmsg: bad file descriptor"
    );
}

/// LB1, LB3, LB7 over a real socket: the batch loop publishes its reader (batch size 64, GRO on)
/// before reading, hands the datagrams on in batches with their sources, counts them, and ends
/// silently on `shut_down`; the single handler is never called.
#[test]
fn lb1_batch_loop_on_a_real_socket() {
    let (receiver, local) = loopback_receiver();
    assert_eq!(receiver.local(), local);
    let slot = receiver.batch_slot();
    assert_eq!(udp_read_diagnostics(&slot), None, "LB7: nothing before the loop starts");
    let (tx, rx) = mpsc::channel();
    let (ltx, lrx) = mpsc::channel();
    let (stx, srx) = mpsc::channel::<()>();
    let h = spawn_udp_in_loop(
        receiver.clone(),
        move |l| ltx.send(l).unwrap(),
        move |_p, _o, _s| stx.send(()).unwrap(),
        move |batch: OobPacketBatch| tx.send(batch).unwrap(),
    )
    .unwrap();
    let start = std::time::Instant::now();
    while udp_read_diagnostics(&slot).is_none() {
        assert!(start.elapsed() < Duration::from_secs(5), "reader not published");
        std::thread::sleep(Duration::from_millis(5));
    }
    let d = udp_read_diagnostics(&slot).unwrap();
    assert_eq!((d.batch_size, d.gro_enabled), (64, true));
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    for p in [&b"one"[..], b"two", b"three"] {
        sender.send_to(p, local).unwrap();
    }
    let mut got = Vec::new();
    while got.len() < 3 {
        let batch = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(batch.sources.iter().all(|s| *s == sender.local_addr().unwrap()));
        got.extend(batch.buffers);
    }
    assert_eq!(got, vec![b"one".to_vec(), b"two".to_vec(), b"three".to_vec()]);
    assert_eq!(udp_read_diagnostics(&slot).unwrap().datagrams, 3);
    receiver.shut_down();
    let start = std::time::Instant::now();
    while !h.is_finished() {
        assert!(start.elapsed() < Duration::from_secs(5), "the batch loop did not end after shut_down");
        std::thread::sleep(Duration::from_millis(10));
    }
    h.join().unwrap();
    assert!(lrx.try_recv().is_err(), "closing is silent");
    assert!(srx.try_recv().is_err(), "no single-read call");
    assert!(udp_read_diagnostics(&slot).is_some(), "LB7: kept after the loop ends, as upstream");
}

/// LB2: common/listener/listener_udp.go:134-135, :153-190 — without a reader (or without the batch interface)
/// the single-read loop runs with `NewPacket` and nothing is published.
#[test]
fn lb2_fallback_to_single_reads() {
    for with_batch in [true, false] {
        let (receiver, local) = loopback_receiver();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.send_to(b"solo", local).unwrap();
        let r = receiver.clone();
        let stopper = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            r.shut_down();
        });
        let (mut singles, mut batches, mut logs) = (Vec::new(), 0u32, Vec::new());
        let mut batch_handle = |_b: OobPacketBatch| batches += 1;
        let batch: Option<&mut dyn FnMut(OobPacketBatch)> = if with_batch { Some(&mut batch_handle) } else { None };
        let reader = if with_batch { None } else { crate::tc_udp_loop::new_listener_batch_reader(&receiver) };
        udp_in_loop(&receiver, reader, &mut |l| logs.push(l), &mut |p, _o, s| singles.push((p.to_vec(), s)), batch);
        stopper.join().unwrap();
        assert_eq!(singles, vec![(b"solo".to_vec(), sender.local_addr().unwrap())], "with_batch={with_batch}");
        assert!(logs.is_empty());
        assert_eq!(udp_read_diagnostics(&receiver.batch_slot()), None);
        drop(batch_handle);
        assert_eq!(batches, 0);
    }
}

/// LB7: common/listener/listener_udp.go:221-229 on a production listener — none before its read loop runs a
/// batch reader; the reader's snapshot after. Needs CAP_NET_ADMIN for IP_TRANSPARENT (CI
/// privileged run).
#[test]
#[ignore]
fn lb7_listener_udp_read_diagnostics() {
    if std::env::var("KITE_EBPF_PRIV").as_deref() != Ok("1") {
        eprintln!("skipped: set KITE_EBPF_PRIV=1 (needs root)");
        return;
    }
    let l = crate::tc_listeners::ProdListener::open_at(
        crate::tc_listeners::ListenerNetwork::Udp,
        false,
        0,
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
    )
    .unwrap();
    assert_eq!(l.udp_read_diagnostics(), None);
    let receiver = l.udp_receiver().unwrap();
    let reader = new_listener_batch_reader(&receiver).unwrap();
    *receiver.batch_slot().lock().unwrap() = Some(reader.counters());
    assert_eq!(l.udp_read_diagnostics(), Some(reader.diagnostics()));
    assert_eq!(new_listener_batch_reader(&receiver).map(|r| r.diagnostics().gro_enabled), Some(true));
}
