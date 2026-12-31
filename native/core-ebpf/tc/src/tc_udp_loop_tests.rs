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

/// L11u1: listener_udp.go:140-161 — 16 KiB / 1024-byte buffers, payload + oob[:oobN] + the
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

/// L11u2: listener_udp.go:153-155 — closed class while shut down: silent, socket not closed again.
#[test]
fn l11u2_closed_after_shutdown_is_silent() {
    for errno in [None, Some(libc::ECONNRESET), Some(libc::EPIPE), Some(libc::ENOTCONN)] {
        let s = Script::new(vec![Err(ReadFailure::new(addr("127.0.0.1:7"), errno))], true);
        let (_, logs) = run(&s);
        assert!(logs.is_empty(), "{errno:?}");
        assert_eq!(*s.closed.borrow(), 0);
    }
}

/// L11u3: listener_udp.go:156-158 — any other error (or closed while not shut down) closes and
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
