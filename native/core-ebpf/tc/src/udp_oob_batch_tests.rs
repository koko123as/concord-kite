//! OB1-OB22 of `udp_oob_batch.rs` (sing-box 8fcc403 common/udpio/oob_batch_linux.go,
//! oob_batch.go, write_error.go; cases after oob_batch_linux_test.go).

use std::net::{SocketAddr, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use super::*;

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn u32_cmsg(level: i32, kind: i32, v: u32) -> Vec<u8> {
    marshal_cmsg(level, kind, &v.to_ne_bytes())
}

/// A bound loopback receiver (read timeout `timeout`) and its reader over `oob_size`.
fn receiver(bind: &str, timeout: Duration) -> (Arc<OwnedFd>, SocketAddr) {
    let sock = UdpSocket::bind(bind).unwrap();
    sock.set_read_timeout(Some(timeout)).unwrap();
    let local = sock.local_addr().unwrap();
    (Arc::new(OwnedFd::from(sock)), local)
}

fn reader_over(fd: &Arc<OwnedFd>, oob: usize) -> OobPacketBatchReader {
    OobPacketBatchReader::new(fd.clone(), Arc::new(AtomicBool::new(false)), oob).expect("batch reader")
}

fn setsockopt(fd: &OwnedFd, level: i32, name: i32, v: i32) {
    // SAFETY: setsockopt with a c_int on a socket the test owns.
    let rc = unsafe {
        libc::setsockopt(fd.as_raw_fd(), level, name, (&v as *const i32).cast(), std::mem::size_of::<i32>() as _)
    };
    assert_eq!(rc, 0, "setsockopt({level}, {name}) = {}", std::io::Error::last_os_error());
}

/// oob_batch_linux_test.go:692-703 `containsPacketInfo`
fn contains_cmsg(mut oob: &[u8], level: i32, kind: i32) -> bool {
    let header = cmsg_len(0);
    while oob.len() >= header {
        let (len, l, k) = super::cmsg_header(oob);
        if len < header || len > oob.len() {
            return false;
        }
        if l == level && k == kind {
            return true;
        }
        let space = cmsg_space(len - header);
        if space > oob.len() {
            break;
        }
        oob = &oob[space..];
    }
    false
}

/// oob_batch_linux_test.go:470-479 `marshalIPv4PacketInfo`
fn ipv4_pktinfo(source: [u8; 4]) -> Vec<u8> {
    let mut info = [0u8; 12];
    info[4..8].copy_from_slice(&source);
    marshal_cmsg(libc::IPPROTO_IP, libc::IP_PKTINFO, &info)
}

/// oob_batch_linux_test.go:481-490 `marshalIPv6PacketInfo`
fn ipv6_pktinfo(source: [u8; 16]) -> Vec<u8> {
    let mut info = [0u8; 20];
    info[..16].copy_from_slice(&source);
    marshal_cmsg(libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, &info)
}

/// OB22: oob_batch_linux.go:32-35 (oob_batch_linux_test.go:21-33 TestMMsgHdrABI) — `msg_len`
/// right after the msghdr, the whole aligned like the msghdr.
#[test]
fn ob22_mmsghdr_abi() {
    let header = std::mem::size_of::<libc::msghdr>();
    assert_eq!(std::mem::offset_of!(libc::mmsghdr, msg_len), header);
    let align = std::mem::align_of::<libc::msghdr>();
    let expected = (header + 4 + align - 1) & !(align - 1);
    assert_eq!(std::mem::size_of::<libc::mmsghdr>(), expected);
}

/// OB17 helpers: `unix.CmsgLen` / `unix.CmsgSpace` match the C macros (oob_batch_linux.go:338-358).
#[test]
fn ob17_cmsg_sizes_match_libc() {
    for n in [0usize, 1, 2, 4, 12, 20] {
        // SAFETY: the CMSG_* macros are pure arithmetic.
        let (len, space) = unsafe { (libc::CMSG_LEN(n as _) as usize, libc::CMSG_SPACE(n as _) as usize) };
        assert_eq!(cmsg_len(n), len, "CMSG_LEN({n})");
        assert_eq!(cmsg_space(n), space, "CMSG_SPACE({n})");
    }
    let m = marshal_cmsg(libc::IPPROTO_UDP, UDP_GRO, &4u32.to_ne_bytes());
    assert_eq!(m.len(), cmsg_space(4));
    assert_eq!(super::cmsg_header(&m), (cmsg_len(4), libc::IPPROTO_UDP, UDP_GRO));
}

/// OB17: oob_batch_linux.go:336-365 (oob_batch_linux_test.go:166-200) — GRO segment size only
/// with GRO on, the overflow count, malformed / truncated / out-of-range records invalid.
#[test]
fn ob17_udp_ancillary_read_info() {
    let gro = u32_cmsg(libc::IPPROTO_UDP, UDP_GRO, 4);
    assert_eq!(udp_ancillary_read_info(&gro, true), (4, 0, true));
    assert_eq!(udp_ancillary_read_info(&gro, false), (0, 0, true), "GRO ignored when not enabled");
    let mut both = ipv4_pktinfo([127, 0, 0, 2]);
    both.extend(u32_cmsg(libc::SOL_SOCKET, SO_RXQ_OVFL, 7));
    both.extend(&gro);
    assert_eq!(udp_ancillary_read_info(&both, true), (4, 7, true));
    assert_eq!(udp_ancillary_read_info(&[], true), (0, 0, true));
    // a header claiming 4 data bytes over a control of only the header (test:195-199)
    let mut bad = gro[..cmsg_len(0)].to_vec();
    bad[..std::mem::size_of::<usize>()].copy_from_slice(&cmsg_len(4).to_ne_bytes());
    assert!(!udp_ancillary_read_info(&bad, true).2);
    // a GRO record with fewer than 4 data bytes
    assert!(!udp_ancillary_read_info(&marshal_cmsg(libc::IPPROTO_UDP, UDP_GRO, &[1, 0]), true).2);
    assert!(!udp_ancillary_read_info(&marshal_cmsg(libc::SOL_SOCKET, SO_RXQ_OVFL, &[1]), false).2);
    assert!(!udp_ancillary_read_info(&u32_cmsg(libc::IPPROTO_UDP, UDP_GRO, 0), true).2);
    assert!(!udp_ancillary_read_info(&u32_cmsg(libc::IPPROTO_UDP, UDP_GRO, 65536), true).2);
    assert_eq!(udp_ancillary_read_info(&u32_cmsg(libc::IPPROTO_UDP, UDP_GRO, 65535), true), (65535, 0, true));
    // cmsg_len below the header
    let mut short = gro.clone();
    short[..std::mem::size_of::<usize>()].copy_from_slice(&1usize.to_ne_bytes());
    assert!(!udp_ancillary_read_info(&short, true).2);
    // trailing bytes shorter than a header end the walk
    let mut tail = gro.clone();
    tail.extend([0u8; 3]);
    assert_eq!(udp_ancillary_read_info(&tail, true), (4, 0, true));
}

/// OB15: oob_batch_linux.go:281-286; sing network/direct.go:84-101 — 16 KiB, the MTU, or 65535
/// with GRO and no MTU.
#[test]
fn ob15_read_buffer_sizes() {
    assert_eq!(ReadWaitOptions::default().packet_buffer_size(), 16 * 1024);
    assert_eq!(ReadWaitOptions { batch_size: 1, mtu: 8 }.packet_buffer_size(), 8);
    let mut r = OobPacketBatchReader::detached(64);
    r.initialize_read_waiter(ReadWaitOptions { batch_size: 4, mtu: 0 });
    assert_eq!(r.read_buffer_size(), 16 * 1024);
    r.set_gro(true);
    assert_eq!(r.read_buffer_size(), UDP_GRO_RECEIVE_BUFFER_SIZE);
    r.initialize_read_waiter(ReadWaitOptions { batch_size: 4, mtu: 64 });
    assert_eq!(r.read_buffer_size(), 64);
}

/// OB3, OB14: oob_batch_linux.go:86-96, :259-279 — batch 0 is 1, window `min(4, batch)`, slots
/// sized to the window, re-initialization releases the slot buffers.
#[test]
fn ob3_initialize_read_waiter() {
    let mut r = OobPacketBatchReader::detached(128);
    assert!(r.initialize_read_waiter(ReadWaitOptions { batch_size: 0, mtu: 0 }));
    assert_eq!((r.window(), r.slot_lengths()), (1, (1, 1, 1)));
    assert_eq!(r.diagnostics().batch_size, 1);
    r.initialize_read_waiter(ReadWaitOptions { batch_size: 64, mtu: 0 });
    assert_eq!((r.window(), r.slot_lengths()), (4, (4, 4, 4)));
    r.fill_slot_for_test(0, b"x", &[]);
    assert_eq!(r.allocated(), 1);
    r.initialize_read_waiter(ReadWaitOptions { batch_size: 2, mtu: 0 });
    assert_eq!((r.window(), r.allocated(), r.slot_lengths()), (2, 0, (2, 2, 2)));
    r.fill_slot_for_test(1, b"y", &[]);
    r.release_buffers();
    assert_eq!(r.allocated(), 0, "releaseBuffers (:385-391)");
}

/// OB13: oob_batch_linux.go:245-257 (oob_batch_linux_test.go:35-66) — grow on full windows,
/// shrink on low utilization, never below 4, small batches keep their own size.
#[test]
fn ob13_read_window_adapts_to_traffic() {
    let mut w = OobPacketBatchReader::detached(128);
    w.set_window_for_test(64, INITIAL_OOB_READ_WINDOW);
    assert_eq!(w.slot_lengths(), (4, 4, 4));
    w.adapt_window(4);
    assert_eq!(w.window(), 8);
    w.adapt_window(8);
    assert_eq!(w.window(), 16);
    for i in 0..16 {
        w.fill_slot_for_test(i, b"z", &[]);
    }
    w.adapt_window(4);
    assert_eq!((w.window(), w.allocated(), w.slot_lengths()), (8, 8, (8, 8, 8)));
    w.adapt_window(1);
    assert_eq!((w.window(), w.allocated()), (INITIAL_OOB_READ_WINDOW, 4));
    w.adapt_window(1);
    assert_eq!(w.window(), INITIAL_OOB_READ_WINDOW, "floor");
    w.set_window_for_test(64, 64);
    w.adapt_window(64);
    assert_eq!(w.window(), 64, "capped at the batch size");
    let mut small = OobPacketBatchReader::detached(128);
    small.initialize_read_waiter(ReadWaitOptions { batch_size: 2, mtu: 0 });
    assert_eq!((small.window(), small.slot_lengths().1), (2, 2));
}

/// OB16: oob_batch_linux.go:288-334 (oob_batch_linux_test.go:176-193) — `aaaabbbbcc` with
/// segment 4 is three datagrams sharing the oob and source; a plain buffer hands the first
/// segment over in place, a GRO buffer is copied out and stays with the slot (D2).
#[test]
fn ob16_append_datagrams_splits_gro() {
    let control = u32_cmsg(libc::IPPROTO_UDP, UDP_GRO, 4);
    let src = addr("127.0.0.1:53");
    let mut w = OobPacketBatchReader::detached(256);
    let (n, keep) = w.append_datagrams(b"aaaabbbbcc".to_vec(), &control, src, 4);
    assert_eq!((n, keep), (3, None));
    let got = w.take_returned();
    assert_eq!((got.len(), got.oobs.len(), got.sources.len()), (3, 3, 3));
    assert_eq!(got.buffers, vec![b"aaaa".to_vec(), b"bbbb".to_vec(), b"cc".to_vec()]);
    assert!(got.oobs.iter().all(|o| *o == control) && got.sources.iter().all(|s| *s == src));

    w.set_gro(true);
    let mut big = Vec::with_capacity(UDP_GRO_RECEIVE_BUFFER_SIZE);
    big.extend_from_slice(b"aaaabbbbcc");
    let (n, keep) = w.append_datagrams(big, &control, src, 4);
    assert_eq!(n, 3);
    assert_eq!(keep.map(|k| (k.len(), k.capacity() >= UDP_GRO_RECEIVE_BUFFER_SIZE)), Some((0, true)));
    let got = w.take_returned();
    assert_eq!(got.buffers, vec![b"aaaa".to_vec(), b"bbbb".to_vec(), b"cc".to_vec()]);
    assert!(got.buffers.iter().all(|b| b.capacity() < 64), "compacted copies");

    // no segmentation (segment 0, or >= length): one datagram
    let (n, keep) = w.append_datagrams(b"abc".to_vec(), &[], src, 0);
    assert_eq!((n, keep.is_some()), (1, true));
    let (n, _) = w.append_datagrams(b"abc".to_vec(), &[], src, 3);
    assert_eq!(n, 1);
    assert_eq!(w.take_returned().buffers, vec![b"abc".to_vec(), b"abc".to_vec()]);
    w.set_gro(false);
    let (n, keep) = w.append_datagrams(b"abc".to_vec(), &[], src, 10);
    assert_eq!((n, keep), (1, None));
    assert!(!w.take_returned().is_empty());
}

/// OB7-OB11, OB13: oob_batch_linux.go:142-192 — truncated and malformed messages dropped and
/// counted, the overflow stored, the 4in6 source unwrapped, full / partial batches, max batch,
/// and the window following the read.
#[test]
fn ob7_complete_batch_counts() {
    // 240 = 10 control records of CMSG_SPACE(4) on 64-bit (the clamp case below)
    let oob_size = 10 * cmsg_space(4);
    let mut w = OobPacketBatchReader::detached(oob_size);
    w.initialize_read_waiter(ReadWaitOptions { batch_size: 64, mtu: 0 });
    let bad = {
        let mut b = u32_cmsg(libc::SOL_SOCKET, SO_RXQ_OVFL, 1);
        b[..std::mem::size_of::<usize>()].copy_from_slice(&1usize.to_ne_bytes());
        b
    };
    let ovfl = u32_cmsg(libc::SOL_SOCKET, SO_RXQ_OVFL, 5);
    w.fill_slot_for_test(0, b"trunc", &[]);
    w.fill_slot_for_test(1, b"bad", &bad);
    w.fill_slot_for_test(2, b"one", &ovfl);
    let zeros: Vec<u8> = (0..10).flat_map(|_| u32_cmsg(libc::SOL_SOCKET, SO_RXQ_OVFL, 0)).collect();
    w.fill_slot_for_test(3, b"two", &zeros);
    let r = |len: usize, flags: i32, ctl: usize, s: &str| RecvResult {
        msg_len: len,
        flags,
        controllen: ctl,
        source: addr(s),
    };
    w.complete_batch(&[
        r(5, libc::MSG_TRUNC, 0, "127.0.0.1:1"),
        r(3, 0, bad.len(), "127.0.0.1:2"),
        r(3, 0, ovfl.len(), "[::ffff:127.0.0.3]:3"),
        r(3, 0, 10_000, "127.0.0.1:4"),
    ]);
    let got = w.take_returned();
    assert_eq!(got.buffers, vec![b"one".to_vec(), b"two".to_vec()]);
    assert_eq!(got.sources, vec![addr("127.0.0.3:3"), addr("127.0.0.1:4")]);
    assert_eq!(got.oobs[0], ovfl);
    assert_eq!(got.oobs[1], zeros, "oob clamped to the control slot");
    let d = w.diagnostics();
    assert_eq!((d.read_batches, d.received_messages, d.datagrams, d.truncated, d.kernel_drops), (1, 4, 2, 2, 5));
    assert_eq!((d.full_batches, d.partial_batches, d.max_batch), (1, 0, 4));
    assert_eq!(w.window(), 8, "a full window doubles");
    assert_eq!(w.allocated(), 2, "dropped messages keep their slot buffers");

    w.fill_slot_for_test(0, b"x", &ovfl);
    w.complete_batch(&[r(1, libc::MSG_CTRUNC, 0, "127.0.0.1:5")]);
    assert!(w.take_returned().is_empty());
    let d = w.diagnostics();
    assert_eq!((d.full_batches, d.partial_batches, d.max_batch, d.truncated, d.kernel_drops), (1, 1, 4, 3, 5));
    assert_eq!(w.window(), INITIAL_OOB_READ_WINDOW, "1*4 <= 8 shrinks");
}

/// OB1: oob_batch.go:22-39, oob_batch_linux.go:367-383 — the snapshot reads the shared counters
/// (another thread's handle sees the reader's updates); max batch only grows (:187-192).
#[test]
fn ob1_diagnostics_snapshot_and_handle() {
    let mut w = OobPacketBatchReader::detached(64);
    w.initialize_read_waiter(ReadWaitOptions { batch_size: 8, mtu: 0 });
    let handle = w.counters();
    assert_eq!(handle.snapshot(), OobPacketBatchReadDiagnostics { batch_size: 8, ..Default::default() });
    handle.observe_batch(3);
    handle.observe_batch(2);
    w.fill_slot_for_test(0, b"p", &[]);
    w.complete_batch(&[RecvResult { msg_len: 1, flags: 0, controllen: 0, source: addr("127.0.0.1:9") }]);
    let d = std::thread::spawn(move || handle.snapshot()).join().unwrap();
    assert_eq!((d.max_batch, d.read_batches, d.datagrams, d.partial_batches), (3, 1, 1, 1));
    assert_eq!(d, w.diagnostics());
}

/// OB5, OB6, OB18: error texts and `E.IsClosed` (oob_batch_linux.go:129, :139, :206, :224;
/// sing common/exceptions/error.go:54-67).
#[test]
fn ob5_batch_read_error_texts() {
    assert_eq!(BatchReadError::Closed.text(), "use of closed network connection");
    assert_eq!(BatchReadError::Eof.text(), "EOF");
    assert_eq!(BatchReadError::Invalid.text(), "invalid argument");
    assert_eq!(BatchReadError::Timeout.text(), "i/o timeout");
    assert_eq!(BatchReadError::Errno(libc::ENOTSOCK).text(), "raw read: recvmmsg: socket operation on non-socket");
    for e in [BatchReadError::Closed, BatchReadError::Eof, BatchReadError::Errno(libc::ECONNRESET)] {
        assert!(e.is_closed(), "{e:?}");
    }
    for e in [BatchReadError::Invalid, BatchReadError::Timeout, BatchReadError::Errno(libc::ENOTSOCK)] {
        assert!(!e.is_closed(), "{e:?}");
    }
}

/// OB2: oob_batch_linux.go:69-84 — no reader for oob size 0; on a UDP socket GRO is on (the
/// runner kernel has UDP_GRO, 5.0+), the receive buffer is read; `for_receiver` reads through a
/// listener's descriptor.
#[test]
fn ob2_new_reader_sets_socket_options() {
    let (fd, local) = receiver("127.0.0.1:0", Duration::from_secs(1));
    assert!(OobPacketBatchReader::new(fd.clone(), Arc::new(AtomicBool::new(false)), 0).is_none());
    let r = reader_over(&fd, 1024);
    let d = r.diagnostics();
    assert!(d.gro_enabled, "UDP_GRO on a loopback UDP socket");
    assert!(d.read_buffer > 0);
    let rx = crate::tc_udp_loop::UdpReceiver::new(OwnedFd::from(UdpSocket::bind("127.0.0.1:0").unwrap()), local);
    assert!(OobPacketBatchReader::for_receiver(&rx, 1024).is_some_and(|r| r.diagnostics().gro_enabled));
}

/// OB18: oob_batch_linux.go:204-207 — before `InitializeReadWaiter`, and without a socket, the
/// wait is `os.ErrInvalid`.
#[test]
fn ob18_wait_needs_initialization() {
    let (fd, _) = receiver("127.0.0.1:0", Duration::from_millis(50));
    let mut r = reader_over(&fd, 256);
    assert_eq!(r.wait_read_oob_packets(), Err(BatchReadError::Invalid));
    let mut d = OobPacketBatchReader::detached(256);
    d.initialize_read_waiter(ReadWaitOptions { batch_size: 4, mtu: 0 });
    assert_eq!(d.wait_read_oob_packets(), Err(BatchReadError::Invalid));
}

/// OB5, D1: EAGAIN under SO_RCVTIMEO is the deadline error; a read woken by the listener's
/// shutdown (mark set, then `shutdown(2)`) is ErrClosed; a non-socket is `raw read: recvmmsg: ...`.
/// (OB6's `recvmmsg` returning 0 cannot be produced on Linux: a shut-down socket's empty read
/// counts as a 0-length message, so the listener's mark decides, as L11u5; 推断 from
/// net/socket.c do_recvmmsg.)
#[test]
fn ob6_read_errors_on_real_descriptors() {
    let (fd, _) = receiver("127.0.0.1:0", Duration::from_millis(50));
    let mut r = reader_over(&fd, 256);
    r.initialize_read_waiter(ReadWaitOptions { batch_size: 4, mtu: 0 });
    assert_eq!(r.wait_read_oob_packets(), Err(BatchReadError::Timeout));

    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let local = sock.local_addr().unwrap();
    let rx = crate::tc_udp_loop::UdpReceiver::new(OwnedFd::from(sock), local);
    let mut r = OobPacketBatchReader::for_receiver(&rx, 256).unwrap();
    r.initialize_read_waiter(ReadWaitOptions { batch_size: 4, mtu: 0 });
    let waiter = std::thread::spawn(move || r.wait_read_oob_packets());
    std::thread::sleep(Duration::from_millis(100));
    rx.shut_down();
    assert_eq!(waiter.join().unwrap(), Err(BatchReadError::Closed));

    let mut fds = [0i32; 2];
    // SAFETY: pipe(2) into a two-element array.
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    // SAFETY: the pipe's ends are ours.
    let (rd, wr) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    let mut p = OobPacketBatchReader::new(Arc::new(rd), Arc::new(AtomicBool::new(false)), 64).unwrap();
    assert!(!p.diagnostics().gro_enabled);
    p.initialize_read_waiter(ReadWaitOptions { batch_size: 2, mtu: 0 });
    assert_eq!(p.wait_read_oob_packets(), Err(BatchReadError::Errno(libc::ENOTSOCK)));
    drop(wr);
}

/// OB11, OB13 on a real socket (oob_batch_linux_test.go:68-164): one datagram leaves the window at
/// 4; a 3x64 backlog is read in batches whose largest is the batch size; sparse traffic shrinks
/// the window back.
#[test]
fn ob13_read_window_tracks_real_socket_traffic() {
    let (fd, target) = receiver("127.0.0.1:0", Duration::from_secs(5));
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut r = reader_over(&fd, 256);
    setsockopt(&fd, libc::IPPROTO_UDP, UDP_GRO, 0);
    r.set_gro(false);
    const BATCH: usize = 64;
    r.initialize_read_waiter(ReadWaitOptions { batch_size: BATCH, mtu: 0 });
    let send = |n: usize| {
        for _ in 0..n {
            sender.send_to(b"x", target).unwrap();
        }
    };
    send(1);
    assert_eq!(r.wait_read_oob_packets().unwrap().len(), 1);
    assert!(r.window() == INITIAL_OOB_READ_WINDOW && r.allocated() <= INITIAL_OOB_READ_WINDOW);
    send(3 * BATCH);
    let (mut received, mut largest) = (0, 0);
    while received < 3 * BATCH {
        let n = r.wait_read_oob_packets().unwrap().len();
        received += n;
        largest = largest.max(n);
    }
    assert_eq!(largest, BATCH);
    for _ in 0..8 {
        send(1);
        assert_eq!(r.wait_read_oob_packets().unwrap().len(), 1);
    }
    assert!(r.window() == INITIAL_OOB_READ_WINDOW && r.allocated() <= INITIAL_OOB_READ_WINDOW);
    let d = r.diagnostics();
    assert_eq!(d.datagrams, 1 + 3 * BATCH as u64 + 8);
    assert!(d.full_batches > 0 && d.max_batch == BATCH as u64);
}

/// OB16, OB11 with the kernel (oob_batch_linux_test.go:202-318): a UDP_SEGMENT send arrives as
/// one GRO message split into `aaaa`/`bbbb`/`cc`; 16 x 1200 bytes (past 16 KiB) arrive whole;
/// with an explicit MTU an oversized datagram is counted truncated and the next one delivered.
#[test]
fn ob16_kernel_udp_gro_is_split() {
    let (fd, target) = receiver("127.0.0.1:0", Duration::from_secs(1));
    let mut r = reader_over(&fd, 256);
    assert!(r.diagnostics().gro_enabled, "UDP GRO on the runner kernel");
    r.initialize_read_waiter(ReadWaitOptions { batch_size: 4, mtu: 0 });
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    let send_segmented = |payload: &[u8], seg: u16| {
        let control = marshal_cmsg(libc::IPPROTO_UDP, UDP_SEGMENT, &seg.to_ne_bytes());
        let (mut name, namelen) = socket_addr_to_raw(target, false);
        let mut iov = libc::iovec { iov_base: payload.as_ptr() as *mut libc::c_void, iov_len: payload.len() };
        // SAFETY: a msghdr pointing at the locals above.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = (&mut name as *mut libc::sockaddr_storage).cast();
        msg.msg_namelen = namelen;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1 as _;
        msg.msg_control = control.as_ptr() as *mut libc::c_void;
        msg.msg_controllen = control.len() as _;
        let n = unsafe { libc::sendmsg(sender.as_raw_fd(), &msg, 0) };
        assert_eq!(n as usize, payload.len(), "UDP_SEGMENT send: {}", std::io::Error::last_os_error());
    };
    send_segmented(b"aaaabbbbcc", 4);
    let got = r.wait_read_oob_packets().unwrap();
    assert_eq!(got.buffers, vec![b"aaaa".to_vec(), b"bbbb".to_vec(), b"cc".to_vec()]);
    let d = r.diagnostics();
    assert_eq!((d.gro_packets, d.gro_segments, d.datagrams, d.truncated), (1, 3, 3, 0));

    let payload: Vec<u8> = (0..16 * 1200).map(|i| ((i / 1200) * 31 + i % 1200) as u8).collect();
    send_segmented(&payload, 1200);
    let mut received: Vec<Vec<u8>> = Vec::new();
    while received.len() < 16 {
        received.extend(r.wait_read_oob_packets().unwrap().buffers);
    }
    assert_eq!(received.len(), 16);
    for (i, p) in received.iter().enumerate() {
        assert_eq!(p.as_slice(), &payload[i * 1200..(i + 1) * 1200], "segment {i}");
    }
    let d = r.diagnostics();
    assert_eq!((d.truncated, d.datagrams), (0, 3 + 16));

    r.initialize_read_waiter(ReadWaitOptions { batch_size: 4, mtu: 64 });
    sender.send_to(&[b'x'; 200], target).unwrap();
    sender.send_to(b"ok", target).unwrap();
    let got = r.wait_read_oob_packets().unwrap();
    assert_eq!(got.buffers, vec![b"ok".to_vec()]);
    assert_eq!(r.diagnostics().truncated, 1);
}

/// OB7, OB12 on a real socket (oob_batch_linux_test.go:555-621): an oversized datagram in a
/// mixed batch is dropped and the valid one keeps its IP_PKTINFO; a truncated-only batch keeps
/// waiting for the next datagram.
#[test]
fn ob12_truncated_messages_skipped_and_wait_continues() {
    let (fd, target) = receiver("127.0.0.1:0", Duration::from_secs(3));
    setsockopt(&fd, libc::IPPROTO_IP, libc::IP_PKTINFO, 1);
    let sender = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
    let mut r = reader_over(&fd, 256);
    r.initialize_read_waiter(ReadWaitOptions { batch_size: 4, mtu: 8 });
    sender.send_to(b"0123456789-oversized", target).unwrap();
    sender.send_to(b"ok-1", target).unwrap();
    let got = r.wait_read_oob_packets().unwrap();
    assert_eq!(got.buffers, vec![b"ok-1".to_vec()]);
    assert!(contains_cmsg(&got.oobs[0], libc::IPPROTO_IP, libc::IP_PKTINFO));

    sender.send_to(b"0123456789-oversized-2", target).unwrap();
    let s2 = sender.clone();
    let later = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(30));
        s2.send_to(b"ok-2", target).unwrap();
    });
    let got = r.wait_read_oob_packets().unwrap();
    later.join().unwrap();
    assert_eq!(got.buffers, vec![b"ok-2".to_vec()]);
    assert_eq!(r.diagnostics().truncated, 2);
}

/// OB18: oob_batch_linux.go:204-240 (oob_batch_linux_test.go:504-553) — returned buffers belong
/// to the caller: the next read and a re-initialization leave them alone.
#[test]
fn ob18_buffer_ownership_across_reads() {
    let (fd, target) = receiver("127.0.0.1:0", Duration::from_secs(3));
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut r = reader_over(&fd, 256);
    r.initialize_read_waiter(ReadWaitOptions { batch_size: 2, mtu: 0 });
    sender.send_to(b"first", target).unwrap();
    let first = r.wait_read_oob_packets().unwrap();
    sender.send_to(b"second", target).unwrap();
    let second = r.wait_read_oob_packets().unwrap();
    assert_eq!((first.len(), second.len()), (1, 1));
    assert_ne!(first.buffers[0].as_ptr(), second.buffers[0].as_ptr());
    assert_eq!(first.sources[0], sender.local_addr().unwrap());
    r.initialize_read_waiter(ReadWaitOptions { batch_size: 1, mtu: 0 });
    assert_eq!((first.buffers[0].as_slice(), second.buffers[0].as_slice()), (&b"first"[..], &b"second"[..]));
}

/// OB21, OB10: oob_batch_linux.go:430-484 (oob_batch_linux_test.go:320-384) — one sendmmsg with
/// an IP_PKTINFO per datagram chooses each source; the batch reader sees the three sources and
/// their IP_PKTINFO.
#[test]
fn ob21_read_write_ipv4() {
    let (fd, target) = receiver("127.0.0.1:0", Duration::from_secs(1));
    setsockopt(&fd, libc::IPPROTO_IP, libc::IP_PKTINFO, 1);
    let mut r = reader_over(&fd, 256);
    r.initialize_read_waiter(ReadWaitOptions { batch_size: 8, mtu: 0 });
    let sender = UdpSocket::bind("0.0.0.0:0").unwrap();
    let w = OobPacketBatchWriter::new(Arc::new(OwnedFd::from(sender)), false, false);
    let sources = [[127, 0, 0, 2], [127, 0, 0, 3], [127, 0, 0, 4]];
    let oobs: Vec<Vec<u8>> = sources.iter().map(|s| ipv4_pktinfo(*s)).collect();
    let oob_refs: Vec<&[u8]> = oobs.iter().map(|o| o.as_slice()).collect();
    let payloads = [[1u8], [2u8], [3u8]];
    let bufs: Vec<&[u8]> = payloads.iter().map(|p| &p[..]).collect();
    w.write_oob_packet_batch(&bufs, &oob_refs, &[target; 3]).unwrap();
    let mut got = OobPacketBatch::default();
    while got.len() < 3 {
        let b = r.wait_read_oob_packets().unwrap();
        got.buffers.extend(b.buffers);
        got.oobs.extend(b.oobs);
        got.sources.extend(b.sources);
    }
    for i in 0..3 {
        let which = got.buffers[i][0] as usize - 1;
        assert_eq!(got.sources[i].ip(), std::net::IpAddr::from(sources[which]));
        assert!(contains_cmsg(&got.oobs[i], libc::IPPROTO_IP, libc::IP_PKTINFO));
    }
}

/// OB21, OB10 over IPv6 (oob_batch_linux_test.go:386-438): IPV6_PKTINFO in, IPV6_PKTINFO out.
#[test]
fn ob21_read_write_ipv6() {
    let (fd, target) = receiver("[::1]:0", Duration::from_secs(1));
    setsockopt(&fd, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, 1);
    let mut r = reader_over(&fd, 256);
    r.initialize_read_waiter(ReadWaitOptions { batch_size: 8, mtu: 0 });
    let sender = UdpSocket::bind("[::]:0").unwrap();
    let w = OobPacketBatchWriter::new(Arc::new(OwnedFd::from(sender)), true, false);
    let info = ipv6_pktinfo(std::net::Ipv6Addr::LOCALHOST.octets());
    w.write_oob_packet_batch(&[&b"first"[..], &b"second"[..]], &[info.as_slice(), info.as_slice()], &[target, target])
        .unwrap();
    let mut got = OobPacketBatch::default();
    while got.len() < 2 {
        let b = r.wait_read_oob_packets().unwrap();
        got.buffers.extend(b.buffers);
        got.oobs.extend(b.oobs);
        got.sources.extend(b.sources);
    }
    for i in 0..2 {
        assert_eq!(got.sources[i].ip(), std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST));
        assert!(contains_cmsg(&got.oobs[i], libc::IPPROTO_IPV6, libc::IPV6_PKTINFO));
    }
}

/// OB21: oob_batch_linux.go:431-434, :526-529 — mismatched lengths are `os.ErrInvalid`; no oobs
/// sends plain datagrams (an IPv4 destination on an IPv6 socket is v4-mapped); `DisableGSO`.
#[test]
fn ob21_writer_arguments_and_plain_datagrams() {
    let (fd, target) = receiver("127.0.0.1:0", Duration::from_secs(1));
    let mut r = reader_over(&fd, 64);
    r.initialize_read_waiter(ReadWaitOptions { batch_size: 4, mtu: 0 });
    let w = OobPacketBatchWriter::new(Arc::new(OwnedFd::from(UdpSocket::bind("127.0.0.1:0").unwrap())), false, true);
    assert!(w.disable_gso());
    let invalid = BatchWriteError { invalid: true, ..Default::default() };
    assert_eq!(w.write_oob_packet_batch(&[], &[], &[]), Err(invalid));
    assert_eq!(w.write_oob_packet_batch(&[&b"a"[..]], &[&b"x"[..], &b"y"[..]], &[target]), Err(invalid));
    assert_eq!(w.write_oob_packet_batch(&[&b"a"[..], &b"b"[..]], &[], &[target]), Err(invalid));
    assert_eq!(invalid.text(), "invalid argument");
    w.write_oob_packet_batch(&[&b"a"[..], &b""[..]], &[], &[target, target]).unwrap();
    let mut got = Vec::new();
    while got.len() < 2 {
        got.extend(r.wait_read_oob_packets().unwrap().buffers);
    }
    assert_eq!(got, vec![b"a".to_vec(), Vec::new()], "an empty buffer is an empty datagram");

    let v6 = UdpSocket::bind("[::]:0").unwrap();
    let w6 = OobPacketBatchWriter::new(Arc::new(OwnedFd::from(v6)), true, false);
    assert!(!w6.disable_gso());
    w6.write_oob_packet_batch(&[&b"m"[..]], &[], &[target]).unwrap();
    assert_eq!(r.wait_read_oob_packets().unwrap().buffers, vec![b"m".to_vec()]);
}

/// OB21: sing metadata/addr_linux.go:11-25 — IPv4 as sockaddr_in unless forced to inet6
/// (v4-mapped); IPv6 as sockaddr_in6; ports in network order. Round trip through `source_of`.
#[test]
fn ob21_socket_addr_to_raw() {
    let (raw, len) = socket_addr_to_raw(addr("127.0.0.2:53"), false);
    assert_eq!(len as usize, std::mem::size_of::<libc::sockaddr_in>());
    assert_eq!(raw.ss_family as i32, libc::AF_INET);
    assert_eq!(crate::tc_udp_loop::source_of(&raw), addr("127.0.0.2:53"));
    let (raw, len) = socket_addr_to_raw(addr("127.0.0.2:53"), true);
    assert_eq!(len as usize, std::mem::size_of::<libc::sockaddr_in6>());
    assert_eq!(crate::tc_udp_loop::source_of(&raw), addr("[::ffff:127.0.0.2]:53"));
    let (raw, _) = socket_addr_to_raw(addr("[2001:db8::1]:8080"), false);
    assert_eq!(raw.ss_family as i32, libc::AF_INET6);
    assert_eq!(crate::tc_udp_loop::source_of(&raw), addr("[2001:db8::1]:8080"));
}

/// OB19: write_error.go:14-42 — EMSGSIZE too large, ENOBUFS / ENOMEM busy, others refused; text.
#[test]
fn ob19_datagram_write_drops() {
    let mut d = DatagramWriteDrops::default();
    assert!(d.is_empty());
    assert!(d.add(libc::EMSGSIZE) && d.add(libc::ENOBUFS) && d.add(libc::ENOMEM));
    assert!(!d.add(libc::ECONNREFUSED) && !d.add(libc::EAGAIN));
    assert_eq!(d, DatagramWriteDrops { busy: 2, too_large: 1 });
    assert!(!d.is_empty());
    assert_eq!(d.text(), "UDP write drops: busy=2, too_large=1");
    let e = BatchWriteError { invalid: false, errno: Some(libc::ECONNREFUSED), drops: d };
    assert_eq!(e.text(), "UDP write drops: busy=2, too_large=1\nsendmmsg: connection refused");
}

/// OB20: oob_batch_linux.go:492-524 — prefixes advance, EINTR retries, EAGAIN hands back,
/// a droppable error skips only the first pending packet, fatal errors stop, impossible counts
/// are EIO.
#[test]
fn ob20_write_mmsg_batch() {
    let msgs = [1, 2, 3, 4];
    let run = |script: Vec<(usize, i32)>| {
        let mut script = std::collections::VecDeque::from(script);
        let mut pending: &[i32] = &msgs;
        let mut drops = DatagramWriteDrops::default();
        let mut seen = Vec::new();
        let out = write_mmsg_batch(&mut pending, &mut drops, &mut |m: &[i32]| {
            seen.push(m[0]);
            script.pop_front().expect("scripted send")
        });
        (out, pending.to_vec(), drops, seen)
    };
    assert_eq!(run(vec![(2, 0), (2, 0)]), ((0, true), vec![], DatagramWriteDrops::default(), vec![1, 3]));
    assert_eq!(run(vec![(0, libc::EINTR), (4, 0)]).0, (0, true));
    assert_eq!(run(vec![(1, 0), (0, libc::EAGAIN)]).0, (0, false));
    assert_eq!(run(vec![(1, 0), (0, libc::EAGAIN)]).1, vec![2, 3, 4]);
    let (out, left, drops, seen) = run(vec![(1, 0), (0, libc::EMSGSIZE), (2, 0)]);
    assert_eq!(
        (out, left, drops, seen),
        ((0, true), vec![], DatagramWriteDrops { busy: 0, too_large: 1 }, vec![1, 2, 3])
    );
    assert_eq!(run(vec![(0, libc::ECONNREFUSED)]).0, (libc::ECONNREFUSED, true));
    assert_eq!(run(vec![(5, 0)]).0, (libc::EIO, true));
    assert_eq!(run(vec![(0, 0)]).0, (libc::EIO, true));
}

// ---- G1-G11: e04d310 common/udpio/batch_offload_linux.go, common/udpgso/gso.go ----

static NAME_A: [u8; 4] = [1, 2, 3, 4];
static NAME_B: [u8; 4] = [1, 2, 3, 5];

fn dg(len: usize) -> OffloadDatagram<'static> {
    OffloadDatagram { iov_len: Some(len), name: Some(&NAME_A[..]), namelen: 16, control: &[] }
}

fn counts(groups: &[OffloadGroup]) -> Vec<(usize, usize)> {
    groups.iter().map(|g| (g.count, g.segment_size)).collect()
}

/// G9: batch_offload_linux.go:36-53 — empty is valid; a truncated header, a length below the
/// header or past the rest, and a CmsgSpace past the end are invalid; two whole messages are valid.
#[test]
fn g9_valid_message_control() {
    assert!(valid_message_control(&[]));
    let one = marshal_cmsg(libc::IPPROTO_IP, libc::IP_PKTINFO, &[0u8; 12]);
    let mut two = one.clone();
    two.extend(marshal_cmsg(libc::IPPROTO_UDP, UDP_SEGMENT, &[0u8; 2]));
    assert!(valid_message_control(&one) && valid_message_control(&two));
    assert!(!valid_message_control(&one[..cmsg_len(0) - 1]), "short header");
    let mut short = one.clone();
    short[..std::mem::size_of::<usize>()].copy_from_slice(&(cmsg_len(0) - 1).to_ne_bytes());
    assert!(!valid_message_control(&short), "length below the header");
    let mut long = one.clone();
    long[..std::mem::size_of::<usize>()].copy_from_slice(&(one.len() + 1).to_ne_bytes());
    assert!(!valid_message_control(&long), "length past the rest");
    // a 2-byte payload whose CmsgSpace (padded) runs past the buffer
    let cut = &marshal_cmsg(libc::IPPROTO_UDP, UDP_SEGMENT, &[0u8; 2])[..cmsg_len(2)];
    assert!(cmsg_space(2) > cmsg_len(2) && !valid_message_control(cut));
}

/// G2-G4: batch_offload_linux.go:72-116 — equal sizes group (up to 64 and 65507 bytes); a
/// smaller datagram joins and ends the group; a larger one, an empty one, another destination,
/// another namelen or other control data starts a new group.
#[test]
fn g2_g4_plan_offload_groups() {
    assert_eq!(counts(&plan_offload_groups(&[dg(100), dg(100), dg(100)])), vec![(3, 100)]);
    assert_eq!(counts(&plan_offload_groups(&[dg(100), dg(100), dg(40), dg(100)])), vec![(3, 100), (1, 0)]);
    assert_eq!(counts(&plan_offload_groups(&[dg(100), dg(200)])), vec![(1, 0), (1, 0)]);
    let empty = OffloadDatagram { iov_len: None, ..dg(0) };
    assert_eq!(counts(&plan_offload_groups(&[dg(10), empty, dg(10)])), vec![(1, 0), (1, 0), (1, 0)]);
    assert_eq!(counts(&plan_offload_groups(&[empty, empty])), vec![(1, 0), (1, 0)]);
    let other = OffloadDatagram { name: Some(&NAME_B[..]), ..dg(10) };
    assert_eq!(counts(&plan_offload_groups(&[dg(10), other])), vec![(1, 0), (1, 0)]);
    let nil_name = OffloadDatagram { name: None, ..dg(10) };
    assert_eq!(counts(&plan_offload_groups(&[dg(10), nil_name])), vec![(1, 0), (1, 0)], ":85 next.Name == nil");
    assert_eq!(counts(&plan_offload_groups(&[nil_name, dg(10)])), vec![(2, 10)], ":85 only a non-nil first compares");
    let namelen = OffloadDatagram { namelen: 28, ..dg(10) };
    assert_eq!(counts(&plan_offload_groups(&[dg(10), namelen])), vec![(1, 0), (1, 0)]);
    let info = marshal_cmsg(libc::IPPROTO_IP, libc::IP_PKTINFO, &[0u8; 12]);
    let with_info = OffloadDatagram { control: &info, ..dg(10) };
    assert_eq!(counts(&plan_offload_groups(&[with_info, with_info])), vec![(2, 10)], "identical control groups");
    assert_eq!(counts(&plan_offload_groups(&[with_info, dg(10)])), vec![(1, 0), (1, 0)]);
    // 64 per group
    let many: Vec<_> = (0..130).map(|_| dg(10)).collect();
    assert_eq!(counts(&plan_offload_groups(&many)), vec![(64, 10), (64, 10), (2, 10)]);
    // 65507 bytes per group: at 1000-byte segments the 64-datagram cap binds first
    let big: Vec<_> = (0..70).map(|_| dg(1000)).collect();
    let groups = plan_offload_groups(&big);
    assert_eq!(groups[0].count, 64, "the 64 cap binds first at 1000 bytes");
    let huge: Vec<_> = (0..3).map(|_| dg(30000)).collect();
    assert_eq!(counts(&plan_offload_groups(&huge)), vec![(2, 30000), (1, 0)], "60000 + 30000 > 65507");
    assert_eq!(plan_offload_groups(&[dg(5), dg(5), dg(5)])[0].start, 0);
    assert_eq!(plan_offload_groups(&[dg(5), dg(9)])[1].start, 1);
}

/// G2: batch_offload_linux.go:76 — control data that is invalid, or leaves no room for
/// UDP_SEGMENT within 64 bytes, makes the first datagram ungroupable.
#[test]
fn g2_ungroupable_control() {
    let room = OFFLOAD_CONTROL_SPACE - cmsg_space(2);
    let fits = marshal_cmsg(libc::IPPROTO_IP, 99, &vec![0u8; room - cmsg_len(0)]);
    assert_eq!(fits.len(), room, "control plus UDP_SEGMENT is exactly 64 bytes");
    assert!(valid_message_control(&fits));
    let a = OffloadDatagram { control: &fits, ..dg(10) };
    assert_eq!(counts(&plan_offload_groups(&[a, a])), vec![(2, 10)]);
    let too_big = marshal_cmsg(libc::IPPROTO_IP, 99, &vec![0u8; room - cmsg_len(0) + 8]);
    let b = OffloadDatagram { control: &too_big, ..dg(10) };
    assert_eq!(counts(&plan_offload_groups(&[b, b])), vec![(1, 0), (1, 0)]);
    let invalid = [0xffu8; 24];
    let c = OffloadDatagram { control: &invalid, ..dg(10) };
    assert_eq!(counts(&plan_offload_groups(&[c, c])), vec![(1, 0), (1, 0)]);
}

/// G5: batch_offload_linux.go:98-106 — the first control, then UDP_SEGMENT (IPPROTO_UDP,
/// CmsgLen(2), native-endian u16 size, padded to CmsgSpace(2)).
#[test]
fn g5_offload_group_control() {
    let c = offload_group_control(&[], 1200);
    assert_eq!(c.len(), cmsg_space(2));
    assert_eq!(cmsg_header(&c), (cmsg_len(2), libc::IPPROTO_UDP, 103));
    assert_eq!(u16::from_ne_bytes([c[cmsg_len(0)], c[cmsg_len(0) + 1]]), 1200);
    let info = marshal_cmsg(libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, &[7u8; 20]);
    let c = offload_group_control(&info, 9);
    assert_eq!(&c[..info.len()], &info[..]);
    assert_eq!(cmsg_header(&c[info.len()..]).2, UDP_SEGMENT);
    assert!(valid_message_control(&c));
    assert!(c.len() <= OFFLOAD_CONTROL_SPACE);
}

/// G5: the grouped headers keep the first message's name and iovec pointer, set iovlen to the
/// group size and point at the group control; singles stay untouched.
#[test]
fn g5_grouped_messages() {
    let mut iovecs = [libc::iovec { iov_base: std::ptr::null_mut(), iov_len: 10 }; 3];
    let mut window: Vec<libc::mmsghdr> = (0..3).map(|_| unsafe { std::mem::zeroed() }).collect();
    for (i, m) in window.iter_mut().enumerate() {
        m.msg_hdr.msg_iov = &mut iovecs[i];
        m.msg_hdr.msg_iovlen = 1 as _;
        m.msg_len = 77;
    }
    let groups =
        [OffloadGroup { start: 0, count: 2, segment_size: 10 }, OffloadGroup { start: 2, count: 1, segment_size: 0 }];
    let controls = vec![offload_group_control(&[], 10), Vec::new()];
    let g = grouped_messages(&window, &groups, &controls);
    assert_eq!(g.len(), 2);
    assert_eq!(g[0].msg_hdr.msg_iov, window[0].msg_hdr.msg_iov);
    assert_eq!(g[0].msg_hdr.msg_iovlen as usize, 2);
    assert_eq!(g[0].msg_hdr.msg_control as *const u8, controls[0].as_ptr());
    assert_eq!(g[0].msg_hdr.msg_controllen as usize, cmsg_space(2));
    assert_eq!(g[1].msg_hdr.msg_iov, window[2].msg_hdr.msg_iov);
    assert_eq!(g[1].msg_hdr.msg_iovlen as usize, 1);
    assert!(g[1].msg_hdr.msg_control.is_null());
    assert_eq!((g[0].msg_len, g[1].msg_len), (0, 0));
}

/// G1, G6-G8: batch_offload_linux.go:63-138 — disabled or < 2 datagrams or nothing grouped sends
/// the originals; a grouped send maps the sent groups back to datagrams; EINVAL / EIO /
/// ENOPROTOOPT / EOPNOTSUPP disable the offload and resend the originals; EMSGSIZE / ENOBUFS /
/// ENOMEM resend the originals; other errors are returned as (0, errno).
#[test]
fn g1_g8_datagram_batch_offload_send() {
    #[derive(Default)]
    struct Calls {
        original: usize,
        grouped: Vec<Vec<(usize, usize)>>,
    }
    let run = |disabled: bool, datagrams: &[OffloadDatagram<'_>], grouped_result: (usize, i32)| {
        let mut calls = Calls::default();
        let mut d = disabled;
        let mut original_sends = 0;
        let mut grouped_calls = Vec::new();
        let out = datagram_batch_offload_send(
            &mut d,
            datagrams,
            &mut || {
                original_sends += 1;
                (datagrams.len(), 0)
            },
            &mut |groups, controls| {
                assert_eq!(groups.len(), controls.len());
                for (g, c) in groups.iter().zip(controls) {
                    assert_eq!(c.is_empty(), g.count == 1);
                }
                grouped_calls.push(counts(groups));
                grouped_result
            },
        );
        calls.original = original_sends;
        calls.grouped = grouped_calls;
        (out, d, calls.original, calls.grouped.len())
    };
    let three = [dg(10), dg(10), dg(10)];
    assert_eq!(run(true, &three, (1, 0)), ((3, 0), true, 1, 0), "disabled");
    assert_eq!(run(false, &[dg(10)], (1, 0)), ((1, 0), false, 1, 0), "one datagram");
    assert_eq!(run(false, &[dg(10), dg(20)], (1, 0)), ((2, 0), false, 1, 0), "nothing grouped");
    assert_eq!(run(false, &three, (1, 0)), ((3, 0), false, 0, 1), "one group carries three");
    let mixed = [dg(10), dg(10), dg(30), dg(30)];
    assert_eq!(run(false, &mixed, (1, 0)), ((2, 0), false, 0, 1), "a partial grouped send");
    for e in [libc::EINVAL, libc::EIO, libc::ENOPROTOOPT, libc::EOPNOTSUPP] {
        assert_eq!(run(false, &three, (0, e)), ((3, 0), true, 1, 1), "errno {e} disables");
    }
    for e in [libc::EMSGSIZE, libc::ENOBUFS, libc::ENOMEM] {
        assert_eq!(run(false, &three, (0, e)), ((3, 0), false, 1, 1), "errno {e} retries originals");
    }
    assert_eq!(run(false, &three, (0, libc::ECONNREFUSED)), ((0, libc::ECONNREFUSED), false, 0, 1));
}

/// G11: sing-box common/udpgso/gso.go:9-14 (gso_test.go:5-19 TestGlobalProhibition) — the
/// process-wide prohibition wins; otherwise only an explicit false disables; ParseBool spellings.
#[test]
fn g11_gso_disabled_precedence() {
    for global in [false, true] {
        for enabled in [None, Some(true), Some(false)] {
            assert_eq!(gso_disabled_with(global, enabled), global || enabled == Some(false));
        }
    }
    for t in ["1", "t", "T", "TRUE", "true", "True"] {
        assert_eq!(parse_go_bool(t), Some(true));
    }
    for f in ["0", "f", "F", "FALSE", "false", "False"] {
        assert_eq!(parse_go_bool(f), Some(false));
    }
    assert_eq!(parse_go_bool(""), None);
    assert_eq!(parse_go_bool("yes"), None);
    // the CI environment does not set SING_BOX_DISABLE_GSO
    if std::env::var_os("SING_BOX_DISABLE_GSO").is_none() {
        assert!(!gso_disabled(None) && gso_disabled(Some(false)));
    }
}

/// G10: oob_batch_linux.go:408-424, :486-490 over loopback — with the offload on, equal-size
/// datagrams to one client (plus a shorter tail and one to another port) all arrive intact and in
/// order; a `disableGSO` writer starts with the offload off.
#[test]
fn g10_writer_offload_over_loopback() {
    let (fd, target) = receiver("127.0.0.1:0", Duration::from_secs(1));
    let (fd2, target2) = receiver("127.0.0.1:0", Duration::from_secs(1));
    let mut r = reader_over(&fd, 64);
    r.initialize_read_waiter(ReadWaitOptions { batch_size: 16, mtu: 0 });
    let mut r2 = reader_over(&fd2, 64);
    r2.initialize_read_waiter(ReadWaitOptions { batch_size: 4, mtu: 0 });
    let w = OobPacketBatchWriter::new(Arc::new(OwnedFd::from(UdpSocket::bind("127.0.0.1:0").unwrap())), false, false);
    assert!(!w.disable_gso() && !w.offload_disabled());
    let payloads: Vec<Vec<u8>> = vec![vec![1; 100], vec![2; 100], vec![3; 100], vec![4; 40], vec![5; 100]];
    let bufs: Vec<&[u8]> = payloads.iter().map(|p| p.as_slice()).collect();
    let dests = [target, target, target, target, target2];
    w.write_oob_packet_batch(&bufs, &[], &dests).unwrap();
    let mut got = Vec::new();
    while got.len() < 4 {
        got.extend(r.wait_read_oob_packets().unwrap().buffers);
    }
    assert_eq!(got, payloads[..4].to_vec(), "a GSO group is split back into its datagrams, in order");
    assert_eq!(r2.wait_read_oob_packets().unwrap().buffers, vec![payloads[4].clone()]);
    let off = OobPacketBatchWriter::new(Arc::new(OwnedFd::from(UdpSocket::bind("127.0.0.1:0").unwrap())), false, true);
    assert!(off.offload_disabled());
}
