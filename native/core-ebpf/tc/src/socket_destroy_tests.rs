//! A3 SD1–SD8 (socket_destroy.rs). Upstream lines are sing-ebpf c897f17 `internal/core/`.

use super::*;
use core_ebpf_config::udp_recovery::UdpRecoveryBackend as _;
use std::sync::Arc;

/// socket_diag_test.go `testInetDiagMessage`: a 72-byte inet_diag_msg with the cookie at 44.
fn inet_diag_message(cookie: u64) -> Vec<u8> {
    let mut p = vec![0u8; INET_DIAG_MESSAGE_MINIMUM_SIZE];
    p[0] = libc::AF_INET as u8;
    p[INET_DIAG_MESSAGE_COOKIE_OFFSET..INET_DIAG_MESSAGE_COOKIE_OFFSET + 4]
        .copy_from_slice(&(cookie as u32).to_ne_bytes());
    p[INET_DIAG_MESSAGE_COOKIE_OFFSET + 4..INET_DIAG_MESSAGE_COOKIE_OFFSET + 8]
        .copy_from_slice(&((cookie >> 32) as u32).to_ne_bytes());
    p
}

/// socket_diag_test.go `appendTestNetlinkMessage`: a header (length, type, flags, sequence 0, pid
/// 0) and the payload, padded to 4.
fn netlink_message(mut out: Vec<u8>, kind: u16, flags: u16, payload: &[u8]) -> Vec<u8> {
    let length = (NLMSG_HDRLEN + payload.len()) as u32;
    out.extend_from_slice(&length.to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(&flags.to_ne_bytes());
    out.extend_from_slice(&[0u8; 8]);
    out.extend_from_slice(payload);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out
}

/// socket_destroy_test.go:13-21 `testUDPDestroyMessage`.
fn destroy_message(cookie: u64, family: u8) -> Vec<u8> {
    let mut payload = inet_diag_message(cookie);
    payload[0] = family;
    let mut attr = vec![0u8; 8];
    attr[..2].copy_from_slice(&5u16.to_ne_bytes());
    attr[2..4].copy_from_slice(&INET_DIAG_PROTOCOL.to_ne_bytes());
    attr[4] = libc::IPPROTO_UDP as u8;
    payload.extend_from_slice(&attr);
    netlink_message(Vec::new(), SOCK_DIAG_BY_FAMILY, 0, &payload)
}

/// SD1 — socket_destroy_test.go:23-34 `TestParseUDPDestroyMessage`: two events in one datagram.
#[test]
fn sd1_parse_two_events() {
    let first = destroy_message(7, libc::AF_INET as u8);
    let second = destroy_message(8, libc::AF_INET6 as u8);
    let mut both = first.clone();
    both.extend_from_slice(&second);
    let (cookie, rest) = parse_udp_destroy_message(&both).unwrap();
    assert_eq!((cookie, rest.len()), (7, second.len()));
    let (cookie, rest) = parse_udp_destroy_message(rest).unwrap();
    assert_eq!((cookie, rest.len()), (8, 0));
    // a cookie with both halves set reads back whole
    let big = 0x1234_5678_9abc_def0u64;
    assert_eq!(parse_udp_destroy_message(&destroy_message(big, libc::AF_INET as u8)).unwrap().0, big);
}

/// SD1 — socket_destroy_test.go:36-72 `TestParseUDPDestroyMessageRejectsUntrustedEvidence`.
#[test]
fn sd1_rejects_untrusted_evidence() {
    let cases = [
        "short_header",
        "short_payload",
        "no_protocol",
        "tcp",
        "sequence",
        "pid",
        "flags",
        "family",
        "zero_cookie",
        "no_cookie",
        "attribute",
    ];
    for name in cases {
        let mut data = destroy_message(7, libc::AF_INET as u8);
        let n = data.len();
        match name {
            "short_header" => data.truncate(4),
            "short_payload" => data = netlink_message(Vec::new(), SOCK_DIAG_BY_FAMILY, 0, &[libc::AF_INET as u8]),
            "no_protocol" => {
                data.truncate(n - 8);
                let len = data.len() as u32;
                data[..4].copy_from_slice(&len.to_ne_bytes());
            }
            "tcp" => data[n - 4] = libc::IPPROTO_TCP as u8,
            "sequence" => data[8..12].copy_from_slice(&1u32.to_ne_bytes()),
            "pid" => data[12..16].copy_from_slice(&1u32.to_ne_bytes()),
            // NLM_F_DUMP_INTR
            "flags" => data[6..8].copy_from_slice(&0x10u16.to_ne_bytes()),
            "family" => data[NLMSG_HDRLEN] = libc::AF_UNIX as u8,
            "zero_cookie" => data = destroy_message(0, libc::AF_INET as u8),
            "no_cookie" => data = destroy_message(u64::MAX, libc::AF_INET as u8),
            "attribute" => data[n - 8..n - 6].copy_from_slice(&3u16.to_ne_bytes()),
            _ => unreachable!(),
        }
        assert_eq!(parse_udp_destroy_message(&data).map(|(c, _)| c), Err(libc::EBADMSG), "{name}");
    }
    let overrun = netlink_message(Vec::new(), NLMSG_OVERRUN, 0, &[]);
    assert_eq!(parse_udp_destroy_message(&overrun).map(|(c, _)| c), Err(libc::ENOBUFS));
}

/// SD2 — socket_destroy.go:71-74: group 2 (bit 1), with IPv6 also group 4 (bit 3).
#[test]
fn sd2_destroy_groups() {
    assert_eq!(destroy_groups(false), 0b0010);
    assert_eq!(destroy_groups(true), 0b1010);
}

/// SD3 — socket_destroy.go:160-166: kernel sender to a group, non-empty, not truncated.
#[test]
fn sd3_received_datagram_checks() {
    assert_eq!(check_received(100, 0, 0, 2), Ok(()));
    assert_eq!(check_received(100, 0, 1, 2), Err(libc::EBADMSG), "a user-space sender");
    assert_eq!(check_received(100, 0, 0, 0), Err(libc::EBADMSG), "not to a group");
    assert_eq!(check_received(0, 0, 0, 2), Err(libc::EBADMSG), "empty");
    assert_eq!(check_received(100, libc::MSG_TRUNC, 0, 2), Err(libc::EMSGSIZE));
    assert_eq!(check_received(100, libc::MSG_TRUNC, 1, 2), Err(libc::EBADMSG), "the sender first");
}

/// SD8 — socket_destroy.go:53-55: only `lru_fallback` takes a reader; otherwise EOPNOTSUPP.
#[test]
fn sd8_mode_check() {
    assert_eq!(destroy_reader_mode_check(CGROUP_UDP_CLEANUP_LRU_FALLBACK), Ok(()));
    for mode in ["socket_release", "disabled", "invalid"] {
        let e = destroy_reader_mode_check(mode).unwrap_err();
        assert!(e.is_errno(libc::EOPNOTSUPP), "{mode}");
        assert_eq!(e.to_string(), "operation not supported");
    }
}

/// SD8 — socket_destroy.go:49-52: a closed backend is `errBackendClosed`; the backend's UDP side
/// hands the open error to the scheduler as its fallback reason (udp_destroy.go:37-40).
#[test]
fn sd8_closed_backend() {
    use crate::cgroup_udp_prod::prod_cgroup_udp_backend;
    use core_ebpf_config::cgroup_network::CgroupNetworkState;
    let backend = Arc::new(CgroupBackend::<ProdCgroupRuntime>::new(
        CgroupNetworkState {
            runtime: None,
            rebuild_required: None,
            network_generation: 0,
            listener_port: 0,
            host: Default::default(),
        },
        Box::new(|| {}),
    ));
    assert_eq!(backend.open_udp_destroy_reader().err(), Some(TcError::closed()));
    let (_, published) = prod_cgroup_udp_backend(backend);
    match published.recovery.open_udp_destroy_reader() {
        Some(Err(e)) => assert_eq!(e, TcError::closed().to_string()),
        Some(Ok(_)) => panic!("a reader from a closed backend"),
        None => panic!("the cgroup backend is a udpDestroyBackend"),
    }
}

fn unbound_netlink() -> OwnedFd {
    // SAFETY: plain socket(2).
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            libc::NETLINK_SOCK_DIAG,
        )
    };
    assert!(raw >= 0, "{}", std::io::Error::last_os_error());
    // SAFETY: the new socket is ours.
    unsafe { OwnedFd::from_raw_fd(raw) }
}

/// SD9 — socket_destroy.go:44-56 (the read lock held across the probe, :48-49): a backend that
/// closed while the probe ran answers `errBackendClosed`, a verified reader closed (its reads
/// fail as closed) and a probe failure replaced; a backend still open keeps the reader or the
/// probe's own error.
#[test]
fn sd9_recheck_backend_closed_after_probe() {
    let reader =
        recheck_backend_closed(ProdUdpDestroyReader::from_socket(unbound_netlink()).map_err(read_error), || false)
            .expect("open backend keeps the reader");
    reader.close_reader();
    let probe_error = || TcError::kernel("i/o timeout").with_errno(Some(libc::ETIMEDOUT));
    let kept = recheck_backend_closed::<ProdUdpDestroyReader>(Err(probe_error()), || false);
    assert_eq!(kept.err(), Some(probe_error()));
    let reader = Arc::new(ProdUdpDestroyReader::from_socket(unbound_netlink()).unwrap());
    struct Shared(Arc<ProdUdpDestroyReader>);
    impl UdpDestroyReader for Shared {
        fn read(&self) -> Result<u64, ReadError> {
            self.0.read_cookie()
        }
        fn close(&self) {
            self.0.close_reader()
        }
    }
    let closed = recheck_backend_closed(Ok(Shared(reader.clone())), || true);
    assert_eq!(closed.err().map(|e| e.to_string()), Some(TcError::closed().to_string()));
    assert_eq!(reader.read_cookie(), Err(ReadError { errno: None, text: ERR_CLOSED.into() }));
    let replaced = recheck_backend_closed::<ProdUdpDestroyReader>(Err(probe_error()), || true);
    assert_eq!(replaced.err(), Some(TcError::closed()));
}

/// SD5 — socket_destroy.go:128, socket_destroy_integration_test.go:51-68: `Close` interrupts a
/// blocked `Read`, and a later `Read` fails too (no subscription needed: nothing ever arrives).
#[test]
fn sd5_close_interrupts_read() {
    let reader = Arc::new(ProdUdpDestroyReader::from_socket(unbound_netlink()).unwrap());
    let (tx, rx) = std::sync::mpsc::channel();
    let r = reader.clone();
    std::thread::spawn(move || {
        let _ = tx.send(UdpDestroyReader::read(&*r));
    });
    std::thread::sleep(Duration::from_millis(50));
    UdpDestroyReader::close(&*reader);
    let got = rx.recv_timeout(Duration::from_secs(1)).expect("Close did not interrupt Read");
    assert_eq!(got, Err(ReadError { errno: None, text: ERR_CLOSED.into() }));
    assert_eq!(reader.read_cookie(), Err(ReadError { errno: None, text: ERR_CLOSED.into() }));
    reader.close_reader();
}

/// SD6 — socket_destroy.go:88-90: a deadline ends a waiting `Read` with `i/o timeout`; cleared,
/// the read waits again (ended here by the close).
#[test]
fn sd6_read_deadline() {
    let reader = ProdUdpDestroyReader::from_socket(unbound_netlink()).unwrap();
    reader.set_read_deadline(Some(Instant::now() + Duration::from_millis(30)));
    let started = Instant::now();
    assert_eq!(reader.read_cookie(), Err(ReadError { errno: None, text: ERR_TIMEOUT.into() }));
    assert!(started.elapsed() >= Duration::from_millis(25));
    reader.set_read_deadline(Some(Instant::now()));
    assert_eq!(reader.read_cookie().unwrap_err().text, ERR_TIMEOUT);
    reader.set_read_deadline(None);
    reader.close_reader();
    assert_eq!(reader.read_cookie().unwrap_err().text, ERR_CLOSED);
}

/// SD4 — socket_destroy.go:132-140: what is pending is parsed before the socket is read; a bad
/// pending message is the error and the rest is dropped.
#[test]
fn sd4_pending_first() {
    let reader = ProdUdpDestroyReader::from_socket(unbound_netlink()).unwrap();
    {
        let mut s = reader.state.lock().unwrap();
        let mut both = destroy_message(7, libc::AF_INET as u8);
        both.extend_from_slice(&destroy_message(8, libc::AF_INET6 as u8));
        s.pending = both;
    }
    assert_eq!(reader.read_cookie(), Ok(7));
    assert_eq!(reader.read_cookie(), Ok(8));
    {
        let mut s = reader.state.lock().unwrap();
        let mut bad = destroy_message(0, libc::AF_INET as u8);
        bad.extend_from_slice(&destroy_message(9, libc::AF_INET as u8));
        s.pending = bad;
        s.position = 0;
    }
    assert_eq!(reader.read_cookie().unwrap_err().errno, Some(libc::EBADMSG));
    // the rest went with it: the next read finds nothing pending and times out
    reader.set_read_deadline(Some(Instant::now()));
    assert_eq!(reader.read_cookie().unwrap_err().text, ERR_TIMEOUT);
}

/// SD7 + SD3–SD5 on the kernel — socket_destroy_integration_test.go:11-69
/// `TestUDPDestroyReaderIntegration`: the verified reader sees the destruction of unconnected and
/// connected UDP sockets of both families, and `Close` interrupts a blocked `Read`.
#[test]
#[ignore = "privileged: KITE_EBPF_PRIV=1, root (CAP_NET_ADMIN for the sock_diag destroy groups)"]
fn sd7_privileged_destroy_reader() {
    if std::env::var("KITE_EBPF_PRIV").as_deref() != Ok("1") {
        return;
    }
    let reader = Arc::new(new_udp_destroy_reader(true).expect("verified destroy reader"));
    for (network, address) in [("udp4", "127.0.0.1:0"), ("udp6", "[::1]:0")] {
        for connected in [false, true] {
            let mut socket = UdpSocket::bind(address).unwrap();
            let mut cookie = socket_cookie(socket.as_raw_fd()).unwrap();
            if connected {
                let peer = UdpSocket::bind(address).unwrap();
                peer.connect(socket.local_addr().unwrap()).unwrap();
                drop(std::mem::replace(&mut socket, peer));
                cookie = socket_cookie(socket.as_raw_fd()).unwrap();
            }
            reader.set_read_deadline(Some(Instant::now() + Duration::from_secs(1)));
            drop(socket);
            loop {
                let got = reader.read_cookie().unwrap_or_else(|e| panic!("{network} connected={connected}: {e:?}"));
                if got == cookie {
                    break;
                }
            }
        }
    }
    reader.set_read_deadline(None);
    let (tx, rx) = std::sync::mpsc::channel();
    let r = reader.clone();
    std::thread::spawn(move || loop {
        if let Err(e) = r.read_cookie() {
            let _ = tx.send(e);
            return;
        }
    });
    reader.close_reader();
    let e = rx.recv_timeout(Duration::from_secs(1)).expect("Close did not interrupt Read");
    assert_eq!(e.text, ERR_CLOSED);
}
