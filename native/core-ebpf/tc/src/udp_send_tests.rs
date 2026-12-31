//! udp_send.rs US1–US2. Migrated here with the function: `core_ebpf_ext::cgroup_udp_packet`
//! `g6_send_msg_delivers` (now [`us1_g6_send_msg_delivers_with_packet_info`]) and the `send_msg`
//! half of `core_ebpf_ext::shared_udp` `sue6_send` (now [`us1_sue6_send_without_control`]).

use std::net::UdpSocket;
use std::os::fd::AsRawFd;
use std::time::Duration;

use super::*;

fn received(rx: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut buf = [0u8; 16];
    rx.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let (n, from) = rx.recv_from(&mut buf).unwrap();
    (buf[..n].to_vec(), from)
}

/// US1 (was cgroup G6) — listener.go:339-351: sendmsg to the client with the packet-info control
/// message (the loopback source here) delivers the payload from the sending socket.
#[test]
fn us1_g6_send_msg_delivers_with_packet_info() {
    let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
    let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
    let info = core_ebpf_udp_nat::client_state::source_packet_info("127.0.0.1".parse().unwrap());
    send_msg(tx.as_raw_fd(), b"hello", &info, rx.local_addr().unwrap()).unwrap();
    assert_eq!(received(&rx), (b"hello".to_vec(), tx.local_addr().unwrap()));
}

/// US1 (was shared SU-E6) — listener.go:339-351: no control message at all is sent as none.
#[test]
fn us1_sue6_send_without_control() {
    let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    send_msg(sender.as_raw_fd(), b"reply", &[], receiver.local_addr().unwrap()).expect("sent");
    assert_eq!(received(&receiver), (b"reply".to_vec(), sender.local_addr().unwrap()));
}

/// US1 — the IPv6 `sockaddr_in6` (with the IPv6 packet-info control message); skipped where the
/// host has no IPv6 loopback.
#[test]
fn us1_send_msg_ipv6() {
    let Ok(rx) = UdpSocket::bind("[::1]:0") else { return };
    let tx = UdpSocket::bind("[::1]:0").unwrap();
    let info = core_ebpf_udp_nat::client_state::source_packet_info("::1".parse().unwrap());
    send_msg(tx.as_raw_fd(), b"six", &info, rx.local_addr().unwrap()).unwrap();
    assert_eq!(received(&rx), (b"six".to_vec(), tx.local_addr().unwrap()));
}

/// US2 — a failed sendmsg is its errno: a closed descriptor is EBADF.
#[test]
fn us2_send_msg_error_is_errno() {
    let e = send_msg(-1, b"x", &[], "127.0.0.1:9".parse().unwrap()).unwrap_err();
    assert_eq!(e.raw_os_error(), Some(libc::EBADF));
}
