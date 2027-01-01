//! The listeners' datagram send: sing-box e04d310/8fcc403 `protocol/ebpf/listener.go::writeUDP
//! (339-351)` — `UDPConn().WriteMsgUDPAddrPort(payload, packetInfo, client)` — as one `sendmsg`.
//! The shared packet-rewrite listeners (`core_ebpf_ext::shared_udp`, SU-E6) and the cgroup
//! listeners (`core_ebpf_ext::cgroup_udp_packet`, G6) both send through [`send_msg`]; the drop
//! mapping of the result (`udpio.DatagramWriteResult`) stays with their writers.
//!
//! Behaviour list (one test each, in `udp_send_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | US1 | the payload goes in one `sendmsg` to `client` (an IPv4 `sockaddr_in`, or an IPv6 `sockaddr_in6` with its scope id) with `control` as the control message (none when empty) | listener.go:349; net/udpsock_posix.go writeMsgAddrPort |
//! | US2 | a failed `sendmsg` is its errno (`io::Error::last_os_error`), nothing else | net/udpsock_posix.go writeMsgAddrPort |

use std::io;
use std::net::SocketAddr;

/// US1/US2: `sendmsg(fd, payload, control, client)` (listener.go:339-351 `writeUDP`).
pub fn send_msg(fd: i32, payload: &[u8], control: &[u8], client: SocketAddr) -> io::Result<()> {
    // SAFETY: zeroed C address structs filled below.
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let len = match client {
        SocketAddr::V4(a) => {
            // SAFETY: sockaddr_storage is large and aligned enough for sockaddr_in.
            let sin = unsafe { &mut *(&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in>() };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_port = a.port().to_be();
            sin.sin_addr = libc::in_addr { s_addr: u32::from_ne_bytes(a.ip().octets()) };
            std::mem::size_of::<libc::sockaddr_in>()
        }
        SocketAddr::V6(a) => {
            // SAFETY: as above for sockaddr_in6.
            let sin6 = unsafe { &mut *(&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in6>() };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_port = a.port().to_be();
            sin6.sin6_addr = libc::in6_addr { s6_addr: a.ip().octets() };
            sin6.sin6_scope_id = a.scope_id();
            std::mem::size_of::<libc::sockaddr_in6>()
        }
    };
    let mut iov = libc::iovec { iov_base: payload.as_ptr() as *mut libc::c_void, iov_len: payload.len() };
    let mut control = control.to_vec();
    // SAFETY: a zeroed msghdr pointing at the buffers above.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = (&mut storage as *mut libc::sockaddr_storage).cast();
    msg.msg_namelen = len as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    if !control.is_empty() {
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = control.len() as _;
    }
    // SAFETY: every pointer in msg is valid for the call.
    if unsafe { libc::sendmsg(fd, &msg, 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
#[path = "udp_send_tests.rs"]
mod tests;
