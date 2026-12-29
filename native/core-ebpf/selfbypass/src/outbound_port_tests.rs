//! sing-box `common/dialer/ebpf_outbound_port_linux_test.go` (reF1nd-testing-next @8fcc403), all
//! six tests. Ordinary privileges: the socket tests use loopback and skip where the host lacks
//! what they need, as upstream's do.

use std::io;
use std::net::TcpListener;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::Arc;
use std::time::Instant;

use crate::outbound_port::{
    bind_outbound_port, bind_any_v4, bind_v4, outbound_port_collided, parse_reserved_ports,
    port_reserved, read_local_port_range, OutboundPortSequence, PortPermutation, PortRange,
    OUTBOUND_PORT_RETRIES,
};
use crate::{SelfBypassHook, SocketRegistration, SocketRegistry};

fn tcp4_socket() -> OwnedFd {
    // SAFETY: socket(2) with constant arguments; the descriptor is owned right away.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    assert!(fd >= 0, "socket: {}", io::Error::last_os_error());
    // SAFETY: fd is a fresh descriptor nobody else owns.
    unsafe { OwnedFd::from_raw_fd(fd) }
}

fn loopback_v4(port: u16) -> libc::sockaddr_in {
    // SAFETY: sockaddr_in is plain data.
    let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    sa.sin_family = libc::AF_INET as libc::sa_family_t;
    sa.sin_port = port.to_be();
    sa.sin_addr = libc::in_addr { s_addr: u32::from_ne_bytes([127, 0, 0, 1]) };
    sa
}

/// `unix.Connect(fd, &unix.SockaddrInet4{Port: port, Addr: 127.0.0.1})`.
fn connect_loopback(fd: &OwnedFd, port: u16) -> io::Result<()> {
    let sa = loopback_v4(port);
    // SAFETY: sa lives across the call and its size is passed.
    let rc = unsafe {
        libc::connect(
            fd.as_raw_fd(),
            (&sa as *const libc::sockaddr_in).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn local_port(fd: &OwnedFd) -> u16 {
    // SAFETY: sockaddr_in is plain data; getsockname writes at most len bytes.
    let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockname(fd.as_raw_fd(), (&mut sa as *mut libc::sockaddr_in).cast(), &mut len)
    };
    assert_eq!(rc, 0, "getsockname: {}", io::Error::last_os_error());
    u16::from_be(sa.sin_port)
}

fn int_option(fd: &OwnedFd, level: libc::c_int, name: libc::c_int) -> io::Result<libc::c_int> {
    let mut value: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: value is int-sized and len says so.
    let rc = unsafe {
        libc::getsockopt(fd.as_raw_fd(), level, name, (&mut value as *mut libc::c_int).cast(), &mut len)
    };
    if rc == 0 {
        Ok(value)
    } else {
        Err(io::Error::last_os_error())
    }
}

fn set_int_option(
    fd: &OwnedFd,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    // SAFETY: value is int-sized and the size says so.
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            level,
            name,
            (&value as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn os_error(err: &io::Error) -> Option<i32> {
    err.raw_os_error()
}

/// TestPortPermutationVisitsEveryNumberOnce
#[test]
fn port_permutation_visits_every_number_once() {
    for size in [1u32, 2, 3, 5, 100, 14116, 32256] {
        let permutation = PortPermutation::new(size);
        let mut seen = vec![false; size as usize];
        let mut in_order = 0u32;
        for index in 0..size {
            let value = permutation.at(index);
            assert!(
                value < size && !seen[value as usize],
                "size {size}: {value} came up twice or is out of range"
            );
            seen[value as usize] = true;
            if value == index {
                in_order += 1;
            }
        }
        assert!(
            !(size > 1000 && in_order > size / 100),
            "size {size}: {in_order} numbers kept their place"
        );
    }
}

/// TestOutboundPortSequence
#[test]
fn outbound_port_sequence() {
    let Ok((low, high)) = read_local_port_range() else {
        eprintln!("skipped: no ip_local_port_range");
        return;
    };
    let ports = OutboundPortSequence::default();
    if ports.next().is_none() {
        eprintln!("skipped: no usable port");
        return;
    }
    let size = {
        let mut state = ports.state();
        state.reserved = Vec::new();
        state.position = 0;
        state.order.size
    };
    let mut seen = std::collections::HashSet::new();
    while (seen.len() as u32) < size {
        let port = ports.next();
        let ok = port.is_some_and(|port| {
            !seen.contains(&port) && port >= low && port <= high && port % 2 != low % 2
        });
        assert!(ok, "port {port:?} after {} of {low}-{high}", seen.len());
        seen.insert(port.unwrap());
    }
    ports.state().reserved = vec![PortRange { low: 1, high: 65535 }];
    if let Some(port) = ports.next() {
        panic!("reserved port {port} handed out");
    }
    let empty = OutboundPortSequence::default();
    empty.state().refreshed = ports.state().refreshed;
    if let Some(port) = empty.next() {
        panic!("port {port} out of an unknown range");
    }
}

/// TestParseReservedPorts
#[test]
fn parse_reserved_ports_reads_single_ports_and_ranges() {
    let reserved = parse_reserved_ports("8080,9000-9010\n");
    assert_eq!(
        reserved,
        [PortRange { low: 8080, high: 8080 }, PortRange { low: 9000, high: 9010 }]
    );
    for (port, expected) in [(8079, false), (8080, true), (9000, true), (9010, true), (9011, false)] {
        assert_eq!(port_reserved(&reserved, port), expected, "port {port}");
    }
    assert!(parse_reserved_ports("\n").is_empty(), "an empty list reserves nothing");
}

/// TestOutboundPortsAreSharedOnceNoneIsFree
#[test]
fn outbound_ports_are_shared_once_none_is_free() {
    const PORT: u16 = 47123;
    let bind = |fd: libc::c_int, port: u16| {
        if port == 0 {
            return Err(io::Error::from_raw_os_error(libc::EADDRINUSE));
        }
        bind_v4(fd, [127, 0, 0, 1], port)
    };
    let ports = OutboundPortSequence::default();
    {
        let mut state = ports.state();
        state.low = PORT - 1;
        state.order = PortPermutation::new(1);
    }
    let mut held = Vec::new();
    let mut connect = |destination: u16| {
        let fd = tcp4_socket();
        ports.state().refreshed = Some(Instant::now());
        let result = bind_outbound_port(fd.as_raw_fd(), &ports, bind)
            .and_then(|()| connect_loopback(&fd, destination));
        held.push(fd);
        result
    };
    let listeners: Vec<TcpListener> =
        (0..2).map(|_| TcpListener::bind("127.0.0.1:0").unwrap()).collect();
    let destinations: Vec<u16> =
        listeners.iter().map(|listener| listener.local_addr().unwrap().port()).collect();
    if let Err(err) = connect(destinations[0]) {
        eprintln!("skipped: port {PORT} is not free here: {err}");
        return;
    }
    if let Err(err) = connect(destinations[1]) {
        panic!("a second destination could not share the port: {err}");
    }
    let err = connect(destinations[0]).expect_err("the same tuple twice");
    assert_eq!(os_error(&err), Some(libc::EADDRNOTAVAIL), "the same tuple twice: {err}");

    let collision = io::Error::from_raw_os_error(libc::EADDRNOTAVAIL);
    // upstream: socket_assign on / off / no network manager, then udp4
    assert!(
        outbound_port_collided(true, true, &collision)
            && !outbound_port_collided(false, true, &collision)
            && !outbound_port_collided(false, true, &collision)
            && !outbound_port_collided(true, false, &collision),
        "only a reserved TCP port is worth another try"
    );
}

struct NoRegistry;

impl SocketRegistry for NoRegistry {
    fn needs_userspace_registration(&self) -> bool {
        false
    }
    fn needs_userspace_unregister(&self) -> bool {
        false
    }
    fn register_socket(&self, _: crate::RawSock) -> io::Result<SocketRegistration> {
        Ok(SocketRegistration::default())
    }
    fn socket_cookie(&self, _: crate::RawSock) -> io::Result<u64> {
        Ok(0)
    }
    fn unregister_cookie(&self, _: u64) -> io::Result<()> {
        Ok(())
    }
}

/// TestOutboundPortCollisionRetriesOnlyForSocketAssign. Upstream calls
/// `DefaultDialer.dialWithSelfBypassRetry`; here the loop is the core's
/// (native/core-patches 0003, `crates/net/src/sockets.rs::redialed`, which has its own unit test),
/// reproduced with the hook's `redial_after` and the core's retry count.
#[test]
fn outbound_port_collision_retries_only_for_socket_assign() {
    fn redialed<T>(
        hook: &SelfBypassHook<NoRegistry>,
        mut dial: impl FnMut() -> io::Result<T>,
    ) -> io::Result<T> {
        for _ in 0..OUTBOUND_PORT_RETRIES {
            match dial() {
                Err(err) if hook.redial_after(&err) => {}
                done => return done,
            }
        }
        dial()
    }
    for (name, enabled, want) in
        [("socket_assign", true, OUTBOUND_PORT_RETRIES + 1), ("disabled", false, 1)]
    {
        let hook = SelfBypassHook::new(Arc::new(NoRegistry));
        hook.set_local_socket_assign(enabled);
        let mut calls = 0;
        let result = redialed(&hook, || {
            calls += 1;
            if calls <= OUTBOUND_PORT_RETRIES {
                Err(io::Error::from_raw_os_error(libc::EADDRNOTAVAIL))
            } else {
                Ok("left")
            }
        });
        if enabled {
            assert_eq!(result.ok(), Some("left"), "{name}: dial after reservation collisions");
        } else {
            let err = result.expect_err("disabled socket assignment unexpectedly retried");
            assert_eq!(os_error(&err), Some(libc::EADDRNOTAVAIL), "{name}");
        }
        assert_eq!(calls, want, "{name}: dial attempts");
    }
}

/// TestReservedPortIsSkippedByConnect
#[test]
fn reserved_port_is_skipped_by_connect() {
    let Ok((low, high)) = read_local_port_range() else {
        eprintln!("skipped: no ip_local_port_range");
        return;
    };
    let fd = tcp4_socket();
    let ports = OutboundPortSequence::default();
    bind_outbound_port(fd.as_raw_fd(), &ports, bind_any_v4).unwrap();
    let reserved = local_port(&fd);
    assert!(
        reserved >= low && reserved <= high,
        "reserved port {reserved} outside of {low}-{high}"
    );
    let reuse = int_option(&fd, libc::SOL_SOCKET, libc::SO_REUSEADDR).unwrap_or(0);
    assert_eq!(reuse, 1, "the port could not be shared later");

    let other = tcp4_socket();
    let err = bind_any_v4(other.as_raw_fd(), reserved).expect_err("the reserved port was given away");
    assert_eq!(os_error(&err), Some(libc::EADDRINUSE), "the reserved port was given away: {err}");

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let application = tcp4_socket();
    const IP_LOCAL_PORT_RANGE: libc::c_int = 51;
    let range = (libc::c_int::from(reserved) << 16) | libc::c_int::from(reserved);
    if let Err(err) = set_int_option(&application, libc::SOL_IP, IP_LOCAL_PORT_RANGE, range) {
        eprintln!("skipped: IP_LOCAL_PORT_RANGE: {err}");
        return;
    }
    let err = connect_loopback(&application, listener.local_addr().unwrap().port())
        .expect_err("connect took the reserved port");
    assert_eq!(os_error(&err), Some(libc::EADDRNOTAVAIL), "connect took the reserved port: {err}");
}
