//! Outbound TCP source port reservation while local socket assignment is active.
//!
//! Ported function by function from sing-box `common/dialer/ebpf_outbound_port_linux.go`
//! (reF1nd-testing-next @8fcc403, identical in NetProxy's v1.15.0-beta.6-reF1nd.1). Upstream's
//! comment: the TCP source port is reserved before connect only while local socket assignment is
//! active. This keeps an intercepted socket and its direct outbound connection from sharing the
//! same tuple, while avoiding repeated kernel scans through a nearly exhausted ephemeral range.
//!
//! The core calls it through `ext::SocketHook::before_connect` (native/core-patches 0001 / 0003,
//! `Sockets::open_tcp`) and redials on [`outbound_port_collided`] through
//! `ext::SocketHook::redial_after` (`Sockets::connect_tcp` / `connect_endpoint`, upstream
//! `ebpf_self_bypass_linux.go::dialWithSelfBypassRetry`); see [`crate::SelfBypassHook`].

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// `ebpfOutboundPortAttempts`: ports tried per round (exclusive, then shared).
pub const OUTBOUND_PORT_ATTEMPTS: usize = 8;
/// `ebpfOutboundPortRetries`: redials after a collision before the last dial; the core's
/// `ext::CONNECT_RETRIES` is the same number.
pub const OUTBOUND_PORT_RETRIES: usize = 3;
/// `ebpfOutboundPortRefresh`: how long the port range and the reserved ports are trusted.
pub const OUTBOUND_PORT_REFRESH: Duration = Duration::from_secs(60);

const LOCAL_PORT_RANGE: &str = "/proc/sys/net/ipv4/ip_local_port_range";
const LOCAL_RESERVED_PORTS: &str = "/proc/sys/net/ipv4/ip_local_reserved_ports";

/// `ebpfOutboundPortCollided`: whether a TCP dial that failed with `err` is worth another try,
/// only while ports are reserved (`ebpfReservesOutboundPorts`).
pub fn outbound_port_collided(reserves: bool, tcp: bool, err: &io::Error) -> bool {
    tcp && err.raw_os_error() == Some(libc::EADDRNOTAVAIL) && reserves
}

/// `reserveEBPFOutboundPort`: binds `socket` (a TCP socket of the family `ipv6` says) to a
/// reserved port of the wildcard address. The error keeps its OS code, so a bind that ends in
/// `EADDRNOTAVAIL` still reads as a collision.
pub fn reserve_outbound_port(
    socket: libc::c_int,
    ipv6: bool,
    ports: &OutboundPortSequence,
) -> io::Result<()> {
    bind_outbound_port(socket, ports, |fd, port| {
        if ipv6 {
            bind_any_v6(fd, port)
        } else {
            bind_any_v4(fd, port)
        }
    })
}

/// `bindEBPFOutboundPort`: up to [`OUTBOUND_PORT_ATTEMPTS`] ports without `SO_REUSEADDR`, then as
/// many with it; `EADDRINUSE` / `EACCES` move on to the next port, any other error fails. A port
/// taken in the first round is made shareable afterwards. With no port left the kernel picks one.
pub fn bind_outbound_port(
    socket: libc::c_int,
    ports: &OutboundPortSequence,
    mut bind: impl FnMut(libc::c_int, u16) -> io::Result<()>,
) -> io::Result<()> {
    for shared in [false, true] {
        if shared {
            set_reuse_address(socket)?;
        }
        for _ in 0..OUTBOUND_PORT_ATTEMPTS {
            let Some(port) = ports.next() else {
                break;
            };
            match bind(socket, port) {
                Ok(()) => {
                    if !shared {
                        let _ = set_reuse_address(socket);
                    }
                    return Ok(());
                }
                Err(err)
                    if matches!(err.raw_os_error(), Some(libc::EADDRINUSE | libc::EACCES)) => {}
                Err(err) => return Err(err),
            }
        }
    }
    bind(socket, 0)
}

fn set_reuse_address(socket: libc::c_int) -> io::Result<()> {
    let on: libc::c_int = 1;
    // SAFETY: a plain setsockopt on a descriptor the caller owns, with an int-sized option.
    let rc = unsafe {
        libc::setsockopt(
            socket,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            (&on as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// `unix.Bind(fd, &unix.SockaddrInet4{Port: port})`.
pub(crate) fn bind_any_v4(socket: libc::c_int, port: u16) -> io::Result<()> {
    bind_v4(socket, [0; 4], port)
}

pub(crate) fn bind_v4(socket: libc::c_int, addr: [u8; 4], port: u16) -> io::Result<()> {
    // SAFETY: sockaddr_in is plain data; all-zero is a valid value.
    let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    sa.sin_family = libc::AF_INET as libc::sa_family_t;
    sa.sin_port = port.to_be();
    sa.sin_addr = libc::in_addr { s_addr: u32::from_ne_bytes(addr) };
    // SAFETY: sa lives across the call and its size is passed.
    let rc = unsafe {
        libc::bind(
            socket,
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

/// `unix.Bind(fd, &unix.SockaddrInet6{Port: port})`.
fn bind_any_v6(socket: libc::c_int, port: u16) -> io::Result<()> {
    // SAFETY: sockaddr_in6 is plain data; all-zero is the wildcard address.
    let mut sa: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
    sa.sin6_port = port.to_be();
    // SAFETY: sa lives across the call and its size is passed.
    let rc = unsafe {
        libc::bind(
            socket,
            (&sa as *const libc::sockaddr_in6).cast(),
            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// `portRange`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortRange {
    pub low: u16,
    pub high: u16,
}

/// Where the sequence reads the ephemeral port range and the reserved ports; `/proc` by
/// default, a fake in tests.
pub trait PortSource: Send + Sync {
    /// `readLocalPortRange`.
    fn local_port_range(&self) -> io::Result<(u16, u16)>;
    /// `readReservedPorts`.
    fn reserved_ports(&self) -> Vec<PortRange>;
}

/// The running system's `/proc/sys/net/ipv4`.
#[derive(Clone, Copy, Debug, Default)]
pub struct ProcPorts;

impl PortSource for ProcPorts {
    fn local_port_range(&self) -> io::Result<(u16, u16)> {
        read_local_port_range()
    }

    fn reserved_ports(&self) -> Vec<PortRange> {
        read_reserved_ports()
    }
}

/// `readLocalPortRange`.
pub fn read_local_port_range() -> io::Result<(u16, u16)> {
    parse_local_port_range(&std::fs::read_to_string(LOCAL_PORT_RANGE)?)
}

/// The parsing half of `readLocalPortRange`.
pub fn parse_local_port_range(content: &str) -> io::Result<(u16, u16)> {
    let unexpected =
        || io::Error::new(io::ErrorKind::InvalidData, format!("unexpected local port range: {content}"));
    let fields: Vec<&str> = content.split_whitespace().collect();
    let [low, high] = fields[..] else {
        return Err(unexpected());
    };
    let low: u16 = low.parse().map_err(|_| unexpected())?;
    let high: u16 = high.parse().map_err(|_| unexpected())?;
    if low == 0 || low > high {
        return Err(unexpected());
    }
    Ok((low, high))
}

/// `readReservedPorts`: the first line of `ip_local_reserved_ports`; nothing when unreadable.
pub fn read_reserved_ports() -> Vec<PortRange> {
    match std::fs::read_to_string(LOCAL_RESERVED_PORTS) {
        Ok(content) => parse_reserved_ports(content.split_inclusive('\n').next().unwrap_or("")),
        Err(_) => Vec::new(),
    }
}

/// `parseReservedPorts`: `8080,9000-9010`; fields that do not parse are skipped.
pub fn parse_reserved_ports(content: &str) -> Vec<PortRange> {
    let mut reserved = Vec::new();
    for field in content.trim().split(',') {
        let (low, high) = field.split_once('-').unwrap_or((field, field));
        if let (Ok(low), Ok(high)) = (low.parse::<u16>(), high.parse::<u16>()) {
            reserved.push(PortRange { low, high });
        }
    }
    reserved
}

/// `portReserved`.
pub fn port_reserved(reserved: &[PortRange], port: u16) -> bool {
    reserved.iter().any(|entry| port >= entry.low && port <= entry.high)
}

/// `outboundPortSequence`: odd offsets of the ephemeral range (`low + 2k + 1`) in a random order
/// that is renewed after every full pass, skipping reserved ports; the range is read again every
/// [`OUTBOUND_PORT_REFRESH`].
pub struct OutboundPortSequence {
    source: Box<dyn PortSource>,
    access: Mutex<SequenceState>,
}

#[derive(Default)]
pub(crate) struct SequenceState {
    pub(crate) order: PortPermutation,
    pub(crate) position: u32,
    pub(crate) low: u16,
    pub(crate) reserved: Vec<PortRange>,
    pub(crate) refreshed: Option<Instant>,
}

impl Default for OutboundPortSequence {
    fn default() -> Self {
        Self::new(Box::new(ProcPorts))
    }
}

impl OutboundPortSequence {
    pub fn new(source: Box<dyn PortSource>) -> Self {
        Self { source, access: Mutex::new(SequenceState::default()) }
    }

    pub(crate) fn state(&self) -> std::sync::MutexGuard<'_, SequenceState> {
        self.access.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// `outboundPortSequence.next`.
    pub fn next(&self) -> Option<u16> {
        let mut state = self.state();
        if state.refreshed.is_none_or(|at| at.elapsed() >= OUTBOUND_PORT_REFRESH) {
            self.refresh_locked(&mut state);
        }
        for _ in 0..state.order.size {
            if state.position >= state.order.size {
                state.position = 0;
                state.order = PortPermutation::new(state.order.size);
            }
            let port = state.low.wrapping_add((state.order.at(state.position) * 2 + 1) as u16);
            state.position += 1;
            if !port_reserved(&state.reserved, port) {
                return Some(port);
            }
        }
        None
    }

    /// `outboundPortSequence.refreshLocked`.
    fn refresh_locked(&self, state: &mut SequenceState) {
        state.refreshed = Some(Instant::now());
        let Ok((low, high)) = self.source.local_port_range() else {
            state.order = PortPermutation::default();
            return;
        };
        state.reserved = self.source.reserved_ports();
        let size = (u32::from(high) - u32::from(low) + 1) / 2;
        if size == state.order.size && low == state.low {
            return;
        }
        state.low = low;
        state.position = 0;
        state.order = PortPermutation::new(size);
    }
}

/// `portPermutation`: a 4-round Feistel network over `2 * half_bits` bits, cycle-walked into
/// `0..size`.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct PortPermutation {
    pub(crate) size: u32,
    half_bits: u32,
    keys: [u32; 4],
}

/// `rand.Uint32()`: the standard library's per-process random hash keys, so no RNG dependency.
fn random_u32() -> u32 {
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u64(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos() as u64),
    );
    hasher.finish() as u32
}

impl PortPermutation {
    /// `newPortPermutation`.
    pub(crate) fn new(size: u32) -> Self {
        let mut permutation = PortPermutation { size, half_bits: 1, keys: [0; 4] };
        while 1u64 << (2 * permutation.half_bits) < u64::from(size) {
            permutation.half_bits += 1;
        }
        for key in &mut permutation.keys {
            *key = random_u32();
        }
        permutation
    }

    /// `portPermutation.at`.
    pub(crate) fn at(&self, mut index: u32) -> u32 {
        let mask = (1u32 << self.half_bits) - 1;
        loop {
            let (mut left, mut right) = (index >> self.half_bits, index & mask);
            for key in self.keys {
                let mut mixed = (right ^ key).wrapping_mul(0x9e37_79b1);
                mixed ^= mixed >> 15;
                mixed = mixed.wrapping_mul(0x85eb_ca77);
                (left, right) = (right, left ^ ((mixed >> 16) & mask));
            }
            index = (left << self.half_bits) | right;
            if index < self.size {
                return index;
            }
        }
    }
}
