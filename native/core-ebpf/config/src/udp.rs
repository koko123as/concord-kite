//! The pure parts of the eBPF inbound's UDP handling: `udp-fragment` (sing `common/control/frag_linux.go`
//! as sing-box `protocol/ebpf/tc_connection.go::newTCUDPReplySocket` / `listener.go` apply it) and the
//! UDP NAT service's session identity, byte-based queue admission and socket-release bookkeeping
//! (sing-box `protocol/ebpf/udp_nat.go`, `udp_client_state.go`). The service itself (sessions,
//! goroutines → tasks, the LRU) lives with the runtime; it calls these.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------------------------
// udp-fragment
// ---------------------------------------------------------------------------------------------

/// Linux socket option constants used by `DisableUDPFragment` / `EnableUDPFragment`.
pub mod sockopt {
    pub const IPPROTO_IP: i32 = 0;
    pub const IPPROTO_IPV6: i32 = 41;
    pub const IP_MTU_DISCOVER: i32 = 10;
    pub const IPV6_MTU_DISCOVER: i32 = 23;
    pub const IP_PMTUDISC_DONT: i32 = 0;
    pub const IP_PMTUDISC_DO: i32 = 2;
    pub const IPV6_PMTUDISC_DONT: i32 = 0;
}

/// One `setsockopt(fd, level, name, value)` of the fragment control.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SockOpt {
    pub level: i32,
    pub name: i32,
    pub value: i32,
    /// the syscall error prefix upstream reports (`os.NewSyscallError`)
    pub label: &'static str,
    /// `EOPNOTSUPP` is ignored (upstream: gVisor rejects `IP_PMTUDISC_DO` on IPv4)
    pub ignore_eopnotsupp: bool,
}

/// The socket's family as sing's controls see the Go network name (`udp`, `udp4`, `udp6`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UdpNetwork {
    Dual,
    V4,
    V6,
}

/// sing `common/control/frag_linux.go::{DisableUDPFragment,EnableUDPFragment}`: `udp-fragment: true`
/// → `IP(V6)_PMTUDISC_DONT` (the kernel may fragment), otherwise `IP_PMTUDISC_DO` (never fragment,
/// the default: sing-box `inbound.udpFragment = options.UDPFragment != nil && *options.UDPFragment`).
pub fn udp_fragment_sockopts(udp_fragment: bool, network: UdpNetwork) -> Vec<SockOpt> {
    use sockopt::*;
    let mut out = Vec::with_capacity(2);
    let v4 = matches!(network, UdpNetwork::Dual | UdpNetwork::V4);
    let v6 = matches!(network, UdpNetwork::Dual | UdpNetwork::V6);
    if udp_fragment {
        if v4 {
            out.push(SockOpt {
                level: IPPROTO_IP,
                name: IP_MTU_DISCOVER,
                value: IP_PMTUDISC_DONT,
                label: "SETSOCKOPT IP_MTU_DISCOVER IP_PMTUDISC_DONT",
                ignore_eopnotsupp: false,
            });
        }
        if v6 {
            out.push(SockOpt {
                level: IPPROTO_IPV6,
                name: IPV6_MTU_DISCOVER,
                value: IPV6_PMTUDISC_DONT,
                label: "SETSOCKOPT IPV6_MTU_DISCOVER IPV6_PMTUDISC_DONT",
                ignore_eopnotsupp: false,
            });
        }
    } else {
        if v4 {
            out.push(SockOpt {
                level: IPPROTO_IP,
                name: IP_MTU_DISCOVER,
                value: IP_PMTUDISC_DO,
                label: "SETSOCKOPT IP_MTU_DISCOVER IP_PMTUDISC_DO",
                ignore_eopnotsupp: true,
            });
        }
        if v6 {
            // upstream passes IP_PMTUDISC_DO (2) for IPv6 too; IPV6_PMTUDISC_DO has the same value
            out.push(SockOpt {
                level: IPPROTO_IPV6,
                name: IPV6_MTU_DISCOVER,
                value: IP_PMTUDISC_DO,
                label: "SETSOCKOPT IPV6_MTU_DISCOVER IP_PMTUDISC_DO",
                ignore_eopnotsupp: false,
            });
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// UDP NAT
// ---------------------------------------------------------------------------------------------

/// sing-box `protocol/ebpf/udp_nat.go::udpNATSessionQueueLimit` (bytes per session, the minimum UDP
/// receive budget of sing-tun)
pub const UDP_NAT_SESSION_QUEUE_LIMIT: i64 = 212_992;
/// sing-box `protocol/ebpf/udp_nat.go::udpNATServiceQueueLimit` (bytes for the whole service)
pub const UDP_NAT_SERVICE_QUEUE_LIMIT: i64 = 32 << 20;
/// sing-box `protocol/ebpf/udp_nat.go::udpNATRetainedQueueSlots`
pub const UDP_NAT_RETAINED_QUEUE_SLOTS: usize = 64;
/// sing-box `protocol/ebpf/udp_nat.go::udpNATPendingReleaseCapacity`
pub const UDP_NAT_PENDING_RELEASE_CAPACITY: usize = 1024;
/// sing-box `protocol/ebpf/udp_nat.go::udpNATPendingReleaseTTL`
pub const UDP_NAT_PENDING_RELEASE_TTL: Duration = Duration::from_secs(5);
/// sing-box `protocol/ebpf/udp_nat.go::newIdleUDPNATService`: the session LRU's size
pub const UDP_NAT_CACHE_SIZE: usize = 1024;

/// sing-box `protocol/ebpf/udp_client_state.go::udpSessionScope`
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum UdpSessionScope {
    LocalCgroup = 1,
    LocalTc = 2,
    SharedTc = 3,
    SharedRewrite = 4,
}

/// sing-box `protocol/ebpf/udp_client_state.go::udpSessionKey`: a source address alone is ambiguous
/// across socket cookies, ingress interfaces and data planes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UdpSessionKey {
    pub source: SocketAddr,
    pub scope: UdpSessionScope,
    pub socket_cookie: u64,
    pub interface_index: u32,
}

/// The service-wide queued-bytes budget (sing-box `udpNATService.queuedBytes` /
/// `reserveQueueBytes`).
#[derive(Debug, Default)]
pub struct UdpNatQueueBudget {
    queued: std::sync::atomic::AtomicI64,
}

impl UdpNatQueueBudget {
    /// sing-box `udp_nat.go::reserveQueueBytes`
    pub fn reserve(&self, cost: i64) -> bool {
        use std::sync::atomic::Ordering;
        let mut current = self.queued.load(Ordering::Acquire);
        loop {
            if cost < 0 || current > UDP_NAT_SERVICE_QUEUE_LIMIT - cost {
                return false;
            }
            match self.queued.compare_exchange_weak(current, current + cost, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return true,
                Err(now) => current = now,
            }
        }
    }
    /// the release half of `dequeuePacketLocked`
    pub fn release(&self, cost: i64) {
        self.queued.fetch_sub(cost, std::sync::atomic::Ordering::AcqRel);
    }
    /// `max(queuedBytes, 0)` as diagnostics report it
    pub fn queued(&self) -> i64 {
        self.queued.load(std::sync::atomic::Ordering::Acquire).max(0)
    }
}

/// Whether a session queue holding `session_queued` bytes admits a packet costing `cost`
/// (sing-box `udp_nat.go::enqueuePacketLocked`: per-session limit first, then the service budget).
/// `false` = a queue drop.
pub fn admit_packet(session_queued: i64, cost: i64, service: &UdpNatQueueBudget) -> bool {
    session_queued + cost <= UDP_NAT_SESSION_QUEUE_LIMIT && service.reserve(cost)
}

/// sing-box `udp_nat.go::udpNATPacket.memoryCost`: the retained allocation (backing capacity, at least
/// the raw capacity) plus the bookkeeping of one queued packet. `overhead` is the size of the
/// runtime's packet record and buffer header (Go: `unsafe.Sizeof(p) + unsafe.Sizeof(*p.buffer)`).
pub fn packet_memory_cost(start: usize, cap: usize, raw_cap: usize, overhead: usize) -> i64 {
    let backing = (start + cap).max(raw_cap);
    (backing + overhead) as i64
}

/// Outcome of [`SocketReleaseRegistry::release_socket`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseOutcome<C> {
    /// a live local-cgroup session had this cookie: close it
    Close(C),
    /// no session yet: remembered for `UDP_NAT_PENDING_RELEASE_TTL`
    Pending,
    /// no session and the pending set is full (`pendingReleaseCapacityRejected`)
    Rejected,
    /// cookie 0 or the service is closed: nothing to do
    Ignored,
}

/// sing-box `udp_nat.go` socket-release bookkeeping (`ReleaseSocket`, `registerReleaseConnection`,
/// `unregisterReleaseConnection`): local-cgroup UDP sessions close when the kernel reports their
/// socket released; a bounded, short-lived pending set covers the release arriving before the first
/// redirected datagram created the session. TC and shared sessions never register (deadline-based
/// cleanup only). `C` identifies a session (the runtime's connection handle or id).
#[derive(Debug)]
pub struct SocketReleaseRegistry<C> {
    connections: HashMap<u64, C>,
    pending: HashMap<u64, Instant>,
    pub events: u64,
    pub matched: u64,
    pub capacity_rejected: u64,
    closed: bool,
}

impl<C> Default for SocketReleaseRegistry<C> {
    fn default() -> Self {
        SocketReleaseRegistry {
            connections: HashMap::new(),
            pending: HashMap::new(),
            events: 0,
            matched: 0,
            capacity_rejected: 0,
            closed: false,
        }
    }
}

impl<C: Clone + PartialEq> SocketReleaseRegistry<C> {
    /// sing-box `udp_nat.go::ReleaseSocket`
    pub fn release_socket(&mut self, cookie: u64, now: Instant) -> ReleaseOutcome<C> {
        if cookie == 0 || self.closed {
            return ReleaseOutcome::Ignored;
        }
        self.events += 1;
        if let Some(conn) = self.connections.remove(&cookie) {
            self.matched += 1;
            return ReleaseOutcome::Close(conn);
        }
        self.pending.retain(|_, expiry| *expiry > now);
        if self.pending.len() < UDP_NAT_PENDING_RELEASE_CAPACITY {
            self.pending.insert(cookie, now + UDP_NAT_PENDING_RELEASE_TTL);
            ReleaseOutcome::Pending
        } else {
            self.capacity_rejected += 1;
            ReleaseOutcome::Rejected
        }
    }

    /// sing-box `udp_nat.go::registerReleaseConnection`: `false` when the socket was already released
    /// (the new session must close at once).
    pub fn register(&mut self, key: &UdpSessionKey, conn: C, now: Instant) -> bool {
        if key.scope != UdpSessionScope::LocalCgroup || key.socket_cookie == 0 {
            return true;
        }
        let released = match self.pending.remove(&key.socket_cookie) {
            Some(expiry) => expiry > now,
            None => false,
        };
        if !released {
            self.connections.insert(key.socket_cookie, conn);
        }
        !released
    }

    /// sing-box `udp_nat.go::unregisterReleaseConnection`
    pub fn unregister(&mut self, key: &UdpSessionKey, conn: &C) {
        if key.scope != UdpSessionScope::LocalCgroup || key.socket_cookie == 0 {
            return;
        }
        if self.connections.get(&key.socket_cookie) == Some(conn) {
            self.connections.remove(&key.socket_cookie);
        }
    }

    /// the release half of sing-box `udp_nat.go::Close`
    pub fn close(&mut self) {
        self.closed = true;
        self.connections.clear();
        self.pending.clear();
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_fragment_controls() {
        use sockopt::*;
        let off = udp_fragment_sockopts(false, UdpNetwork::Dual);
        assert_eq!(off.len(), 2);
        assert_eq!(
            (off[0].level, off[0].name, off[0].value, off[0].ignore_eopnotsupp),
            (IPPROTO_IP, IP_MTU_DISCOVER, 2, true)
        );
        assert_eq!((off[1].level, off[1].name, off[1].value), (IPPROTO_IPV6, IPV6_MTU_DISCOVER, 2));
        let on = udp_fragment_sockopts(true, UdpNetwork::V4);
        assert_eq!(on.len(), 1);
        assert_eq!((on[0].name, on[0].value, on[0].ignore_eopnotsupp), (IP_MTU_DISCOVER, 0, false));
        let on6 = udp_fragment_sockopts(true, UdpNetwork::V6);
        assert_eq!(on6[0].label, "SETSOCKOPT IPV6_MTU_DISCOVER IPV6_PMTUDISC_DONT");
    }

    #[test]
    fn queue_admission_is_byte_based() {
        let service = UdpNatQueueBudget::default();
        assert!(admit_packet(0, 2048, &service));
        assert_eq!(service.queued(), 2048);
        // per-session limit
        assert!(!admit_packet(UDP_NAT_SESSION_QUEUE_LIMIT - 100, 2048, &service));
        assert_eq!(service.queued(), 2048, "a refused packet reserves nothing");
        // service-wide limit
        assert!(service.reserve(UDP_NAT_SERVICE_QUEUE_LIMIT - 2048));
        assert!(!service.reserve(1));
        assert!(!service.reserve(-1));
        service.release(UDP_NAT_SERVICE_QUEUE_LIMIT);
        assert_eq!(service.queued(), 0);
        assert_eq!(packet_memory_cost(64, 1500, 2048, 80), 2128);
        assert_eq!(packet_memory_cost(64, 4096, 2048, 80), 4240);
    }

    fn key(scope: UdpSessionScope, cookie: u64) -> UdpSessionKey {
        UdpSessionKey { source: "10.0.0.2:5000".parse().unwrap(), scope, socket_cookie: cookie, interface_index: 0 }
    }

    // sing-box protocol/ebpf/udp_nat_test.go (socket release): matched, pending, expiry, capacity
    #[test]
    fn socket_release_bookkeeping() {
        let t0 = Instant::now();
        let mut r: SocketReleaseRegistry<u32> = SocketReleaseRegistry::default();
        assert!(r.register(&key(UdpSessionScope::LocalCgroup, 7), 1, t0));
        assert_eq!(r.release_socket(7, t0), ReleaseOutcome::Close(1));
        assert_eq!((r.events, r.matched), (1, 1));
        // release before the session: the session closes at once when it registers
        assert_eq!(r.release_socket(8, t0), ReleaseOutcome::Pending);
        assert!(!r.register(&key(UdpSessionScope::LocalCgroup, 8), 2, t0 + Duration::from_secs(1)));
        // an expired pending release no longer applies
        assert_eq!(r.release_socket(9, t0), ReleaseOutcome::Pending);
        assert!(r.register(&key(UdpSessionScope::LocalCgroup, 9), 3, t0 + UDP_NAT_PENDING_RELEASE_TTL));
        // TC / shared sessions and cookie 0 never register
        assert!(r.register(&key(UdpSessionScope::LocalTc, 10), 4, t0));
        assert_eq!(r.release_socket(10, t0), ReleaseOutcome::Pending);
        assert_eq!(r.release_socket(0, t0), ReleaseOutcome::Ignored);
        // unregister only removes the same connection
        r.unregister(&key(UdpSessionScope::LocalCgroup, 9), &99);
        assert_eq!(r.release_socket(9, t0), ReleaseOutcome::Close(3));
        // capacity
        let mut r: SocketReleaseRegistry<u32> = SocketReleaseRegistry::default();
        for c in 1..=UDP_NAT_PENDING_RELEASE_CAPACITY as u64 {
            assert_eq!(r.release_socket(c, t0), ReleaseOutcome::Pending);
        }
        assert_eq!(r.release_socket(5000, t0), ReleaseOutcome::Rejected);
        assert_eq!(r.capacity_rejected, 1);
        // expired entries are swept before the capacity check
        assert_eq!(r.release_socket(5001, t0 + UDP_NAT_PENDING_RELEASE_TTL), ReleaseOutcome::Pending);
        assert_eq!(r.pending_len(), 1);
        r.close();
        assert_eq!(r.release_socket(5002, t0), ReleaseOutcome::Ignored);
    }

    // sing-box protocol/ebpf/udp_nat_test.go::TestUDPNATSeparatesEqualSourcesByKernelIdentity (the key
    // part): equal sources with different socket cookies, scopes or ingress interfaces are separate
    // sessions.
    #[test]
    fn test_udp_nat_separates_equal_sources_by_kernel_identity() {
        use std::collections::HashSet;
        let first = key(UdpSessionScope::LocalTc, 1);
        let second = key(UdpSessionScope::LocalTc, 2);
        let shared = UdpSessionKey { scope: UdpSessionScope::SharedTc, ..first };
        let other_if = UdpSessionKey { interface_index: 9, ..shared };
        let keys: HashSet<UdpSessionKey> = [first, second, shared, other_if, first].into_iter().collect();
        assert_eq!(keys.len(), 4);
    }

    // sing-box protocol/ebpf/udp_nat_test.go::TestUDPNATSocketReleaseDoesNotCloseTCConnection
    #[test]
    fn test_udp_nat_socket_release_does_not_close_tc_connection() {
        let t0 = Instant::now();
        let mut r: SocketReleaseRegistry<u32> = SocketReleaseRegistry::default();
        for scope in [UdpSessionScope::LocalTc, UdpSessionScope::SharedTc, UdpSessionScope::SharedRewrite] {
            assert!(r.register(&key(scope, 42), 1, t0));
        }
        assert_eq!(r.release_socket(42, t0), ReleaseOutcome::Pending);
        assert_eq!((r.events, r.matched), (1, 0));
    }
}
