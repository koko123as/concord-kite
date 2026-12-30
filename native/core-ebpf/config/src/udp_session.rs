//! The UDP NAT session registry and the cleanup deadline queue: the parts of the UDP NAT service
//! that do not touch the concord core, so they build and test in this workspace.
//!
//! Ported from reF1nd/sing-box @ 8fcc403 `protocol/ebpf/udp_session_registry.go`
//! (`udpSessionShardCount`, `udpSessionRegistry::{load, current, loadOrCreate, withCurrent, apply,
//! claim, remove, count, shard}`, `udpSessionShard::loadOrCreateLocked`),
//! `udp_client_state.go::shardIndexForAddrPort` and `udp_nat_cleanup.go`
//! (`udpNATCleanupQueue::{addOrUpdate, remove, next, popDue, clear}` over `udpNATCleanupHeap`).
//! The service that owns sessions, their LRU cache and the cleanup task (`udp_nat.go`,
//! `cleanupLoop`, `cleanupEntry`) lives in ext, next to the core's `FlowHandler`.
//!
//! Sessions are compared by identity as Go compares its pointer payloads: `S` is an `Arc`, and
//! "current" means the same allocation ([`std::sync::Arc::ptr_eq`]).

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Instant;

use crate::udp::UdpSessionKey;

/// udp_session_registry.go::udpSessionShardCount
pub const UDP_SESSION_SHARD_COUNT: usize = 16;

/// udp_client_state.go::shardIndexForAddrPort — FNV-1a over the 16-byte address form and the
/// port's two bytes (low then high, as the Go code xors `port` then `port >> 8`).
pub fn shard_index_for_addr_port(addr: SocketAddr, shard_count: usize) -> usize {
    const OFFSET64: u64 = 14695981039346656037;
    const PRIME64: u64 = 1099511628211;
    let bytes = match addr.ip() {
        std::net::IpAddr::V4(a) => a.to_ipv6_mapped().octets(),
        std::net::IpAddr::V6(a) => a.octets(),
    };
    let mut hash = OFFSET64;
    for b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(PRIME64);
    }
    let port = addr.port();
    hash ^= u64::from(port);
    hash = hash.wrapping_mul(PRIME64);
    hash ^= u64::from(port >> 8);
    hash = hash.wrapping_mul(PRIME64);
    (hash & (shard_count as u64 - 1)) as usize
}

type Shard<S> = RwLock<HashMap<UdpSessionKey, Arc<S>>>;

/// udp_session_registry.go::udpSessionRegistry — sessions by key in 16 shards picked by source.
pub struct UdpSessionRegistry<S> {
    shards: [Shard<S>; UDP_SESSION_SHARD_COUNT],
}

impl<S> Default for UdpSessionRegistry<S> {
    fn default() -> Self {
        Self { shards: std::array::from_fn(|_| RwLock::new(HashMap::new())) }
    }
}

impl<S> UdpSessionRegistry<S> {
    pub fn new() -> Self {
        Self::default()
    }

    fn shard(&self, key: &UdpSessionKey) -> &Shard<S> {
        &self.shards[shard_index_for_addr_port(key.source, UDP_SESSION_SHARD_COUNT)]
    }

    /// load
    pub fn load(&self, key: &UdpSessionKey) -> Option<Arc<S>> {
        self.shard(key).read().unwrap().get(key).cloned()
    }

    /// current: `expected` is still the registered generation.
    pub fn current(&self, key: &UdpSessionKey, expected: &Arc<S>) -> bool {
        self.load(key).is_some_and(|s| Arc::ptr_eq(&s, expected))
    }

    /// loadOrCreate
    pub fn load_or_create(&self, key: &UdpSessionKey, create: impl FnOnce() -> Arc<S>) -> Arc<S> {
        if let Some(s) = self.load(key) {
            return s;
        }
        let mut shard = self.shard(key).write().unwrap();
        shard.entry(*key).or_insert_with(create).clone()
    }

    /// withCurrent: keeps the generation stable while `apply` mutates its payload (the registry
    /// lock is always taken before a payload lock).
    pub fn with_current(&self, key: &UdpSessionKey, expected: &Arc<S>, apply: impl FnOnce() -> bool) -> bool {
        let shard = self.shard(key).read().unwrap();
        if !shard.get(key).is_some_and(|s| Arc::ptr_eq(s, expected)) {
            return false;
        }
        apply()
    }

    /// apply: creates a missing generation and keeps it current for the callback. Existing
    /// sessions take the shared lock; only insertion takes the exclusive one.
    pub fn apply(&self, key: &UdpSessionKey, create: impl FnOnce() -> Arc<S>, apply: impl FnOnce(&Arc<S>)) {
        {
            let shard = self.shard(key).read().unwrap();
            if let Some(s) = shard.get(key) {
                apply(s);
                return;
            }
        }
        let mut shard = self.shard(key).write().unwrap();
        let s = shard.entry(*key).or_insert_with(create).clone();
        apply(&s);
    }

    /// claim: the payload decides whether the current generation can be owned (`None`) or must be
    /// replaced (`Some(next)`); `on_replace` runs while the generation is stable.
    pub fn claim(
        &self,
        key: &UdpSessionKey,
        create: impl FnOnce() -> Arc<S>,
        claim: impl FnOnce(&Arc<S>) -> Option<Arc<S>>,
        on_replace: Option<&mut dyn FnMut(&Arc<S>, &Arc<S>)>,
    ) -> Arc<S> {
        let mut shard = self.shard(key).write().unwrap();
        let Some(current) = shard.get(key).cloned() else {
            let s = create();
            shard.insert(*key, s.clone());
            return s;
        };
        let Some(next) = claim(&current) else {
            return current;
        };
        shard.insert(*key, next.clone());
        if let Some(f) = on_replace {
            f(&current, &next);
        }
        next
    }

    /// remove: serializes retirement with generation claiming; `retire` always runs.
    pub fn remove(&self, key: &UdpSessionKey, expected: &Arc<S>, retire: impl FnOnce()) {
        let mut shard = self.shard(key).write().unwrap();
        if shard.get(key).is_some_and(|s| Arc::ptr_eq(s, expected)) {
            shard.remove(key);
        }
        retire();
    }

    /// The conditional delete of `udp_client_state.go::deleteIfUnownedEmpty`: removes `expected`
    /// when it is still the current generation and `retire` (run under the exclusive shard lock,
    /// before the payload's own lock) agrees.
    pub fn remove_if(&self, key: &UdpSessionKey, expected: &Arc<S>, retire: impl FnOnce(&Arc<S>) -> bool) -> bool {
        let mut shard = self.shard(key).write().unwrap();
        if !shard.get(key).is_some_and(|s| Arc::ptr_eq(s, expected)) || !retire(expected) {
            return false;
        }
        shard.remove(key);
        true
    }

    /// count: a point-in-time estimate, one shard at a time (diagnostics only).
    pub fn count(&self) -> usize {
        self.shards.iter().map(|s| s.read().unwrap().len()).sum()
    }
}

/// udp_nat_cleanup.go::udpNATCleanupQueue — the earliest-deadline queue of session expiries.
/// Go keeps each entry's heap index for `heap.Fix` / `heap.Remove`; here each entry id has one
/// live deadline and superseded heap items are skipped lazily, which orders and pops the same.
#[derive(Debug, Default)]
pub struct UdpNatCleanupQueue<I: Copy + Eq + std::hash::Hash + Ord> {
    deadlines: HashMap<I, Instant>,
    heap: BinaryHeap<Reverse<(Instant, I)>>,
}

impl<I: Copy + Eq + std::hash::Hash + Ord> UdpNatCleanupQueue<I> {
    pub fn new() -> Self {
        Self { deadlines: HashMap::new(), heap: BinaryHeap::new() }
    }

    /// addOrUpdate: (re)schedules `id`; a closed connection is due now at the latest. The caller
    /// wakes the cleanup task (`notify`) afterwards.
    pub fn add_or_update(&mut self, id: I, mut deadline: Instant, closed: bool, now: Instant) {
        if closed && deadline > now {
            deadline = now;
        }
        self.deadlines.insert(id, deadline);
        self.heap.push(Reverse((deadline, id)));
        self.compact();
    }

    /// remove
    pub fn remove(&mut self, id: I) {
        self.deadlines.remove(&id);
        self.skip_stale();
    }

    fn skip_stale(&mut self) {
        while let Some(Reverse((d, id))) = self.heap.peek() {
            if self.deadlines.get(id) == Some(d) {
                break;
            }
            self.heap.pop();
        }
    }

    /// Keeps superseded items bounded (a busy session refreshes its deadline per packet).
    fn compact(&mut self) {
        if self.heap.len() > 2 * self.deadlines.len() + 64 {
            self.heap = self.deadlines.iter().map(|(id, d)| Reverse((*d, *id))).collect();
        }
        self.skip_stale();
    }

    /// next: the earliest deadline.
    pub fn next(&mut self) -> Option<Instant> {
        self.skip_stale();
        self.heap.peek().map(|Reverse((d, _))| *d)
    }

    /// popDue: the earliest entry due at `now`, if any.
    pub fn pop_due(&mut self, now: Instant) -> Option<I> {
        self.skip_stale();
        let Reverse((d, id)) = *self.heap.peek()?;
        if d > now {
            return None;
        }
        self.heap.pop();
        self.deadlines.remove(&id);
        self.skip_stale();
        Some(id)
    }

    /// clear
    pub fn clear(&mut self) {
        self.deadlines.clear();
        self.heap.clear();
    }

    pub fn len(&self) -> usize {
        self.deadlines.len()
    }

    pub fn is_empty(&self) -> bool {
        self.deadlines.is_empty()
    }

    /// Whether `id` is scheduled (Go `entry.index != -1`).
    pub fn contains(&self, id: I) -> bool {
        self.deadlines.contains_key(&id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::udp::UdpSessionScope;
    use std::time::Duration;

    fn key(src: &str) -> UdpSessionKey {
        UdpSessionKey {
            source: src.parse().unwrap(),
            scope: UdpSessionScope::LocalTc,
            socket_cookie: 0,
            interface_index: 0,
        }
    }

    // shardIndexForAddrPort: FNV-1a of As16 + port bytes, masked; IPv4 hashes as its mapped form.
    #[test]
    fn shard_index_is_fnv1a_of_the_16_byte_form() {
        let a: SocketAddr = "192.0.2.1:1234".parse().unwrap();
        let mapped: SocketAddr = "[::ffff:192.0.2.1]:1234".parse().unwrap();
        assert_eq!(shard_index_for_addr_port(a, 16), shard_index_for_addr_port(mapped, 16));
        // reference value computed with the Go function's arithmetic
        let mut h: u64 = 14695981039346656037;
        for b in [0u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1] {
            h ^= u64::from(b);
            h = h.wrapping_mul(1099511628211);
        }
        h ^= 1234;
        h = h.wrapping_mul(1099511628211);
        h ^= 1234 >> 8;
        h = h.wrapping_mul(1099511628211);
        assert_eq!(shard_index_for_addr_port(a, 16), (h & 15) as usize);
        let spread: std::collections::HashSet<usize> =
            (1000..1064).map(|p| shard_index_for_addr_port(SocketAddr::new(a.ip(), p), 16)).collect();
        assert!(spread.len() > 8, "ports spread across shards: {spread:?}");
    }

    // udpSessionRegistry: generations compared by identity; claim replaces only when asked, and
    // remove of a superseded generation leaves the current one.
    #[test]
    fn registry_generations() {
        let r = UdpSessionRegistry::<u32>::new();
        let k = key("192.0.2.1:1234");
        let first = r.load_or_create(&k, || Arc::new(1));
        assert!(Arc::ptr_eq(&first, &r.load_or_create(&k, || panic!("created twice"))));
        assert!(r.current(&k, &first));
        let kept = r.claim(&k, || panic!(), |_| None, None);
        assert!(Arc::ptr_eq(&kept, &first));
        let mut replaced = 0;
        let mut on_replace = |prev: &Arc<u32>, next: &Arc<u32>| {
            assert_eq!((**prev, **next), (1, 2));
            replaced += 1;
        };
        let second = r.claim(&k, || panic!(), |_| Some(Arc::new(2)), Some(&mut on_replace));
        assert_eq!(replaced, 1);
        assert!(!r.current(&k, &first) && r.current(&k, &second));
        assert!(!r.with_current(&k, &first, || true), "stale generation applied");
        assert!(r.with_current(&k, &second, || true));
        let mut retired = 0;
        r.remove(&k, &first, || retired += 1);
        assert!(r.current(&k, &second), "removing a superseded generation dropped the current one");
        r.remove(&k, &second, || retired += 1);
        assert_eq!((retired, r.count()), (2, 0));
        let mut applied = 0;
        r.apply(&k, || Arc::new(3), |s| applied += **s);
        r.apply(&k, || panic!(), |s| applied += **s);
        assert_eq!((applied, r.count()), (6, 1));
        let current = r.load(&k).unwrap();
        assert!(!r.remove_if(&k, &Arc::new(3), |_| true), "not the current generation");
        assert!(!r.remove_if(&k, &current, |_| false) && r.current(&k, &current));
        assert!(r.remove_if(&k, &current, |_| true) && r.count() == 0);
        r.apply(&k, || Arc::new(3), |_| {});
        let fresh = r.claim(&key("192.0.2.9:1"), || Arc::new(9), |_| panic!(), None);
        assert_eq!(*fresh, 9);
        assert_eq!(r.count(), 2);
    }

    // udpNATCleanupQueue: earliest deadline first, update moves an entry, a closed connection is
    // due now, remove and clear unschedule.
    #[test]
    fn cleanup_queue_orders_and_updates() {
        let now = Instant::now();
        let s = Duration::from_secs;
        let mut q = UdpNatCleanupQueue::<u32>::new();
        q.add_or_update(1, now + s(30), false, now);
        q.add_or_update(2, now + s(10), false, now);
        q.add_or_update(3, now + s(20), false, now);
        assert_eq!(q.next(), Some(now + s(10)));
        // a refresh postpones the entry
        q.add_or_update(2, now + s(40), false, now);
        assert_eq!(q.next(), Some(now + s(20)));
        assert_eq!(q.pop_due(now + s(19)), None);
        assert_eq!(q.pop_due(now + s(25)), Some(3));
        assert_eq!(q.pop_due(now + s(25)), None);
        // closed: due immediately even with a later deadline
        q.add_or_update(1, now + s(90), true, now + s(26));
        assert_eq!(q.pop_due(now + s(26)), Some(1));
        assert!(q.contains(2) && q.len() == 1);
        q.remove(2);
        assert_eq!((q.next(), q.len()), (None, 0));
        for id in 0..500 {
            q.add_or_update(7, now + s(id), false, now);
        }
        assert_eq!((q.len(), q.next()), (1, Some(now + s(499))));
        assert!(q.heap.len() < 200, "superseded items are compacted");
        q.clear();
        assert!(q.is_empty() && q.next().is_none());
    }
}
