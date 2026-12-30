//! The UDP NAT session cache: sing `contrab/freelru` (a fork of elastic/go-freelru with per-entry
//! lifetimes) as `udp_nat.go::newIdleUDPNATService` configures it — a fixed capacity, a default
//! lifetime (`SetLifetime(timeout)`), a health check (`SetHealthCheck`: a closed connection is not
//! returned) and an eviction callback (`SetOnEvict` → `closeFromCache`).
//!
//! freelru runs the eviction callback inside the call that evicts. Here every call that can
//! remove an entry returns what it removed instead, and the caller (holding the service's
//! `cacheAccess`, as Go does) runs the callback; that keeps the cache free of callbacks into the
//! service and keeps the lock order explicit.
//!
//! Semantics kept from freelru as `udp_nat.go` relies on them:
//! - an expired entry is removed (and reported) by any lookup that finds it, so it is never
//!   returned or refreshed (`findKey`);
//! - `get_and_refresh_or_add` refreshes the entry's *own* lifetime, so a per-session timeout set
//!   with `update_lifetime` survives uplink packets (`TestUDPNATTimeoutCooperatesWithSing`);
//! - a lifetime of zero disables expiry (`UnixMilli(0)` in freelru), and a refresh does not
//!   re-enable it;
//! - adding at capacity evicts the least recently used entry and counts one eviction
//!   (`Metrics().Evictions`, reported as `capacity_evictions`); expiry and health removals are
//!   counted apart.

use std::collections::HashMap;
use std::hash::Hash;
use std::time::{Duration, Instant};

const NIL: usize = usize::MAX;

struct Node<K, V> {
    key: K,
    value: V,
    lifetime: Duration,
    /// `None`: never expires
    expire: Option<Instant>,
    prev: usize,
    next: usize,
}

/// Why an entry left the cache (what the eviction callback is told).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Removal {
    /// capacity: the least recently used entry made room
    Capacity,
    /// its lifetime passed
    Expired,
    /// the health check failed
    Unhealthy,
    /// `remove` / `purge`
    Removed,
}

/// Counters (`freelru.Metrics`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Metrics {
    pub inserts: u64,
    pub evictions: u64,
    pub expirations: u64,
    pub removals: u64,
}

pub struct LifetimeLru<K, V> {
    capacity: usize,
    lifetime: Duration,
    map: HashMap<K, usize>,
    nodes: Vec<Option<Node<K, V>>>,
    free: Vec<usize>,
    /// most recently used
    head: usize,
    /// least recently used
    tail: usize,
    metrics: Metrics,
}

/// Entries a call removed, for the caller's eviction callback.
pub type Removed<K, V> = Vec<(K, V, Removal)>;

impl<K: Copy + Eq + Hash, V: Clone> LifetimeLru<K, V> {
    /// `freelru.New(capacity, ...)` + `SetLifetime(lifetime)`.
    pub fn new(capacity: usize, lifetime: Duration) -> Self {
        assert!(capacity > 0, "capacity must be positive");
        LifetimeLru {
            capacity,
            lifetime,
            map: HashMap::with_capacity(capacity),
            nodes: Vec::with_capacity(capacity),
            free: Vec::new(),
            head: NIL,
            tail: NIL,
            metrics: Metrics::default(),
        }
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub fn metrics(&self) -> Metrics {
        self.metrics
    }

    fn node(&self, i: usize) -> &Node<K, V> {
        self.nodes[i].as_ref().expect("live node")
    }

    fn node_mut(&mut self, i: usize) -> &mut Node<K, V> {
        self.nodes[i].as_mut().expect("live node")
    }

    fn unlink(&mut self, i: usize) {
        let (prev, next) = {
            let n = self.node(i);
            (n.prev, n.next)
        };
        if prev == NIL {
            self.head = next;
        } else {
            self.node_mut(prev).next = next;
        }
        if next == NIL {
            self.tail = prev;
        } else {
            self.node_mut(next).prev = prev;
        }
    }

    fn push_front(&mut self, i: usize) {
        let head = self.head;
        {
            let n = self.node_mut(i);
            n.prev = NIL;
            n.next = head;
        }
        if head != NIL {
            self.node_mut(head).prev = i;
        }
        self.head = i;
        if self.tail == NIL {
            self.tail = i;
        }
    }

    fn touch(&mut self, i: usize) {
        if self.head != i {
            self.unlink(i);
            self.push_front(i);
        }
    }

    fn take(&mut self, i: usize, why: Removal) -> (K, V, Removal) {
        self.unlink(i);
        let n = self.nodes[i].take().expect("live node");
        self.free.push(i);
        self.map.remove(&n.key);
        match why {
            Removal::Capacity => self.metrics.evictions += 1,
            Removal::Expired => self.metrics.expirations += 1,
            Removal::Unhealthy | Removal::Removed => self.metrics.removals += 1,
        }
        (n.key, n.value, why)
    }

    fn expire_at(lifetime: Duration, now: Instant) -> Option<Instant> {
        (!lifetime.is_zero()).then(|| now + lifetime)
    }

    /// freelru `findKey`: the live entry's slot; an expired one is removed into `removed`.
    fn find(&mut self, key: &K, now: Instant, removed: &mut Removed<K, V>) -> Option<usize> {
        let i = *self.map.get(key)?;
        if self.node(i).expire.is_some_and(|e| e <= now) {
            removed.push(self.take(i, Removal::Expired));
            return None;
        }
        Some(i)
    }

    fn insert(&mut self, key: K, value: V, lifetime: Duration, now: Instant, removed: &mut Removed<K, V>) {
        if self.map.len() >= self.capacity {
            let tail = self.tail;
            removed.push(self.take(tail, Removal::Capacity));
        }
        let node = Node { key, value, lifetime, expire: Self::expire_at(lifetime, now), prev: NIL, next: NIL };
        let i = match self.free.pop() {
            Some(i) => {
                self.nodes[i] = Some(node);
                i
            }
            None => {
                self.nodes.push(Some(node));
                self.nodes.len() - 1
            }
        };
        self.map.insert(key, i);
        self.push_front(i);
        self.metrics.inserts += 1;
    }

    /// `GetAndRefreshOrAdd`: a live, healthy entry is refreshed with its own lifetime and moved to
    /// the front (`updated == true`); otherwise `create` runs and its value is added with the
    /// default lifetime (`updated == false`). `None` when `create` declines.
    pub fn get_and_refresh_or_add(
        &mut self,
        key: K,
        now: Instant,
        healthy: impl Fn(&V) -> bool,
        create: impl FnOnce() -> Option<V>,
        removed: &mut Removed<K, V>,
    ) -> Option<(V, bool)> {
        if let Some(i) = self.find(&key, now, removed) {
            if healthy(&self.node(i).value) {
                let n = self.node_mut(i);
                n.expire = Self::expire_at(n.lifetime, now);
                let v = n.value.clone();
                self.touch(i);
                return Some((v, true));
            }
            removed.push(self.take(i, Removal::Unhealthy));
        }
        let value = create()?;
        self.insert(key, value.clone(), self.lifetime, now, removed);
        Some((value, false))
    }

    /// `Add` with the default lifetime (replaces an existing entry without reporting it).
    pub fn add(&mut self, key: K, value: V, now: Instant, removed: &mut Removed<K, V>) {
        if let Some(&i) = self.map.get(&key) {
            self.unlink(i);
            self.nodes[i] = None;
            self.free.push(i);
            self.map.remove(&key);
        }
        self.insert(key, value, self.lifetime, now, removed);
    }

    /// `UpdateLifetime(key, expected, lifetime)`: only the expected generation's entry
    /// (`is_expected`) takes the new lifetime and moves to the front; `false` otherwise.
    pub fn update_lifetime(
        &mut self,
        key: &K,
        is_expected: impl Fn(&V) -> bool,
        lifetime: Duration,
        now: Instant,
        removed: &mut Removed<K, V>,
    ) -> bool {
        let Some(i) = self.find(key, now, removed) else {
            return false;
        };
        if !is_expected(&self.node(i).value) {
            return false;
        }
        let n = self.node_mut(i);
        n.lifetime = lifetime;
        n.expire = Self::expire_at(lifetime, now);
        self.touch(i);
        true
    }

    /// `PeekWithLifetime`: the live value and its expiry (`None` = never), without refreshing.
    pub fn peek_with_lifetime(
        &mut self,
        key: &K,
        now: Instant,
        removed: &mut Removed<K, V>,
    ) -> Option<(V, Option<Instant>)> {
        let i = self.find(key, now, removed)?;
        let n = self.node(i);
        Some((n.value.clone(), n.expire))
    }

    /// `Peek`
    pub fn peek(&mut self, key: &K, now: Instant, removed: &mut Removed<K, V>) -> Option<V> {
        self.peek_with_lifetime(key, now, removed).map(|(v, _)| v)
    }

    /// `Remove`: the entry is reported to the eviction callback.
    pub fn remove(&mut self, key: &K) -> Option<(K, V, Removal)> {
        let i = *self.map.get(key)?;
        Some(self.take(i, Removal::Removed))
    }

    /// `Purge`: every entry is reported to the eviction callback.
    pub fn purge(&mut self) -> Removed<K, V> {
        let mut out = Vec::with_capacity(self.map.len());
        while self.tail != NIL {
            let tail = self.tail;
            out.push(self.take(tail, Removal::Removed));
        }
        out
    }

    /// Keys from most to least recently used (tests and diagnostics).
    pub fn keys_mru(&self) -> Vec<K> {
        let mut out = Vec::with_capacity(self.map.len());
        let mut i = self.head;
        while i != NIL {
            let n = self.node(i);
            out.push(n.key);
            i = n.next;
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn capacity_evicts_least_recently_used() {
        let t = Instant::now();
        let mut c = LifetimeLru::<u32, u32>::new(3, ms(1000));
        let mut r = Vec::new();
        for k in 1..=3 {
            assert_eq!(c.get_and_refresh_or_add(k, t, |_| true, || Some(k * 10), &mut r), Some((k * 10, false)));
        }
        // touching 1 makes 2 the oldest
        assert_eq!(c.get_and_refresh_or_add(1, t, |_| true, || panic!(), &mut r), Some((10, true)));
        c.get_and_refresh_or_add(4, t, |_| true, || Some(40), &mut r);
        assert_eq!(r, vec![(2, 20, Removal::Capacity)]);
        assert_eq!(c.keys_mru(), vec![4, 1, 3]);
        assert_eq!(c.metrics().evictions, 1);
        // update_lifetime also moves to the front
        r.clear();
        assert!(c.update_lifetime(&3, |v| *v == 30, ms(1000), t, &mut r));
        assert_eq!(c.keys_mru(), vec![3, 4, 1]);
        assert!(!c.update_lifetime(&3, |v| *v == 31, ms(1000), t, &mut r), "wrong generation");
        assert_eq!(c.purge().len(), 3);
        assert!(c.is_empty() && c.keys_mru().is_empty());
    }

    #[test]
    fn lifetimes_expire_refresh_and_disable() {
        let t = Instant::now();
        let mut c = LifetimeLru::<u32, u32>::new(8, ms(100));
        let mut r = Vec::new();
        c.get_and_refresh_or_add(1, t, |_| true, || Some(1), &mut r);
        assert_eq!(c.peek_with_lifetime(&1, t, &mut r), Some((1, Some(t + ms(100)))));
        // per-entry lifetime survives a refresh
        assert!(c.update_lifetime(&1, |_| true, ms(10), t, &mut r));
        c.get_and_refresh_or_add(1, t + ms(5), |_| true, || panic!(), &mut r);
        assert_eq!(c.peek_with_lifetime(&1, t + ms(5), &mut r), Some((1, Some(t + ms(15)))));
        // expired entries are removed by the lookup that finds them
        assert_eq!(c.peek(&1, t + ms(15), &mut r), None);
        assert_eq!(r, vec![(1, 1, Removal::Expired)]);
        assert_eq!(c.len(), 0);
        // zero disables expiry, and a refresh keeps it disabled
        r.clear();
        c.get_and_refresh_or_add(2, t, |_| true, || Some(2), &mut r);
        assert!(c.update_lifetime(&2, |_| true, Duration::ZERO, t, &mut r));
        c.get_and_refresh_or_add(2, t + ms(500), |_| true, || panic!(), &mut r);
        assert_eq!(c.peek_with_lifetime(&2, t + Duration::from_secs(3600), &mut r), Some((2, None)));
        // an unhealthy entry is replaced
        assert_eq!(c.get_and_refresh_or_add(2, t, |_| false, || Some(3), &mut r), Some((3, false)));
        assert_eq!(r, vec![(2, 2, Removal::Unhealthy)]);
        assert_eq!(c.remove(&2), Some((2, 3, Removal::Removed)));
        assert_eq!(c.get_and_refresh_or_add(9, t, |_| true, || None, &mut r), None);
        // slots are reused
        for k in 0..32 {
            c.add(k, k, t, &mut r);
        }
        assert_eq!(c.len(), 8);
        assert!(c.nodes.len() <= 8);
    }
}
