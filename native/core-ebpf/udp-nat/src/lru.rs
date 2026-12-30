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
//! Semantics kept from freelru (reF1nd/sing @ b6594e4a6a59 `contrab/freelru/lru.go`) as
//! `udp_nat.go` relies on them:
//! - `peek` / `peek_with_lifetime` (`findKey`, lru.go:429-451): an expired or unhealthy entry is
//!   removed (and reported) by the lookup that finds it, so it is never returned;
//! - `get_and_refresh_or_add` (`getAndRefreshOrAdd` → `findKeyNoExpire`, lru.go:453-471 and
//!   683-704) only applies the health check: a healthy entry is refreshed and returned *even if its
//!   lifetime already passed*; the refresh uses the entry's *own* lifetime, so a per-session
//!   timeout set with `update_lifetime` survives uplink packets
//!   (`TestUDPNATTimeoutCooperatesWithSing`). Before adding, every expired entry is purged
//!   (`purgeExpiredAt`, lru.go:853-871);
//! - `update_lifetime` (lru.go:730-760) matches key and value only: neither expiry nor health;
//! - a lifetime of zero disables expiry (`UnixMilli(0)` in freelru), and a refresh does not
//!   re-enable it;
//! - adding at capacity evicts the least recently used entry and counts one eviction
//!   (`Metrics().Evictions`, reported as `capacity_evictions`); expiry and health removals are
//!   counted apart;
//! - `purge` removes everything oldest first and resets the metrics (`Purge`, lru.go:834-846).
//!
//! The clock is freelru's (docs/open-questions.md U6, sagernet/sing @ 36ef201 as NetProxy pins it,
//! `contrab/freelru/lru.go`:382-398): whole milliseconds, `expire = now + lifetime.Milliseconds()`
//! (a non-zero lifetime under 1 ms expires at once), `0` = never, and expired means
//! `expire != 0 && expire <= now`. `Instant`s are mapped onto that clock by [`millis`] (floor to
//! the millisecond, counted from a process-wide origin plus [`CLOCK_OFFSET_MS`], so a real time is
//! never `0`), and back by [`instant_at`]. `peek_with_lifetime` hands out the raw `expire` like
//! `PeekWithLifetime`'s `time.UnixMilli(expire)`, `0` included (U7).

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const NIL: usize = usize::MAX;

/// Where the process-wide origin sits on the millisecond clock: Go's `UnixMilli()` is never `0` for
/// a real time, and an `Instant` taken before the origin (tests) must stay positive too.
pub const CLOCK_OFFSET_MS: i64 = 1 << 40;

fn origin() -> Instant {
    static ORIGIN: OnceLock<Instant> = OnceLock::new();
    *ORIGIN.get_or_init(Instant::now)
}

/// freelru `now()` (`time.Now().UnixMilli()`, lru.go:382-384) for an `Instant`: whole
/// milliseconds, rounded down.
pub fn millis(t: Instant) -> i64 {
    let o = origin();
    if t >= o {
        CLOCK_OFFSET_MS.saturating_add(i64::try_from((t - o).as_millis()).unwrap_or(i64::MAX))
    } else {
        let back = (o - t).as_nanos().div_ceil(1_000_000);
        CLOCK_OFFSET_MS.saturating_sub(i64::try_from(back).unwrap_or(i64::MAX))
    }
}

/// `time.UnixMilli(ms)` as an `Instant`. A time before what `Instant` can hold (freelru's `0`,
/// Go's 1970) comes back as the clock's origin: earlier than every deadline the service sets, so
/// it is already due, as the 1970 deadline is in Go (U7).
pub fn instant_at(ms: i64) -> Instant {
    let o = origin();
    let d = ms.saturating_sub(CLOCK_OFFSET_MS);
    if d >= 0 {
        o.checked_add(Duration::from_millis(d as u64)).unwrap_or(o)
    } else {
        o.checked_sub(Duration::from_millis(d.unsigned_abs())).unwrap_or(o)
    }
}

/// freelru `expireAt` (lru.go:393-398): `0` for a zero lifetime, else `now` plus the lifetime
/// truncated to whole milliseconds (`Duration.Milliseconds()`). A `Duration` longer than Go's
/// (≈292 years) saturates.
fn expire_at(lifetime: Duration, now_ms: i64) -> i64 {
    if lifetime.is_zero() {
        return 0;
    }
    now_ms.saturating_add(i64::try_from(lifetime.as_millis()).unwrap_or(i64::MAX))
}

/// lru.go:438: `expire != 0 && expire <= now()`
fn expired(expire: i64, now_ms: i64) -> bool {
    expire != 0 && expire <= now_ms
}

struct Node<K, V> {
    key: K,
    value: V,
    lifetime: Duration,
    /// freelru `element.expire`: milliseconds on [`millis`]'s clock, `0` = never
    expire: i64,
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
        let _ = origin();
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

    /// freelru `findKey` (lru.go:429-451): the live entry's slot; an expired or unhealthy one is
    /// removed into `removed`.
    fn find(
        &mut self,
        key: &K,
        now: Instant,
        healthy: impl Fn(&V) -> bool,
        removed: &mut Removed<K, V>,
    ) -> Option<usize> {
        let i = *self.map.get(key)?;
        if expired(self.node(i).expire, millis(now)) {
            removed.push(self.take(i, Removal::Expired));
            return None;
        }
        if !healthy(&self.node(i).value) {
            removed.push(self.take(i, Removal::Unhealthy));
            return None;
        }
        Some(i)
    }

    /// freelru `purgeExpiredAt` (lru.go:853-871): every expired entry is removed into `removed`.
    fn purge_expired(&mut self, now: Instant, removed: &mut Removed<K, V>) {
        let now_ms = millis(now);
        let gone: Vec<usize> = (0..self.nodes.len())
            .filter(|&i| self.nodes[i].as_ref().is_some_and(|n| expired(n.expire, now_ms)))
            .collect();
        for i in gone {
            removed.push(self.take(i, Removal::Expired));
        }
    }

    fn insert(&mut self, key: K, value: V, lifetime: Duration, now: Instant, removed: &mut Removed<K, V>) {
        if self.map.len() >= self.capacity {
            let tail = self.tail;
            removed.push(self.take(tail, Removal::Capacity));
        }
        let node = Node { key, value, lifetime, expire: expire_at(lifetime, millis(now)), prev: NIL, next: NIL };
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

    /// `GetAndRefreshOrAdd` (lru.go:683-704): a healthy entry, expired or not (`findKeyNoExpire`), is
    /// refreshed with its own lifetime and moved to the front (`updated == true`); an unhealthy one
    /// is removed. Otherwise `create` runs; when it gives a value, every expired entry is purged and
    /// the value is added with the default lifetime (`updated == false`). `None` when `create`
    /// declines.
    pub fn get_and_refresh_or_add(
        &mut self,
        key: K,
        now: Instant,
        healthy: impl Fn(&V) -> bool,
        create: impl FnOnce() -> Option<V>,
        removed: &mut Removed<K, V>,
    ) -> Option<(V, bool)> {
        if let Some(&i) = self.map.get(&key) {
            if healthy(&self.node(i).value) {
                let n = self.node_mut(i);
                n.expire = expire_at(n.lifetime, millis(now));
                let v = n.value.clone();
                self.touch(i);
                return Some((v, true));
            }
            removed.push(self.take(i, Removal::Unhealthy));
        }
        let value = create()?;
        self.purge_expired(now, removed);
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

    /// `UpdateLifetime(key, expected, lifetime)` (lru.go:730-760): only the expected generation's
    /// entry (`is_expected`) takes the new lifetime and moves to the front, whether or not it
    /// expired (freelru matches key and value only); `false` otherwise. Nothing is removed.
    pub fn update_lifetime(
        &mut self,
        key: &K,
        is_expected: impl Fn(&V) -> bool,
        lifetime: Duration,
        now: Instant,
        removed: &mut Removed<K, V>,
    ) -> bool {
        let _ = removed;
        let Some(&i) = self.map.get(key) else {
            return false;
        };
        if !is_expected(&self.node(i).value) {
            return false;
        }
        let n = self.node_mut(i);
        n.lifetime = lifetime;
        n.expire = expire_at(lifetime, millis(now));
        self.touch(i);
        // lru.go:754 (sing@36ef201): a successful UpdateLifetime counts as an insert
        self.metrics.inserts += 1;
        true
    }

    /// `PeekWithLifetime` (lru.go:718-728): the live, healthy value and its raw expiry on the
    /// millisecond clock (`0` = never, which Go hands out as `time.UnixMilli(0)`), without
    /// refreshing.
    pub fn peek_with_lifetime(
        &mut self,
        key: &K,
        now: Instant,
        healthy: impl Fn(&V) -> bool,
        removed: &mut Removed<K, V>,
    ) -> Option<(V, i64)> {
        let i = self.find(key, now, healthy, removed)?;
        let n = self.node(i);
        Some((n.value.clone(), n.expire))
    }

    /// `Peek` (lru.go:706-716)
    pub fn peek(
        &mut self,
        key: &K,
        now: Instant,
        healthy: impl Fn(&V) -> bool,
        removed: &mut Removed<K, V>,
    ) -> Option<V> {
        self.peek_with_lifetime(key, now, healthy, removed).map(|(v, _)| v)
    }

    /// `Remove`: the entry is reported to the eviction callback.
    pub fn remove(&mut self, key: &K) -> Option<(K, V, Removal)> {
        let i = *self.map.get(key)?;
        Some(self.take(i, Removal::Removed))
    }

    /// `Purge` (lru.go:834-846): every entry is reported to the eviction callback, oldest first,
    /// and the metrics start over.
    pub fn purge(&mut self) -> Removed<K, V> {
        let mut out = Vec::with_capacity(self.map.len());
        while self.tail != NIL {
            let tail = self.tail;
            out.push(self.take(tail, Removal::Removed));
        }
        self.metrics = Metrics::default();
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
        assert_eq!(c.peek_with_lifetime(&1, t, |_| true, &mut r), Some((1, millis(t) + 100)));
        // per-entry lifetime survives a refresh
        assert!(c.update_lifetime(&1, |_| true, ms(10), t, &mut r));
        c.get_and_refresh_or_add(1, t + ms(5), |_| true, || panic!(), &mut r);
        assert_eq!(c.peek_with_lifetime(&1, t + ms(5), |_| true, &mut r), Some((1, millis(t) + 15)));
        // expired entries are removed by the lookup that finds them
        assert_eq!(c.peek(&1, t + ms(15), |_| true, &mut r), None);
        assert_eq!(r, vec![(1, 1, Removal::Expired)]);
        assert_eq!(c.len(), 0);
        // zero disables expiry, and a refresh keeps it disabled
        r.clear();
        c.get_and_refresh_or_add(2, t, |_| true, || Some(2), &mut r);
        assert!(c.update_lifetime(&2, |_| true, Duration::ZERO, t, &mut r));
        c.get_and_refresh_or_add(2, t + ms(500), |_| true, || panic!(), &mut r);
        assert_eq!(c.peek_with_lifetime(&2, t + Duration::from_secs(3600), |_| true, &mut r), Some((2, 0)));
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

    /// freelru `getAndRefreshOrAdd` → `findKeyNoExpire` (reF1nd/sing `contrab/freelru/lru.go`:683-704,
    /// 453-471): a healthy entry past its lifetime is refreshed and reused, not replaced
    /// (port-review-udp-nat.md U1).
    #[test]
    fn get_refreshes_an_expired_healthy_entry() {
        let t = Instant::now();
        let mut c = LifetimeLru::<u32, u32>::new(4, ms(100));
        let mut r = Vec::new();
        c.get_and_refresh_or_add(1, t, |_| true, || Some(10), &mut r);
        assert_eq!(c.get_and_refresh_or_add(1, t + ms(150), |_| true, || Some(11), &mut r), Some((10, true)));
        assert!(r.is_empty());
        assert_eq!(c.peek_with_lifetime(&1, t + ms(150), |_| true, &mut r), Some((10, millis(t) + 250)));
    }

    /// freelru `getAndRefreshOrAdd` → `purgeExpiredAt` (lru.go:697, 853-871): adding a new entry
    /// first removes every expired one, so capacity eviction only hits live entries (U2).
    #[test]
    fn add_purges_expired_entries_first() {
        let t = Instant::now();
        let mut c = LifetimeLru::<u32, u32>::new(2, ms(100));
        let mut r = Vec::new();
        c.get_and_refresh_or_add(1, t, |_| true, || Some(10), &mut r);
        c.get_and_refresh_or_add(2, t + ms(60), |_| true, || Some(20), &mut r);
        c.get_and_refresh_or_add(3, t + ms(120), |_| true, || Some(30), &mut r);
        assert_eq!(r, vec![(1, 10, Removal::Expired)]);
        assert_eq!(c.metrics().evictions, 0);
        // a declined create purges nothing
        r.clear();
        assert_eq!(c.get_and_refresh_or_add(4, t + ms(500), |_| true, || None, &mut r), None);
        assert!(r.is_empty() && c.len() == 2);
    }

    /// freelru `updateLifetime` (lru.go:730-760): key and value only, no expiry or health check (U3).
    #[test]
    fn update_lifetime_ignores_expiry_and_health() {
        let t = Instant::now();
        let mut c = LifetimeLru::<u32, u32>::new(4, ms(100));
        let mut r = Vec::new();
        c.get_and_refresh_or_add(1, t, |_| true, || Some(10), &mut r);
        assert!(c.update_lifetime(&1, |v| *v == 10, ms(50), t + ms(200), &mut r));
        assert!(r.is_empty());
        assert_eq!(c.peek_with_lifetime(&1, t + ms(200), |_| true, &mut r), Some((10, millis(t) + 250)));
    }

    /// freelru `updateLifetime` (lru.go:754, sing@36ef201): a successful update counts one insert;
    /// a missed key or another generation counts nothing.
    #[test]
    fn update_lifetime_counts_an_insert() {
        let t = Instant::now();
        let mut c = LifetimeLru::<u32, u32>::new(4, ms(100));
        let mut r = Vec::new();
        c.get_and_refresh_or_add(1, t, |_| true, || Some(10), &mut r);
        let before = c.metrics().inserts;
        assert!(!c.update_lifetime(&2, |_| true, ms(50), t, &mut r));
        assert!(!c.update_lifetime(&1, |v| *v == 11, ms(50), t, &mut r));
        assert_eq!(c.metrics().inserts, before);
        assert!(c.update_lifetime(&1, |v| *v == 10, ms(50), t, &mut r));
        assert_eq!(c.metrics().inserts, before + 1);
    }

    /// freelru `findKey` (lru.go:429-451): a peek removes an unhealthy entry (U11); `Purge`
    /// (lru.go:834-846) resets the metrics (U5).
    #[test]
    fn peek_checks_health_and_purge_resets_metrics() {
        let t = Instant::now();
        let mut c = LifetimeLru::<u32, u32>::new(1, ms(100));
        let mut r = Vec::new();
        c.get_and_refresh_or_add(1, t, |_| true, || Some(10), &mut r);
        c.get_and_refresh_or_add(2, t, |_| true, || Some(20), &mut r);
        assert_eq!(c.metrics().evictions, 1);
        r.clear();
        assert_eq!(c.peek(&2, t, |_| false, &mut r), None);
        assert_eq!(r, vec![(2, 20, Removal::Unhealthy)]);
        c.get_and_refresh_or_add(3, t, |_| true, || Some(30), &mut r);
        assert_eq!(c.purge().len(), 1);
        assert_eq!(c.metrics(), Metrics::default());
    }
    /// An `Instant` on a whole millisecond of the clock.
    fn aligned() -> Instant {
        instant_at(millis(Instant::now()))
    }

    /// U6 — freelru `now()` / `expireAt` (sagernet/sing @ 36ef201 `contrab/freelru/lru.go`:382-398):
    /// the clock is whole milliseconds and a lifetime is truncated by `Milliseconds()`.
    #[test]
    fn u6_clock_is_whole_milliseconds() {
        let t = aligned();
        assert_eq!(instant_at(millis(t)), t);
        assert_eq!(millis(t + Duration::from_micros(999)), millis(t), "now() rounds down");
        assert_eq!(millis(t + ms(1)), millis(t) + 1);
        assert!(millis(t) > 0, "a real time is never 0");
        assert!(t.checked_sub(Duration::from_secs(3600)).is_none_or(|e| millis(e) > 0));
        assert!(instant_at(0) <= Instant::now(), "UnixMilli(0) is already due");
        let mut c = LifetimeLru::<u32, u32>::new(4, Duration::from_micros(1900));
        let mut r = Vec::new();
        c.get_and_refresh_or_add(1, t, |_| true, || Some(10), &mut r);
        // 1.9 ms → Milliseconds() == 1
        assert_eq!(c.peek_with_lifetime(&1, t, |_| true, &mut r), Some((10, millis(t) + 1)));
        assert_eq!(c.peek(&1, t + Duration::from_micros(999), |_| true, &mut r), Some(10));
        assert_eq!(c.peek(&1, t + ms(1), |_| true, &mut r), None, "expire <= now() at the next millisecond");
        assert_eq!(r, vec![(1, 10, Removal::Expired)]);
    }

    /// U6 — lru.go:393-398, 438: a non-zero lifetime under 1 ms gives `expire == now`, which is
    /// already expired (zero alone means never).
    #[test]
    fn u6_sub_millisecond_lifetime_expires_at_once() {
        let t = aligned() + Duration::from_micros(300);
        let mut c = LifetimeLru::<u32, u32>::new(4, Duration::from_micros(500));
        let mut r = Vec::new();
        c.get_and_refresh_or_add(1, t, |_| true, || Some(10), &mut r);
        assert_eq!(c.peek(&1, t, |_| true, &mut r), None);
        assert_eq!(r, vec![(1, 10, Removal::Expired)]);
        // update_lifetime takes the same truncation (lru.go:745 `expire(lifetime)`)
        let mut c = LifetimeLru::<u32, u32>::new(4, ms(100));
        c.get_and_refresh_or_add(2, t, |_| true, || Some(20), &mut r);
        assert!(c.update_lifetime(&2, |_| true, Duration::from_nanos(1), t, &mut r));
        assert_eq!(c.peek(&2, t, |_| true, &mut r), None);
    }

    /// U6 — the current time is truncated too: 0.9 ms into a millisecond, a 1 ms lifetime ends
    /// 0.1 ms later, at the next millisecond.
    #[test]
    fn u6_now_is_truncated_before_adding_the_lifetime() {
        let base = aligned();
        let t = base + Duration::from_micros(900);
        let mut c = LifetimeLru::<u32, u32>::new(4, ms(1));
        let mut r = Vec::new();
        c.get_and_refresh_or_add(1, t, |_| true, || Some(10), &mut r);
        assert_eq!(c.peek(&1, base + ms(1), |_| true, &mut r), None);
    }
}
