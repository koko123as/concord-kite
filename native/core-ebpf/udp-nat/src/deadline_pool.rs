//! A capacity-bounded, sharded resource pool with idle expiry: sing-ebpf `runtime/deadline_pool.go`
//! (`DeadlinePool`, as reF1nd/sing-ebpf @ c897f17 — the version sing-box 8fcc403 pins) — the
//! backing store of the UDP reply socket pool.
//!
//! [`DeadlinePool::acquire`] returns a [`Lease`] that protects its value from idle and pressure
//! eviction until released; dropping the lease releases it (Go: `Lease.Release`, once). At
//! capacity the least recently used idle value is evicted to make room, else the acquire is
//! rejected (`capacity_rejected`). The sweeper thread closes values idle for `idle_timeout`; a
//! value still leased at its deadline is checked again `in_use_retry` later. `reset` and `close`
//! close every value, leased or not.
//!
//! Port notes: the per-shard indexed heap (`heap.Fix` on `scheduledLastUsed`) is an ordered set
//! of `(scheduled, id)`; time is nanoseconds since the pool was built; the sweeper goroutine and
//! its context are a thread stopped by [`DeadlinePool::stop`].

use std::collections::{BTreeSet, HashMap};
use std::hash::Hash;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// `ErrDeadlinePoolCapacity` / `ErrDeadlinePoolClosed`, or the creator's own error.
#[derive(Debug)]
pub enum PoolError<E> {
    Capacity,
    Closed,
    Create(E),
}

impl<E: std::fmt::Display> std::fmt::Display for PoolError<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PoolError::Capacity => f.write_str("deadline pool is at capacity"),
            PoolError::Closed => f.write_str("deadline pool is closed"),
            PoolError::Create(e) => e.fmt(f),
        }
    }
}

/// `DeadlinePoolSnapshot`
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub count: i64,
    pub peak: i64,
    pub evicted: i64,
    pub capacity_rejected: i64,
}

type ShardFn<K> = dyn Fn(&K, usize) -> usize + Send + Sync;
type CloseFn<V> = dyn Fn(&V) + Send + Sync;
/// A nanosecond clock replacing the pool's own (Go: `time.Now().UnixNano()`); differential tests
/// only, see [`DeadlinePool::with_clock`] (`test-clock` feature or `cfg(test)`).
pub type ClockFn = dyn Fn() -> i64 + Send + Sync;

/// `DeadlinePoolConfig`
pub struct Config<K, V> {
    pub capacity: i64,
    pub shards: usize,
    pub idle_timeout: Duration,
    /// zero: `min(idle_timeout, 1s)`; otherwise capped at `idle_timeout`
    pub in_use_retry: Duration,
    pub shard: Option<Box<ShardFn<K>>>,
    pub close: Option<Box<CloseFn<V>>>,
}

struct Entry<K, V> {
    id: u64,
    key: K,
    value: Arc<V>,
    last_used: AtomicI64,
    in_use: AtomicI32,
}

struct Shard<K, V> {
    values: HashMap<K, Arc<Entry<K, V>>>,
    /// `deadlines`: `(scheduledLastUsed, id)`
    deadlines: BTreeSet<(i64, u64)>,
    /// `scheduledLastUsed` and the entry, by id
    scheduled: HashMap<u64, (i64, Arc<Entry<K, V>>)>,
}

impl<K: Eq + Hash, V> Shard<K, V> {
    fn new() -> Self {
        Shard { values: HashMap::new(), deadlines: BTreeSet::new(), scheduled: HashMap::new() }
    }

    fn reschedule(&mut self, id: u64, to: i64) {
        if let Some((at, _)) = self.scheduled.get_mut(&id) {
            self.deadlines.remove(&(*at, id));
            *at = to;
            self.deadlines.insert((to, id));
        }
    }

    fn remove(&mut self, id: u64) -> Option<Arc<Entry<K, V>>> {
        let (at, e) = self.scheduled.remove(&id)?;
        self.deadlines.remove(&(at, id));
        self.values.remove(&e.key);
        Some(e)
    }
}

#[derive(Default)]
struct Sweep {
    running: bool,
    wake: bool,
    stop: bool,
    thread: Option<JoinHandle<()>>,
}

struct Inner<K, V> {
    capacity: i64,
    idle_timeout: i64,
    in_use_retry: i64,
    shard_fn: Option<Box<ShardFn<K>>>,
    close_fn: Option<Box<CloseFn<V>>>,
    shards: Vec<Mutex<Shard<K, V>>>,
    create_access: Mutex<()>,
    closed: AtomicBool,
    count: AtomicI64,
    peak: AtomicI64,
    evicted: AtomicI64,
    rejected: AtomicI64,
    next_id: AtomicU64,
    epoch: Instant,
    clock: Option<Box<ClockFn>>,
    sweep: Mutex<Sweep>,
    sweep_wake: Condvar,
}

/// `DeadlinePoolLease`: released once, on [`Lease::release`] or drop.
pub struct Lease<K, V> {
    entry: Arc<Entry<K, V>>,
    released: AtomicBool,
}

impl<K, V> Lease<K, V> {
    pub fn value(&self) -> &Arc<V> {
        &self.entry.value
    }

    pub fn release(&self) {
        if !self.released.swap(true, Ordering::AcqRel) {
            self.entry.in_use.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

impl<K, V> Drop for Lease<K, V> {
    fn drop(&mut self) {
        self.release();
    }
}

/// `DeadlinePool`
pub struct DeadlinePool<K, V> {
    inner: Arc<Inner<K, V>>,
}

impl<K: Clone + Eq + Hash + Send + Sync + 'static, V: Send + Sync + 'static> DeadlinePool<K, V> {
    /// `NewDeadlinePool`: panics on a non-positive capacity or idle timeout, as Go does.
    pub fn new(config: Config<K, V>) -> Self {
        Self::build(config, None)
    }

    /// [`new`](Self::new) on an injected nanosecond clock (`time.Now().UnixNano()` in Go) for
    /// deterministic differential tests against the Go reference; the pool's behaviour is the
    /// same, only where "now" comes from differs. Pair with
    /// [`sweep_idle_at_nanos`](Self::sweep_idle_at_nanos). Test-only: compiled for `cfg(test)` and
    /// the `test-clock` feature, so no product build exposes it.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn with_clock(config: Config<K, V>, clock: Box<ClockFn>) -> Self {
        Self::build(config, Some(clock))
    }

    fn build(config: Config<K, V>, clock: Option<Box<ClockFn>>) -> Self {
        assert!(config.capacity > 0, "deadline pool capacity must be positive");
        assert!(!config.idle_timeout.is_zero(), "deadline pool idle timeout must be positive");
        let in_use_retry = if config.in_use_retry.is_zero() {
            config.idle_timeout.min(Duration::from_secs(1))
        } else {
            config.in_use_retry.min(config.idle_timeout)
        };
        let shards = config.shards.max(1);
        DeadlinePool {
            inner: Arc::new(Inner {
                capacity: config.capacity,
                idle_timeout: config.idle_timeout.as_nanos() as i64,
                in_use_retry: in_use_retry.as_nanos() as i64,
                shard_fn: config.shard,
                close_fn: config.close,
                shards: (0..shards).map(|_| Mutex::new(Shard::new())).collect(),
                create_access: Mutex::new(()),
                closed: AtomicBool::new(false),
                count: AtomicI64::new(0),
                peak: AtomicI64::new(0),
                evicted: AtomicI64::new(0),
                rejected: AtomicI64::new(0),
                next_id: AtomicU64::new(1),
                epoch: Instant::now(),
                clock,
                sweep: Mutex::new(Sweep::default()),
                sweep_wake: Condvar::new(),
            }),
        }
    }

    /// `Snapshot`
    pub fn snapshot(&self) -> Snapshot {
        let i = &self.inner;
        Snapshot {
            count: i.count.load(Ordering::Acquire),
            peak: i.peak.load(Ordering::Acquire),
            evicted: i.evicted.load(Ordering::Acquire),
            capacity_rejected: i.rejected.load(Ordering::Acquire),
        }
    }

    /// `Acquire`: the pooled value of `key`, created when missing.
    pub fn acquire<E>(&self, key: &K, create: impl FnOnce(&K) -> Result<V, E>) -> Result<Lease<K, V>, PoolError<E>> {
        let i = &self.inner;
        if i.closed.load(Ordering::Acquire) {
            return Err(PoolError::Closed);
        }
        let shard = i.shard(key);
        if let Some(e) = lock(shard).values.get(key) {
            return Ok(i.lease(e));
        }
        let _create = lock(&i.create_access);
        if i.closed.load(Ordering::Acquire) {
            return Err(PoolError::Closed);
        }
        if let Some(e) = lock(shard).values.get(key) {
            return Ok(i.lease(e));
        }
        if i.count.load(Ordering::Acquire) >= i.capacity && !i.evict_oldest_idle() {
            i.rejected.fetch_add(1, Ordering::AcqRel);
            return Err(PoolError::Capacity);
        }
        let value = create(key).map_err(PoolError::Create)?;
        let now = i.now();
        let entry = Arc::new(Entry {
            id: i.next_id.fetch_add(1, Ordering::Relaxed),
            key: key.clone(),
            value: Arc::new(value),
            last_used: AtomicI64::new(now),
            in_use: AtomicI32::new(1),
        });
        if i.closed.load(Ordering::Acquire) {
            i.close_value(&entry.value);
            return Err(PoolError::Closed);
        }
        {
            let mut s = lock(shard);
            s.values.insert(key.clone(), entry.clone());
            s.deadlines.insert((now, entry.id));
            s.scheduled.insert(entry.id, (now, entry.clone()));
        }
        i.add_count(1);
        i.request_sweep();
        Ok(Lease { entry, released: AtomicBool::new(false) })
    }

    /// `Start`: runs the sweeper thread until [`stop`](Self::stop) (or close).
    pub fn start(&self) {
        let mut sw = lock(&self.inner.sweep);
        if sw.running {
            return;
        }
        sw.running = true;
        sw.stop = false;
        sw.wake = true;
        let inner = self.inner.clone();
        sw.thread = Some(
            std::thread::Builder::new()
                .name("kite-deadline-pool".into())
                .spawn(move || inner.run_sweeper())
                .expect("spawn the deadline pool sweeper"),
        );
    }

    /// `Stop`: stops the sweeper and waits for it.
    pub fn stop(&self) {
        let thread = {
            let mut sw = lock(&self.inner.sweep);
            if !sw.running {
                return;
            }
            sw.running = false;
            sw.stop = true;
            sw.thread.take()
        };
        self.inner.sweep_wake.notify_all();
        if let Some(t) = thread {
            let _ = t.join();
        }
    }

    /// One sweep at `now` (`sweepIdleAt`, sing-ebpf runtime/deadline_pool.go:359): closes what
    /// idled out and returns the next deadline. Go keeps it unexported: only the sweeper loop
    /// (deadline_pool.go:337, always at `time.Now()`) and the package tests
    /// (deadline_pool_test.go:67,74) call it. Test-only here as well (`cfg(test)` or the
    /// `test-clock` feature), so a product build sweeps only through [`start`](Self::start).
    #[cfg(any(test, feature = "test-clock"))]
    pub fn sweep_idle_at(&self, now: Instant) -> Option<Instant> {
        let i = &self.inner;
        let ns = now.saturating_duration_since(i.epoch).as_nanos() as i64;
        i.sweep_idle_at(ns).map(|n| i.epoch + Duration::from_nanos(n.max(0) as u64))
    }

    /// `sweepIdleAt` on the injected clock's nanosecond scale ([`with_clock`](Self::with_clock)).
    #[cfg(any(test, feature = "test-clock"))]
    pub fn sweep_idle_at_nanos(&self, now: i64) -> Option<i64> {
        self.inner.sweep_idle_at(now)
    }

    /// `Reset`: closes every value (network change); the pool stays usable.
    pub fn reset(&self) {
        if !self.inner.closed.load(Ordering::Acquire) {
            self.inner.close_values();
        }
    }

    /// `Close`: closes every value; later acquires fail with [`PoolError::Closed`].
    pub fn close(&self) {
        if !self.inner.closed.swap(true, Ordering::AcqRel) {
            self.inner.close_values();
        }
    }

    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::Acquire)
    }
}

impl<K, V> Drop for DeadlinePool<K, V> {
    fn drop(&mut self) {
        let thread = {
            let mut sw = lock(&self.inner.sweep);
            sw.running = false;
            sw.stop = true;
            sw.thread.take()
        };
        self.inner.sweep_wake.notify_all();
        if let Some(t) = thread {
            let _ = t.join();
        }
    }
}

impl<K: Clone + Eq + Hash, V> Inner<K, V> {
    fn now(&self) -> i64 {
        match &self.clock {
            Some(clock) => clock(),
            None => self.epoch.elapsed().as_nanos() as i64,
        }
    }

    fn shard(&self, key: &K) -> &Mutex<Shard<K, V>> {
        let n = self.shards.len();
        let index = match &self.shard_fn {
            Some(f) => f(key, n) % n,
            None => 0,
        };
        &self.shards[index]
    }

    fn lease(&self, e: &Arc<Entry<K, V>>) -> Lease<K, V> {
        e.last_used.store(self.now(), Ordering::Release);
        e.in_use.fetch_add(1, Ordering::AcqRel);
        Lease { entry: e.clone(), released: AtomicBool::new(false) }
    }

    fn close_value(&self, v: &V) {
        if let Some(f) = &self.close_fn {
            f(v);
        }
    }

    fn add_count(&self, delta: i64) {
        let updated = self.count.fetch_add(delta, Ordering::AcqRel) + delta;
        self.peak.fetch_max(updated, Ordering::AcqRel);
    }

    /// `evictOldestIdle`: the least recently used value without a lease, rechecked under its
    /// shard lock (two attempts).
    fn evict_oldest_idle(&self) -> bool {
        for _ in 0..2 {
            let mut selected: Option<(usize, u64, i64)> = None;
            for (index, shard) in self.shards.iter().enumerate() {
                let s = lock(shard);
                for (_, e) in s.scheduled.values() {
                    let last = e.last_used.load(Ordering::Acquire);
                    if e.in_use.load(Ordering::Acquire) == 0 && selected.is_none_or(|(_, _, l)| last < l) {
                        selected = Some((index, e.id, last));
                    }
                }
            }
            let Some((index, id, last)) = selected else {
                return false;
            };
            let mut s = lock(&self.shards[index]);
            let still = s.scheduled.get(&id).is_some_and(|(_, e)| {
                e.in_use.load(Ordering::Acquire) == 0 && e.last_used.load(Ordering::Acquire) == last
            });
            if !still {
                continue;
            }
            let e = s.remove(id).expect("scheduled entry");
            self.close_value(&e.value);
            drop(s);
            self.count.fetch_sub(1, Ordering::AcqRel);
            self.evicted.fetch_add(1, Ordering::AcqRel);
            return true;
        }
        false
    }

    fn request_sweep(&self) {
        let mut sw = lock(&self.sweep);
        if sw.running {
            sw.wake = true;
            drop(sw);
            self.sweep_wake.notify_all();
        }
    }

    /// `runSweeper`
    fn run_sweeper(&self) {
        let mut next: Option<i64> = None;
        loop {
            {
                let mut sw = lock(&self.sweep);
                loop {
                    if sw.stop {
                        return;
                    }
                    if sw.wake {
                        sw.wake = false;
                        break;
                    }
                    match next {
                        None => sw = self.sweep_wake.wait(sw).unwrap_or_else(|e| e.into_inner()),
                        Some(at) => {
                            let now = self.now();
                            if now >= at {
                                break;
                            }
                            sw = self
                                .sweep_wake
                                .wait_timeout(sw, Duration::from_nanos((at - now) as u64))
                                .unwrap_or_else(|e| e.into_inner())
                                .0;
                        }
                    }
                }
            }
            next = self.sweep_idle_at(self.now());
        }
    }

    /// `sweepIdleAt`: per shard, pops what idled out (rescheduling entries used since, and those
    /// still leased by `in_use_retry`); returns the earliest next deadline.
    fn sweep_idle_at(&self, now: i64) -> Option<i64> {
        if self.closed.load(Ordering::Acquire) {
            return None;
        }
        let mut next: Option<i64> = None;
        for shard in &self.shards {
            let mut s = lock(shard);
            while let Some(&(scheduled, id)) = s.deadlines.first() {
                let expires = scheduled + self.idle_timeout;
                if expires > now {
                    break;
                }
                let e = s.scheduled[&id].1.clone();
                let last = e.last_used.load(Ordering::Acquire);
                if last != scheduled {
                    s.reschedule(id, last);
                    continue;
                }
                if e.in_use.load(Ordering::Acquire) > 0 {
                    s.reschedule(id, now + self.in_use_retry - self.idle_timeout);
                    continue;
                }
                s.remove(id);
                self.close_value(&e.value);
                self.count.fetch_sub(1, Ordering::AcqRel);
                self.evicted.fetch_add(1, Ordering::AcqRel);
            }
            if let Some(&(scheduled, _)) = s.deadlines.first() {
                let expires = scheduled + self.idle_timeout;
                next = Some(next.map_or(expires, |n| n.min(expires)));
            }
        }
        next
    }

    /// `closeValues`
    fn close_values(&self) {
        let _create = lock(&self.create_access);
        for shard in &self.shards {
            let mut s = lock(shard);
            for (_, e) in s.values.drain() {
                self.close_value(&e.value);
                self.count.fetch_sub(1, Ordering::AcqRel);
            }
            s.deadlines.clear();
            s.scheduled.clear();
        }
        self.request_sweep();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    fn pool(capacity: i64, idle: Duration, closed: Arc<AtomicUsize>) -> DeadlinePool<u32, u32> {
        DeadlinePool::new(Config {
            capacity,
            shards: 4,
            idle_timeout: idle,
            in_use_retry: Duration::ZERO,
            shard: Some(Box::new(|k: &u32, n| *k as usize % n)),
            close: Some(Box::new(move |_: &u32| {
                closed.fetch_add(1, Ordering::SeqCst);
            })),
        })
    }

    fn ok(v: u32) -> impl FnOnce(&u32) -> Result<u32, ()> {
        move |_| Ok(v)
    }

    #[test]
    fn acquire_reuses_and_capacity_evicts_oldest_idle() {
        let closed = Arc::new(AtomicUsize::new(0));
        let p = pool(2, Duration::from_secs(60), closed.clone());
        let a = p.acquire(&1, ok(10)).unwrap();
        let a2 = p.acquire(&1, |_| -> Result<u32, ()> { panic!("created twice") }).unwrap();
        assert!(Arc::ptr_eq(a.value(), a2.value()));
        let b = p.acquire(&2, ok(20)).unwrap();
        // both leased: no room
        assert!(matches!(p.acquire(&3, ok(30)), Err(PoolError::Capacity)));
        assert_eq!(p.snapshot(), Snapshot { count: 2, peak: 2, evicted: 0, capacity_rejected: 1 });
        // 1 idle (both of its leases released), 2 still leased: 1 is evicted for 3
        drop(a);
        a2.release();
        let c = p.acquire(&3, ok(30)).unwrap();
        assert_eq!(**c.value(), 30);
        assert_eq!(closed.load(Ordering::SeqCst), 1);
        assert_eq!(p.snapshot(), Snapshot { count: 2, peak: 2, evicted: 1, capacity_rejected: 1 });
        // creation errors pass through and add nothing
        assert!(matches!(p.acquire(&9, |_| Err::<u32, &str>("boom")), Err(PoolError::Capacity)));
        drop((b, c));
        assert!(matches!(p.acquire(&9, |_| Err::<u32, &str>("boom")), Err(PoolError::Create("boom"))));
        assert_eq!(p.snapshot().count, 1, "a value was evicted to make room before create failed");
        p.close();
        assert!(matches!(p.acquire(&1, ok(1)), Err(PoolError::Closed)));
        assert_eq!(p.snapshot().count, 0);
    }

    #[test]
    fn sweep_closes_idle_and_retries_leased() {
        let closed = Arc::new(AtomicUsize::new(0));
        let idle = Duration::from_secs(10);
        let p = pool(8, idle, closed.clone());
        let t0 = Instant::now();
        drop(p.acquire(&1, ok(1)).unwrap());
        let held = p.acquire(&2, ok(2)).unwrap();
        // nothing due yet
        let next = p.sweep_idle_at(t0).unwrap();
        assert!(next > t0 + Duration::from_secs(9));
        // past the idle timeout: the idle value closes, the leased one is retried 1s later
        let later = t0 + idle + Duration::from_secs(1);
        let next = p.sweep_idle_at(later).unwrap();
        assert_eq!(closed.load(Ordering::SeqCst), 1);
        assert_eq!(p.snapshot().count, 1);
        assert!(next <= later + Duration::from_secs(1) + Duration::from_millis(1), "{:?}", next - later);
        held.release();
        assert_eq!(p.sweep_idle_at(later + Duration::from_secs(2)), None);
        assert_eq!((closed.load(Ordering::SeqCst), p.snapshot().evicted), (2, 2));
    }

    #[test]
    fn recently_used_values_are_rescheduled() {
        let closed = Arc::new(AtomicUsize::new(0));
        let p = pool(8, Duration::from_millis(40), closed.clone());
        drop(p.acquire(&1, ok(1)).unwrap());
        std::thread::sleep(Duration::from_millis(30));
        drop(p.acquire(&1, ok(1)).unwrap());
        // the first schedule is due, but the value was used since
        assert!(p.sweep_idle_at(Instant::now() + Duration::from_millis(15)).is_some());
        assert_eq!(closed.load(Ordering::SeqCst), 0);
    }

    fn clocked(
        idle: Duration,
        retry: Duration,
        now: Arc<AtomicI64>,
        closed: Arc<AtomicUsize>,
    ) -> DeadlinePool<u32, u32> {
        DeadlinePool::with_clock(
            Config {
                capacity: 8,
                shards: 4,
                idle_timeout: idle,
                in_use_retry: retry,
                shard: Some(Box::new(|k: &u32, n| *k as usize % n)),
                close: Some(Box::new(move |_: &u32| {
                    closed.fetch_add(1, Ordering::SeqCst);
                })),
            },
            Box::new(move || now.load(Ordering::SeqCst)),
        )
    }

    // deadline_pool_test.go:59-80 TestDeadlinePoolLeasePreventsIdleEviction, on an explicit
    // `now` in place of the 2 ms sleeps; a double Release counts once (Lease.Release).
    #[test]
    fn lease_prevents_idle_eviction() {
        let closed = Arc::new(AtomicUsize::new(0));
        let p = pool(1, Duration::from_millis(1), closed.clone());
        let lease = p.acquire(&1, ok(1)).unwrap();
        let t = Instant::now() + Duration::from_millis(2);
        p.sweep_idle_at(t);
        assert_eq!(closed.load(Ordering::SeqCst), 0, "leased value was evicted");
        lease.release();
        lease.release();
        p.sweep_idle_at(t + Duration::from_millis(1100));
        assert_eq!(closed.load(Ordering::SeqCst), 1, "released idle value was not evicted");
        assert_eq!(p.snapshot().evicted, 1);
    }

    // deadline_pool.go:360-362: a closed pool sweeps nothing and reports no deadline.
    #[test]
    fn sweep_on_closed_pool_reports_nothing() {
        let closed = Arc::new(AtomicUsize::new(0));
        let p = pool(8, Duration::from_millis(1), closed.clone());
        drop(p.acquire(&1, ok(1)).unwrap());
        p.close();
        assert_eq!(closed.load(Ordering::SeqCst), 1);
        assert_eq!(p.sweep_idle_at(Instant::now() + Duration::from_secs(5)), None);
        assert_eq!(p.snapshot().evicted, 0, "close is not counted as an idle eviction");
    }

    // deadline_pool.go:367-369: `expires.After(now)` keeps an entry, so one expiring exactly at
    // `now` is swept (boundary inclusive); one nanosecond earlier it stays and is the deadline.
    #[test]
    fn expiry_exactly_at_now_is_swept() {
        let (now, closed) = (Arc::new(AtomicI64::new(1_000)), Arc::new(AtomicUsize::new(0)));
        let p = clocked(Duration::from_nanos(500), Duration::ZERO, now.clone(), closed.clone());
        drop(p.acquire(&1, ok(1)).unwrap());
        assert_eq!(p.sweep_idle_at_nanos(1_499), Some(1_500));
        assert_eq!(closed.load(Ordering::SeqCst), 0);
        assert_eq!(p.sweep_idle_at_nanos(1_500), None);
        assert_eq!(closed.load(Ordering::SeqCst), 1);
    }

    // deadline_pool.go:370-373 and 388-393: the next deadline is the earliest head across all
    // shards; deadline_pool.go:377-380: a leased entry is rescheduled to expire at
    // `now + InUseRetry` (scheduled = now + retry - idle).
    #[test]
    fn next_deadline_is_earliest_across_shards_and_leased_retry() {
        let (now, closed) = (Arc::new(AtomicI64::new(0)), Arc::new(AtomicUsize::new(0)));
        let p = clocked(Duration::from_nanos(1_000), Duration::from_nanos(100), now.clone(), closed.clone());
        now.store(300, Ordering::SeqCst);
        drop(p.acquire(&2, ok(2)).unwrap()); // shard 2, expires 1300
        now.store(100, Ordering::SeqCst);
        let held = p.acquire(&1, ok(1)).unwrap(); // shard 1, expires 1100
        assert_eq!(p.sweep_idle_at_nanos(500), Some(1_100));
        // 1 is due but leased: retried at 1200 + 100; 2 is not yet due (1300)
        assert_eq!(p.sweep_idle_at_nanos(1_200), Some(1_300));
        assert_eq!(closed.load(Ordering::SeqCst), 0);
        drop(held);
        assert_eq!(p.sweep_idle_at_nanos(1_300), None);
        assert_eq!((closed.load(Ordering::SeqCst), p.snapshot().count), (2, 0));
    }

    #[test]
    fn sweeper_thread_and_reset() {
        let closed = Arc::new(AtomicUsize::new(0));
        let p = pool(8, Duration::from_millis(30), closed.clone());
        p.start();
        p.start();
        drop(p.acquire(&1, ok(1)).unwrap());
        let end = Instant::now() + Duration::from_secs(2);
        while closed.load(Ordering::SeqCst) == 0 {
            assert!(Instant::now() < end, "the sweeper did not close an idle value");
            std::thread::sleep(Duration::from_millis(5));
        }
        p.stop();
        let held = p.acquire(&2, ok(2)).unwrap();
        p.reset();
        assert_eq!((closed.load(Ordering::SeqCst), p.snapshot().count), (2, 0), "reset closes leased values");
        drop(held);
        assert!(p.acquire(&2, ok(2)).is_ok(), "the pool stays usable after reset");
        assert_eq!(p.snapshot().peak, 1);
    }
}

#[cfg(test)]
#[path = "deadline_pool_parity_tests.rs"]
mod parity;
