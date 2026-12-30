//! Behaviour inventory of `DeadlinePool` against reF1nd/sing-ebpf @ c897f17
//! `runtime/deadline_pool.go` (docs/port-review-udp-nat-2.md, items DP*), one test per item, plus
//! the upstream tests of `runtime/deadline_pool_test.go` ported one by one. Time comes from an
//! injected nanosecond clock ([`DeadlinePool::with_clock`]) so every step is deterministic.

use super::*;
use std::sync::atomic::AtomicUsize;
use std::sync::Mutex as StdMutex;

const T0: i64 = 1_000_000_000;

struct Fixture {
    now: Arc<AtomicI64>,
    closed: Arc<StdMutex<Vec<u32>>>,
}

impl Fixture {
    fn new() -> Self {
        Fixture { now: Arc::new(AtomicI64::new(T0)), closed: Arc::new(StdMutex::new(Vec::new())) }
    }

    fn pool(&self, capacity: i64, idle: Duration, retry: Duration) -> DeadlinePool<u32, u32> {
        let closed = self.closed.clone();
        let now = self.now.clone();
        DeadlinePool::with_clock(
            Config {
                capacity,
                shards: 4,
                idle_timeout: idle,
                in_use_retry: retry,
                shard: Some(Box::new(|k: &u32, n| *k as usize % n)),
                close: Some(Box::new(move |v: &u32| closed.lock().unwrap().push(*v))),
            },
            Box::new(move || now.load(Ordering::SeqCst)),
        )
    }

    fn advance(&self, ns: i64) -> i64 {
        self.now.fetch_add(ns, Ordering::SeqCst) + ns
    }

    fn closed(&self) -> Vec<u32> {
        let mut v = std::mem::take(&mut *self.closed.lock().unwrap());
        v.sort();
        v
    }
}

fn ok(v: u32) -> impl FnOnce(&u32) -> Result<u32, &'static str> {
    move |_| Ok(v)
}

fn never(_: &u32) -> Result<u32, &'static str> {
    panic!("create must not run")
}

fn snap(count: i64, peak: i64, evicted: i64, capacity_rejected: i64) -> Snapshot {
    Snapshot { count, peak, evicted, capacity_rejected }
}

// DP1 — deadline_pool.go:121-123, 127-129: non-positive capacity / idle timeout panic.
#[test]
#[should_panic(expected = "deadline pool capacity must be positive")]
fn dp1_zero_capacity_panics() {
    Fixture::new().pool(0, Duration::from_secs(1), Duration::ZERO);
}

#[test]
#[should_panic(expected = "deadline pool idle timeout must be positive")]
fn dp1_zero_idle_panics() {
    Fixture::new().pool(1, Duration::ZERO, Duration::ZERO);
}

// DP2 — deadline_pool.go:124-126: Shards <= 0 means one shard.
#[test]
fn dp2_zero_shards_is_one_shard() {
    let p: DeadlinePool<u32, u32> = DeadlinePool::new(Config {
        capacity: 2,
        shards: 0,
        idle_timeout: Duration::from_secs(1),
        in_use_retry: Duration::ZERO,
        shard: Some(Box::new(|k: &u32, _| *k as usize)),
        close: None,
    });
    assert_eq!(p.inner.shards.len(), 1);
    p.acquire(&7, ok(7)).unwrap();
}

// DP3 — deadline_pool.go:130-134: InUseRetry 0 -> min(idle, 1s); otherwise capped at idle.
#[test]
fn dp3_in_use_retry_defaults_and_cap() {
    let f = Fixture::new();
    assert_eq!(f.pool(1, Duration::from_millis(300), Duration::ZERO).inner.in_use_retry, 300_000_000);
    assert_eq!(f.pool(1, Duration::from_secs(5), Duration::ZERO).inner.in_use_retry, 1_000_000_000);
    assert_eq!(f.pool(1, Duration::from_secs(5), Duration::from_secs(9)).inner.in_use_retry, 5_000_000_000);
    assert_eq!(f.pool(1, Duration::from_secs(5), Duration::from_millis(7)).inner.in_use_retry, 7_000_000);
}

// DP4 — deadline_pool.go:151-153, 165-167: a closed pool rejects before create.
#[test]
fn dp4_closed_pool_rejects() {
    let f = Fixture::new();
    let p = f.pool(2, Duration::from_secs(1), Duration::ZERO);
    p.close();
    assert!(matches!(p.acquire(&1, never), Err(PoolError::Closed)));
    assert_eq!(p.snapshot(), snap(0, 0, 0, 0), "a closed rejection is not a capacity rejection");
}

// DP5 — deadline_pool.go:156-160, 208-212: an existing key is leased again without create; the
// lease refreshes lastUsed and adds a use.
#[test]
fn dp5_existing_key_refreshes_and_counts_use() {
    let f = Fixture::new();
    let p = f.pool(2, Duration::from_secs(1), Duration::ZERO);
    let a = p.acquire(&1, ok(10)).unwrap();
    let t = f.advance(5);
    let b = p.acquire(&1, never).unwrap();
    assert!(Arc::ptr_eq(a.value(), b.value()));
    let s = lock(p.inner.shard(&1));
    let e = s.values.get(&1).unwrap();
    assert_eq!((e.last_used.load(Ordering::SeqCst), e.in_use.load(Ordering::SeqCst)), (t, 2));
    // the schedule is not touched by a hit (heap order follows scheduledLastUsed)
    assert_eq!(s.deadlines.first().unwrap().0, T0);
}

// DP6 — deadline_pool.go:175, 240-276: at capacity the idle value with the smallest lastUsed is
// closed and replaced; evicted counts it, count stays.
#[test]
fn dp6_capacity_evicts_least_recently_used_idle() {
    let f = Fixture::new();
    let p = f.pool(3, Duration::from_secs(60), Duration::ZERO);
    for k in [1, 2, 3] {
        f.advance(1);
        drop(p.acquire(&k, ok(k * 10)).unwrap());
    }
    f.advance(1);
    drop(p.acquire(&1, never).unwrap()); // 1 is now the most recent
    let held = p.acquire(&2, never).unwrap(); // 2 is leased
    f.advance(1);
    drop(p.acquire(&4, ok(40)).unwrap());
    assert_eq!(f.closed(), vec![30], "3 is the least recently used idle value");
    assert_eq!(p.snapshot(), snap(3, 3, 1, 0));
    drop(held);
}

// DP7 — deadline_pool.go:175-178: at capacity with every value leased the acquire is rejected
// before create and counted.
#[test]
fn dp7_capacity_all_leased_rejects() {
    let f = Fixture::new();
    let p = f.pool(1, Duration::from_secs(60), Duration::ZERO);
    let _a = p.acquire(&1, ok(1)).unwrap();
    assert!(matches!(p.acquire(&2, never), Err(PoolError::Capacity)));
    assert!(matches!(p.acquire(&3, never), Err(PoolError::Capacity)));
    assert_eq!(p.snapshot(), snap(1, 1, 0, 2));
    assert!(f.closed().is_empty());
}

// DP8 — deadline_pool.go:179-182: a create error is returned as is; nothing is inserted, but an
// eviction done to make room stays done.
#[test]
fn dp8_create_error_passes_through_after_eviction() {
    let f = Fixture::new();
    let p = f.pool(1, Duration::from_secs(60), Duration::ZERO);
    drop(p.acquire(&1, ok(1)).unwrap());
    assert!(matches!(p.acquire(&2, |_| Err::<u32, &str>("boom")), Err(PoolError::Create("boom"))));
    assert_eq!(p.snapshot(), snap(0, 1, 1, 0));
    assert_eq!(f.closed(), vec![1]);
    // below capacity a create error changes nothing
    assert!(matches!(p.acquire(&3, |_| Err::<u32, &str>("boom")), Err(PoolError::Create("boom"))));
    assert_eq!(p.snapshot(), snap(0, 1, 1, 0));
}

// DP9 — deadline_pool.go:230-238: peak is the highest count ever reached.
#[test]
fn dp9_peak_tracks_highest_count() {
    let f = Fixture::new();
    let p = f.pool(8, Duration::from_secs(60), Duration::ZERO);
    for k in 0..5 {
        drop(p.acquire(&k, ok(k)).unwrap());
    }
    p.reset();
    drop(p.acquire(&9, ok(9)).unwrap());
    assert_eq!(p.snapshot(), snap(1, 5, 0, 0));
}

// DP10 — deadline_pool.go:113-118: Release runs once; dropping a released lease adds nothing.
#[test]
fn dp10_release_is_once() {
    let f = Fixture::new();
    let p = f.pool(2, Duration::from_secs(60), Duration::ZERO);
    let a = p.acquire(&1, ok(1)).unwrap();
    let b = p.acquire(&1, never).unwrap();
    a.release();
    a.release();
    drop(a);
    let in_use = lock(p.inner.shard(&1)).values[&1].in_use.load(Ordering::SeqCst);
    assert_eq!(in_use, 1);
    drop(b);
}

// DP11 — deadline_pool.go:369-374, 393-398: nothing due -> the next deadline is the earliest
// scheduledLastUsed + idle.
#[test]
fn dp11_sweep_not_due_returns_next_deadline() {
    let f = Fixture::new();
    let p = f.pool(4, Duration::from_nanos(100), Duration::ZERO);
    drop(p.acquire(&1, ok(1)).unwrap());
    f.advance(30);
    drop(p.acquire(&2, ok(2)).unwrap());
    assert_eq!(p.sweep_idle_at_nanos(T0 + 99), Some(T0 + 100));
    // exactly at the deadline it is due (expires.After(now) is false)
    assert_eq!(p.sweep_idle_at_nanos(T0 + 100), Some(T0 + 130));
    assert_eq!(f.closed(), vec![1]);
}

// DP12 — deadline_pool.go:376-381: used since it was scheduled -> rescheduled to lastUsed.
#[test]
fn dp12_sweep_reschedules_recently_used() {
    let f = Fixture::new();
    let p = f.pool(4, Duration::from_nanos(100), Duration::ZERO);
    drop(p.acquire(&1, ok(1)).unwrap());
    f.advance(60);
    drop(p.acquire(&1, never).unwrap());
    assert_eq!(p.sweep_idle_at_nanos(T0 + 100), Some(T0 + 160));
    assert!(f.closed().is_empty());
}

// DP13 — deadline_pool.go:382-386: due but leased -> checked again InUseRetry later.
#[test]
fn dp13_sweep_retries_leased_after_in_use_retry() {
    let f = Fixture::new();
    let p = f.pool(4, Duration::from_nanos(100), Duration::from_nanos(7));
    let held = p.acquire(&1, ok(1)).unwrap();
    assert_eq!(p.sweep_idle_at_nanos(T0 + 150), Some(T0 + 157));
    assert!(f.closed().is_empty());
    drop(held);
    assert_eq!(p.sweep_idle_at_nanos(T0 + 157), None);
    assert_eq!(f.closed(), vec![1]);
}

// DP14 — deadline_pool.go:387-391: a due idle value is closed, count-1, evicted+1.
#[test]
fn dp14_sweep_closes_due_idle() {
    let f = Fixture::new();
    let p = f.pool(4, Duration::from_nanos(100), Duration::ZERO);
    drop(p.acquire(&1, ok(1)).unwrap());
    drop(p.acquire(&2, ok(2)).unwrap());
    assert_eq!(p.sweep_idle_at_nanos(T0 + 1000), None);
    assert_eq!(f.closed(), vec![1, 2]);
    assert_eq!(p.snapshot(), snap(0, 2, 2, 0));
}

// DP15 — deadline_pool.go:360-362: a closed pool sweeps nothing.
#[test]
fn dp15_sweep_on_closed_pool() {
    let f = Fixture::new();
    let p = f.pool(4, Duration::from_nanos(100), Duration::ZERO);
    p.close();
    assert_eq!(p.sweep_idle_at_nanos(T0 + 1000), None);
}

// DP16 — deadline_pool.go:363-401: the earliest deadline across shards; none when empty.
#[test]
fn dp16_sweep_earliest_across_shards() {
    let f = Fixture::new();
    let p = f.pool(4, Duration::from_nanos(100), Duration::ZERO);
    assert_eq!(p.sweep_idle_at_nanos(T0), None);
    f.advance(20);
    drop(p.acquire(&3, ok(3)).unwrap()); // shard 3
    f.advance(20);
    drop(p.acquire(&2, ok(2)).unwrap()); // shard 2
    assert_eq!(p.sweep_idle_at_nanos(T0 + 50), Some(T0 + 120));
}

// DP17 — deadline_pool.go:404-409, 418-439: Reset closes every value (leased too), count drops,
// evicted does not; the pool stays usable; Reset on a closed pool does nothing.
#[test]
fn dp17_reset() {
    let f = Fixture::new();
    let p = f.pool(4, Duration::from_secs(60), Duration::ZERO);
    let held = p.acquire(&1, ok(1)).unwrap();
    drop(p.acquire(&2, ok(2)).unwrap());
    p.reset();
    assert_eq!(f.closed(), vec![1, 2]);
    assert_eq!(p.snapshot(), snap(0, 2, 0, 0));
    assert_eq!(p.sweep_idle_at_nanos(T0 + i64::MAX / 2), None, "the schedule is cleared too");
    drop(held);
    let again = p.acquire(&1, ok(11)).unwrap();
    assert_eq!(**again.value(), 11, "a reset value is created anew");
    p.close();
    f.closed();
    p.reset();
    assert!(f.closed().is_empty());
}

// DP18 — deadline_pool.go:411-416: Close runs once.
#[test]
fn dp18_close_once() {
    let f = Fixture::new();
    let p = f.pool(4, Duration::from_secs(60), Duration::ZERO);
    drop(p.acquire(&1, ok(1)).unwrap());
    p.close();
    p.close();
    assert_eq!(f.closed(), vec![1]);
    assert!(p.is_closed());
}

// DP19 — deadline_pool.go:192-195: a pool closed while create ran closes the fresh value and
// answers Closed (create runs outside the shard lock, under createAccess).
#[test]
fn dp19_closed_during_create_closes_value() {
    let f = Fixture::new();
    let p = Arc::new(f.pool(4, Duration::from_secs(60), Duration::ZERO));
    let p2 = p.clone();
    let r = p.acquire(&1, move |_| {
        // Close takes createAccess in closeValues, which this acquire holds: flip the flag the
        // way the CompareAndSwap in Close does first, then let Close finish afterwards.
        p2.inner.closed.store(true, Ordering::SeqCst);
        Ok::<u32, &str>(1)
    });
    assert!(matches!(r, Err(PoolError::Closed)));
    assert_eq!(f.closed(), vec![1]);
    assert_eq!(p.snapshot().count, 0);
}

// DP20 — deadline_pool.go:278-320: Start twice runs one sweeper; Stop waits for it; Stop without
// Start is a no-op; requestSweep without a sweeper is a no-op.
#[test]
fn dp20_start_stop() {
    let closed = Arc::new(AtomicUsize::new(0));
    let c = closed.clone();
    let p: DeadlinePool<u32, u32> = DeadlinePool::new(Config {
        capacity: 4,
        shards: 2,
        idle_timeout: Duration::from_millis(20),
        in_use_retry: Duration::ZERO,
        shard: None,
        close: Some(Box::new(move |_| {
            c.fetch_add(1, Ordering::SeqCst);
        })),
    });
    p.stop();
    drop(p.acquire(&1, ok(1)).unwrap()); // requestSweep with no sweeper
    p.start();
    p.start();
    let end = Instant::now() + Duration::from_secs(2);
    while closed.load(Ordering::SeqCst) == 0 {
        assert!(Instant::now() < end, "the sweeper did not run");
        std::thread::sleep(Duration::from_millis(2));
    }
    p.stop();
    assert!(lock(&p.inner.sweep).thread.is_none());
    p.stop();
}

// DP21 — deadline_pool.go:219-226: the shard function's index is reduced modulo the shard count
// (Go also folds a negative index; usize cannot be negative).
#[test]
fn dp21_shard_index_wraps() {
    let f = Fixture::new();
    let p = f.pool(4, Duration::from_secs(60), Duration::ZERO);
    assert!(std::ptr::eq(p.inner.shard(&5), &p.inner.shards[1]));
    assert!(std::ptr::eq(p.inner.shard(&8), &p.inner.shards[0]));
}

// DP22 — deadline_pool.go:248-260: only values without a lease are candidates; none -> false
// (the recheck under the shard lock, :262-266, needs a concurrent lease in between and is
// covered by reading only).
#[test]
fn dp22_evict_recheck_skips_reused_candidate() {
    let f = Fixture::new();
    let p = f.pool(1, Duration::from_secs(60), Duration::ZERO);
    drop(p.acquire(&1, ok(1)).unwrap());
    let _held = p.acquire(&1, never).unwrap();
    assert!(!p.inner.evict_oldest_idle());
    assert!(f.closed().is_empty());
}

// --- runtime/deadline_pool_test.go, ported one by one (InUseRetry 1ms, 4 shards, key % shards)

fn go_test_pool(f: &Fixture, capacity: i64, idle: Duration) -> DeadlinePool<u32, u32> {
    f.pool(capacity, idle, Duration::from_millis(1))
}

// deadline_pool_test.go:28-57 TestDeadlinePoolBoundsAndEvicts
#[test]
fn test_deadline_pool_bounds_and_evicts() {
    let f = Fixture::new();
    let p = go_test_pool(&f, 2, Duration::from_secs(60));
    let first = p.acquire(&1, ok(1)).unwrap();
    f.advance(1);
    let second = p.acquire(&2, ok(2)).unwrap();
    assert!(matches!(p.acquire(&3, ok(3)), Err(PoolError::Capacity)));
    first.release();
    f.advance(1);
    let third = p.acquire(&3, ok(3)).unwrap();
    assert_eq!(f.closed(), vec![1], "oldest idle value was not closed");
    second.release();
    third.release();
    assert_eq!(p.snapshot(), snap(2, 2, 1, 1));
}

// deadline_pool_test.go:59-78 TestDeadlinePoolLeasePreventsIdleEviction
#[test]
fn test_deadline_pool_lease_prevents_idle_eviction() {
    let f = Fixture::new();
    let p = go_test_pool(&f, 1, Duration::from_millis(1));
    let lease = p.acquire(&1, ok(1)).unwrap();
    p.sweep_idle_at_nanos(f.advance(2_000_000));
    assert!(f.closed().is_empty(), "leased value was evicted");
    lease.release();
    lease.release();
    p.sweep_idle_at_nanos(f.advance(2_000_000));
    assert_eq!(f.closed(), vec![1], "released idle value was not evicted");
}

// deadline_pool_test.go:80-110 TestDeadlinePoolSweeperAndReset (real clock: the sweeper thread)
#[test]
fn test_deadline_pool_sweeper_and_reset() {
    let closed = Arc::new(AtomicUsize::new(0));
    let c = closed.clone();
    let p: DeadlinePool<u32, u32> = DeadlinePool::new(Config {
        capacity: 2,
        shards: 4,
        idle_timeout: Duration::from_millis(5),
        in_use_retry: Duration::from_millis(1),
        shard: Some(Box::new(|k: &u32, n| *k as usize % n)),
        close: Some(Box::new(move |_| {
            c.fetch_add(1, Ordering::SeqCst);
        })),
    });
    p.start();
    p.acquire(&1, ok(1)).unwrap().release();
    let end = Instant::now() + Duration::from_secs(1);
    while p.snapshot().count != 0 {
        assert!(Instant::now() < end, "sweeper did not reclaim idle value");
        std::thread::sleep(Duration::from_millis(1));
    }
    p.acquire(&2, ok(2)).unwrap().release();
    p.reset();
    assert_eq!((closed.load(Ordering::SeqCst), p.snapshot().count), (2, 0), "reset did not close and remove values");
    p.stop();
    p.close();
}
// BenchmarkDeadlinePoolAcquireHit (deadline_pool_test.go:112-129) is a benchmark: not ported.
