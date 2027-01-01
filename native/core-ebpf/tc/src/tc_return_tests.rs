//! Behaviour list of the return-route store (`tc_return.rs`, sing-ebpf @c897f17
//! `internal/core/tc_return.go`), one test per item.
//!
//! | # | behaviour | Go source | test |
//! |---|---|---|---|
//! | R1 | the retiring bit is `^networkGenerationMask`; generations 1, 2, 0x7fffffff are not retiring | tc_return.go:31; TestTCReturnRetirementUsesReservedGenerationBit (tc_test.go:68) | `retiring_bit` |
//! | R2 | released routes queue in order, bounded by the assignment capacity, pop once due | tc_return.go:49-55 + tc_release_queue.go; TestTCReleasedReturnQueueOrderAndBound (tc_return_release_test.go:10) | `released_queue_order_and_bound` |
//! | R3 | only the last release queues the route; a repeated release does nothing | tc_return.go:180-199; TestTCReturnReleaseQueuesOnlyLastReference (tc_return_release_test.go:54) | `release_queues_only_last_reference` |
//! | R4 | a foreign or invalid handle releases nothing | tc_return.go:77-82, 181-183 | `foreign_and_invalid_handles` |
//! | R5 | acquire: reversed key; invalid tuple before the closed check; closed / no `tc_return` → EBADF; lookup errno; zero generation; other network generation → ENOENT; retiring; retains | tc_return.go:93-123 | `acquire_return_route` |
//! | R6 | reply alias: must be ours, UDP, retained; generation changed; inserted stamped now with NOEXIST (EEXIST reuses it); read back: retiring or other publisher refused; the read-back value retained | tc_return.go:126-177 | `acquire_reply_route` |
//! | R7 | reclaim: due only after the grace; gone / replaced / unstamped dropped; active within the grace requeued from its last packet, 3 retries; quiet ones deleted | tc_return.go:204-247 | `reclaim_released_routes` |
//! | R8 | reclaim budget `max(budget, 1) * 8` wraps as uint32; due entries left make the pass incomplete | tc_return.go:208-212, 263, 284 | `reclaim_budget_wraps` |
//! | R9 | delete idle: retained or changed stays; atomic take, put back if touched; without the take: fence, re-read, delete only if still fenced and same | tc_return.go:345-398 | `delete_idle_paths` |
//! | R10 | scan: other generation or stale (stamped, ≤ stale_before) are candidates; complete scan reports usage less removals and pressure at 70 %; record_released | tc_return.go:264-306 | `sweep_scan_usage_and_pressure` |
//! | R11 | fragments: expired (> 2 s, strictly after) deleted only if unchanged; `sb_tc_rfrag`; scan capacity min(cap, 1024); errors set the failure text | tc_return.go:309-341 | `fragments` |
//! | R12 | errors: lookup failure in reclaim → "lookup"; scan failure → "scan"; delete failure → "delete" | tc_return.go:217-219, 280-282, 293-296 | `failure_texts` |
//! | R13 | sameTCReturnRoute ignores only the stamp and the generation word | tc_return.go:400-404 | `same_route` |
//!
//! Not ported: TestTCReleasedReturnQueueDropsLargeBacking (tc_return_release_test.go:39) — the
//! queue is the shared `ReleaseQueue`, whose reset is `release_queue::tests::empty_resets`;
//! the integration tests (tc_return_integration_test.go, needs a kernel and the loaded object).

use std::cell::Cell;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use core_ebpf_abi::tc::{TcAssignKey, TcReturnValue};
use core_ebpf_maps::Errno;

use super::tests::FakeMap;
use super::*;
use crate::sweep_result::TcFlowSweepResult;

const SEC: u64 = 1_000_000_000;
thread_local! {
    /// Each test runs on its own thread: its own clock.
    static NOW_NS: Cell<u64> = const { Cell::new(100 * SEC) };
}
struct Now;
impl Now {
    fn store(&self, v: u64, _: Ordering) {
        NOW_NS.with(|c| c.set(v));
    }
}
static NOW: Now = Now;
fn clock() -> u64 {
    NOW_NS.with(|c| c.get())
}

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

/// The return key of a client 10.0.0.1:40000 talking to `server`: (server → client).
fn rkey(protocol: u8, server: &str) -> TcAssignKey {
    crate::assignment::make_tc_assign_key(protocol, addr(server), addr("10.0.0.1:40000"), 0).unwrap()
}

fn route(generation: u64, last_seen: u64, network_generation: u32) -> TcReturnValue {
    TcReturnValue {
        last_seen_ns: last_seen,
        generation,
        ifindex: 3,
        flags: 1,
        source_mac: [1; 6],
        destination_mac: [2; 6],
        network_generation,
    }
}

struct Fx {
    store: TcAssignmentStore,
    state: Arc<ReturnState>,
    returns: Arc<FakeMap<TcReturnValue>>,
}

fn fx(capacity: u32, generation: u32) -> Fx {
    let returns = FakeMap::new();
    let rs = TcReturnStore::with_clock(Box::new(returns.clone()), None, capacity, clock);
    let state = rs.state().clone();
    let maps = AssignmentMaps {
        assignment: Box::new(FakeMap::<core_ebpf_abi::tc::TcAssignValue>::new()),
        udp_lookup: Box::new(FakeMap::<core_ebpf_abi::tc::TcAssignValue>::new()),
        claim: None,
        returns: Some(Box::new(rs)),
    };
    Fx { store: TcAssignmentStore::with_clock(maps, capacity, generation, clock), state, returns }
}

/// R1: tc_test.go:68-77
#[test]
fn retiring_bit() {
    assert_eq!(TC_RETURN_RETIRING, !crate::assignment::NETWORK_GENERATION_MASK);
    assert_eq!(TC_RETURN_RETIRING, 0x8000_0000);
    for g in [1u32, 2, 0x7fff_ffff] {
        assert_eq!(g & TC_RETURN_RETIRING, 0);
    }
}

/// R2: tc_return_release_test.go:10-37
#[test]
fn released_queue_order_and_bound() {
    let mut q = crate::release_queue::ReleaseQueue::<ReleasedReturn>::new();
    let grace = SEC;
    let entry = |port: u16, at: u64| ReleasedReturn {
        reference: TcReturnReference { key: TcAssignKey { source_port: port, ..Default::default() }, generation: 1 },
        released_ns: at,
        retries: 0,
    };
    for i in 0..5u16 {
        q.queue(entry(i, u64::from(i) * SEC), 3);
    }
    assert_eq!(q.pending(), 3);
    assert!(!q.due(3 * SEC - 1, grace), "entry released at 2s is due before 3s");
    for want in 2..5u16 {
        let got = q.next_due(u64::from(want + 1) * SEC, grace).expect("due");
        assert_eq!(got.reference.key.source_port, want);
    }
    assert!(q.next_due(u64::MAX >> 1, grace).is_none());
    assert_eq!(q.pending(), 0);
}

/// R3: tc_return_release_test.go:54-73
#[test]
fn release_queues_only_last_reference() {
    let f = fx(16, 1);
    let key = rkey(PROTOCOL_UDP, "10.0.0.2:53");
    f.returns.put(key, route(7, 1, 1));
    let h1 = f.store.acquire_return_route(PROTOCOL_UDP, addr("10.0.0.1:40000"), addr("10.0.0.2:53")).unwrap();
    let h2 = f.store.acquire_return_route(PROTOCOL_UDP, addr("10.0.0.1:40000"), addr("10.0.0.2:53")).unwrap();
    assert_eq!(f.state.references(&h1.reference()), 2);
    h1.release();
    assert_eq!(f.state.queued(), 0, "a release with a remaining consumer queues nothing");
    h2.release();
    assert_eq!(f.state.queued(), 1, "the last release queues the route");
    h2.release();
    assert_eq!(f.state.queued(), 1, "a repeated release does not queue it again");
    assert_eq!(f.state.references(&h1.reference()), 0);
}

/// R4: tc_return.go:77-82, 181-183
#[test]
fn foreign_and_invalid_handles() {
    let f = fx(16, 1);
    let other = TcReturnStore::with_clock(Box::new(FakeMap::<TcReturnValue>::new()), None, 16, clock);
    let key = rkey(PROTOCOL_UDP, "10.0.0.2:53");
    f.returns.put(key, route(7, 1, 1));
    let h = f.store.acquire_return_route(PROTOCOL_UDP, addr("10.0.0.1:40000"), addr("10.0.0.2:53")).unwrap();
    // the same reference but another store's handle: its release goes to that store
    let foreign = TcReturnHandle::for_test(h.reference(), &other);
    foreign.release();
    assert_eq!(f.state.references(&h.reference()), 1);
    assert_eq!(other.state().queued(), 0);
    let zero = TcReturnHandle::for_test(TcReturnReference { key, generation: 0 }, &other);
    assert!(!zero.is_valid());
    zero.release();
    assert!(!TcReturnHandle::default().is_valid());
    TcReturnHandle::default().release();
    assert!(h.is_valid());
}

/// R5: tc_return.go:93-123
#[test]
fn acquire_return_route() {
    let f = fx(16, 5);
    let (client, server) = (addr("10.0.0.1:40000"), addr("10.0.0.2:53"));
    let key = rkey(PROTOCOL_UDP, "10.0.0.2:53");
    // missing: the lookup's errno, unwrapped
    assert_eq!(
        f.store.acquire_return_route(PROTOCOL_UDP, client, server).unwrap_err(),
        ReturnError::Kernel(Errno(libc::ENOENT))
    );
    f.returns.put(key, route(0, 1, 5));
    assert_eq!(
        f.store.acquire_return_route(PROTOCOL_UDP, client, server).unwrap_err(),
        ReturnError::Message("invalid TC return generation")
    );
    f.returns.put(key, route(9, 1, 4));
    assert_eq!(
        f.store.acquire_return_route(PROTOCOL_UDP, client, server).unwrap_err(),
        ReturnError::Kernel(Errno(libc::ENOENT))
    );
    f.returns.put(key, route(9, 1, 5 | TC_RETURN_RETIRING));
    assert_eq!(
        f.store.acquire_return_route(PROTOCOL_UDP, client, server).unwrap_err(),
        ReturnError::Message("TC return route is retiring")
    );
    f.returns.put(key, route(9, 1, 5));
    let h = f.store.acquire_return_route(PROTOCOL_UDP, client, server).unwrap();
    assert_eq!(h.reference(), TcReturnReference { key, generation: 9 }, "the key is (server → client)");
    *f.returns.lookup_error.lock().unwrap() = Some(Errno(libc::EPERM));
    assert_eq!(
        f.store.acquire_return_route(PROTOCOL_UDP, client, server).unwrap_err(),
        ReturnError::Kernel(Errno(libc::EPERM))
    );
    *f.returns.lookup_error.lock().unwrap() = None;
    // the tuple is checked before the closed state (tc_return.go:97-104)
    f.store.close();
    assert_eq!(
        f.store.acquire_return_route(PROTOCOL_UDP, client, addr("[::1]:53")).unwrap_err(),
        ReturnError::Invalid("invalid TC eBPF assignment tuple".into())
    );
    assert_eq!(f.store.acquire_return_route(PROTOCOL_UDP, client, server).unwrap_err(), ReturnError::Closed);
    assert_eq!(f.store.acquire_reply_route(&h, addr("10.0.0.9:53")).unwrap_err(), ReturnError::Closed);
    // close resets the return state (tc.go:1473, tc_flow_store.go:31-38): a release afterwards
    // finds no reference and queues nothing (tc_return.go:189 reads the nil map as 0)
    assert_eq!(f.state.queued(), 0);
    h.release();
    assert_eq!(f.state.queued(), 0);
    // no tc_return map: EBADF
    let maps = AssignmentMaps {
        assignment: Box::new(FakeMap::<core_ebpf_abi::tc::TcAssignValue>::new()),
        udp_lookup: Box::new(FakeMap::<core_ebpf_abi::tc::TcAssignValue>::new()),
        claim: None,
        returns: None,
    };
    let bare = TcAssignmentStore::with_clock(maps, 16, 5, clock);
    assert_eq!(bare.acquire_return_route(PROTOCOL_UDP, client, server).unwrap_err(), ReturnError::Closed);
}

/// R6: tc_return.go:126-177
#[test]
fn acquire_reply_route() {
    NOW.store(100 * SEC, Ordering::SeqCst);
    let f = fx(16, 5);
    let (client, server) = (addr("10.0.0.1:40000"), addr("10.0.0.2:53"));
    let key = rkey(PROTOCOL_UDP, "10.0.0.2:53");
    f.returns.put(key, route(9, 1, 5));
    let h = f.store.acquire_return_route(PROTOCOL_UDP, client, server).unwrap();
    let alias_src = addr("10.0.0.9:53");
    let alias = rkey(PROTOCOL_UDP, "10.0.0.9:53");
    let got = f.store.acquire_reply_route(&h, alias_src).unwrap();
    let stamped = TcReturnValue { last_seen_ns: 100 * SEC, generation: 100 * SEC, ..route(9, 1, 5) };
    assert_eq!(f.returns.get(&alias), Some(stamped), "a copy stamped now");
    assert_eq!(got.reference(), TcReturnReference { key: alias, generation: 100 * SEC });
    // an existing alias of the same route is reused (EEXIST), retaining what is there
    let again = f.store.acquire_reply_route(&h, alias_src).unwrap();
    assert_eq!(again.reference(), got.reference());
    assert_eq!(f.state.references(&got.reference()), 2);
    // another publisher's alias
    f.returns.put(alias, TcReturnValue { ifindex: 4, ..stamped });
    assert_eq!(
        f.store.acquire_reply_route(&h, alias_src).unwrap_err(),
        ReturnError::Message("TC reply route belongs to another publisher")
    );
    f.returns.put(alias, TcReturnValue { network_generation: 5 | TC_RETURN_RETIRING, ..stamped });
    assert_eq!(
        f.store.acquire_reply_route(&h, alias_src).unwrap_err(),
        ReturnError::Message("TC reply route is retiring")
    );
    // the original changed generation / network generation / retiring
    f.returns.put(key, route(10, 1, 5));
    assert_eq!(
        f.store.acquire_reply_route(&h, alias_src).unwrap_err(),
        ReturnError::Message("TC return route generation changed")
    );
    f.returns.put(key, route(9, 1, 6));
    assert_eq!(f.store.acquire_reply_route(&h, alias_src).unwrap_err(), ReturnError::Kernel(Errno(libc::ENOENT)));
    f.returns.put(key, route(9, 1, 5 | TC_RETURN_RETIRING));
    assert_eq!(
        f.store.acquire_reply_route(&h, alias_src).unwrap_err(),
        ReturnError::Message("TC return route is retiring")
    );
    // not retained: released, foreign, TCP
    let tcp_key = rkey(PROTOCOL_TCP, "10.0.0.2:443");
    f.returns.put(tcp_key, route(3, 1, 5));
    let tcp = f.store.acquire_return_route(PROTOCOL_TCP, client, addr("10.0.0.2:443")).unwrap();
    let not = ReturnError::Message("TC return route is not retained");
    assert_eq!(f.store.acquire_reply_route(&tcp, alias_src).unwrap_err(), not);
    h.release();
    assert_eq!(f.store.acquire_reply_route(&h, alias_src).unwrap_err(), not);
    assert_eq!(f.store.acquire_reply_route(&TcReturnHandle::default(), alias_src).unwrap_err(), not);
}

fn sweep(rs: &TcReturnStore, generation: u32, budget: u32) -> (TcFlowSweepResult, Result<(), Errno>) {
    let mut result = TcFlowSweepResult { complete: true, failure_map: FAILURE_MAP_RETURN, ..Default::default() };
    let r = rs.sweep_return_routes(
        clock,
        generation,
        16,
        Duration::from_secs(60),
        Duration::from_secs(2),
        budget,
        &mut result,
    );
    (result, r)
}

fn retained(rs: &TcReturnStore, key: TcAssignKey, generation: u64) -> TcReturnHandle {
    let h = rs.acquire_return_route(key, 1).unwrap();
    assert_eq!(h.reference().generation, generation);
    h
}

/// R7: tc_return.go:204-247
#[test]
fn reclaim_released_routes() {
    NOW.store(100 * SEC, Ordering::SeqCst);
    let map = FakeMap::new();
    let rs = TcReturnStore::with_clock(Box::new(map.clone()), None, 16, clock);
    let quiet = rkey(PROTOCOL_UDP, "10.0.0.2:1");
    let busy = rkey(PROTOCOL_UDP, "10.0.0.2:2");
    let gone = rkey(PROTOCOL_UDP, "10.0.0.2:3");
    let replaced = rkey(PROTOCOL_UDP, "10.0.0.2:4");
    for (k, g) in [(quiet, 1), (busy, 2), (gone, 3), (replaced, 4)] {
        map.put(k, route(g, 50 * SEC, 1));
    }
    let hs: Vec<_> =
        [(quiet, 1), (busy, 2), (gone, 3), (replaced, 4)].iter().map(|&(k, g)| retained(&rs, k, g)).collect();
    for h in &hs {
        h.release();
    }
    assert_eq!(rs.released_pending(), 4);
    // within the grace nothing is due
    NOW.store(101 * SEC, Ordering::SeqCst);
    let (r, _) = sweep(&rs, 1, 64);
    assert_eq!(rs.released_pending(), 4);
    assert_eq!(r.released_pending, 4);
    assert_eq!(r.released_due, Duration::from_secs(1));
    // after it: busy saw a packet 1 s ago, gone is gone, replaced has another generation
    NOW.store(102 * SEC, Ordering::SeqCst);
    map.put(busy, route(2, 101 * SEC, 1));
    map.entries.lock().unwrap().remove(&gone);
    map.put(replaced, route(40, 50 * SEC, 1));
    let (r, ok) = sweep(&rs, 1, 64);
    ok.unwrap();
    assert!(map.get(&quiet).is_none(), "the quiet route is reclaimed");
    assert!(map.get(&busy).is_some() && map.get(&replaced).is_some());
    assert_eq!(r.return_removed, 1);
    assert_eq!(rs.released_pending(), 1, "busy requeued from its last packet");
    assert_eq!(r.released_due, Duration::from_secs(1), "due at 101 s + 2 s");
    // still busy at each due time: requeued while retries < 3 (it has 1), then dropped
    let mut released = 101 * SEC;
    for _ in 0..3 {
        let now = released + 2 * SEC;
        NOW.store(now, Ordering::SeqCst);
        map.put(busy, route(2, now - 1, 1));
        sweep(&rs, 1, 64).1.unwrap();
        released = now - 1;
    }
    assert_eq!(rs.released_pending(), 0, "dropped after the retries");
    assert!(map.get(&busy).is_some());
}

/// R8: tc_return.go:208-212, 263 `max(budget, 1)*8` (uint32, wrapping) and 284
#[test]
fn reclaim_budget_wraps() {
    NOW.store(100 * SEC, Ordering::SeqCst);
    let map = FakeMap::new();
    let rs = TcReturnStore::with_clock(Box::new(map.clone()), None, 64, clock);
    let keys: Vec<_> = (1..=10u16).map(|p| rkey(PROTOCOL_UDP, &format!("10.0.0.2:{p}"))).collect();
    for (i, k) in keys.iter().enumerate() {
        map.put(*k, route(i as u64 + 1, 10 * SEC, 1));
        retained(&rs, *k, i as u64 + 1).release();
    }
    NOW.store(200 * SEC, Ordering::SeqCst);
    // 0x2000_0000 * 8 wraps to 0: nothing reclaimed, the due entries make the pass incomplete
    let (r, ok) = sweep(&rs, 1, 0x2000_0000);
    ok.unwrap();
    assert_eq!(rs.released_pending(), 10);
    assert!(!r.complete);
    // budget 1 → 8 queue entries per pass; 2 still due → incomplete
    let (r, _) = sweep(&rs, 1, 1);
    assert_eq!(rs.released_pending(), 2);
    assert!(!r.complete);
    // max(0, 1) * 8 = 8 (Go's max(budget, 1); the scan itself refuses a zero budget with EINVAL)
    let mut result = TcFlowSweepResult { complete: true, ..Default::default() };
    let e = rs.sweep_return_routes(clock, 1, 64, Duration::from_secs(60), Duration::from_secs(2), 0, &mut result);
    assert_eq!(e, Err(Errno(libc::EINVAL)));
    assert_eq!(result.failure, crate::sweep_result::FAILURE_SCAN);
    assert_eq!(rs.released_pending(), 0, "the reclaim ran with 8 before the scan failed");
}

/// R9: tc_return.go:345-398
#[test]
fn delete_idle_paths() {
    NOW.store(1000 * SEC, Ordering::SeqCst);
    let map = FakeMap::new();
    let rs = TcReturnStore::with_clock(Box::new(map.clone()), None, 16, clock);
    let k = rkey(PROTOCOL_UDP, "10.0.0.2:1");
    let stale = route(1, 10 * SEC, 1);
    // retained: stays
    map.put(k, stale);
    let h = retained(&rs, k, 1);
    let (r, _) = sweep(&rs, 1, 64);
    assert_eq!(r.return_removed, 0);
    assert!(map.get(&k).is_some());
    h.release();
    // unchanged: taken out in one step
    map.put(k, stale);
    let (r, _) = sweep(&rs, 1, 64);
    assert_eq!(r.return_removed, 1);
    assert!(map.get(&k).is_none());
    // changed between the scan and the recheck: stays
    map.put(k, stale);
    let touched = TcReturnValue { last_seen_ns: 999 * SEC, ..stale };
    *map.on_lookup.lock().unwrap() = Some(Box::new(move |entries| {
        entries.insert(k, touched);
    }));
    let (r, _) = sweep(&rs, 1, 64);
    *map.on_lookup.lock().unwrap() = None;
    assert_eq!(r.return_removed, 0);
    assert_eq!(map.get(&k), Some(touched));
    // stamped by a packet between the recheck and the take: put back with NOEXIST
    let inner = FakeMap::new();
    let touching = Arc::new(TouchAfterLookup { inner: inner.clone(), touch: Mutex::new(None) });
    let rs2 = TcReturnStore::with_clock(Box::new(touching.clone()), None, 16, clock);
    inner.put(k, stale);
    *touching.touch.lock().unwrap() = Some((k, touched));
    let (r, ok) = sweep(&rs2, 1, 64);
    ok.unwrap();
    assert_eq!(r.return_removed, 0);
    assert_eq!(inner.get(&k), Some(touched), "the taken record is restored");
    // ... and a record published meanwhile wins (EEXIST is fine)
    let other = TcReturnValue { generation: 77, ..touched };
    inner.put(k, stale);
    *touching.touch.lock().unwrap() = Some((k, touched));
    *inner.on_take.lock().unwrap() = Some(Box::new(move |entries| {
        entries.insert(k, other);
    }));
    let (r, ok) = sweep(&rs2, 1, 64);
    ok.unwrap();
    assert_eq!(r.return_removed, 0);
    assert_eq!(inner.get(&k), Some(other));
    // a kernel without LOOKUP_AND_DELETE: fence with the retiring bit, re-read, delete
    let map = FakeMap::new();
    *map.lookup_and_delete_error.lock().unwrap() = Some(Errno(libc::EINVAL));
    let rs = TcReturnStore::with_clock(Box::new(map.clone()), None, 16, clock);
    map.put(k, stale);
    let (r, ok) = sweep(&rs, 1, 64);
    ok.unwrap();
    assert_eq!(r.return_removed, 1);
    assert!(map.get(&k).is_none());
    // a failed fence write is a "lookup" failure (tc_return.go:380-382)
    map.put(k, stale);
    *map.update_error.lock().unwrap() = Some(Errno(libc::EPERM));
    let (r, e) = sweep(&rs, 1, 64);
    assert_eq!(e, Err(Errno(libc::EPERM)));
    assert_eq!(r.failure, crate::sweep_result::FAILURE_LOOKUP);
}

/// A map whose next lookup is followed by a write (a packet stamping the route right after the
/// recheck read it).
struct TouchAfterLookup {
    inner: Arc<FakeMap<TcReturnValue>>,
    touch: Mutex<Option<(TcAssignKey, TcReturnValue)>>,
}

impl ElemMap<TcAssignKey, TcReturnValue> for TouchAfterLookup {
    fn lookup(&self, key: &TcAssignKey) -> Result<TcReturnValue, Errno> {
        let r = self.inner.lookup(key);
        if let Some((k, v)) = self.touch.lock().unwrap().take() {
            self.inner.put(k, v);
        }
        r
    }
    fn update(&self, key: &TcAssignKey, value: &TcReturnValue, flags: u64) -> Result<(), Errno> {
        self.inner.update(key, value, flags)
    }
    fn delete(&self, key: &TcAssignKey) -> Result<(), Errno> {
        self.inner.delete(key)
    }
    fn command(&self, command: u32, key: &TcAssignKey, value: &mut TcReturnValue) -> Result<(), Errno> {
        self.inner.command(command, key, value)
    }
    fn next_key(&self, current: Option<&TcAssignKey>, next: &mut TcAssignKey) -> Result<(), Errno> {
        self.inner.next_key(current, next)
    }
    fn batch_lookup(
        &self,
        cursor: &mut core_ebpf_maps::BatchCursor,
        keys: &mut [TcAssignKey],
        values: &mut [TcReturnValue],
    ) -> (u32, Result<(), Errno>) {
        self.inner.batch_lookup(cursor, keys, values)
    }
}

/// R10: tc_return.go:264-306
#[test]
fn sweep_scan_usage_and_pressure() {
    NOW.store(1000 * SEC, Ordering::SeqCst);
    let map = FakeMap::new();
    let rs = TcReturnStore::with_clock(Box::new(map.clone()), None, 16, clock);
    let keys: Vec<_> = (1..=13u16).map(|p| rkey(PROTOCOL_UDP, &format!("10.0.0.2:{p}"))).collect();
    // 10 live, 1 stale (60 s idle exactly: ≤ stale_before), 1 of another network generation, 1 unstamped
    for k in &keys[..10] {
        map.put(*k, route(1, 999 * SEC, 1));
    }
    map.put(keys[10], route(1, 940 * SEC, 1));
    map.put(keys[11], route(1, 999 * SEC, 2));
    map.put(keys[12], route(1, 0, 1));
    let (r, ok) = sweep(&rs, 1, 64);
    ok.unwrap();
    assert!(map.get(&keys[10]).is_none() && map.get(&keys[11]).is_none());
    assert!(map.get(&keys[12]).is_some(), "an unstamped route is not stale");
    assert_eq!(r.return_scanned, 13);
    assert_eq!(r.return_removed, 2);
    assert!(r.return_usage_known && r.complete);
    assert_eq!(r.return_usage.entries, 11);
    assert_eq!(r.return_usage.capacity, 16);
    assert!(!r.pressure, "11 of 16 is under 70 %");
    map.put(keys[10], route(1, 999 * SEC, 1));
    let (r, _) = sweep(&rs, 1, 64);
    assert_eq!(r.return_usage.entries, 12);
    assert!(r.pressure, "12 of 16 is 75 %");
    // a partial scan reports no usage
    let (r, _) = sweep(&rs, 1, 4);
    assert!(!r.return_usage_known && !r.complete);
}

/// R11: tc_return.go:309-341
#[test]
fn fragments() {
    NOW.store(1000 * SEC, Ordering::SeqCst);
    let map = FakeMap::new();
    let frag = FakeMap::new();
    let rs = TcReturnStore::with_clock(Box::new(map.clone()), Some(Box::new(frag.clone())), 16, clock);
    let (old, edge, fresh) =
        (rkey(PROTOCOL_UDP, "10.0.0.2:1"), rkey(PROTOCOL_UDP, "10.0.0.2:2"), rkey(PROTOCOL_UDP, "10.0.0.2:3"));
    frag.put(old, route(1, 997 * SEC, 1));
    frag.put(edge, route(1, 998 * SEC, 1));
    frag.put(fresh, route(1, 1001 * SEC, 1));
    let (r, ok) = sweep(&rs, 1, 64);
    ok.unwrap();
    assert!(frag.get(&old).is_none(), "older than 2 s");
    assert!(frag.get(&edge).is_some(), "exactly 2 s is kept");
    assert!(frag.get(&fresh).is_some(), "a stamp after now is kept");
    assert_eq!(r.failure_map, FAILURE_MAP_RETURN_FRAGMENT);
    assert!(r.complete);
    // a delete error other than ENOENT
    NOW.store(2000 * SEC, Ordering::SeqCst);
    *frag.delete_error.lock().unwrap() = Some(Errno(libc::EPERM));
    let (r, e) = sweep(&rs, 1, 64);
    assert_eq!(e, Err(Errno(libc::EPERM)));
    assert_eq!(r.failure, crate::sweep_result::FAILURE_DELETE);
    assert_eq!(r.failure_map, FAILURE_MAP_RETURN_FRAGMENT);
    *frag.delete_error.lock().unwrap() = Some(Errno(libc::ENOENT));
    sweep(&rs, 1, 64).1.unwrap();
}

/// R12: tc_return.go:217-219, 280-282
#[test]
fn failure_texts() {
    NOW.store(100 * SEC, Ordering::SeqCst);
    let map = FakeMap::new();
    let rs = TcReturnStore::with_clock(Box::new(map.clone()), None, 16, clock);
    let k = rkey(PROTOCOL_UDP, "10.0.0.2:1");
    map.put(k, route(1, 10 * SEC, 1));
    retained(&rs, k, 1).release();
    NOW.store(200 * SEC, Ordering::SeqCst);
    *map.lookup_error.lock().unwrap() = Some(Errno(libc::EIO));
    let (r, e) = sweep(&rs, 1, 64);
    assert_eq!(e, Err(Errno(libc::EIO)));
    assert_eq!(r.failure, crate::sweep_result::FAILURE_LOOKUP);
    assert_eq!(r.failure_map, FAILURE_MAP_RETURN);
    *map.lookup_error.lock().unwrap() = None;
    *map.batch_error.lock().unwrap() = Some(Errno(libc::EIO));
    let (r, e) = sweep(&rs, 1, 64);
    assert_eq!(e, Err(Errno(libc::EIO)));
    assert_eq!(r.failure, crate::sweep_result::FAILURE_SCAN);
}

/// R13: tc_return.go:400-404
#[test]
fn same_route() {
    let a = route(1, 5, 1);
    assert!(same_tc_return_route(
        a,
        TcReturnValue { last_seen_ns: 9, network_generation: 7 | TC_RETURN_RETIRING, ..a }
    ));
    assert!(!same_tc_return_route(a, TcReturnValue { generation: 2, ..a }));
    assert!(!same_tc_return_route(a, TcReturnValue { ifindex: 4, ..a }));
    assert!(!same_tc_return_route(a, TcReturnValue { source_mac: [9; 6], ..a }));
}
