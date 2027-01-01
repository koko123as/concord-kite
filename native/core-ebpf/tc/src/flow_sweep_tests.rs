//! Behaviour list of `TCBackend.SweepFlows` (sing-ebpf @c897f17 `internal/core/tc_assignment.go`
//! 529-597, the map check of `tc_return.go:251-257`), one test each, over the in-memory maps of
//! [`super::tests`] with a per-thread clock (`monotonicNowNS`). The upstream tests
//! (`tc_assignment_test.go`, build tag `ebpf_integration`, real maps and the real clock) are ported
//! below them; the clock is moved instead of slept.
//!
//! | # | behaviour | Go source | test |
//! |---|---|---|---|
//! | S1 | max_idle 0 or budget 0 → EINVAL with an empty result, before the closed check | tc_assignment.go:537-539 | `invalid_arguments_first` |
//! | S2 | closed runtime or no claim map → failure "closed", no failure map, EBADF | tc_assignment.go:544-546 | `closed_or_without_claim_map` |
//! | S3 | max_idle is raised to 2 s (a native write is coalesced over 1 s); the stale bound is inclusive | tc_assignment.go:540, 549-550 | `max_idle_floor_and_inclusive_bound`, `preserves_coalesced_activity` (:548) |
//! | S4 | `now - min(now, max_idle)`: an idle limit longer than the uptime makes nothing stale; a zero stamp is never stale; a Rust duration past Go's int64 saturates | tc_assignment.go:550, 336-341 | `stale_bound_saturates` |
//! | S5 | released records go first, `budget*8` queue entries (uint32 multiply wraps as Go's, P4); `complete` is false while released records are still due | tc_assignment.go:556-558, 571 | `released_budget_is_eight_times_and_wraps` |
//! | S6 | the scan visits `budget` entries; each reclaimable record (A3: against the store's network generation) is a candidate; scanned is reported | tc_assignment.go:558-569 | `scan_budget_and_candidates` |
//! | S7 | a candidate changed since the scan → superseded, gone → missing, used → in flight (decided by the record read at removal) | tc_assignment.go:575-582 | `candidates_rechecked_at_removal` |
//! | S8 | a complete scan reports entries less the removals since the scan began, usage known, pressure at ≥ 70 %; an incomplete one reports no usage and keeps the count | tc_assignment.go:583-588 | `usage_and_pressure`, `removals_carry_across_partial_scans` |
//! | S9 | a restarted scan (batch → per-key fallback) forgets the removals counted before | tc_assignment.go:572-574 | `restart_forgets_removals` |
//! | S10 | scan error → failure "scan", the scan's partial count is not reported | tc_assignment.go:565-568 | `scan_error` |
//! | S11 | released-reclaim error and removal error return the partial result with failure map "sb_tc_assign" | tc_assignment.go:559-561, 576-579 | `assignment_errors_keep_failure_map` |
//! | S12 | the return half: failure map "sb_tc_return" on entry, `max(max_idle, 1 s)`, the return grace (shortened by the return queue), the budget and the network generation; its error returns the result as it left it; success with no failure clears the failure map | tc_assignment.go:518-527, 589-596, tc_return.go:252 | `return_half_arguments_and_outcomes` |
//! | S13 | no return map → failure "closed", failure map "sb_tc_return", EBADF, after the assignment half ran | tc_return.go:253-257 | `preserves_return_failure_map` (:609) |
//! | A3 | the scan's reclaim rule uses the generation the backend wrote, normalized (masked, 0 → 1) | tc_assignment.go:336-337, network_generation.go:11-17, tc.go:790 | `sweep_uses_normalized_generation` |
//! | X3 | the store takes a new generation under its write lock only after `tc_control` was written; a failed write rolls the control back and leaves the store | tc.go:789-801 | `network_generation_written_under_one_lock`, `network_generation_failure_leaves_store` |
//! | X4 | lock order access → removeAccess: a sweep and unsettled lookups run together without deadlock | tc_assignment.go:235-237, 431-432, 541-544 | `sweep_and_unsettled_lookup_do_not_deadlock` |
//!
//! Upstream tests ported: :332, :385 (SweepFlows half, 420-441), :443, :510, :548 (assignment half;
//! the return half needs the return store), :582, :609, :626, :744 (SweepFlows half), :810 (sweep
//! and claim modes). Not ported: the `tc_return` assertions of :548 (return store not ported, the
//! fake return half does not decide idleness).

use std::cell::Cell;
use std::sync::Arc;
use std::time::Duration;

use core_ebpf_abi::tc::{TcAssignmentClaim, ASSIGNMENT_CLAIM_PUBLISH, PATH_SHARED};
use core_ebpf_config::maintenance::MapUsage;
use core_ebpf_maps::SupportMode;

use super::tests::{fixture_clocked, key, key_order, sa, Fixture, ReturnCall};
use super::*;
use crate::assignment::NETWORK_GENERATION_MASK;
use crate::release_queue::RELEASED_BUSY_GRACE;
use crate::sweep_result::{FAILURE_CLOSED, FAILURE_LOOKUP, FAILURE_SCAN};

const SEC: u64 = 1_000_000_000;

thread_local! {
    static NOW: Cell<u64> = const { Cell::new(100 * SEC) };
}

fn now_clock() -> u64 {
    NOW.with(Cell::get)
}

fn set_now(ns: u64) {
    NOW.with(|n| n.set(ns));
}

fn advance(d: Duration) {
    set_now(now_clock() + d.as_nanos() as u64);
}

/// newTestAssignmentBackend with `flowStore.assignment.capacity` set, network generation
/// `generation`, the clock at 100 s.
fn sweep_fixture(capacity: u32, generation: u32) -> Fixture {
    set_now(100 * SEC);
    fixture_clocked(capacity, generation, true, now_clock)
}

fn udp(port: u16) -> TcAssignKey {
    key(PROTOCOL_UDP, &format!("192.0.2.10:{port}"), "1.1.1.1:443", 17)
}

fn live(last_seen_ns: u64) -> TcAssignValue {
    TcAssignValue {
        socket_cookie: 7,
        generation: 1,
        ifindex: 17,
        path: PATH_SHARED,
        last_seen_ns,
        ..Default::default()
    }
}

const EINVAL_E: Errno = Errno(libc::EINVAL);
const EBADF_E: Errno = Errno(libc::EBADF);
const EPERM_E: Errno = Errno(libc::EPERM);

#[test]
fn invalid_arguments_first() {
    let f = sweep_fixture(64, 0);
    f.store.close();
    for (idle, budget) in [(Duration::ZERO, 64), (Duration::from_secs(1), 0)] {
        let (r, e) = f.store.sweep_flows(idle, budget);
        assert_eq!(e, Err(EINVAL_E));
        assert_eq!(r, TcFlowSweepResult::default());
    }
}

#[test]
fn closed_or_without_claim_map() {
    let f = sweep_fixture(64, 0);
    f.store.close();
    let (r, e) = f.store.sweep_flows(Duration::from_secs(1), 64);
    assert_eq!(e, Err(EBADF_E));
    assert_eq!(r, TcFlowSweepResult { failure: FAILURE_CLOSED, ..Default::default() });
    set_now(100 * SEC);
    let f = fixture_clocked(64, 0, false, now_clock);
    f.assignment.put(udp(1), live(1));
    let (r, e) = f.store.sweep_flows(Duration::from_secs(1), 64);
    assert_eq!(e, Err(EBADF_E));
    assert_eq!(r, TcFlowSweepResult { failure: FAILURE_CLOSED, ..Default::default() });
    assert_eq!(f.assignment.len(), 1, "nothing is swept without the claim map");
    assert!(f.returns.calls.lock().unwrap().is_empty());
}

#[test]
fn max_idle_floor_and_inclusive_bound() {
    let f = sweep_fixture(64, 0);
    let now = now_clock();
    f.assignment.put(udp(1), live(now - 2 * SEC + 1));
    f.assignment.put(udp(2), live(now - 2 * SEC));
    let (r, e) = f.store.sweep_flows(Duration::from_nanos(1), 64);
    assert_eq!(e, Ok(()));
    assert_eq!(r.removed, 1);
    assert!(f.assignment.get(&udp(1)).is_some(), "younger than the 2 s floor");
    assert!(f.assignment.get(&udp(2)).is_none(), "exactly max_idle old is stale");
    // a longer max_idle is used as given
    f.assignment.put(udp(3), live(now - 5 * SEC));
    let (r, _) = f.store.sweep_flows(Duration::from_secs(6), 64);
    assert_eq!(r.removed, 0);
    let (r, _) = f.store.sweep_flows(Duration::from_secs(5), 64);
    assert_eq!(r.removed, 1);
}

#[test]
fn stale_bound_saturates() {
    let f = sweep_fixture(64, 0);
    set_now(3 * SEC);
    f.assignment.put(udp(1), live(1));
    f.assignment.put(udp(2), live(0));
    // longer than the uptime: stale_before is 0, no non-zero stamp is ≤ 0
    let (r, e) = f.store.sweep_flows(Duration::from_secs(4), 64);
    assert_eq!((r.removed, e), (0, Ok(())));
    let (r, _) = f.store.sweep_flows(Duration::MAX, 64);
    assert_eq!(r.removed, 0);
    // a zero stamp (never refreshed) is not idle however long ago
    let (r, _) = f.store.sweep_flows(Duration::from_secs(2), 64);
    assert_eq!(r.removed, 1);
    assert!(f.assignment.get(&udp(2)).is_some());
}

/// P4: `fallbackBudget*8` is a uint32 multiply in Go (tc_assignment.go:556) and wraps; 1<<29 * 8
/// is 0, so no released record is reclaimed from the queue and the pass is not complete, though
/// the scan still removes the due record.
#[test]
fn released_budget_is_eight_times_and_wraps() {
    let f = sweep_fixture(64, 0);
    for port in 1..=10 {
        let v = live(now_clock());
        f.assignment.put(udp(port), v);
        let k = udp(port);
        assert_eq!(
            f.store.remove_assignment_if_match(
                PROTOCOL_UDP,
                sa(&format!("192.0.2.10:{port}")),
                sa("1.1.1.1:443"),
                k.interface_index,
                v
            ),
            Ok(true)
        );
    }
    advance(Duration::from_secs(3));
    // budget 1: 8 queue entries, 2 still due → incomplete; the scan of 1 entry removes at most 1
    let (r, e) = f.store.sweep_flows(Duration::from_secs(60), 1);
    assert_eq!(e, Ok(()));
    assert_eq!(r.removed, 9, "8 from the queue, 1 from the scan");
    assert!(!r.complete);
    assert_eq!(r.released_pending, 2, "the scan's removal leaves its queue entry");
    // the wrap: nothing from the queue
    let f = sweep_fixture(64, 0);
    for port in 11..=13 {
        let v = live(now_clock());
        f.assignment.put(udp(port), v);
        f.store
            .remove_assignment_if_match(PROTOCOL_UDP, sa(&format!("192.0.2.10:{port}")), sa("1.1.1.1:443"), 17, v)
            .unwrap();
    }
    advance(Duration::from_secs(3));
    let (r, e) = f.store.sweep_flows(Duration::from_secs(60), 1 << 29);
    assert_eq!(e, Ok(()));
    assert!(!r.complete, "released records still due after a zero budget");
    assert_eq!(r.released_pending, 3, "the queue was not drained");
    assert_eq!(r.removed, 3, "the scan reclaims every due released record");
}

#[test]
fn scan_budget_and_candidates() {
    let f = sweep_fixture(64, 5);
    // A3: reclaimable against the store's generation, the release bit masked
    let stale_gen = TcAssignValue { network_generation: 4, last_seen_ns: now_clock(), ..live(0) };
    let current = TcAssignValue { network_generation: 5, last_seen_ns: now_clock(), ..live(0) };
    let current_released_fresh = TcAssignValue { network_generation: 5 | ASSIGNMENT_RELEASED, ..current };
    f.assignment.put(udp(1), stale_gen);
    f.assignment.put(udp(2), current);
    f.assignment.put(udp(3), current_released_fresh);
    let (r, e) = f.store.sweep_flows(Duration::from_secs(60), 2);
    assert_eq!(e, Ok(()));
    assert_eq!(r.scanned, 2, "a budget of 2 visits 2");
    assert!(!r.complete && !r.usage_known);
    let (r, _) = f.store.sweep_flows(Duration::from_secs(60), 64);
    assert!(r.complete && r.usage_known);
    let mut left: Vec<_> = f.assignment.entries.lock().unwrap().keys().copied().collect();
    left.sort_by_key(key_order);
    assert_eq!(left, vec![udp(2), udp(3)], "only the other incarnation was reclaimed");
    assert_eq!(r.usage, MapUsage { capacity: 64, entries: 2 });
}

#[test]
fn candidates_rechecked_at_removal() {
    let f = sweep_fixture(64, 0);
    for port in 1..=3 {
        f.assignment.put(udp(port), live(1));
    }
    // between the scan (batch) and the removals: 1 republished, 2 gone, 3 refreshed
    let mut fired = false;
    *f.assignment.on_lookup.lock().unwrap() = Some(Box::new(move |entries| {
        if !fired {
            fired = true;
            entries.get_mut(&udp(1)).unwrap().generation = 2;
            entries.remove(&udp(2));
            entries.get_mut(&udp(3)).unwrap().last_seen_ns = 100 * SEC;
        }
    }));
    let (r, e) = f.store.sweep_flows(Duration::from_secs(2), 64);
    assert_eq!(e, Ok(()));
    assert_eq!((r.superseded, r.missing, r.removed), (1, 1, 0));
    // the refreshed record: same generation and identity, so decided as in flight
    assert_eq!(r.in_flight, 1);
}

#[test]
fn usage_and_pressure() {
    let f = sweep_fixture(10, 0);
    for port in 1..=6 {
        f.assignment.put(udp(port), live(now_clock()));
    }
    let (r, _) = f.store.sweep_flows(Duration::from_secs(60), 64);
    assert_eq!((r.usage, r.pressure), (MapUsage { capacity: 10, entries: 6 }, false));
    f.assignment.put(udp(7), live(now_clock()));
    let (r, _) = f.store.sweep_flows(Duration::from_secs(60), 64);
    assert_eq!((r.usage.entries, r.pressure), (7, true), "70 % is pressure");
    // removals in the pass come off the scanned count
    f.assignment.put(udp(8), live(1));
    let (r, _) = f.store.sweep_flows(Duration::from_secs(60), 64);
    assert_eq!((r.removed, r.usage.entries, r.pressure), (1, 7, true));
}

#[test]
fn removals_carry_across_partial_scans() {
    let f = sweep_fixture(64, 0);
    f.assignment.put(udp(1), live(1));
    f.assignment.put(udp(2), live(now_clock()));
    f.assignment.put(udp(3), live(now_clock()));
    // batch of 1: visits udp(1), removes it; not complete
    let (r, _) = f.store.sweep_flows(Duration::from_secs(60), 1);
    assert_eq!((r.removed, r.complete, r.usage_known, r.usage.entries), (1, false, false, 0));
    // the cursor resumes after udp(1): udp(2), udp(3) and the end — 3 counted, less 1 removed
    let (r, _) = f.store.sweep_flows(Duration::from_secs(60), 64);
    assert!(r.complete && r.usage_known);
    assert_eq!(r.usage.entries, 2, "entries counted over the traversal less the removals since it began");
}

#[test]
fn restart_forgets_removals() {
    let f = sweep_fixture(64, 0);
    f.assignment.put(udp(1), live(1));
    f.assignment.put(udp(2), live(now_clock()));
    f.assignment.put(udp(3), live(now_clock()));
    let (r, _) = f.store.sweep_flows(Duration::from_secs(60), 1);
    assert_eq!(r.removed, 1);
    // the kernel turns out to lack batch lookup: per-key fallback from the start
    *f.assignment.batch_error.lock().unwrap() = Some(EINVAL_E);
    let (r, e) = f.store.sweep_flows(Duration::from_secs(60), 64);
    assert_eq!((e, r.scanned, r.complete), (Ok(()), 0, false));
    let (r, e) = f.store.sweep_flows(Duration::from_secs(60), 64);
    assert_eq!(e, Ok(()));
    assert!(r.complete && r.usage_known);
    assert_eq!(r.usage.entries, 2, "the removal before the restart is not subtracted again");
}

#[test]
fn scan_error() {
    let f = sweep_fixture(64, 0);
    f.assignment.put(udp(1), live(1));
    *f.assignment.batch_error.lock().unwrap() = Some(EPERM_E);
    let (r, e) = f.store.sweep_flows(Duration::from_secs(2), 64);
    assert_eq!(e, Err(EPERM_E));
    assert_eq!((r.failure, r.failure_map, r.scanned), (FAILURE_SCAN, FAILURE_MAP_ASSIGN, 0));
    assert!(f.returns.calls.lock().unwrap().is_empty());
}

#[test]
fn assignment_errors_keep_failure_map() {
    // released reclaim: lookup error
    let f = sweep_fixture(64, 0);
    let v = live(now_clock());
    f.assignment.put(udp(1), v);
    f.store.remove_assignment_if_match(PROTOCOL_UDP, sa("192.0.2.10:1"), sa("1.1.1.1:443"), 17, v).unwrap();
    advance(Duration::from_secs(3));
    *f.assignment.lookup_error.lock().unwrap() = Some(EPERM_E);
    let (r, e) = f.store.sweep_flows(Duration::from_secs(2), 64);
    assert_eq!(e, Err(EPERM_E));
    assert_eq!((r.failure, r.failure_map, r.scanned), (FAILURE_LOOKUP, FAILURE_MAP_ASSIGN, 0));
    // candidate removal: lookup error after the scan
    let f = sweep_fixture(64, 0);
    f.assignment.put(udp(1), live(1));
    *f.assignment.lookup_error.lock().unwrap() = Some(EPERM_E);
    let (r, e) = f.store.sweep_flows(Duration::from_secs(2), 64);
    assert_eq!(e, Err(EPERM_E));
    assert_eq!((r.failure, r.failure_map, r.scanned, r.usage_known), (FAILURE_LOOKUP, FAILURE_MAP_ASSIGN, 1, false));
}

#[test]
fn return_half_arguments_and_outcomes() {
    let f = sweep_fixture(64, 9);
    f.returns.pending.store(16, std::sync::atomic::Ordering::SeqCst);
    let (r, e) = f.store.sweep_flows(Duration::from_secs(30), 5);
    assert_eq!(e, Ok(()));
    assert_eq!(r.failure_map, "", "cleared on success");
    assert!(r.return_usage_known);
    assert_eq!(
        f.returns.calls.lock().unwrap()[0],
        ReturnCall {
            network_generation: 9,
            capacity: 64,
            max_idle: Duration::from_secs(30),
            grace: RELEASED_BUSY_GRACE,
            budget: 5,
            failure_map: FAILURE_MAP_RETURN,
            failure: "",
        }
    );
    // the floor reaches the return half too: max(max(1ns, 2s), 1s)
    f.returns.pending.store(0, std::sync::atomic::Ordering::SeqCst);
    f.store.sweep_flows(Duration::from_nanos(1), 5).1.unwrap();
    let call = f.returns.calls.lock().unwrap()[1].clone();
    assert_eq!((call.max_idle, call.grace), (SWEEP_MIN_MAX_IDLE, RELEASED_RETURN_GRACE));
    // its error: the result as it left it
    *f.returns.fail.lock().unwrap() = Some((FAILURE_SCAN, FAILURE_MAP_RETURN_FRAGMENT, EPERM_E));
    let (r, e) = f.store.sweep_flows(Duration::from_secs(30), 5);
    assert_eq!(e, Err(EPERM_E));
    assert_eq!((r.failure, r.failure_map), (FAILURE_SCAN, FAILURE_MAP_RETURN_FRAGMENT));
    assert!(r.usage_known, "the assignment half's result is kept");
}

/// TestSweepFlowsPreservesReturnFailureMap (tc_assignment_test.go:609)
#[test]
fn preserves_return_failure_map() {
    set_now(100 * SEC);
    let assignment = super::tests::FakeMap::new();
    let maps = AssignmentMaps {
        assignment: Box::new(assignment.clone()),
        udp_lookup: Box::new(super::tests::FakeMap::<TcAssignValue>::new()),
        claim: Some(Box::new(super::tests::FakeMap::<TcAssignmentClaim>::new())),
        returns: None,
    };
    let store = TcAssignmentStore::with_clock(maps, 64, 0, now_clock);
    assignment.put(udp(1), live(1));
    let (r, e) = store.sweep_flows(Duration::from_secs(1), 64);
    assert_eq!(e, Err(EBADF_E));
    assert_eq!((r.failure, r.failure_map), (FAILURE_CLOSED, FAILURE_MAP_RETURN));
    assert_eq!(r.removed, 1, "the assignment half ran first");
}

#[test]
fn sweep_and_unsettled_lookup_do_not_deadlock() {
    let f = Arc::new(sweep_fixture(64, 0));
    // a publisher holds the claim of a missing record: every lookup takes the unsettled path
    let k = key(PROTOCOL_UDP, "192.0.2.10:9", "1.1.1.1:443", 17);
    f.claim.put(k, TcAssignmentClaim { state: ASSIGNMENT_CLAIM_PUBLISH, ..Default::default() });
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reader = {
        let (f, stop) = (f.clone(), stop.clone());
        std::thread::spawn(move || {
            while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                let _ = f.store.lookup_assignment(PROTOCOL_UDP, sa("192.0.2.10:9"), sa("1.1.1.1:443"), 17, false);
            }
        })
    };
    for round in 0..200u16 {
        f.assignment.put(udp(1000 + round), live(1));
        let (_, e) = f.store.sweep_flows(Duration::from_secs(2), 64);
        assert_eq!(e, Ok(()));
    }
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    reader.join().unwrap();
    assert_eq!(f.store.consume_support().mode(), SupportMode::Supported);
}

// ---- upstream tests (tc_assignment_test.go) ----

/// TestTCPAssignmentLookupOnlyFallbackIsReclaimed (:332)
#[test]
fn tcp_lookup_only_fallback_is_reclaimed() {
    let f = sweep_fixture(64, 0);
    f.store.consume_support().mark_unsupported();
    let (s, d) = ("192.0.2.20:41013", "198.51.100.20:443");
    f.assignment
        .put(key(PROTOCOL_TCP, s, d, 0), TcAssignValue { generation: 1, last_seen_ns: 1, ..Default::default() });
    f.store.lookup_assignment(PROTOCOL_TCP, sa(s), sa(d), 0, true).unwrap();
    let (r, e) = f.store.sweep_flows(Duration::from_secs(1), 64);
    assert_eq!((e, r.removed), (Ok(()), 1), "fallback cleanup: {r:?}");
    assert!(matches!(
        f.store.lookup_assignment(PROTOCOL_TCP, sa(s), sa(d), 0, false),
        Err(AssignmentError::NotFound(_))
    ));
}

/// TestRemoveAssignmentIfMatch (:385), the SweepFlows half (420-441): capacity 0 at the release,
/// so nothing is queued; maintenance keeps the released record through the grace, then the scan
/// reclaims it.
#[test]
fn released_record_kept_through_grace_then_reclaimed() {
    let mut f = sweep_fixture(0, 0);
    let (s, d) = ("192.0.2.10:53000", "1.1.1.1:443");
    let expected = TcAssignValue { socket_cookie: 0x4444, ifindex: 17, path: PATH_SHARED, ..Default::default() };
    let k = key(PROTOCOL_UDP, s, d, 17);
    f.assignment.put(k, expected);
    assert_eq!(f.store.remove_assignment_if_match(PROTOCOL_UDP, sa(s), sa(d), 17, expected), Ok(true));
    let mut released = f.assignment.get(&k).unwrap();
    f.store.capacity = 64;
    let (r, e) = f.store.sweep_flows(Duration::from_secs(3600), 64);
    assert_eq!((e, r.removed), (Ok(()), 0), "released assignment reclaimed within its grace: {r:?}");
    released.last_seen_ns = 1;
    f.assignment.put(k, released);
    let (r, e) = f.store.sweep_flows(Duration::from_secs(3600), 64);
    assert_eq!((e, r.removed), (Ok(()), 1), "not reclaimed after its grace: {r:?}");
    assert!(f.store.lookup_assignment(PROTOCOL_UDP, sa(s), sa(d), 17, false).is_err());
}

/// TestSweepFlowsKeepsRepublishedAssignment (:443)
#[test]
fn keeps_republished_assignment() {
    let f = sweep_fixture(64, 0);
    let (s, d) = ("192.0.2.10:53000", "1.1.1.1:443");
    let expected = TcAssignValue {
        socket_cookie: 0x4444,
        ifindex: 17,
        path: PATH_SHARED,
        generation: 1,
        last_seen_ns: now_clock(),
        ..Default::default()
    };
    let k = key(PROTOCOL_UDP, s, d, 17);
    f.assignment.put(k, expected);
    assert_eq!(f.store.remove_assignment_if_match(PROTOCOL_UDP, sa(s), sa(d), 17, expected), Ok(true));
    f.assignment.put(k, TcAssignValue { generation: 2, last_seen_ns: 1, ..expected });
    // longer than any uptime, or the stamp above would be old enough
    let (r, e) = f.store.sweep_flows(Duration::from_nanos(1 << 62), 64);
    assert_eq!((e, r.removed), (Ok(()), 0), "republished assignment reclaimed: {r:?}");
    let v = f.store.lookup_assignment(PROTOCOL_UDP, sa(s), sa(d), 17, false).unwrap();
    assert_eq!(v.generation, 2);
}

/// TestSweepFlowsRemovesOnlyUnchangedStaleEntries (:510)
#[test]
fn removes_only_unchanged_stale_entries() {
    let f = sweep_fixture(64, 0);
    let (s, d) = ("192.0.2.10:53000", "1.1.1.1:53");
    let k = key(PROTOCOL_UDP, s, d, 17);
    let expected = TcAssignValue { socket_cookie: 0x4444, ifindex: 17, path: PATH_SHARED, ..Default::default() };
    f.assignment.put(k, expected);
    f.store.lookup_assignment(PROTOCOL_UDP, sa(s), sa(d), 17, false).unwrap();
    f.assignment.put(k, TcAssignValue { last_seen_ns: 1, ..expected });
    let (r, e) = f.store.sweep_flows(Duration::from_secs(1), 64);
    assert_eq!(e, Ok(()));
    assert!(r.removed == 1 && r.complete && r.usage_known && r.failure.is_empty(), "{r:?}");
    assert!(f.store.lookup_assignment(PROTOCOL_UDP, sa(s), sa(d), 17, false).is_err());
}

/// TestSweepFlowsPreservesCoalescedActivity (:548), the assignment half
#[test]
fn preserves_coalesced_activity() {
    let f = sweep_fixture(64, 0);
    let now = now_clock();
    let k = key(PROTOCOL_UDP, "192.0.2.10:53000", "1.1.1.1:53", 17);
    let v = TcAssignValue {
        last_seen_ns: 1.max(now - now.min(SEC)),
        generation: 42,
        ifindex: 17,
        path: PATH_SHARED,
        ..Default::default()
    };
    f.assignment.put(k, v);
    // a caller's subsecond timeout must not mistake the native one-second write coalescing window
    // for inactivity
    let (r, e) = f.store.sweep_flows(Duration::from_nanos(1), 64);
    assert_eq!(e, Ok(()));
    assert!(r.removed == 0 && r.usage_known && r.return_usage_known, "{r:?}");
    assert!(f.assignment.get(&k).is_some());
}

/// TestSweepFlowsPreservesPublishingClaim (:582)
#[test]
fn preserves_publishing_claim() {
    let f = sweep_fixture(64, 0);
    let k = key(PROTOCOL_UDP, "192.0.2.10:53000", "1.1.1.1:53", 17);
    let v = TcAssignValue {
        socket_cookie: 0x5555,
        ifindex: 17,
        path: PATH_SHARED,
        generation: 9,
        last_seen_ns: 1,
        ..Default::default()
    };
    f.assignment.put(k, v);
    f.claim.put(
        k,
        TcAssignmentClaim {
            socket_cookie: v.socket_cookie,
            generation: v.generation,
            state: ASSIGNMENT_CLAIM_PUBLISH,
            reserved: 0,
        },
    );
    let (r, e) = f.store.sweep_flows(Duration::from_secs(1), 64);
    assert_eq!(e, Ok(()));
    assert!(r.removed == 0 && r.in_flight == 1, "publishing claim was reclaimed: {r:?}");
}

/// TestSweepFlowsReclaimsReleasedAssignmentsInOnePass (:626)
#[test]
fn reclaims_released_assignments_in_one_pass() {
    const FLOWS: u16 = 24;
    const BUDGET: u32 = 4;
    let f = sweep_fixture(64, 0);
    for index in 0..FLOWS {
        let source = format!("192.0.2.10:{}", 53000 + index);
        let expected = TcAssignValue {
            socket_cookie: 0x5000 + u64::from(index),
            ifindex: 17,
            path: PATH_SHARED,
            generation: 1,
            last_seen_ns: now_clock(),
            ..Default::default()
        };
        f.assignment.put(key(PROTOCOL_UDP, &source, "1.1.1.1:443", 17), expected);
        assert_eq!(
            f.store.remove_assignment_if_match(PROTOCOL_UDP, sa(&source), sa("1.1.1.1:443"), 17, expected),
            Ok(true)
        );
    }
    let (r, e) = f.store.sweep_flows(Duration::from_secs(3600), BUDGET);
    assert_eq!((e, r.removed), (Ok(()), 0), "reclaimed within their grace: {r:?}");
    assert!(
        r.released_pending == u32::from(FLOWS)
            && r.released_due > Duration::ZERO
            && r.released_due <= RELEASED_BUSY_GRACE
    );
    advance(RELEASED_BUSY_GRACE + Duration::from_millis(10));
    let (r, e) = f.store.sweep_flows(Duration::from_secs(3600), BUDGET);
    assert_eq!((e, r.removed), (Ok(()), u32::from(FLOWS)), "one pass: {r:?}");
    assert_eq!(r.released_pending, 0);
}

/// TestSweepFlowsWithoutAtomicRemoval (:744), the SweepFlows half: removed, no claim left behind.
#[test]
fn without_atomic_removal() {
    let f = sweep_fixture(64, 0);
    f.store.consume_support().mark_unsupported();
    f.assignment.put(
        key(PROTOCOL_UDP, "192.0.2.10:53000", "1.1.1.1:443", 0),
        TcAssignValue { socket_cookie: 1, generation: 1, last_seen_ns: 1, ..Default::default() },
    );
    let (r, e) = f.store.sweep_flows(Duration::from_secs(2), 64);
    assert_eq!((e, r.removed), (Ok(()), 1), "{r:?}");
    assert_eq!(f.claim.len(), 0, "claims left behind");
}

/// TestTCPrivateAssignmentCleanup (:810), modes "sweep" and "claim" ("consume" is a lookup, ported
/// with the lookup tests' mirror rules): a no-mirror record never touches the slot of the
/// listener mirror.
#[test]
fn private_assignment_cleanup() {
    for claim_mode in [false, true] {
        let f = sweep_fixture(64, 0);
        if claim_mode {
            f.store.consume_support().mark_unsupported();
        }
        let k = key(PROTOCOL_UDP, "192.0.2.10:53001", "203.0.113.20:53", 0);
        f.assignment.put(
            k,
            TcAssignValue {
                last_seen_ns: 1,
                generation: 1,
                path: PATH_SHARED | crate::assignment::PATH_NO_MIRROR,
                ..Default::default()
            },
        );
        let sentinel = TcAssignValue { generation: 1, ifindex: 17, ..Default::default() };
        f.udp_lookup.put(k, sentinel);
        let (r, e) = f.store.sweep_flows(Duration::from_nanos(1), 64);
        assert_eq!((e, r.removed), (Ok(()), 1), "claim_mode={claim_mode} {r:?}");
        assert_eq!(f.udp_lookup.get(&k), Some(sentinel), "foreign mirror changed (claim_mode={claim_mode})");
    }
}

#[test]
fn generation_mask_constant() {
    // the scan compares masked generations (assignment_reclaimable); the store keeps the value
    // the backend wrote (normalized by `normalizeNetworkGeneration`, see the X3 tests)
    assert_eq!(NETWORK_GENERATION_MASK, 0x7fff_ffff);
}

/// A3: `b.control.NetworkGeneration` is always `normalizeNetworkGeneration`'s value.
#[test]
fn sweep_uses_normalized_generation() {
    let f = sweep_fixture(64, 1);
    let mut control = crate::control::tests::state(0);
    let mut writer = crate::control::tests::FakeWriter::default();
    // 0 normalizes to 1: records of incarnation 1 are current, 0 is another one
    f.store.set_network_generation_with(&mut control, &mut writer, 0).unwrap();
    f.assignment.put(udp(1), TcAssignValue { network_generation: 1, ..live(now_clock()) });
    f.assignment.put(udp(2), TcAssignValue { network_generation: 0, ..live(now_clock()) });
    let (r, _) = f.store.sweep_flows(Duration::from_secs(60), 64);
    assert_eq!(r.removed, 1);
    assert!(f.assignment.get(&udp(1)).is_some() && f.assignment.get(&udp(2)).is_none());
    // the high bit is masked: 0x8000_0005 is 5
    f.store.set_network_generation_with(&mut control, &mut writer, 0x8000_0005).unwrap();
    assert_eq!(control.control().network_generation, 5);
    f.assignment.put(udp(3), TcAssignValue { network_generation: 5, ..live(now_clock()) });
    let (r, _) = f.store.sweep_flows(Duration::from_secs(60), 64);
    assert_eq!(r.removed, 1, "incarnation 1 is reclaimed, 5 is current");
    assert!(f.assignment.get(&udp(3)).is_some());
}

/// X3: the store's lock is held while `tc_control` is written.
#[test]
fn network_generation_written_under_one_lock() {
    struct Probe<'a>(&'a TcAssignmentStore, bool);
    impl crate::control::ControlWriter for Probe<'_> {
        fn write_bypass_policy(
            &mut self,
            _: &core_ebpf_abi::tc::TcBypassPolicy,
        ) -> Result<(), crate::error::KernelError> {
            Ok(())
        }
        fn write_control(&mut self, _: &core_ebpf_abi::tc::TcControl) -> Result<(), crate::error::KernelError> {
            self.1 = self.0.access.try_read().is_err();
            Ok(())
        }
    }
    let f = sweep_fixture(64, 1);
    let mut control = crate::control::tests::state(0);
    let mut probe = Probe(&f.store, false);
    f.store.set_network_generation_with(&mut control, &mut probe, 7).unwrap();
    assert!(probe.1, "tc_control written outside the store's write lock");
    let k = udp(1);
    f.assignment.put(k, TcAssignValue { network_generation: 7, ..live(1) });
    assert!(f.store.lookup_assignment(PROTOCOL_UDP, sa("192.0.2.10:1"), sa("1.1.1.1:443"), 17, false).is_ok());
}

/// X3 with tc.go:797-799: a failed write restores the previous generation and the store keeps it.
#[test]
fn network_generation_failure_leaves_store() {
    let f = sweep_fixture(64, 1);
    let mut control = crate::control::tests::state(0);
    let mut writer = crate::control::tests::FakeWriter { fail_control: 1, ..Default::default() };
    assert!(f.store.set_network_generation_with(&mut control, &mut writer, 9).is_err());
    assert_eq!(control.control().network_generation, 1, "control rolled back");
    f.assignment.put(udp(1), TcAssignValue { network_generation: 1, ..live(1) });
    assert!(
        f.store.lookup_assignment(PROTOCOL_UDP, sa("192.0.2.10:1"), sa("1.1.1.1:443"), 17, false).is_ok(),
        "the store kept generation 1"
    );
}

/// tc.go:766-771 / map.go:424-427: `requireUsableLocked` reports a closed backend (EBADF) before
/// the rebuild marker, and `SetNetworkGeneration` writes nothing then.
#[test]
fn set_network_generation_on_closed_store_is_closed_first() {
    use crate::error::TcErrorKind;
    let f = sweep_fixture(16, 3);
    let mut control = crate::control::tests::state(0);
    let mut writer = crate::control::tests::FakeWriter::default();
    f.store.close();
    let e = f.store.set_network_generation_with(&mut control, &mut writer, 9).unwrap_err();
    assert_eq!(e.kind, TcErrorKind::Closed);
    assert!(writer.controls.is_empty(), "nothing written");
    assert_ne!(control.control().network_generation, 9);
}

/// tc_maintenance.go:126-145 through `StoreSweeper`: open → sweeps and reports the pass; EINVAL keeps
/// Go's errno text; after close → `closed()` and EBADF ("bad file descriptor", map.go:417).
#[test]
fn store_sweeper_adapts_the_store() {
    use crate::janitor::TcFlowSweeper;
    let f = sweep_fixture(16, 5);
    let store = std::sync::Arc::new(f.store);
    let mut sweeper = crate::assignment_store::StoreSweeper(store.clone());
    assert!(!sweeper.closed());
    let (_, r) = sweeper.sweep_flows(Duration::ZERO, 1);
    let e = r.unwrap_err();
    assert_eq!((e.kind, e.message.as_str()), (crate::TcErrorKind::Kernel, "invalid argument"));
    let (pass, r) = sweeper.sweep_flows(Duration::from_secs(30), 64);
    assert!(r.is_ok(), "{r:?}");
    assert!(pass.failure.is_empty());
    store.close();
    assert!(sweeper.closed());
    let (pass, r) = sweeper.sweep_flows(Duration::from_secs(30), 64);
    let e = r.unwrap_err();
    assert_eq!((e.kind, e.message.as_str()), (crate::TcErrorKind::Closed, "bad file descriptor"));
    assert_eq!(pass.failure, crate::sweep_result::FAILURE_CLOSED);
}

/// B2d D8: tc_maintenance.go:129-131 — each pass sweeps the backend the inbound holds now: none is
/// closed, a rebuilt one is swept, the old one's close does not stop the janitor.
#[test]
fn current_sweeper_follows_the_backend() {
    use crate::janitor::TcFlowSweeper;
    use std::sync::{Arc, Mutex};
    let slot: Arc<Mutex<Option<Arc<TcAssignmentStore>>>> = Arc::default();
    let s = slot.clone();
    let mut sweeper = crate::assignment_store::CurrentSweeper(move || s.lock().unwrap().clone());
    assert!(sweeper.closed(), "no backend");
    let (pass, r) = sweeper.sweep_flows(Duration::from_secs(30), 64);
    assert_eq!(r.unwrap_err().kind, crate::TcErrorKind::Closed);
    assert_eq!(pass.failure, crate::sweep_result::FAILURE_CLOSED);
    let first = Arc::new(sweep_fixture(16, 5).store);
    *slot.lock().unwrap() = Some(first.clone());
    assert!(!sweeper.closed());
    assert!(sweeper.sweep_flows(Duration::from_secs(30), 64).1.is_ok());
    // rebuilt: the old backend closes, the new one is swept
    let second = Arc::new(sweep_fixture(16, 5).store);
    *slot.lock().unwrap() = Some(second.clone());
    first.close();
    assert!(!sweeper.closed());
    let (pass, r) = sweeper.sweep_flows(Duration::from_secs(30), 64);
    assert!(r.is_ok(), "{r:?}");
    assert!(pass.failure.is_empty());
    second.close();
    assert!(sweeper.closed());
}
