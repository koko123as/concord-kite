//! Behaviour list of the sweep's record removal (sing-ebpf @c897f17 `internal/core/tc_assignment.go`
//! 342-527), one test each, over the in-memory maps of [`super::tests`].
//!
//! | # | behaviour | Go source | test |
//! |---|---|---|---|
//! | T1 | take: the record is gone (ENOENT from the atomic command) → missing+1, handled, not removed | tc_assignment.go:435-437 | `take_missing` |
//! | T2 | take: another consume error → failure "delete", the error, handled | tc_assignment.go:438-440, map.go:84-86 | `take_consume_error` |
//! | T3 | take: no atomic command → the consume falls back to a lookup: found → not handled (record kept, mode unsupported, nothing counted); gone → missing+1 | tc_assignment.go:441-442, map.go:87-90 | `take_without_atomic_command` |
//! | T4 | take: the taken record changed (identity, network generation with its release bit) or is no longer reclaimable → in_flight+1 and put back with BPF_NOEXIST as taken; a record a packet published meanwhile stays (EEXIST is success); another restore error → failure "delete" (in_flight already counted) | tc_assignment.go:444-447, 468-475 | `take_puts_back_a_changed_record`, `take_restore_failure` |
//! | T5 | take: a UDP record without the no-mirror bit also takes the mirror at ifindex 0; a mirror of another generation is put back, one of this generation stays gone; a TCP or no-mirror record leaves the mirror; the mirror's consume error is ignored, but its command probe is shared (EINVAL marks the store unsupported); a mirror restore error fails the take without counting the removal | tc_assignment.go:448-460 | `take_puts_back_a_new_incarnation` (TestTakeAssignmentPutsBackANewIncarnation :677), `take_mirror_rules`, `take_mirror_restore_failure` |
//! | T6 | take holds `removeAccess` while the record is out of its map | tc_assignment.go:431-432 | `take_holds_remove_access` |
//! | C1 | remove current: not reclaimable → in_flight+1, nothing written or taken | tc_assignment.go:365-368 | `current_not_reclaimable` |
//! | C2 | atomic path: a claim of either state → in_flight+1, record kept, no command; a claim lookup error counts as no claim | tc_assignment.go:370-375 | `current_claimed_is_in_flight` |
//! | C3 | atomic path: a handled take is the answer, no claim written | tc_assignment.go:376-378 | `current_takes_without_claim` |
//! | C4 | fence path (unsupported, or the take not handled): a retirement claim (cookie, generation) is held during the re-read; record, mirror and claim deleted; removed+1 | tc_assignment.go:380-427 | `current_fences_without_atomic_removal` (TestSweepFlowsWithoutAtomicRemoval :744, store half), `current_fences_when_take_not_handled` |
//! | C5 | fence: claim exists (EEXIST, also when the unsupported path skipped the claim check) → in_flight+1; another claim error → failure "lookup" | tc_assignment.go:384-390 | `fence_claim_conflicts` |
//! | C6 | fence re-read: gone → missing+1; error → failure "lookup"; changed identity, release mark or reclaimability → in_flight+1, record kept; the claim is deleted on each | tc_assignment.go:391-407 | `fence_reread_outcomes` |
//! | C7 | fence delete: ENOENT is success; another error → failure "delete", claim deleted | tc_assignment.go:408-412 | `fence_delete_outcomes` |
//! | C8 | fence mirror: deleted for UDP without the no-mirror bit (error ignored); TCP / no-mirror keep it | tc_assignment.go:413-417 | `fence_mirror_rules` |
//! | D1 | released reclaim: due entries (released_at + grace ≤ now) in release order, each through the current-record removal; the queue's pending / oldest deadline recorded; not due after a drain | tc_assignment.go:480-516 | `released_in_order_when_due` |
//! | D2 | budget: at most `budget` entries, skipped ones count; then "due" says whether the head is due; budget 0 processes nothing | tc_assignment.go:483-489 | `released_budget` |
//! | D3 | an entry whose record is gone, has another generation or lost its release mark is dropped without a count; the record stays | tc_assignment.go:494-506 | `released_skips` |
//! | D4 | a lookup error → failure "lookup", nothing recorded; a removal error propagates; an in-flight entry is dropped from the queue | tc_assignment.go:497-510 | `released_errors_and_in_flight` |
//! | D5 | graces: return and assignment grace each shorten when their own queue is a quarter of the assignment capacity | tc_assignment.go:518-527 | `released_graces_follow_each_queue` |
//! | C9 | reclaimable candidate: gone → missing+1; lookup error → failure "lookup"; another generation or identity → superseded+1; else decided on the record read now | tc_assignment.go:344-361 | `candidate_outcomes` |

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use core_ebpf_abi::tc::PATH_DELIVERY;
use core_ebpf_maps::SupportMode;

use super::tests::{fixture, key, Fixture};
use super::*;

const EPERM: Errno = Errno(libc::EPERM);
const ENOENT_E: Errno = Errno(libc::ENOENT);

fn take(
    f: &Fixture,
    key: TcAssignKey,
    current: TcAssignValue,
    stale_before: u64,
    released_before: u64,
) -> (Option<Result<bool, Errno>>, TcFlowSweepResult) {
    let guard = f.store.access.read().unwrap();
    let rt = guard.as_ref().unwrap();
    let mut result = TcFlowSweepResult::default();
    let out = f.store.take_assignment(rt, &key, current, stale_before, released_before, &mut result);
    (out, result)
}

fn udp_key() -> TcAssignKey {
    key(PROTOCOL_UDP, "192.0.2.10:53000", "1.1.1.1:443", 0)
}

fn mirror_key(k: TcAssignKey) -> TcAssignKey {
    TcAssignKey { interface_index: 0, ..k }
}

fn released() -> TcAssignValue {
    TcAssignValue {
        socket_cookie: 1,
        path: PATH_DELIVERY,
        generation: 1,
        last_seen_ns: 1,
        network_generation: ASSIGNMENT_RELEASED,
        ..Default::default()
    }
}

#[test]
fn take_puts_back_a_new_incarnation() {
    // tc_assignment_test.go:677 TestTakeAssignmentPutsBackANewIncarnation
    let f = fixture();
    let k = udp_key();
    let current = TcAssignValue {
        socket_cookie: 2,
        path: PATH_DELIVERY,
        generation: 2,
        last_seen_ns: monotonic_now_ns(),
        ..Default::default()
    };
    // Both republished: both stay.
    f.assignment.put(k, current);
    f.udp_lookup.put(mirror_key(k), current);
    let (out, r) = take(&f, k, released(), 0, 2);
    assert_eq!(out, Some(Ok(false)));
    assert_eq!(r.in_flight, 1, "{r:?}");
    assert_eq!(f.assignment.get(&k), Some(current), "record after the check");
    assert_eq!(f.udp_lookup.get(&mirror_key(k)), Some(current), "mirror after the check");
    // Only the mirror republished so far: the old record goes, the mirror stays.
    f.assignment.put(k, released());
    let (out, r) = take(&f, k, released(), 0, 2);
    assert_eq!(out, Some(Ok(true)));
    assert_eq!(r.removed, 1, "{r:?}");
    assert_eq!(f.assignment.get(&k), None, "released record");
    assert_eq!(f.udp_lookup.get(&mirror_key(k)), Some(current), "new mirror");
    // Neither republished: both go.
    f.assignment.put(k, released());
    f.udp_lookup.put(mirror_key(k), released());
    let (out, _) = take(&f, k, released(), 0, 2);
    assert_eq!(out, Some(Ok(true)));
    assert_eq!(f.udp_lookup.get(&mirror_key(k)), None, "released mirror");
}

#[test]
fn take_missing() {
    let f = fixture();
    let (out, r) = take(&f, udp_key(), released(), 0, 2);
    assert_eq!(out, Some(Ok(false)));
    assert_eq!(r, TcFlowSweepResult { missing: 1, ..Default::default() });
    assert_eq!(f.store.consume_support().mode(), SupportMode::Supported, "ENOENT proves the command");
}

#[test]
fn take_consume_error() {
    let f = fixture();
    f.assignment.put(udp_key(), released());
    *f.assignment.lookup_and_delete_error.lock().unwrap() = Some(EPERM);
    let (out, r) = take(&f, udp_key(), released(), 0, 2);
    assert_eq!(out, Some(Err(EPERM)));
    assert_eq!(r, TcFlowSweepResult { failure: FAILURE_DELETE, ..Default::default() });
    assert_eq!(f.assignment.get(&udp_key()), Some(released()));
    assert_eq!(f.store.consume_support().mode(), SupportMode::Unknown);
}

#[test]
fn take_without_atomic_command() {
    let f = fixture();
    f.assignment.put(udp_key(), released());
    *f.assignment.lookup_and_delete_error.lock().unwrap() = Some(Errno(libc::EINVAL));
    let (out, r) = take(&f, udp_key(), released(), 0, 2);
    assert_eq!(out, None, "not handled: the caller fences instead");
    assert_eq!(r, TcFlowSweepResult::default());
    assert_eq!(f.assignment.get(&udp_key()), Some(released()));
    assert_eq!(f.store.consume_support().mode(), SupportMode::Unsupported);
    // Once unsupported the lookup alone answers: a gone record is missing, and handled.
    f.assignment.entries.lock().unwrap().clear();
    let (out, r) = take(&f, udp_key(), released(), 0, 2);
    assert_eq!(out, Some(Ok(false)));
    assert_eq!(r, TcFlowSweepResult { missing: 1, ..Default::default() });
}

#[test]
fn take_puts_back_a_changed_record() {
    let k = udp_key();
    let live = TcAssignValue { network_generation: 0, last_seen_ns: 50, ..released() };
    let cases: [(&str, TcAssignValue, TcAssignValue, u64, u64); 4] = [
        // a packet republished it: another generation
        ("identity", TcAssignValue { generation: 9, ..released() }, released(), 0, 2),
        // same identity, but the release mark differs: a live record is not the released one read
        ("release mark", live, released(), u64::MAX, u64::MAX),
        // same record, used since it was read: no longer idle
        ("no longer idle", live, live, 49, 0),
        // control: the same record, idle since it was read, is taken for good
        ("reclaimable", live, live, 50, 0),
    ];
    for (name, stored, current, stale_before, released_before) in cases {
        let f = fixture();
        f.assignment.put(k, stored);
        let (out, r) = take(&f, k, current, stale_before, released_before);
        if name == "reclaimable" {
            assert_eq!(out, Some(Ok(true)), "{name}");
            assert_eq!(f.assignment.get(&k), None, "{name}");
            continue;
        }
        assert_eq!(out, Some(Ok(false)), "{name}");
        assert_eq!(r, TcFlowSweepResult { in_flight: 1, ..Default::default() }, "{name}");
        assert_eq!(f.assignment.get(&k), Some(stored), "{name}: put back exactly as taken");
    }
    // A packet published another record while it was out: that one stays (EEXIST is success).
    let f = fixture();
    let newer = TcAssignValue { generation: 7, ..live };
    f.assignment.put(k, TcAssignValue { generation: 9, ..released() });
    *f.assignment.on_take.lock().unwrap() = Some(Box::new(move |entries| {
        entries.insert(k, newer);
    }));
    let (out, r) = take(&f, k, released(), 0, 2);
    assert_eq!(out, Some(Ok(false)));
    assert_eq!(r, TcFlowSweepResult { in_flight: 1, ..Default::default() });
    assert_eq!(f.assignment.get(&k), Some(newer));
}

#[test]
fn take_restore_failure() {
    let f = fixture();
    let k = udp_key();
    f.assignment.put(k, TcAssignValue { generation: 9, ..released() });
    *f.assignment.update_error.lock().unwrap() = Some(EPERM);
    let (out, r) = take(&f, k, released(), 0, 2);
    assert_eq!(out, Some(Err(EPERM)));
    assert_eq!(r, TcFlowSweepResult { in_flight: 1, failure: FAILURE_DELETE, ..Default::default() });
}

#[test]
fn take_mirror_rules() {
    // TCP: no mirror, whatever sits at ifindex 0.
    let f = fixture();
    let tk = key(PROTOCOL_TCP, "192.0.2.10:53000", "1.1.1.1:443", 4);
    f.assignment.put(tk, released());
    f.udp_lookup.put(mirror_key(tk), released());
    assert_eq!(take(&f, tk, released(), 0, 2).0, Some(Ok(true)));
    assert_eq!(f.udp_lookup.get(&mirror_key(tk)), Some(released()), "TCP leaves the mirror");
    // UDP with the no-mirror bit: the mirror belongs to another delivery.
    let f = fixture();
    let k = key(PROTOCOL_UDP, "192.0.2.10:53000", "1.1.1.1:443", 4);
    let no_mirror = TcAssignValue { path: PATH_DELIVERY | PATH_NO_MIRROR, ..released() };
    f.assignment.put(k, no_mirror);
    f.udp_lookup.put(mirror_key(k), released());
    let (out, r) = take(&f, k, released(), 0, 2);
    assert_eq!(out, Some(Ok(true)), "the no-mirror bit is not part of the identity");
    assert_eq!(r.removed, 1);
    assert_eq!(f.udp_lookup.get(&mirror_key(k)), Some(released()), "the no-mirror record leaves the mirror");
    // UDP with a mirror at ifindex 0 for a record at ifindex 4.
    let f = fixture();
    f.assignment.put(k, released());
    f.udp_lookup.put(mirror_key(k), released());
    assert_eq!(take(&f, k, released(), 0, 2).0, Some(Ok(true)));
    assert_eq!(f.udp_lookup.len(), 0);
    // The mirror's consume error is ignored.
    let f = fixture();
    f.assignment.put(k, released());
    f.udp_lookup.put(mirror_key(k), released());
    *f.udp_lookup.lookup_and_delete_error.lock().unwrap() = Some(EPERM);
    let (out, r) = take(&f, k, released(), 0, 2);
    assert_eq!(out, Some(Ok(true)));
    assert_eq!(r, TcFlowSweepResult { removed: 1, ..Default::default() });
    assert_eq!(f.udp_lookup.get(&mirror_key(k)), Some(released()));
    // …but the command probe is the store's: EINVAL on the mirror marks it unsupported.
    let f = fixture();
    f.assignment.put(k, released());
    f.udp_lookup.put(mirror_key(k), released());
    *f.udp_lookup.lookup_and_delete_error.lock().unwrap() = Some(Errno(libc::EINVAL));
    assert_eq!(take(&f, k, released(), 0, 2).0, Some(Ok(true)));
    assert_eq!(f.store.consume_support().mode(), SupportMode::Unsupported);
    assert_eq!(f.udp_lookup.get(&mirror_key(k)), Some(released()), "the fallback lookup leaves it");
}

#[test]
fn take_mirror_restore_failure() {
    let f = fixture();
    let k = udp_key();
    let newer = TcAssignValue { generation: 2, ..released() };
    f.assignment.put(k, released());
    f.udp_lookup.put(mirror_key(k), newer);
    *f.udp_lookup.update_error.lock().unwrap() = Some(EPERM);
    let (out, r) = take(&f, k, released(), 0, 2);
    assert_eq!(out, Some(Err(EPERM)));
    assert_eq!(r, TcFlowSweepResult { failure: FAILURE_DELETE, ..Default::default() }, "removal not counted");
    assert_eq!(f.assignment.get(&k), None, "the record was already taken");
}

#[test]
fn take_holds_remove_access() {
    let f = fixture();
    f.assignment.put(udp_key(), released());
    let held = Arc::new(AtomicBool::new(false));
    let probe = held.clone();
    let store = &f.store as *const TcAssignmentStore as usize;
    *f.assignment.on_take.lock().unwrap() = Some(Box::new(move |_| {
        // SAFETY: the fixture outlives the take that runs this hook.
        let store = unsafe { &*(store as *const TcAssignmentStore) };
        probe.store(store.remove_access.try_lock().is_err(), Ordering::SeqCst);
    }));
    assert_eq!(take(&f, udp_key(), released(), 0, 2).0, Some(Ok(true)));
    assert!(held.load(Ordering::SeqCst), "removeAccess is held while the record is out");
    assert!(f.store.remove_access.try_lock().is_ok(), "and released after");
}

fn current(
    f: &Fixture,
    key: TcAssignKey,
    value: TcAssignValue,
    sb: u64,
    rb: u64,
) -> (Result<bool, Errno>, TcFlowSweepResult) {
    let guard = f.store.access.read().unwrap();
    let rt = guard.as_ref().unwrap();
    let claims = rt.maps.claim.as_ref().unwrap();
    let mut result = TcFlowSweepResult::default();
    let out = f.store.remove_current_assignment(rt, claims.as_ref(), &key, value, sb, rb, &mut result);
    (out, result)
}

fn candidate(
    f: &Fixture,
    key: TcAssignKey,
    value: TcAssignValue,
    sb: u64,
    rb: u64,
) -> (Result<bool, Errno>, TcFlowSweepResult) {
    let guard = f.store.access.read().unwrap();
    let rt = guard.as_ref().unwrap();
    let claims = rt.maps.claim.as_ref().unwrap();
    let mut result = TcFlowSweepResult::default();
    let entry = AssignmentSweepEntry { key, value };
    let out = f.store.remove_reclaimable_assignment(rt, claims.as_ref(), &entry, sb, rb, &mut result);
    (out, result)
}

fn retire(v: TcAssignValue) -> TcAssignmentClaim {
    TcAssignmentClaim {
        socket_cookie: v.socket_cookie,
        generation: v.generation,
        state: ASSIGNMENT_CLAIM_RETIRE,
        reserved: 0,
    }
}

fn unsupported() -> Fixture {
    let f = fixture();
    f.store.consume_support().mark_unsupported();
    f
}

#[test]
fn current_not_reclaimable() {
    for f in [fixture(), unsupported()] {
        let live = TcAssignValue { network_generation: 0, last_seen_ns: 50, ..released() };
        f.assignment.put(udp_key(), live);
        let (out, r) = current(&f, udp_key(), live, 49, u64::MAX);
        assert_eq!(out, Ok(false));
        assert_eq!(r, TcFlowSweepResult { in_flight: 1, ..Default::default() });
        assert_eq!(f.assignment.get(&udp_key()), Some(live));
        assert!(f.assignment.commands.lock().unwrap().is_empty());
        assert_eq!(f.claim.lookups.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn current_claimed_is_in_flight() {
    for state in [ASSIGNMENT_CLAIM_PUBLISH, ASSIGNMENT_CLAIM_RETIRE] {
        let f = fixture();
        f.assignment.put(udp_key(), released());
        f.claim.put(udp_key(), TcAssignmentClaim { state, ..retire(released()) });
        let (out, r) = current(&f, udp_key(), released(), 0, 2);
        assert_eq!(out, Ok(false));
        assert_eq!(r, TcFlowSweepResult { in_flight: 1, ..Default::default() }, "state {state}");
        assert_eq!(f.assignment.get(&udp_key()), Some(released()));
        assert!(f.assignment.commands.lock().unwrap().is_empty(), "no take under a claim");
    }
    // A claim lookup error is no claim.
    let f = fixture();
    f.assignment.put(udp_key(), released());
    *f.claim.lookup_error.lock().unwrap() = Some(EPERM);
    let (out, r) = current(&f, udp_key(), released(), 0, 2);
    assert_eq!(out, Ok(true));
    assert_eq!(r.removed, 1);
}

#[test]
fn current_takes_without_claim() {
    let f = fixture();
    f.assignment.put(udp_key(), released());
    let claim = f.claim.clone();
    let claimed = Arc::new(AtomicBool::new(false));
    let probe = claimed.clone();
    *f.assignment.on_take.lock().unwrap() = Some(Box::new(move |_| {
        probe.store(claim.len() != 0, Ordering::SeqCst);
    }));
    let (out, r) = current(&f, udp_key(), released(), 0, 2);
    assert_eq!(out, Ok(true));
    assert_eq!(r, TcFlowSweepResult { removed: 1, ..Default::default() });
    assert!(!claimed.load(Ordering::SeqCst), "the take writes no claim");
    assert_eq!(f.claim.len(), 0);
    // A handled take that fails is the answer too.
    let f = fixture();
    f.assignment.put(udp_key(), released());
    *f.assignment.lookup_and_delete_error.lock().unwrap() = Some(EPERM);
    let (out, r) = current(&f, udp_key(), released(), 0, 2);
    assert_eq!(out, Err(EPERM));
    assert_eq!(r.failure, FAILURE_DELETE);
    assert_eq!(f.assignment.get(&udp_key()), Some(released()), "no fence after a handled failure");
}

fn assert_fenced_removal(f: &Fixture, value: TcAssignValue) {
    let claim = f.claim.clone();
    let seen = Arc::new(Mutex::new(None));
    let probe = seen.clone();
    let k = udp_key();
    *f.assignment.on_lookup.lock().unwrap() = Some(Box::new(move |_| {
        *probe.lock().unwrap() = claim.get(&k);
    }));
    f.assignment.put(k, value);
    f.udp_lookup.put(mirror_key(k), value);
    let (out, r) = current(f, k, value, 0, 2);
    assert_eq!(out, Ok(true));
    assert_eq!(r, TcFlowSweepResult { removed: 1, ..Default::default() });
    assert_eq!(*seen.lock().unwrap(), Some(retire(value)), "the retirement claim fences the re-read");
    assert_eq!(f.assignment.len(), 0);
    assert_eq!(f.udp_lookup.len(), 0, "mirror deleted");
    assert_eq!(f.claim.len(), 0, "no claims left behind");
}

#[test]
fn current_fences_without_atomic_removal() {
    // tc_assignment_test.go:744 TestSweepFlowsWithoutAtomicRemoval, the store half (the
    // SweepFlows half lands with SweepFlows).
    let f = unsupported();
    assert_fenced_removal(&f, released());
    assert!(f.assignment.commands.lock().unwrap().is_empty(), "no consume command once unsupported");
}

#[test]
fn current_fences_when_take_not_handled() {
    let f = fixture();
    *f.assignment.lookup_and_delete_error.lock().unwrap() = Some(Errno(libc::EINVAL));
    assert_fenced_removal(&f, released());
    assert_eq!(f.store.consume_support().mode(), SupportMode::Unsupported);
}

#[test]
fn fence_claim_conflicts() {
    let f = unsupported();
    f.assignment.put(udp_key(), released());
    f.claim.put(udp_key(), TcAssignmentClaim { state: ASSIGNMENT_CLAIM_PUBLISH, ..retire(released()) });
    let (out, r) = current(&f, udp_key(), released(), 0, 2);
    assert_eq!(out, Ok(false));
    assert_eq!(r, TcFlowSweepResult { in_flight: 1, ..Default::default() });
    assert_eq!(f.claim.len(), 1, "another's claim is not deleted");
    assert_eq!(f.assignment.len(), 1);
    let f = unsupported();
    f.assignment.put(udp_key(), released());
    *f.claim.update_error.lock().unwrap() = Some(EPERM);
    let (out, r) = current(&f, udp_key(), released(), 0, 2);
    assert_eq!(out, Err(EPERM));
    assert_eq!(r, TcFlowSweepResult { failure: FAILURE_LOOKUP, ..Default::default() });
    assert_eq!(f.assignment.len(), 1);
}

#[test]
fn fence_reread_outcomes() {
    let k = udp_key();
    // gone meanwhile
    let f = unsupported();
    f.assignment.put(k, released());
    *f.assignment.on_lookup.lock().unwrap() = Some(Box::new(move |e| {
        e.remove(&k);
    }));
    let (out, r) = current(&f, k, released(), 0, 2);
    assert_eq!((out, r), (Ok(false), TcFlowSweepResult { missing: 1, ..Default::default() }));
    assert_eq!(f.claim.len(), 0);
    // lookup error
    let f = unsupported();
    f.assignment.put(k, released());
    *f.assignment.lookup_error.lock().unwrap() = Some(EPERM);
    let (out, r) = current(&f, k, released(), 0, 2);
    assert_eq!((out, r), (Err(EPERM), TcFlowSweepResult { failure: FAILURE_LOOKUP, ..Default::default() }));
    assert_eq!(f.claim.len(), 0);
    // changed meanwhile
    let live = TcAssignValue { network_generation: 0, last_seen_ns: 1, ..released() };
    let changes: [(&str, TcAssignValue); 3] = [
        ("identity", TcAssignValue { generation: 5, ..released() }),
        ("release mark", live),
        ("used since", TcAssignValue { last_seen_ns: 3, ..released() }),
    ];
    for (name, now) in changes {
        let f = unsupported();
        f.assignment.put(k, released());
        *f.assignment.on_lookup.lock().unwrap() = Some(Box::new(move |e| {
            e.insert(k, now);
        }));
        let (out, r) = current(&f, k, released(), 0, 2);
        assert_eq!((out, r), (Ok(false), TcFlowSweepResult { in_flight: 1, ..Default::default() }), "{name}");
        assert_eq!(f.assignment.get(&k), Some(now), "{name}");
        assert_eq!(f.claim.len(), 0, "{name}");
    }
}

#[test]
fn fence_delete_outcomes() {
    let f = unsupported();
    f.assignment.put(udp_key(), released());
    *f.assignment.delete_error.lock().unwrap() = Some(ENOENT_E);
    let (out, r) = current(&f, udp_key(), released(), 0, 2);
    assert_eq!((out, r.removed), (Ok(true), 1), "ENOENT on delete is success");
    let f = unsupported();
    f.assignment.put(udp_key(), released());
    f.udp_lookup.put(mirror_key(udp_key()), released());
    *f.assignment.delete_error.lock().unwrap() = Some(EPERM);
    let (out, r) = current(&f, udp_key(), released(), 0, 2);
    assert_eq!((out, r), (Err(EPERM), TcFlowSweepResult { failure: FAILURE_DELETE, ..Default::default() }));
    assert_eq!(f.claim.len(), 0);
    assert_eq!(f.udp_lookup.len(), 1, "the mirror stays when the record could not go");
}

#[test]
fn fence_mirror_rules() {
    let tk = key(PROTOCOL_TCP, "192.0.2.10:53000", "1.1.1.1:443", 0);
    let f = unsupported();
    f.assignment.put(tk, released());
    f.udp_lookup.put(tk, released());
    assert_eq!(current(&f, tk, released(), 0, 2).0, Ok(true));
    assert_eq!(f.udp_lookup.len(), 1, "TCP keeps it");
    let f = unsupported();
    let nm = TcAssignValue { path: PATH_DELIVERY | PATH_NO_MIRROR, ..released() };
    f.assignment.put(udp_key(), nm);
    f.udp_lookup.put(mirror_key(udp_key()), released());
    assert_eq!(current(&f, udp_key(), released(), 0, 2).0, Ok(true));
    assert_eq!(f.udp_lookup.len(), 1, "no-mirror keeps it");
    let f = unsupported();
    f.assignment.put(udp_key(), released());
    *f.udp_lookup.delete_error.lock().unwrap() = Some(EPERM);
    assert_eq!(
        current(&f, udp_key(), released(), 0, 2),
        (Ok(true), TcFlowSweepResult { removed: 1, ..Default::default() })
    );
}

#[test]
fn candidate_outcomes() {
    let k = udp_key();
    let f = fixture();
    assert_eq!(candidate(&f, k, released(), 0, 2), (Ok(false), TcFlowSweepResult { missing: 1, ..Default::default() }));
    *f.assignment.lookup_error.lock().unwrap() = Some(EPERM);
    assert_eq!(
        candidate(&f, k, released(), 0, 2),
        (Err(EPERM), TcFlowSweepResult { failure: FAILURE_LOOKUP, ..Default::default() })
    );
    for now in [TcAssignValue { generation: 2, ..released() }, TcAssignValue { socket_cookie: 7, ..released() }] {
        let f = fixture();
        f.assignment.put(k, now);
        assert_eq!(
            candidate(&f, k, released(), 0, 2),
            (Ok(false), TcFlowSweepResult { superseded: 1, ..Default::default() })
        );
        assert_eq!(f.assignment.get(&k), Some(now));
    }
    // Same incarnation, used since the scan: decided on what was read now.
    let f = fixture();
    f.assignment.put(k, TcAssignValue { last_seen_ns: 3, ..released() });
    assert_eq!(
        candidate(&f, k, released(), 0, 2),
        (Ok(false), TcFlowSweepResult { in_flight: 1, ..Default::default() })
    );
    let f = fixture();
    f.assignment.put(k, released());
    assert_eq!(candidate(&f, k, released(), 0, 2), (Ok(true), TcFlowSweepResult { removed: 1, ..Default::default() }));
}

fn queue(f: &Fixture, key: TcAssignKey, generation: u64, released_ns: u64) {
    f.store.release.lock().unwrap().queue(ReleasedAssignment { key, generation, released_ns }, 1024);
}

fn reclaim(f: &Fixture, now: u64, grace_ns: u64, budget: u32) -> (Result<bool, Errno>, TcFlowSweepResult) {
    let guard = f.store.access.read().unwrap();
    let rt = guard.as_ref().unwrap();
    let claims = rt.maps.claim.as_ref().unwrap();
    let mut result = TcFlowSweepResult::default();
    let released_before = now - now.min(grace_ns);
    let out = f.store.reclaim_released_assignments(
        rt,
        claims.as_ref(),
        now,
        0,
        released_before,
        Duration::from_nanos(grace_ns),
        budget,
        &mut result,
    );
    (out, result)
}

fn released_at(port: u16, generation: u64, at: u64) -> (TcAssignKey, TcAssignValue) {
    let k = key(PROTOCOL_UDP, &format!("192.0.2.10:{port}"), "1.1.1.1:443", 0);
    (k, TcAssignValue { generation, last_seen_ns: at, ..released() })
}

#[test]
fn released_in_order_when_due() {
    let f = fixture();
    let (k1, v1) = released_at(1, 1, 100);
    let (k2, v2) = released_at(2, 2, 200);
    f.assignment.put(k1, v1);
    f.assignment.put(k2, v2);
    queue(&f, k1, 1, 100);
    queue(&f, k2, 2, 200);
    // grace 50 at 150: only the first is due (inclusive).
    let (out, r) = reclaim(&f, 150, 50, 64);
    assert_eq!(out, Ok(false));
    assert_eq!(
        r,
        TcFlowSweepResult {
            removed: 1,
            released_pending: 1,
            released_due: Duration::from_nanos(100),
            ..Default::default()
        }
    );
    assert_eq!(f.assignment.get(&k1), None);
    assert_eq!(f.assignment.get(&k2), Some(v2));
    let (out, r) = reclaim(&f, 250, 50, 64);
    assert_eq!(out, Ok(false));
    assert_eq!(r, TcFlowSweepResult { removed: 1, ..Default::default() }, "drained: nothing pending");
    assert_eq!(f.assignment.len(), 0);
}

#[test]
fn released_budget() {
    let f = fixture();
    // three due entries, the first one's record already gone (skipped, but counted)
    for (port, generation) in [(1u16, 1u64), (2, 2), (3, 3)] {
        let (k, v) = released_at(port, generation, 100);
        if port != 1 {
            f.assignment.put(k, v);
        }
        queue(&f, k, generation, 100);
    }
    let (out, r) = reclaim(&f, 1000, 50, 2);
    assert_eq!(out, Ok(true), "the third is still due");
    assert_eq!(r.removed, 1);
    assert_eq!((r.released_pending, r.released_due), (1, Duration::ZERO), "due now");
    assert_eq!(f.assignment.len(), 1);
    // budget 0: nothing processed, due reported
    let (out, r) = reclaim(&f, 1000, 50, 0);
    assert_eq!(out, Ok(true));
    assert_eq!(r.removed, 0);
    assert_eq!(f.assignment.len(), 1);
    // a head not yet due is "not due" after the budget
    let f = fixture();
    let (k, v) = released_at(1, 1, 100);
    f.assignment.put(k, v);
    queue(&f, k, 1, 100);
    assert_eq!(reclaim(&f, 120, 50, 0).0, Ok(false));
}

#[test]
fn released_skips() {
    let f = fixture();
    let (k1, _) = released_at(1, 1, 100);
    let (k2, v2) = released_at(2, 2, 100);
    let (k3, v3) = released_at(3, 3, 100);
    let republished = TcAssignValue { generation: 9, ..v2 };
    let unmarked = TcAssignValue { network_generation: 0, ..v3 };
    f.assignment.put(k2, republished);
    f.assignment.put(k3, unmarked);
    queue(&f, k1, 1, 100);
    queue(&f, k2, 2, 100);
    queue(&f, k3, 3, 100);
    let (out, r) = reclaim(&f, 1000, 50, 64);
    assert_eq!(out, Ok(false));
    assert_eq!(r, TcFlowSweepResult::default(), "skips count nothing");
    assert_eq!(f.assignment.get(&k2), Some(republished));
    assert_eq!(f.assignment.get(&k3), Some(unmarked));
    assert_eq!(f.store.released_pending(), 0, "skipped entries are dropped");
}

#[test]
fn released_errors_and_in_flight() {
    let f = fixture();
    let (k, v) = released_at(1, 1, 100);
    f.assignment.put(k, v);
    queue(&f, k, 1, 100);
    queue(&f, k, 1, 900);
    *f.assignment.lookup_error.lock().unwrap() = Some(EPERM);
    let (out, r) = reclaim(&f, 1000, 50, 64);
    assert_eq!(out, Err(EPERM));
    assert_eq!(r, TcFlowSweepResult { failure: FAILURE_LOOKUP, ..Default::default() }, "nothing recorded");
    // a removal error propagates
    let f = fixture();
    f.assignment.put(k, v);
    queue(&f, k, 1, 100);
    *f.assignment.lookup_and_delete_error.lock().unwrap() = Some(EPERM);
    let (out, r) = reclaim(&f, 1000, 50, 64);
    assert_eq!(out, Err(EPERM));
    assert_eq!(r.failure, FAILURE_DELETE);
    // an entry under a claim is in flight and leaves the queue
    let f = fixture();
    f.assignment.put(k, v);
    f.claim.put(k, retire(v));
    queue(&f, k, 1, 100);
    let (out, r) = reclaim(&f, 1000, 50, 64);
    assert_eq!(out, Ok(false));
    assert_eq!(r, TcFlowSweepResult { in_flight: 1, ..Default::default() });
    assert_eq!(f.store.released_pending(), 0);
    assert_eq!(f.assignment.get(&k), Some(v));
}

#[test]
fn released_graces_follow_each_queue() {
    use crate::release_queue::RELEASED_BUSY_GRACE;
    let f = super::tests::fixture_with(64, 0, true);
    assert_eq!(f.store.released_graces(0), (RELEASED_RETURN_GRACE, RELEASED_ASSIGNMENT_GRACE));
    assert_eq!(f.store.released_graces(16), (RELEASED_BUSY_GRACE, RELEASED_ASSIGNMENT_GRACE), "busy returns");
    for i in 0..16u16 {
        let (k, _) = released_at(i, 1, 1);
        queue(&f, k, 1, 1);
    }
    assert_eq!(f.store.released_graces(15), (RELEASED_RETURN_GRACE, RELEASED_BUSY_GRACE), "busy assignments");
    let f = super::tests::fixture_with(0, 0, true);
    assert_eq!(f.store.released_graces(1 << 20), (RELEASED_RETURN_GRACE, RELEASED_ASSIGNMENT_GRACE), "capacity 0");
}
