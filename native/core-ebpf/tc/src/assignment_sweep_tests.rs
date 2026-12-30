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

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use core_ebpf_abi::tc::PATH_DELIVERY;
use core_ebpf_maps::SupportMode;

use super::tests::{fixture, key, Fixture};
use super::*;

const EPERM: Errno = Errno(libc::EPERM);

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
