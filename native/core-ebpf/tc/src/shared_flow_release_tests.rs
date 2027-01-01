//! Behaviour list of [`super`] (SF1-SF11), sing-ebpf @57b271b
//! `internal/core/shared_network_flow_release.go`.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::*;
use crate::error::TcErrorKind;
use crate::shared_network::{FlowHandle, OriginalKey};

const GRACE: u64 = 1_000_000_000;

fn flow(n: u16) -> FlowHandle {
    FlowHandle::from_original(
        OriginalKey { family: 2, protocol: 6, client_port: n, original_port: 443, ..Default::default() },
        [1; 16],
        7895,
        1,
    )
}

fn book(capacity: u32) -> (FlowBook, Arc<AtomicU32>) {
    let wakes = Arc::new(AtomicU32::new(0));
    let w = wakes.clone();
    (
        FlowBook::new(
            capacity,
            Box::new(move || {
                w.fetch_add(1, Ordering::SeqCst);
            }),
        ),
        wakes,
    )
}

fn wakes(w: &AtomicU32) -> u32 {
    w.load(Ordering::SeqCst)
}

/// SF1 — shared_network_flow_release.go:152-165
#[test]
fn sf1_retain_counts_and_supersedes() {
    let (mut b, _) = book(1 << 20);
    b.retain(flow(1));
    b.retain(flow(1));
    assert_eq!(b.state(&flow(1)), Some(FlowState { references: 2, released_ns: 0 }));
    b.release(&flow(1), 10);
    b.release(&flow(1), 20);
    assert_eq!(b.state(&flow(1)), Some(FlowState { references: 0, released_ns: 20 }));
    b.retain(flow(1));
    assert_eq!(b.state(&flow(1)), Some(FlowState { references: 1, released_ns: 0 }));
    assert_eq!(b.next_release(), None, "the queued release is superseded");
    assert_eq!(b.peak(), 1);
}

/// SF2 — shared_network_flow_release.go:167-175
#[test]
fn sf2_release_reference() {
    let (mut b, _) = book(1 << 20);
    assert!(!b.release_reference(&flow(1)));
    b.retain(flow(1));
    b.retain(flow(1));
    assert!(!b.release_reference(&flow(1)));
    assert!(b.release_reference(&flow(1)));
    assert_eq!(b.state(&flow(1)), Some(FlowState { references: 0, released_ns: 0 }));
    assert!(!b.release_reference(&flow(1)));
}

/// SF3 — shared_network_flow_release.go:177-188
#[test]
fn sf3_defer_wakes_only_an_idle_queue() {
    let (mut b, w) = book(1 << 20);
    b.defer_release(flow(1), 100);
    assert_eq!(b.state(&flow(1)), Some(FlowState { references: 0, released_ns: 100 }));
    assert_eq!(wakes(&w), 1);
    b.defer_release(flow(2), 200);
    assert_eq!(wakes(&w), 1);
    assert_eq!(b.queued(), 2);
}

/// SF4 — shared_network_flow_release.go:134-150
#[test]
fn sf4_release_defers_on_the_last_reference() {
    let (mut b, w) = book(1 << 20);
    b.release(&flow(1), 5); // unknown: nothing
    assert_eq!((b.queued(), wakes(&w)), (0, 0));
    b.retain(flow(1));
    b.retain(flow(1));
    b.release(&flow(1), 5);
    assert_eq!(b.queued(), 0);
    b.release(&flow(1), 6);
    assert_eq!(b.queued(), 1);
    assert_eq!(b.next_release(), Some(Release { flow: flow(1), released_ns: 6 }));
}

/// SF5 — shared_network_flow_release.go:118, 190-199
#[test]
fn sf5_forget_and_shrink() {
    let (mut b, _) = book(1 << 20);
    for n in 0..1024 {
        b.retain(flow(n));
    }
    for n in 0..1024 {
        b.forget(&flow(n));
    }
    assert_eq!((b.len(), b.peak()), (0, 1024), "a peak of exactly 1024 is kept");
    for n in 0..1025 {
        b.retain(flow(n));
    }
    b.forget(&flow(0));
    assert_eq!(b.peak(), 1025);
    for n in 1..1025 {
        b.forget(&flow(n));
    }
    assert_eq!((b.len(), b.peak()), (0, 0));
}

/// SF6 — shared_network_flow_release.go:201-216
#[test]
fn sf6_superseded_releases_are_skipped() {
    let (mut b, _) = book(1 << 20);
    b.defer_release(flow(1), 10);
    b.defer_release(flow(2), 11);
    b.defer_release(flow(3), 12);
    b.defer_release(flow(1), 13); // released again later
    b.forget(&flow(2)); // gone
    b.retain(flow(3)); // referenced again
    let r = Release { flow: flow(1), released_ns: 10 };
    assert!(b.superseded(&r));
    assert!(!b.superseded(&Release { flow: flow(1), released_ns: 13 }));
    assert_eq!(b.next_release(), Some(Release { flow: flow(1), released_ns: 13 }));
    assert_eq!(b.queued(), 1);
}

/// SF7 — shared_network_flow_release.go:123, 218-230
#[test]
fn sf7_usage_wakes_with_hysteresis() {
    let (mut b, w) = book(640); // step 10
    for n in 0..9 {
        b.retain(flow(n));
    }
    assert_eq!((b.usage_wake_level(), wakes(&w)), (0, 0));
    b.retain(flow(9)); // 10 flows: level 1
    assert_eq!((b.usage_wake_level(), wakes(&w)), (1, 1));
    for n in 10..30 {
        b.retain(flow(n));
    }
    assert_eq!((b.usage_wake_level(), wakes(&w)), (3, 3));
    b.forget(&flow(29)); // 29: level 2, mark stays 3
    assert_eq!(b.usage_wake_level(), 3);
    for n in 19..29 {
        b.forget(&flow(n));
    }
    // 19: level 1, 1 + 1 < 3: mark lowered to 2, no wake
    assert_eq!((b.usage_wake_level(), wakes(&w)), (2, 3));
    b.retain(flow(19)); // 20: level 2, not above the mark
    assert_eq!(wakes(&w), 3);
    b.retain(flow(20));
    for n in 21..30 {
        b.retain(flow(n));
    }
    assert_eq!((b.usage_wake_level(), wakes(&w)), (3, 4));
    // a capacity below 64 steps by one flow
    let (mut small, sw) = book(10);
    small.retain(flow(1));
    assert_eq!((small.usage_wake_level(), wakes(&sw)), (1, 1));
}

/// SF8 — shared_network_flow_release.go:249-269
#[test]
fn sf8_next_release_delay() {
    let (mut b, _) = book(1 << 20);
    assert_eq!(b.next_release_delay(0), None);
    b.defer_release(flow(1), 1_000);
    assert_eq!(b.next_release_delay(1_000), Some(Duration::from_nanos(GRACE)));
    assert_eq!(b.next_release_delay(1_000 + GRACE - 1), Some(Duration::from_nanos(1)));
    assert_eq!(b.next_release_delay(1_000 + GRACE), Some(Duration::ZERO));
    assert_eq!(b.next_release_delay(u64::MAX), Some(Duration::ZERO));
    b.retain(flow(1));
    assert_eq!(b.next_release_delay(0), None);
}

/// SF9 — shared_network_flow_release.go:271-314
#[test]
fn sf9_flush_released() {
    let (mut b, _) = book(1 << 20);
    let err = b.flush_released(0, 0, |_, _| (true, None)).1.unwrap();
    assert_eq!((err.kind, err.message.as_str()), (TcErrorKind::Invalid, "invalid argument"));

    for n in 1..=5 {
        b.defer_release(flow(n), n as u64 * 10);
    }
    b.retain(flow(2)); // superseded: skipped, not deleted
    let mut seen = Vec::new();
    // due: releases at 10, 30 (20 is superseded); 40 is not due at 30 + GRACE
    let (removed, err) = b.flush_released(30 + GRACE, 10, |f, at| {
        seen.push((f.original_key.client_port, at));
        (f.original_key.client_port != 3, None)
    });
    assert_eq!(seen, vec![(1, 10), (3, 30)]);
    assert_eq!((removed, err), (1, None));
    assert_eq!(b.state(&flow(1)), None, "forgotten before the delete");
    assert_eq!(b.state(&flow(3)), None);
    assert_eq!(b.state(&flow(4)), Some(FlowState { references: 0, released_ns: 40 }));

    // the budget stops the pass; errors are joined and the pass goes on
    let mut seen = Vec::new();
    let (removed, err) = b.flush_released(u64::MAX, 1, |f, _| {
        seen.push(f.original_key.client_port);
        (false, Some(TcError::kernel("a")))
    });
    assert_eq!((seen, removed), (vec![4], 0));
    assert_eq!(err.unwrap().message, "a");
    b.defer_release(flow(6), 60);
    let (removed, err) = b.flush_released(u64::MAX, 5, |f, _| {
        if f.original_key.client_port == 5 {
            (false, Some(TcError::kernel("x")))
        } else {
            (false, Some(TcError::kernel("y")))
        }
    });
    assert_eq!(removed, 0);
    assert_eq!(err.unwrap().message, "(x | y)");
    assert_eq!(b.queued(), 0);
}

/// SF10 — shared_network_flow_release.go:34-43
#[test]
fn sf10_grace_and_monotonic_clock() {
    assert_eq!(Release { flow: flow(1), released_ns: 5 }.due_ns(), 5 + GRACE);
    let before = monotonic_now_ns();
    let now = monotonic_ns(Instant::now());
    assert!(now >= before);
    let later = monotonic_ns(Instant::now() + Duration::from_secs(10));
    assert!(later >= before + 9_000_000_000, "{later} {before}");
    // a past instant is not moved back
    let past = Instant::now().checked_sub(Duration::from_millis(5)).unwrap_or_else(Instant::now);
    assert!(monotonic_ns(past) >= before);
}

/// SF11 — shared_network_flow_release.go:45-116
#[test]
fn sf11_queue_order_across_chunks() {
    let (mut b, _) = book(1 << 20);
    for n in 0..600u16 {
        b.defer_release(flow(n), n as u64);
    }
    let mut order = Vec::new();
    let (removed, err) = b.flush_released(u64::MAX, 1000, |f, at| {
        order.push((f.original_key.client_port, at));
        (true, None)
    });
    assert_eq!((removed, err), (600, None));
    assert_eq!(order, (0..600u16).map(|n| (n, n as u64)).collect::<Vec<_>>());
    assert_eq!(b.queued(), 0);
    b.defer_release(flow(1), 1);
    assert_eq!(b.next_release(), Some(Release { flow: flow(1), released_ns: 1 }));
}

/// SF9, SF-1 — shared_network_flow_release.go:288-293 over shared_network_flow.go:296: a delete
/// that removed the flow and failed is counted and its error joined.
#[test]
fn sf9_removed_with_error_is_counted() {
    let (mut b, _) = book(1 << 20);
    b.defer_release(flow(1), 1);
    b.defer_release(flow(2), 2);
    let (removed, err) = b.flush_released(u64::MAX, 10, |f, _| {
        (true, (f.original_key.client_port == 1).then(|| TcError::kernel("token delete")))
    });
    assert_eq!(removed, 2);
    assert_eq!(err.unwrap().message, "token delete");
}
