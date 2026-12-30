//! The queue of released records maintenance reclaims in release order, and the release grace
//! that shortens under load.
//!
//! sing-ebpf @c897f17 `internal/core/tc_release_queue.go` (whole file). Shared by the assignment
//! store (`tcAssignmentStore`) and, once ported, the return-route store (`tc_return.go`). The
//! owner's lock guards a queue, as upstream: nothing here locks.

use std::time::Duration;

/// tc_release_queue.go:14 `tcReleasedBusyGrace`
pub const RELEASED_BUSY_GRACE: Duration = Duration::from_millis(1250);
/// tc_release_queue.go:15 `tcReleasedBusyDenominator`
pub const RELEASED_BUSY_DENOMINATOR: u32 = 4;

/// tc_release_queue.go:19 `tcReleaseGrace`: the busy grace once a quarter of the map is pending
/// (a capacity below the denominator never counts as busy).
pub fn tc_release_grace(grace: Duration, pending: usize, capacity: u32) -> Duration {
    if capacity >= RELEASED_BUSY_DENOMINATOR && pending as u64 >= u64::from(capacity / RELEASED_BUSY_DENOMINATOR) {
        return grace.min(RELEASED_BUSY_GRACE);
    }
    grace
}

/// `interface{ releasedAt() uint64 }`
pub trait Released: Copy + Default {
    /// Monotonic nanoseconds of the release.
    fn released_at(&self) -> u64;
}

/// tc_release_queue.go:29 `tcReleaseQueue`: entries from `head` on are pending.
#[derive(Debug, Default)]
pub struct ReleaseQueue<T> {
    released: Vec<T>,
    head: usize,
}

impl<T: Released> ReleaseQueue<T> {
    pub const fn new() -> Self {
        Self { released: Vec::new(), head: 0 }
    }

    /// tc_release_queue.go:34 `pendingLocked`
    pub fn pending(&self) -> usize {
        self.released.len() - self.head
    }

    /// tc_release_queue.go:41 `queueReleasedLocked`: at most `limit` entries, the oldest dropped
    /// first (the map scan still reclaims it); a zero limit queues nothing. The consumed prefix is
    /// compacted once it is at least half the backing slice.
    pub fn queue(&mut self, entry: T, limit: u32) {
        if limit == 0 {
            return;
        }
        if self.pending() >= limit as usize {
            self.released[self.head] = T::default();
            self.head += 1;
        }
        if self.head > 0 && self.head * 2 >= self.released.len() {
            self.released.drain(..self.head);
            self.head = 0;
        }
        self.released.push(entry);
    }

    /// tc_release_queue.go:62 `nextDueReleasedLocked`: pops the oldest once `released_at + grace
    /// <= now`. An empty queue drops a backing array of more than 64 entries.
    pub fn next_due(&mut self, now: u64, grace: u64) -> Option<T> {
        if self.pending() == 0 {
            if self.released.capacity() > 64 {
                self.released = Vec::new();
            } else {
                self.released.clear();
            }
            self.head = 0;
            return None;
        }
        let entry = self.released[self.head];
        if entry.released_at().wrapping_add(grace) > now {
            return None;
        }
        self.released[self.head] = T::default();
        self.head += 1;
        Some(entry)
    }

    /// tc_release_queue.go:82 `releasedDueLocked`
    pub fn due(&self, now: u64, grace: u64) -> bool {
        self.pending() != 0 && self.released[self.head].released_at().wrapping_add(grace) <= now
    }

    /// tc_release_queue.go:88 `oldestDueLocked`: how long the oldest still waits, zero when due.
    pub fn oldest_due(&self, now: u64, grace: u64) -> Duration {
        if self.pending() == 0 {
            return Duration::ZERO;
        }
        let due = self.released[self.head].released_at().wrapping_add(grace);
        if due > now {
            Duration::from_nanos(due - now)
        } else {
            Duration::ZERO
        }
    }

    #[cfg(test)]
    fn backing_len(&self) -> usize {
        self.released.len()
    }
}

/// tc_release_queue.go:100 `TCFlowSweepResult.recordReleased`: the longer queue and the earlier
/// deadline of the queues reported so far (`pending`, `due`).
pub fn record_released(released_pending: &mut u32, released_due: &mut Duration, pending: usize, due: Duration) {
    if pending == 0 {
        return;
    }
    if *released_pending == 0 || due < *released_due {
        *released_due = due;
    }
    // Go: max(r.ReleasedPending, uint32(pending)) — the conversion truncates.
    *released_pending = (*released_pending).max(pending as u32);
}

#[cfg(test)]
mod tests {
    //! | # | behaviour | Go source | test |
    //! |---|---|---|---|
    //! | Q1 | busy grace: capacity ≥ 4 and pending ≥ capacity/4 → min(grace, 1.25 s); else grace | tc_release_queue.go:19-24 | `release_grace` (TestTCReleaseGraceShortensUnderLoad, tc_assignment_test.go:655) |
    //! | Q2 | zero limit queues nothing | tc_release_queue.go:42-44 | `zero_limit` |
    //! | Q3 | full queue drops the oldest pending | tc_release_queue.go:46-49 | `limit_drops_oldest` |
    //! | Q4 | compaction keeps order and pending count | tc_release_queue.go:50-55 | `compaction_keeps_order` |
    //! | Q5 | next_due pops only when released_at+grace ≤ now (inclusive), in order | tc_release_queue.go:62-80 | `next_due_in_order` |
    //! | Q6 | empty next_due resets the queue | tc_release_queue.go:64-71 | `empty_resets` |
    //! | Q7 | due / oldest_due | tc_release_queue.go:82-96 | `due_and_oldest_due` |
    //! | Q8 | record_released keeps the longer queue and the earlier deadline; zero pending ignored | tc_release_queue.go:100-108 | `record_released_merges` |
    use super::*;

    #[derive(Clone, Copy, Default, Debug, PartialEq)]
    struct E(u64);
    impl Released for E {
        fn released_at(&self) -> u64 {
            self.0
        }
    }

    #[test]
    fn release_grace() {
        let g = Duration::from_secs(2);
        // tc_assignment_test.go:655 TestTCReleaseGraceShortensUnderLoad
        assert_eq!(tc_release_grace(g, 0, 64), g);
        assert_eq!(tc_release_grace(g, 15, 64), g);
        assert_eq!(tc_release_grace(g, 16, 64), RELEASED_BUSY_GRACE);
        assert_eq!(tc_release_grace(g, 1000, 64), RELEASED_BUSY_GRACE);
        assert_eq!(tc_release_grace(g, 1000, 3), g, "a capacity below the denominator is never busy");
        assert_eq!(tc_release_grace(g, 0, 0), g);
        assert_eq!(tc_release_grace(Duration::from_secs(1), 16, 64), Duration::from_secs(1), "min, not replace");
        assert_eq!(tc_release_grace(g, 1, 4), RELEASED_BUSY_GRACE);
    }

    #[test]
    fn zero_limit() {
        let mut q = ReleaseQueue::<E>::new();
        q.queue(E(1), 0);
        assert_eq!(q.pending(), 0);
    }

    #[test]
    fn limit_drops_oldest() {
        let mut q = ReleaseQueue::new();
        for i in 1..=3 {
            q.queue(E(i), 2);
        }
        assert_eq!(q.pending(), 2);
        assert_eq!(q.next_due(10, 0), Some(E(2)));
        assert_eq!(q.next_due(10, 0), Some(E(3)));
        assert_eq!(q.next_due(10, 0), None);
    }

    #[test]
    fn compaction_keeps_order() {
        let mut q = ReleaseQueue::new();
        for i in 1..=4 {
            q.queue(E(i), 100);
        }
        assert_eq!(q.next_due(10, 0), Some(E(1)));
        assert_eq!(q.next_due(10, 0), Some(E(2)));
        // head 2 of 4: the next queue compacts before appending
        q.queue(E(5), 100);
        assert_eq!(q.backing_len(), 3);
        assert_eq!(q.pending(), 3);
        let got: Vec<_> = std::iter::from_fn(|| q.next_due(10, 0)).collect();
        assert_eq!(got, vec![E(3), E(4), E(5)]);
    }

    #[test]
    fn next_due_in_order() {
        let mut q = ReleaseQueue::new();
        q.queue(E(100), 10);
        q.queue(E(200), 10);
        assert_eq!(q.next_due(149, 50), None);
        assert_eq!(q.next_due(150, 50), Some(E(100)), "inclusive");
        assert_eq!(q.next_due(150, 50), None, "the next one is not due yet");
        assert_eq!(q.pending(), 1);
    }

    #[test]
    fn empty_resets() {
        let mut q = ReleaseQueue::new();
        for i in 0..100 {
            q.queue(E(i), 1000);
        }
        while q.next_due(u64::MAX, 0).is_some() {}
        assert_eq!(q.pending(), 0);
        assert_eq!(q.backing_len(), 0);
        assert_eq!(q.released.capacity(), 0, "a backing array above 64 is dropped");
    }

    #[test]
    fn due_and_oldest_due() {
        let mut q = ReleaseQueue::new();
        assert!(!q.due(0, 0));
        assert_eq!(q.oldest_due(0, 0), Duration::ZERO);
        q.queue(E(100), 10);
        assert!(!q.due(149, 50));
        assert!(q.due(150, 50));
        assert_eq!(q.oldest_due(120, 50), Duration::from_nanos(30));
        assert_eq!(q.oldest_due(150, 50), Duration::ZERO);
        assert_eq!(q.oldest_due(999, 50), Duration::ZERO);
    }

    #[test]
    fn record_released_merges() {
        let (mut p, mut d) = (0u32, Duration::ZERO);
        record_released(&mut p, &mut d, 0, Duration::from_secs(9));
        assert_eq!((p, d), (0, Duration::ZERO));
        record_released(&mut p, &mut d, 3, Duration::from_secs(2));
        assert_eq!((p, d), (3, Duration::from_secs(2)));
        record_released(&mut p, &mut d, 5, Duration::from_secs(4));
        assert_eq!((p, d), (5, Duration::from_secs(2)), "longer queue, earlier deadline");
        record_released(&mut p, &mut d, 1, Duration::ZERO);
        assert_eq!((p, d), (5, Duration::ZERO));
    }
}
