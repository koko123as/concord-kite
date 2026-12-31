//! The shared packet-rewrite backend's flow bookkeeping (B1b b.6, third part): the userspace
//! references of looked-up flows, the release grace queue, the janitor wake on the first queued
//! release and on rising usage, and the budgeted flush of due releases.
//!
//! sing-ebpf @57b271b `internal/core/shared_network_flow_release.go` (the whole file; the
//! kernel delete of a due release, `deleteReleasedFlowLocked` in `shared_network_flow.go`, is the
//! `delete` callback of [`FlowBook::flush_released`] and follows with the backend). The backend's
//! locks (`access`, `flowAccess`) and its nil / closed checks wrap these calls there.
//!
//! Behaviour list (one test each, in `shared_flow_release_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | SF1 | retain adds a reference and clears the release time (a queued release is superseded) | shared_network_flow_release.go:152-165 |
//! | SF2 | dropping a reference of an unknown or unreferenced flow is not the last; the last one keeps the record with no references | :167-175 |
//! | SF3 | deferring records the release time, queues the release, and wakes the janitor only when the queue was idle | :177-188 |
//! | SF4 | `ReleaseFlow` defers only on the last reference | :134-150 |
//! | SF5 | forgetting drops the record; an emptied map whose peak passed 1024 is dropped and the peak reset | :118, 190-199 |
//! | SF6 | a queued release is superseded when the flow is gone, referenced again or released again later; the queue head skips superseded releases | :201-216 |
//! | SF7 | usage wakes: step = max(proxy capacity / 64, 1); a higher level raises the mark and wakes; a level two below lowers the mark to level + 1 without waking | :123, 218-230 |
//! | SF8 | the next release delay is due − now (0 when due), none when nothing stands | :249-269 |
//! | SF9 | the flush: budget 0 is EINVAL (`invalid argument`); due releases are popped in order, forgotten, then deleted with their release time; it stops at the budget or at the first not-due release; removed counts the deletes that removed, also when the same delete returned an error (SF-1); errors are joined and the pass goes on | :271-314 |
//! | SF10 | the grace is one second after the release; the release time is CLOCK_MONOTONIC moved forward to a later `now` | :34-43 |
//! | SF11 | the queue keeps release order across many releases (the chunk list of Go, 256 per chunk) | :45-116 |
//!
//! Divergences (推断):
//! - SF11: Go keeps a list of 256-entry chunks with one spare so memory follows the queue; here
//!   it is a `VecDeque`, shrunk when it drains after holding more than one Go chunk, with the same
//!   order and the same idle / peek / pop results.
//! - SF7/SF3: Go's `flowWake` is a one-slot channel; here the wake is the callback the backend
//!   gives (its janitor signal), called at the same points.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use crate::assignment_store::monotonic_now_ns;
use crate::error::{join, TcError};
use crate::shared_network::{FlowHandle, FLOW_RELEASE_GRACE};

/// shared_network_flow_release.go:118 `sharedFlowBookkeepingShrink`.
pub const BOOKKEEPING_SHRINK: usize = 1024;
/// shared_network_flow_release.go:123 `sharedFlowUsageWakeSteps`.
pub const USAGE_WAKE_STEPS: u32 = 64;
/// shared_network_flow_release.go:56 `sharedFlowReleaseChunkSize`.
pub const RELEASE_CHUNK_SIZE: usize = 256;

/// shared_network_flow_release.go:17-23 `sharedFlowState`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlowState {
    pub references: u32,
    pub released_ns: u64,
}

/// shared_network_flow_release.go:29-32 `sharedFlowRelease`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Release {
    pub flow: FlowHandle,
    pub released_ns: u64,
}

impl Release {
    /// shared_network_flow_release.go:34-36 `dueNS`.
    pub fn due_ns(&self) -> u64 {
        self.released_ns + FLOW_RELEASE_GRACE.as_nanos() as u64
    }
}

/// shared_network_flow_release.go:40-43 `monotonicNS`: `now` on the monotonic clock of the
/// kernel's `last_seen_ns`, moved forward when `now` is later than the present.
pub fn monotonic_ns(now: Instant) -> u64 {
    monotonic_now_ns() + now.saturating_duration_since(Instant::now()).as_nanos() as u64
}

/// The flow fields of `SharedPacketRewriteBackend` (`flows`, `flowsPeak`, `flowReleaseQueue`,
/// `flowUsageWakeLevel`, `flowWake`) and the methods over them.
pub struct FlowBook {
    flows: HashMap<FlowHandle, FlowState>,
    peak: usize,
    queue: VecDeque<Release>,
    queue_peak: usize,
    usage_wake_level: u32,
    proxy_capacity: u32,
    wake: Box<dyn Fn() + Send + Sync>,
}

impl FlowBook {
    /// `proxy_capacity` is `mapCapacity.Proxy`; `wake` is `signalFlowWake`.
    pub fn new(proxy_capacity: u32, wake: Box<dyn Fn() + Send + Sync>) -> Self {
        FlowBook {
            flows: HashMap::new(),
            peak: 0,
            queue: VecDeque::new(),
            queue_peak: 0,
            usage_wake_level: 0,
            proxy_capacity,
            wake,
        }
    }

    pub fn state(&self, flow: &FlowHandle) -> Option<FlowState> {
        self.flows.get(flow).copied()
    }

    pub fn len(&self) -> usize {
        self.flows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    pub fn peak(&self) -> usize {
        self.peak
    }

    pub fn usage_wake_level(&self) -> u32 {
        self.usage_wake_level
    }

    pub fn queued(&self) -> usize {
        self.queue.len()
    }

    /// SF1: shared_network_flow_release.go:152-165 `retainFlowLocked`.
    pub fn retain(&mut self, flow: FlowHandle) {
        let state = self.flows.entry(flow).or_default();
        state.references += 1;
        state.released_ns = 0;
        self.peak = self.peak.max(self.flows.len());
        self.note_usage();
    }

    /// SF2: shared_network_flow_release.go:167-175 `releaseFlowReferenceLocked`.
    pub fn release_reference(&mut self, flow: &FlowHandle) -> bool {
        match self.flows.get_mut(flow) {
            Some(state) if state.references != 0 => {
                state.references -= 1;
                state.references == 0
            }
            _ => false,
        }
    }

    /// SF3: shared_network_flow_release.go:177-188 `deferFlowReleaseLocked` (`now_ns` from
    /// [`monotonic_ns`]).
    pub fn defer_release(&mut self, flow: FlowHandle, now_ns: u64) {
        self.flows.insert(flow, FlowState { references: 0, released_ns: now_ns });
        let idle = self.queue.is_empty();
        self.queue.push_back(Release { flow, released_ns: now_ns });
        self.queue_peak = self.queue_peak.max(self.queue.len());
        if idle {
            (self.wake)();
        }
    }

    /// SF4: shared_network_flow_release.go:134-150 `ReleaseFlow` past the backend checks.
    pub fn release(&mut self, flow: &FlowHandle, now_ns: u64) {
        if self.release_reference(flow) {
            self.defer_release(*flow, now_ns);
        }
    }

    /// SF5: shared_network_flow_release.go:190-199 `forgetFlowLocked`.
    pub fn forget(&mut self, flow: &FlowHandle) {
        self.flows.remove(flow);
        if self.flows.is_empty() && self.peak > BOOKKEEPING_SHRINK {
            self.flows = HashMap::new();
            self.peak = 0;
        }
        self.note_usage();
    }

    /// SF6: shared_network_flow_release.go:201-206 `supersededReleaseLocked`.
    pub fn superseded(&self, release: &Release) -> bool {
        match self.flows.get(&release.flow) {
            None => true,
            Some(state) => state.references != 0 || state.released_ns != release.released_ns,
        }
    }

    /// SF6: shared_network_flow_release.go:208-216 `nextReleaseLocked`.
    pub fn next_release(&mut self) -> Option<Release> {
        while let Some(release) = self.queue.front().copied() {
            if !self.superseded(&release) {
                return Some(release);
            }
            self.pop_release();
        }
        None
    }

    /// SF11: the queue's `pop`, shrinking a drained queue that outgrew one Go chunk.
    fn pop_release(&mut self) -> Option<Release> {
        let release = self.queue.pop_front();
        if self.queue.is_empty() && self.queue_peak > RELEASE_CHUNK_SIZE {
            self.queue = VecDeque::new();
            self.queue_peak = 0;
        }
        release
    }

    /// SF7: shared_network_flow_release.go:218-230 `noteFlowUsageLocked`.
    fn note_usage(&mut self) {
        let step = (self.proxy_capacity / USAGE_WAKE_STEPS).max(1);
        let level = self.flows.len() as u32 / step;
        if level > self.usage_wake_level {
            self.usage_wake_level = level;
            (self.wake)();
        } else if level + 1 < self.usage_wake_level {
            self.usage_wake_level = level + 1;
        }
    }

    /// SF8: shared_network_flow_release.go:249-269 `NextFlowReleaseDelay` (`now_ns` from
    /// [`monotonic_ns`]).
    pub fn next_release_delay(&mut self, now_ns: u64) -> Option<Duration> {
        let next = self.next_release()?;
        Some(Duration::from_nanos(next.due_ns().saturating_sub(now_ns)))
    }

    /// SF9: shared_network_flow_release.go:271-314 `FlushReleasedFlows` / `flushNextReleaseLocked`
    /// past the backend checks. `delete(flow, released_ns)` is `deleteReleasedFlowLocked`:
    /// whether it removed the kernel state and its error, both at once (shared_network_flow.go:296;
    /// :288-293 counts the removal and joins the error).
    pub fn flush_released(
        &mut self,
        now_ns: u64,
        budget: u32,
        mut delete: impl FnMut(&FlowHandle, u64) -> (bool, Option<TcError>),
    ) -> (u32, Option<TcError>) {
        if budget == 0 {
            // unix.EINVAL
            return (0, Some(TcError::invalid("invalid argument")));
        }
        let mut removed = 0;
        let mut flush_err = None;
        for _ in 0..budget {
            let next = match self.next_release() {
                Some(next) if next.due_ns() <= now_ns => next,
                _ => break,
            };
            self.pop_release();
            self.forget(&next.flow);
            let (flow_removed, err) = delete(&next.flow, next.released_ns);
            if err.is_some() {
                flush_err = join([flush_err, err]);
            }
            if flow_removed {
                removed += 1;
            }
        }
        (removed, flush_err)
    }
}

#[cfg(test)]
#[path = "shared_flow_release_tests.rs"]
mod tests;
