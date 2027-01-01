//! `TCBackend.SweepFlows` (sing-ebpf @c897f17 `internal/core/tc_assignment.go:529-597`): one
//! bounded cleanup pass over the assignment map, then the return routes.
//!
//! Decision: the return-route half (`tc_return.go:251 sweepReturnRoutesLocked`, from line 258 on)
//! is behind [`ReturnRouteSweep`], implemented by [`super::TcReturnStore`] (`tc_return.rs`); the part of it that does not need
//! the return store — `FailureMap = "sb_tc_return"` and the missing-map branch (tc_return.go:252-257)
//! — is here, with `None` for the map. Reference: tc_return.go:251-257, tc_assignment.go:518-527.
//! Reason: the return store (references, release queue, fragments) is its own block of b.1; the
//! trait keeps `SweepFlows`' order of calls and its result whole meanwhile.
//!
//! Lock order, as upstream: the sweep lock (`sweepAccess`), then `b.access` read-held for the whole
//! pass, then `removeAccess` inside a take and the release queue's lock in short sections; the
//! return store's own locks only from inside the trait call (X4: `lookup_unsettled` takes
//! `access` → `removeAccess` in the same order).

use std::time::Duration;

use core_ebpf_abi::tc::{TcAssignKey, TcAssignValue};
use core_ebpf_config::maintenance::MapUsage;
use core_ebpf_maps::{BatchCursor, Errno, MapScanScratch, ScanSource, ERR_BACKEND_CLOSED};

use super::{AssignmentSweepEntry, ElemMap, ReturnError, TcAssignmentStore, TcReturnHandle};
use crate::assignment::assignment_reclaimable;
use crate::sweep_result::{TcFlowSweepResult, FAILURE_CLOSED, FAILURE_SCAN};

/// tc_assignment.go:553 `FailureMap: "sb_tc_assign"`
pub const FAILURE_MAP_ASSIGN: &str = "sb_tc_assign";
/// tc_return.go:252 `result.FailureMap = "sb_tc_return"`
pub const FAILURE_MAP_RETURN: &str = "sb_tc_return";
/// tc_return.go:310 `result.FailureMap = "sb_tc_rfrag"`
pub const FAILURE_MAP_RETURN_FRAGMENT: &str = "sb_tc_rfrag";
/// tc_assignment.go:540 `maxIdle = max(maxIdle, 2*time.Second)`
pub const SWEEP_MIN_MAX_IDLE: Duration = Duration::from_secs(2);
/// tc_assignment.go:590 `max(maxIdle, time.Second)` for the return routes
pub const RETURN_SWEEP_MIN_MAX_IDLE: Duration = Duration::from_secs(1);

/// The return-route store as `SweepFlows` drives it (`b.flowStore.returns` with the `tc_return` /
/// `tc_return_frag` maps). Called with `b.access` read-held.
pub trait ReturnRouteSweep: Send + Sync {
    /// `returns.pendingLocked()` under `returns.access` (tc_assignment.go:521-523).
    fn released_pending(&self) -> usize;

    /// tc_return.go:258-342, the body of `sweepReturnRoutesLocked` after the map check: reads its
    /// own `monotonicNowNS()` (here `clock`), reclaims released routes, records the queue, scans,
    /// deletes idle routes and expired fragments. `network_generation` is
    /// `b.control.NetworkGeneration`, `capacity` the assignment map's. It sets `failure` and, for
    /// the fragments, `failure_map` itself; `result.failure_map` is "sb_tc_return" on entry.
    #[allow(clippy::too_many_arguments)]
    fn sweep_return_routes(
        &self,
        clock: fn() -> u64,
        network_generation: u32,
        capacity: u32,
        max_idle: Duration,
        grace: Duration,
        budget: u32,
        result: &mut TcFlowSweepResult,
    ) -> Result<(), Errno>;

    /// tc_return.go:105-123: the body of `AcquireReturnRoute` under `b.access` once the store is
    /// known open. The default (a store with no return routes to pin, as the tests' fakes) is
    /// EBADF, Go's answer without a `tc_return` map.
    fn acquire_return_route(&self, _key: TcAssignKey, _network_generation: u32) -> Result<TcReturnHandle, ReturnError> {
        Err(ReturnError::Closed)
    }

    /// tc_return.go:136-177: the body of `AcquireReplyRoute` under `b.access` once the store is
    /// known open; the default as [`Self::acquire_return_route`].
    fn acquire_reply_route(
        &self,
        _original: &TcReturnHandle,
        _source: std::net::SocketAddr,
        _network_generation: u32,
    ) -> Result<TcReturnHandle, ReturnError> {
        Err(ReturnError::Closed)
    }

    /// tc_flow_store.go:31-38 `tcReturnStore.reset`, from `TCBackend.Close` (tc.go:1473): the
    /// references, the release queue, the consume mode and the scan state start over. A handle
    /// released afterwards finds no reference and does nothing. The default (the tests' fakes)
    /// holds nothing to reset.
    fn reset(&self) {}
}

/// What the sweep lock guards (tc_assignment.go:140-143): the scan cursor, the candidate buffer
/// and the removals counted since the last complete scan.
pub struct SweepState {
    sweep_removed: u32,
    scratch: MapScanScratch<TcAssignKey, TcAssignValue>,
    candidates: Vec<AssignmentSweepEntry>,
}

impl SweepState {
    pub(super) fn new() -> Self {
        Self { sweep_removed: 0, scratch: MapScanScratch::new(), candidates: Vec::new() }
    }

    /// `sweepScratch.lookupSupport` as a mode (selection.go:122 `assignment_batch`).
    pub(super) fn lookup_mode(&self) -> core_ebpf_maps::SupportMode {
        self.scratch.lookup_support.mode()
    }
}

/// An [`ElemMap`] as the scan's [`ScanSource`].
struct Scan<'a>(&'a dyn ElemMap<TcAssignKey, TcAssignValue>);

impl ScanSource<TcAssignKey, TcAssignValue> for Scan<'_> {
    fn batch_lookup(
        &self,
        cursor: &mut BatchCursor,
        keys: &mut [TcAssignKey],
        values: &mut [TcAssignValue],
    ) -> (u32, Result<(), Errno>) {
        self.0.batch_lookup(cursor, keys, values)
    }
    fn next_key(&self, current: Option<&TcAssignKey>, next: &mut TcAssignKey) -> Result<(), Errno> {
        self.0.next_key(current, next)
    }
    fn lookup(&self, key: &TcAssignKey, value: &mut TcAssignValue) -> Result<(), Errno> {
        *value = self.0.lookup(key)?;
        Ok(())
    }
}

/// Go's `uint64(d)` of a `time.Duration`. A Rust duration longer than Go's (`int64` nanoseconds)
/// saturates: such an idle limit is longer than any uptime either way. (推断: Go cannot express it.)
fn nanos(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

impl TcAssignmentStore {
    /// tc_assignment.go:531 `TCBackend.SweepFlows`: a bounded cleanup pass. Go's `(result, err)`:
    /// on an error the result is the partial pass with `failure` / `failure_map` set.
    ///
    /// - `max_idle == 0` or `fallback_budget == 0` → EINVAL with an empty result, before any lock;
    /// - closed (no runtime, or no claim map) → `failure = "closed"`, EBADF, `failure_map` empty;
    /// - `max_idle` is raised to 2 s; `stale_before = now - min(now, max_idle)`, and
    ///   `released_before` the same with the assignment release grace;
    /// - released records first, at most `fallback_budget * 8` (uint32, wrapping as Go's) queue
    ///   entries; then the scan of `fallback_budget` entries, each reclaimable record a candidate;
    ///   `complete` is the scan's and no released record still due; a restarted scan forgets the
    ///   removals counted so far; each candidate is removed if unchanged;
    /// - a complete scan reports usage (entries less the removals since the scan started) and
    ///   pressure at 70 % of capacity;
    /// - then the return routes with `max(max_idle, 1 s)`, the return grace and `fallback_budget`;
    /// - `failure_map` is cleared when nothing failed.
    pub fn sweep_flows(&self, max_idle: Duration, fallback_budget: u32) -> (TcFlowSweepResult, Result<(), Errno>) {
        if max_idle.is_zero() || fallback_budget == 0 {
            return (TcFlowSweepResult::default(), Err(Errno(libc::EINVAL)));
        }
        let max_idle = max_idle.max(SWEEP_MIN_MAX_IDLE);
        let mut sweep = self.sweep.lock().unwrap_or_else(|e| e.into_inner());
        let guard = self.access.read().unwrap_or_else(|e| e.into_inner());
        let closed = TcFlowSweepResult { failure: FAILURE_CLOSED, ..Default::default() };
        let Some(rt) = guard.as_ref() else { return (closed, Err(ERR_BACKEND_CLOSED)) };
        let Some(claims) = rt.maps.claim.as_deref() else { return (closed, Err(ERR_BACKEND_CLOSED)) };
        let mut result = TcFlowSweepResult {
            usage: MapUsage { capacity: self.capacity, entries: 0 },
            failure_map: FAILURE_MAP_ASSIGN,
            ..Default::default()
        };
        let generation = rt.network_generation;
        let now = (self.clock)();
        let stale_before = now - now.min(nanos(max_idle));
        let (return_grace, assignment_grace) =
            self.released_graces(rt.maps.returns.as_ref().map_or(0, |r| r.released_pending()));
        let released_before = now - now.min(nanos(assignment_grace));
        // Released records are reclaimed first, in release order: the scan below covers a bounded
        // part of the map per pass, and short UDP flows can end faster than it gets around to them.
        let releases_pending = match self.reclaim_released_assignments(
            rt,
            claims,
            now,
            stale_before,
            released_before,
            assignment_grace,
            fallback_budget.wrapping_mul(8),
            &mut result,
        ) {
            Ok(pending) => pending,
            Err(e) => return (result, Err(e)),
        };
        let SweepState { sweep_removed, scratch, candidates } = &mut *sweep;
        candidates.clear();
        let scan = scratch.scan_source(
            Some(&Scan(rt.maps.assignment.as_ref())),
            self.capacity,
            fallback_budget,
            |key, value| {
                if assignment_reclaimable(&value, generation, stale_before, released_before) {
                    candidates.push(AssignmentSweepEntry { key, value });
                }
            },
        );
        let scan = match scan {
            Ok(scan) => scan,
            Err((_, e)) => {
                result.failure = FAILURE_SCAN;
                return (result, Err(e));
            }
        };
        result.scanned = scan.scanned;
        let assignments_complete = scan.complete;
        result.complete = scan.complete && !releases_pending;
        if scan.restarted {
            *sweep_removed = 0;
        }
        for candidate in candidates.iter() {
            match self.remove_reclaimable_assignment(rt, claims, candidate, stale_before, released_before, &mut result)
            {
                Ok(true) => *sweep_removed = sweep_removed.wrapping_add(1),
                Ok(false) => {}
                Err(e) => return (result, Err(e)),
            }
        }
        if assignments_complete {
            result.usage.entries = scan.entries - scan.entries.min(*sweep_removed);
            *sweep_removed = 0;
            result.usage_known = true;
            result.pressure = u64::from(result.usage.entries) * 100 >= u64::from(result.usage.capacity) * 70;
        }
        // tc_return.go:251-257
        result.failure_map = FAILURE_MAP_RETURN;
        let Some(returns) = rt.maps.returns.as_deref() else {
            result.failure = FAILURE_CLOSED;
            return (result, Err(ERR_BACKEND_CLOSED));
        };
        if let Err(e) = returns.sweep_return_routes(
            self.clock,
            generation,
            self.capacity,
            max_idle.max(RETURN_SWEEP_MIN_MAX_IDLE),
            return_grace,
            fallback_budget,
            &mut result,
        ) {
            return (result, Err(e));
        }
        if result.failure.is_empty() {
            result.failure_map = "";
        }
        (result, Ok(()))
    }
}

/// tc.go:660 `TCBackend.IsClosed` for the store: `b.runtime == nil` under `b.access`.
impl TcAssignmentStore {
    pub fn is_closed(&self) -> bool {
        self.access.read().unwrap_or_else(|e| e.into_inner()).is_none()
    }
}

/// The janitor's view of the backend (tc_maintenance.go:126-145 calls `backend.IsClosed()` and
/// `backend.SweepFlows`): the store behind an `Arc` the backend shares. Go's error is the errno
/// itself (`errBackendClosed = syscall.EBADF`, map.go:417; `unix.EINVAL`; a map errno), so the
/// janitor's line reads the bare errno text: EBADF is [`crate::TcError::closed`] ("bad file
/// descriptor"), anything else a kernel error with Go's errno text.
pub struct StoreSweeper(pub std::sync::Arc<TcAssignmentStore>);

impl crate::janitor::TcFlowSweeper for StoreSweeper {
    fn closed(&self) -> bool {
        self.0.is_closed()
    }

    fn sweep_flows(
        &mut self,
        max_idle: Duration,
        budget: u32,
    ) -> (crate::janitor::TcFlowSweep, Result<(), crate::TcError>) {
        let (result, r) = self.0.sweep_flows(max_idle, budget);
        let r = r.map_err(|e| {
            if e == ERR_BACKEND_CLOSED {
                crate::TcError::closed()
            } else {
                crate::TcError::new(crate::TcErrorKind::Kernel, super::errno_text(e))
            }
        });
        (result.into(), r)
    }
}

/// tc_maintenance.go:129-131 `sweepTCAssignmentMaintenance`: `backend := i.tcBackend()` on every
/// pass, so the janitor follows a rebuilt TC backend (B2d D8); no backend, or a closed one, is a
/// finished pass (`return true, 0, nil`) — [`crate::janitor`] skips the sweep while `closed()`.
pub struct CurrentSweeper<F>(pub F);

impl<F> crate::janitor::TcFlowSweeper for CurrentSweeper<F>
where
    F: Fn() -> Option<std::sync::Arc<TcAssignmentStore>>,
{
    fn closed(&self) -> bool {
        (self.0)().is_none_or(|store| store.is_closed())
    }

    fn sweep_flows(
        &mut self,
        max_idle: Duration,
        budget: u32,
    ) -> (crate::janitor::TcFlowSweep, Result<(), crate::TcError>) {
        match (self.0)() {
            Some(store) => StoreSweeper(store).sweep_flows(max_idle, budget),
            None => {
                let closed = TcFlowSweepResult { failure: FAILURE_CLOSED, ..Default::default() };
                (closed.into(), Err(crate::TcError::closed()))
            }
        }
    }
}
