//! The return-route store: tuple-preserving return routes, their consumer claims, the queue of
//! released routes and the bounded cleanup of the `tc_return` / `tc_return_frag` maps (B1b b.1,
//! return half).
//!
//! sing-ebpf @57b271b `internal/core/tc_return.go` (whole file; the line numbers below are
//! c897f17's, which this file was ported from and which only moved; `reset` is pinned at
//! tc_flow_store.go:31-38):
//! - `tcReturnValue` (18-26) is [`core_ebpf_abi::tc::TcReturnValue`]; `tcReturnRetiring` (31) →
//!   [`TC_RETURN_RETIRING`]; `tcReleasedReturnGrace` (43) stays
//!   [`super::RELEASED_RETURN_GRACE`]; `tcReleasedReturnRetries` (47) → [`RELEASED_RETURN_RETRIES`];
//! - `tcReturnReference` (33-36), `tcReleasedReturn` (49-55) → [`TcReturnReference`],
//!   [`ReleasedReturn`];
//! - `tcReturnStore` (59-67) → [`ReturnState`] (what outlives the runtime: references, the release
//!   queue, the consume mode, the scan cursors) inside [`TcReturnStore`] (with the two maps);
//! - `TCReturnHandle` (72-82), `retainReturnRouteLocked` (84), `AcquireReturnRoute` (93),
//!   `AcquireReplyRoute` (126), `ReleaseReturnRoute` (180), `reclaimReleasedReturnRoutesLocked`
//!   (204), `sweepReturnRoutesLocked` (251, from 258 on: the map check is `flow_sweep.rs`'),
//!   `deleteIdleReturnRoute` (345), `sameTCReturnRoute` (400).
//!
//! Decision: the runtime half (`b.runtime.maps["tc_return"]`, `["tc_return_frag"]`) is
//! [`TcReturnStore`] in [`super::AssignmentMaps::returns`], dropped when the store closes; the rest
//! of `b.flowStore.returns` is an `Arc<ReturnState>` each handle also holds. Closing resets it as
//! `TCBackend.Close` does (`b.flowStore.reset()`, tc.go:1473 → tc_flow_store.go:31-38): the
//! references and the queue are emptied, so a release after close finds a zero count and does
//! nothing (Go reads the nil map as 0, tc_return.go:189). Each opened runtime builds its own
//! `TcReturnStore` and so a new `ReturnState`, as `prepareTC` builds a new `TCBackend`: an old
//! handle can never reach a newer runtime. The handle's `owner` identity (`h.owner != b`) is that
//! `Arc`'s pointer. Reference: tc_return.go:59-82, 180-200. Reason: Rust has no backend pointer to
//! compare; the shared state is what `owner` reaches in Go.
//!
//! Locks, as upstream: `b.access` (the assignment store's `access`) read-held by the acquires and
//! the sweep; `returns.access` ([`ReturnState::refs`]) inside it, held through each acquire, each
//! release and each `deleteIdleReturnRoute`, and in short sections by the reclaim loop. The scan
//! cursors are guarded by the caller's sweep lock in Go; here by their own mutex, taken only under
//! that sweep lock (never contended), before `refs`.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use core_ebpf_abi::tc::{TcAssignKey, TcReturnValue};
use core_ebpf_config::maintenance::MapUsage;
use core_ebpf_maps::{BatchCursor, CommandSupport, Errno, MapScanScratch, ScanSource};

use super::{consume_element, ElemMap, ReturnRouteSweep, BPF_NOEXIST, FAILURE_MAP_RETURN_FRAGMENT, PROTOCOL_UDP};
use crate::assignment::{make_tc_assign_key, NETWORK_GENERATION_MASK};
use crate::release_queue::{ReleaseQueue, Released};
use crate::sweep_result::{TcFlowSweepResult, FAILURE_DELETE, FAILURE_LOOKUP, FAILURE_SCAN};

/// tc_return.go:31 `tcReturnRetiring = ^networkGenerationMask`: the bit native/tc_isolation.h
/// reserves for userspace retirement fencing.
pub const TC_RETURN_RETIRING: u32 = !NETWORK_GENERATION_MASK;
/// tc_return.go:47 `tcReleasedReturnRetries`
pub const RELEASED_RETURN_RETRIES: u8 = 3;
/// tc_return.go:316 the fragment cache lifetime (`2*time.Second`)
pub const RETURN_FRAGMENT_LIFETIME: Duration = Duration::from_secs(2);
/// tc_return.go:315 `min(capacity, 1024)` for the fragment map
pub const RETURN_FRAGMENT_SCAN_CAPACITY: u32 = 1024;
/// unix.AF_INET
const AF_INET: u8 = libc::AF_INET as u8;
const ENOENT: Errno = Errno(libc::ENOENT);
const EEXIST: Errno = Errno(libc::EEXIST);

pub type ReturnMap = Box<dyn ElemMap<TcAssignKey, TcReturnValue>>;

/// tc_return.go:33 `tcReturnReference`
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct TcReturnReference {
    pub key: TcAssignKey,
    pub generation: u64,
}

/// tc_return.go:49 `tcReleasedReturn`
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReleasedReturn {
    pub reference: TcReturnReference,
    pub released_ns: u64,
    pub retries: u8,
}

impl Released for ReleasedReturn {
    fn released_at(&self) -> u64 {
        self.released_ns
    }
}

/// The errors of the return-route calls, as upstream returns them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReturnError {
    /// `errBackendClosed` (EBADF)
    Closed,
    /// `makeTCAssignKey`'s "invalid TC eBPF assignment tuple"
    Invalid(String),
    /// A kernel errno, unwrapped (a lookup's ENOENT, or the bare `unix.ENOENT` of a route of
    /// another network generation)
    Kernel(Errno),
    /// `E.New(...)` with the text
    Message(&'static str),
}

impl fmt::Display for ReturnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReturnError::Closed => f.write_str(&super::errno_text(Errno(libc::EBADF))),
            ReturnError::Invalid(m) => f.write_str(m),
            ReturnError::Kernel(e) => f.write_str(&super::errno_text(*e)),
            ReturnError::Message(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for ReturnError {}

/// The scan cursors and the removals counted since the last complete scan
/// (`sweepRemoved`, `sweepScratch`, `fragmentScratch`).
struct ScanState {
    sweep_removed: u32,
    sweep_scratch: MapScanScratch<TcAssignKey, TcReturnValue>,
    fragment_scratch: MapScanScratch<TcAssignKey, TcReturnValue>,
}

/// `returns.access` with what it guards.
#[derive(Default)]
struct Refs {
    references: HashMap<TcReturnReference, u32>,
    queue: ReleaseQueue<ReleasedReturn>,
}

/// tc_return.go:59 `tcReturnStore` without the maps: what a handle reaches through its owner.
pub struct ReturnState {
    /// `returns.access` + `references` + the embedded `tcReleaseQueue`
    refs: Mutex<Refs>,
    /// `consumeMode`
    consume: CommandSupport,
    scan: Mutex<ScanState>,
    /// `b.flowStore.assignment.capacity`: the release queue's limit
    capacity: u32,
    /// `monotonicNowNS`, injected for tests
    clock: fn() -> u64,
}

impl ReturnState {
    /// tc_flow_store.go:31-38 `tcReturnStore.reset`.
    fn reset(&self) {
        *self.lock() = Refs::default();
        self.consume.reset();
        let mut scan = self.scan.lock().unwrap_or_else(|e| e.into_inner());
        *scan = ScanState {
            sweep_removed: 0,
            sweep_scratch: MapScanScratch::new(),
            fragment_scratch: MapScanScratch::new(),
        };
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Refs> {
        self.refs.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// tc_return.go:84 `retainReturnRouteLocked`
    fn retain_locked(self: &Arc<Self>, refs: &mut Refs, key: TcAssignKey, value: &TcReturnValue) -> TcReturnHandle {
        let reference = TcReturnReference { key, generation: value.generation };
        let count = refs.references.entry(reference).or_insert(0);
        *count = count.wrapping_add(1);
        TcReturnHandle { reference, owner: Some(self.clone()) }
    }

    /// tc_return.go:180 `ReleaseReturnRoute`: a foreign or invalid handle does nothing; a count
    /// above one drops by one; the last release forgets the reference and queues it with the
    /// release time (the janitor reclaims it after the grace, never here); an unknown reference (a
    /// repeated release) does nothing.
    fn release(&self, handle: &TcReturnHandle) {
        let ours = handle.owner.as_ref().is_some_and(|o| std::ptr::eq(Arc::as_ptr(o), self));
        if !ours || !handle.is_valid() {
            return;
        }
        let mut refs = self.lock();
        let reference = handle.reference;
        match refs.references.get(&reference).copied().unwrap_or(0) {
            0 => {}
            1 => {
                refs.references.remove(&reference);
                let entry = ReleasedReturn { reference, released_ns: (self.clock)(), retries: 0 };
                refs.queue.queue(entry, self.capacity);
            }
            count => {
                refs.references.insert(reference, count - 1);
            }
        }
    }

    /// The number of consumers holding `reference` (tests).
    #[cfg(test)]
    pub(crate) fn references(&self, reference: &TcReturnReference) -> u32 {
        self.lock().references.get(reference).copied().unwrap_or(0)
    }

    #[cfg(test)]
    pub(crate) fn queued(&self) -> usize {
        self.lock().queue.pending()
    }
}

/// tc_return.go:72 `TCReturnHandle`: pins a return route for one consumer; every successful acquire
/// is released once. Opaque; the default handle is invalid.
#[derive(Clone, Default)]
pub struct TcReturnHandle {
    reference: TcReturnReference,
    owner: Option<Arc<ReturnState>>,
}

impl fmt::Debug for TcReturnHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcReturnHandle")
            .field("reference", &self.reference)
            .field("owned", &self.owner.is_some())
            .finish()
    }
}

impl TcReturnHandle {
    /// tc_return.go:77 `IsValid`: an owner and a non-zero generation.
    pub fn is_valid(&self) -> bool {
        self.owner.is_some() && self.reference.generation != 0
    }

    /// tc_return.go:78 `Release`
    pub fn release(&self) {
        if let Some(owner) = &self.owner {
            owner.release(self);
        }
    }

    pub fn reference(&self) -> TcReturnReference {
        self.reference
    }

    /// A handle with this reference owned by `owner`'s state (tests build foreign handles).
    #[cfg(test)]
    pub(crate) fn for_test(reference: TcReturnReference, owner: &TcReturnStore) -> Self {
        Self { reference, owner: Some(owner.state.clone()) }
    }
}

/// `b.flowStore.returns` with the runtime's `tc_return` and `tc_return_frag` maps.
pub struct TcReturnStore {
    state: Arc<ReturnState>,
    returns: ReturnMap,
    fragments: Option<ReturnMap>,
}

/// An [`ElemMap`] of return values as the scan's [`ScanSource`].
struct Scan<'a>(&'a dyn ElemMap<TcAssignKey, TcReturnValue>);

impl ScanSource<TcAssignKey, TcReturnValue> for Scan<'_> {
    fn batch_lookup(
        &self,
        cursor: &mut BatchCursor,
        keys: &mut [TcAssignKey],
        values: &mut [TcReturnValue],
    ) -> (u32, Result<(), Errno>) {
        self.0.batch_lookup(cursor, keys, values)
    }
    fn next_key(&self, current: Option<&TcAssignKey>, next: &mut TcAssignKey) -> Result<(), Errno> {
        self.0.next_key(current, next)
    }
    fn lookup(&self, key: &TcAssignKey, value: &mut TcReturnValue) -> Result<(), Errno> {
        *value = self.0.lookup(key)?;
        Ok(())
    }
}

/// tc_return.go:400 `sameTCReturnRoute`: equal but for the activity stamp and the generation word.
pub fn same_tc_return_route(mut left: TcReturnValue, mut right: TcReturnValue) -> bool {
    left.last_seen_ns = 0;
    right.last_seen_ns = 0;
    left.network_generation = 0;
    right.network_generation = 0;
    left == right
}

/// The generation and retirement checks both acquires make on a route (tc_return.go:115-120,
/// 158-163): another network generation is the bare ENOENT; the retiring bit is `retiring`.
fn check_route(value: &TcReturnValue, network_generation: u32, retiring: &'static str) -> Result<(), ReturnError> {
    if value.network_generation & NETWORK_GENERATION_MASK != network_generation {
        return Err(ReturnError::Kernel(ENOENT));
    }
    if value.network_generation & TC_RETURN_RETIRING != 0 {
        return Err(ReturnError::Message(retiring));
    }
    Ok(())
}

fn nanos(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

impl TcReturnStore {
    /// `capacity` is the assignment map's (`b.flowStore.assignment.capacity`).
    pub fn new(returns: ReturnMap, fragments: Option<ReturnMap>, capacity: u32) -> Self {
        Self::with_clock(returns, fragments, capacity, super::monotonic_now_ns)
    }

    pub fn with_clock(returns: ReturnMap, fragments: Option<ReturnMap>, capacity: u32, clock: fn() -> u64) -> Self {
        Self {
            state: Arc::new(ReturnState {
                refs: Mutex::new(Refs::default()),
                consume: CommandSupport::new(),
                scan: Mutex::new(ScanState {
                    sweep_removed: 0,
                    sweep_scratch: MapScanScratch::new(),
                    fragment_scratch: MapScanScratch::new(),
                }),
                capacity,
                clock,
            }),
            returns,
            fragments,
        }
    }

    /// The shared state (references, release queue) a handle reaches.
    pub fn state(&self) -> &Arc<ReturnState> {
        &self.state
    }

    /// `consumeMode` (its selection is reported in the diagnostics).
    pub fn consume_support(&self) -> &CommandSupport {
        &self.state.consume
    }

    /// tc_return.go:93-123, after the closed checks (the caller holds `b.access`): under
    /// `returns.access`, look the route up (its errno unwrapped), refuse a zero generation, another
    /// network generation (ENOENT) and a retiring route, and retain it.
    fn acquire(&self, key: TcAssignKey, network_generation: u32) -> Result<TcReturnHandle, ReturnError> {
        let mut refs = self.state.lock();
        let value = self.returns.lookup(&key).map_err(ReturnError::Kernel)?;
        if value.generation == 0 {
            return Err(ReturnError::Message("invalid TC return generation"));
        }
        check_route(&value, network_generation, "TC return route is retiring")?;
        Ok(self.state.retain_locked(&mut refs, key, &value))
    }

    /// tc_return.go:126-177, after the closed checks: the original must be ours, UDP and still
    /// retained; the alias key is (UDP, `source` → the original's client); the original route must
    /// still be the retained generation, of this network generation and not retiring; a copy
    /// stamped now (`Generation = LastSeenNS = now`) is inserted unless one exists (EEXIST is
    /// fine), read back, and must not be retiring and must carry the same interface, flags and
    /// MACs, else it belongs to another publisher; the read-back value is retained.
    fn acquire_reply(
        &self,
        original: &TcReturnHandle,
        source: SocketAddr,
        network_generation: u32,
    ) -> Result<TcReturnHandle, ReturnError> {
        let mut refs = self.state.lock();
        let reference = original.reference;
        let ours = original.owner.as_ref().is_some_and(|o| Arc::ptr_eq(o, &self.state));
        if !ours || reference.key.protocol != PROTOCOL_UDP || refs.references.get(&reference).copied().unwrap_or(0) == 0
        {
            return Err(ReturnError::Message("TC return route is not retained"));
        }
        let client: IpAddr = if reference.key.family == AF_INET {
            let a = reference.key.destination_addr;
            Ipv4Addr::new(a[0], a[1], a[2], a[3]).into()
        } else {
            Ipv6Addr::from(reference.key.destination_addr).into()
        };
        let key = make_tc_assign_key(PROTOCOL_UDP, source, SocketAddr::new(client, reference.key.destination_port), 0)
            .map_err(ReturnError::Invalid)?;
        let mut value = self.returns.lookup(&reference.key).map_err(ReturnError::Kernel)?;
        if value.generation != reference.generation {
            return Err(ReturnError::Message("TC return route generation changed"));
        }
        check_route(&value, network_generation, "TC return route is retiring")?;
        value.last_seen_ns = (self.state.clock)();
        value.generation = value.last_seen_ns;
        match self.returns.update(&key, &value, BPF_NOEXIST) {
            Ok(()) => {}
            Err(e) if e == EEXIST => {}
            Err(e) => return Err(ReturnError::Kernel(e)),
        }
        let current = self.returns.lookup(&key).map_err(ReturnError::Kernel)?;
        if current.network_generation & TC_RETURN_RETIRING != 0 {
            return Err(ReturnError::Message("TC reply route is retiring"));
        }
        if current.ifindex != value.ifindex
            || current.flags != value.flags
            || current.source_mac != value.source_mac
            || current.destination_mac != value.destination_mac
        {
            return Err(ReturnError::Message("TC reply route belongs to another publisher"));
        }
        Ok(self.state.retain_locked(&mut refs, key, &current))
    }

    /// tc_return.go:204 `reclaimReleasedReturnRoutesLocked`: at most `budget` queue entries, each
    /// popped once due; a route gone, replaced (other generation) or never stamped is dropped; one
    /// that saw a packet within the grace (when `now > grace`) is requeued from its last packet,
    /// at most [`RELEASED_RETURN_RETRIES`] times, then left to the idle sweep; the rest go through
    /// `deleteIdleReturnRoute`. Returns whether due entries remain after the budget; an error
    /// carries its failure text.
    fn reclaim_released(
        &self,
        now: u64,
        grace: u64,
        budget: u32,
        result: &mut TcFlowSweepResult,
    ) -> Result<bool, (&'static str, Errno)> {
        let state = &self.state;
        let mut processed: u32 = 0;
        loop {
            let entry = {
                let mut refs = state.lock();
                if processed >= budget {
                    return Ok(refs.queue.due(now, grace));
                }
                refs.queue.next_due(now, grace)
            };
            processed += 1;
            let Some(mut entry) = entry else { return Ok(false) };
            let current = match self.returns.lookup(&entry.reference.key) {
                Ok(v) => v,
                Err(e) if e == ENOENT => continue,
                Err(e) => return Err((FAILURE_LOOKUP, e)),
            };
            if current.generation != entry.reference.generation || current.last_seen_ns == 0 {
                continue;
            }
            if now > grace && current.last_seen_ns > now - grace {
                // Packets still arrive after the last release. Look again once the route has been
                // quiet for the grace; the idle sweep is the backstop.
                if entry.retries < RELEASED_RETURN_RETRIES {
                    entry.retries += 1;
                    entry.released_ns = current.last_seen_ns;
                    state.lock().queue.queue(entry, state.capacity);
                }
                continue;
            }
            if self.delete_idle(&entry.reference.key, current)? {
                result.return_removed = result.return_removed.wrapping_add(1);
            }
        }
    }

    /// tc_return.go:345 `deleteIdleReturnRoute`, all under `returns.access`: a retained route
    /// stays; one gone or changed since it was read stays; then it is taken out atomically where
    /// the kernel can (and put back with NOEXIST if a packet touched it — EEXIST is fine), else
    /// fenced with the retiring bit, read back, and deleted only if it is still the same route and
    /// still fenced. ENOENT along the way is "not removed"; a failed fence write is a lookup
    /// failure (as Go's).
    fn delete_idle(&self, key: &TcAssignKey, expected: TcReturnValue) -> Result<bool, (&'static str, Errno)> {
        let refs = self.state.lock();
        let reference = TcReturnReference { key: *key, generation: expected.generation };
        if refs.references.get(&reference).copied().unwrap_or(0) != 0 {
            return Ok(false);
        }
        let mut current = match self.returns.lookup(key) {
            Ok(v) => v,
            Err(e) if e == ENOENT => return Ok(false),
            Err(e) => return Err((FAILURE_LOOKUP, e)),
        };
        if current != expected {
            return Ok(false);
        }
        // Take the record out in one step where the kernel can, and put it back if a packet used it
        // after it was read.
        let mut taken = TcReturnValue::default();
        let consumed = match consume_element(&self.state.consume, self.returns.as_ref(), key, &mut taken) {
            Ok(c) => c,
            Err(e) if e == ENOENT => return Ok(false),
            Err(e) => return Err((FAILURE_DELETE, e)),
        };
        if consumed {
            if taken == expected {
                return Ok(true);
            }
            match self.returns.update(key, &taken, BPF_NOEXIST) {
                Ok(()) => {}
                Err(e) if e == EEXIST => {}
                Err(e) => return Err((FAILURE_DELETE, e)),
            }
            return Ok(false);
        }
        current.network_generation |= TC_RETURN_RETIRING;
        if let Err(e) = self.returns.update(key, &current, 0) {
            return Err((FAILURE_LOOKUP, e));
        }
        let fenced = match self.returns.lookup(key) {
            Ok(v) => v,
            Err(e) if e == ENOENT => return Ok(false),
            Err(e) => return Err((FAILURE_LOOKUP, e)),
        };
        if !same_tc_return_route(fenced, expected) || fenced.network_generation & TC_RETURN_RETIRING == 0 {
            return Ok(false);
        }
        match self.returns.delete(key) {
            Ok(()) => Ok(true),
            Err(e) if e == ENOENT => Ok(false),
            Err(e) => Err((FAILURE_DELETE, e)),
        }
    }
}

impl ReturnRouteSweep for TcReturnStore {
    fn released_pending(&self) -> usize {
        self.state.lock().queue.pending()
    }

    fn reset(&self) {
        self.state.reset();
    }

    /// tc_return.go:258-342.
    fn sweep_return_routes(
        &self,
        clock: fn() -> u64,
        network_generation: u32,
        capacity: u32,
        max_idle: Duration,
        grace: Duration,
        budget: u32,
        result: &mut TcFlowSweepResult,
    ) -> Result<(), Errno> {
        let now = clock();
        let stale_before = now - now.min(nanos(max_idle));
        let grace = nanos(grace);
        // Released routes are reclaimed first and outside the scan's usage estimate.
        let releases_pending = match self.reclaim_released(now, grace, budget.max(1).wrapping_mul(8), result) {
            Ok(pending) => pending,
            Err((failure, e)) => {
                result.failure = failure;
                return Err(e);
            }
        };
        {
            let refs = self.state.lock();
            result.record_released(refs.queue.pending(), refs.queue.oldest_due(now, grace));
        }
        let mut scan_state = self.state.scan.lock().unwrap_or_else(|e| e.into_inner());
        let ScanState { sweep_removed, sweep_scratch, fragment_scratch } = &mut *scan_state;
        let mut candidates: Vec<(TcAssignKey, TcReturnValue)> = Vec::new();
        let scan = sweep_scratch.scan_source(Some(&Scan(self.returns.as_ref())), capacity, budget, |key, value| {
            if value.network_generation & NETWORK_GENERATION_MASK != network_generation
                || (value.last_seen_ns != 0 && value.last_seen_ns <= stale_before)
            {
                candidates.push((key, value));
            }
        });
        let scan = match scan {
            Ok(scan) => scan,
            Err((_, e)) => {
                result.failure = FAILURE_SCAN;
                return Err(e);
            }
        };
        result.return_scanned = scan.scanned;
        if scan.restarted {
            *sweep_removed = 0;
        }
        result.complete = result.complete && scan.complete && !releases_pending;
        for (key, value) in &candidates {
            match self.delete_idle(key, *value) {
                Ok(true) => {
                    result.return_removed = result.return_removed.wrapping_add(1);
                    *sweep_removed = sweep_removed.wrapping_add(1);
                }
                Ok(false) => {}
                Err((failure, e)) => {
                    result.failure = failure;
                    return Err(e);
                }
            }
        }
        if scan.complete {
            result.return_usage_known = true;
            result.return_usage = MapUsage { capacity, entries: scan.entries - scan.entries.min(*sweep_removed) };
            *sweep_removed = 0;
            result.pressure = result.pressure
                || u64::from(result.return_usage.entries) * 100 >= u64::from(result.return_usage.capacity) * 70;
        }
        // Fragment cache entries have a fixed short lifetime and no userspace readers.
        if let Some(fragments) = self.fragments.as_deref() {
            result.failure_map = FAILURE_MAP_RETURN_FRAGMENT;
            candidates.clear();
            let lifetime = nanos(RETURN_FRAGMENT_LIFETIME);
            let scan = fragment_scratch.scan_source(
                Some(&Scan(fragments)),
                capacity.min(RETURN_FRAGMENT_SCAN_CAPACITY),
                budget,
                |key, value| {
                    if now > value.last_seen_ns && now - value.last_seen_ns > lifetime {
                        candidates.push((key, value));
                    }
                },
            );
            let scan = match scan {
                Ok(scan) => scan,
                Err((_, e)) => {
                    result.failure = FAILURE_SCAN;
                    return Err(e);
                }
            };
            result.complete = result.complete && scan.complete;
            for (key, value) in &candidates {
                let current = match fragments.lookup(key) {
                    Ok(v) => v,
                    Err(e) if e == ENOENT => continue,
                    Err(e) => {
                        result.failure = FAILURE_LOOKUP;
                        return Err(e);
                    }
                };
                if current == *value {
                    if let Err(e) = fragments.delete(key) {
                        if e != ENOENT {
                            result.failure = FAILURE_DELETE;
                            return Err(e);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn acquire_return_route(&self, key: TcAssignKey, network_generation: u32) -> Result<TcReturnHandle, ReturnError> {
        self.acquire(key, network_generation)
    }

    fn acquire_reply_route(
        &self,
        original: &TcReturnHandle,
        source: SocketAddr,
        network_generation: u32,
    ) -> Result<TcReturnHandle, ReturnError> {
        self.acquire_reply(original, source, network_generation)
    }
}

impl super::TcAssignmentStore {
    /// tc_return.go:93 `TCBackend.AcquireReturnRoute`: the key is (protocol, destination →
    /// source) — the reverse of the flow — made before any lock; then under `b.access` read: a
    /// closed store or one without `tc_return` is EBADF; then the store's checks against the
    /// current network generation.
    pub fn acquire_return_route(
        &self,
        protocol: u8,
        source: SocketAddr,
        destination: SocketAddr,
    ) -> Result<TcReturnHandle, ReturnError> {
        let key = make_tc_assign_key(protocol, destination, source, 0).map_err(ReturnError::Invalid)?;
        let guard = self.access.read().unwrap_or_else(|e| e.into_inner());
        let Some(rt) = guard.as_ref() else { return Err(ReturnError::Closed) };
        let Some(returns) = rt.maps.returns.as_deref() else { return Err(ReturnError::Closed) };
        returns.acquire_return_route(key, rt.network_generation)
    }

    /// tc_return.go:126 `TCBackend.AcquireReplyRoute`: under `b.access` read, closed (or no
    /// `tc_return`) is EBADF before the original handle is looked at.
    pub fn acquire_reply_route(
        &self,
        original: &TcReturnHandle,
        source: SocketAddr,
    ) -> Result<TcReturnHandle, ReturnError> {
        let guard = self.access.read().unwrap_or_else(|e| e.into_inner());
        let Some(rt) = guard.as_ref() else { return Err(ReturnError::Closed) };
        let Some(returns) = rt.maps.returns.as_deref() else { return Err(ReturnError::Closed) };
        returns.acquire_reply_route(original, source, rt.network_generation)
    }
}
