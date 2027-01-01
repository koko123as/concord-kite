//! The TC assignment store: the kernel assignment map, its UDP listener mirror and claim map, and
//! the user-space state that reads them (B1b b.1, second part).
//!
//! sing-ebpf @c897f17 `internal/core/tc_assignment.go`:
//! - `ErrTCAssignmentNotFound` / `ErrTCAssignmentStale` (20-25) → [`AssignmentError`];
//! - `tcAssignmentStore` (135-149) and `tcReleasedAssignment` (151-158) → [`TcAssignmentStore`],
//!   [`ReleasedAssignment`];
//! - `TCBackend.LookupAssignment` (186) and `lookupUnsettledAssignment` (233) →
//!   [`TcAssignmentStore::lookup_assignment`];
//! - `TCBackend.RemoveAssignmentIfMatch` (261) → [`TcAssignmentStore::remove_assignment_if_match`];
//! - the sweep's removal: `removeReclaimableAssignment` (344), `removeCurrentAssignment` (364),
//!   `takeAssignment` (429), `restoreAssignment` (468), `reclaimReleasedAssignments` (480),
//!   `releasedGraces` (518);
//! - `TCBackend.SweepFlows` (531) → [`TcAssignmentStore::sweep_flows`] (`flow_sweep.rs`), with the
//!   return-route half behind [`ReturnRouteSweep`].
//!
//! Decision: the store owns what `TCBackend` guards for these calls — `b.access` with `b.runtime`
//! (`None` once closed) and `b.control.NetworkGeneration` — in one `RwLock`, so a lookup reads the
//! generation under the same read lock upstream holds. Reference: tc_assignment.go:191-216.
//! Reason: the backend object (`TCBackend`) is not assembled yet (b.2); the backend keeps the
//! store's generation in step through [`TcAssignmentStore::set_network_generation_with`], which
//! writes `tc_control` under the store's write lock and takes the value only once the write
//! succeeded, as upstream mutates `b.control` under `b.access` (tc.go:789-801).
//!
//! The map I/O is behind [`ElemMap`] so every branch is testable without a kernel; production uses
//! [`crate::sys::TypedMap`] over raw bpf(2) (`lookupMap`, `updateMapWithFlags`, `deleteMap`,
//! `consumeMapElement`).

use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use core_ebpf_abi::tc::{
    TcAssignKey, TcAssignValue, TcAssignmentClaim, ASSIGNMENT_CLAIM_PUBLISH, ASSIGNMENT_CLAIM_RETIRE,
    ASSIGNMENT_RELEASED,
};
use core_ebpf_maps::{consume_map_element_with, BatchCursor, CommandSupport, Errno, SupportMode};

use crate::assignment::{
    assignment_reclaimable, make_tc_assign_key, same_tc_assignment, NETWORK_GENERATION_MASK, PATH_NO_MIRROR,
};
use crate::control::{ControlWriter, TcControlState};
use crate::release_queue::{tc_release_grace, ReleaseQueue, Released};
use crate::sweep_result::{TcFlowSweepResult, FAILURE_DELETE, FAILURE_LOOKUP};
use crate::TcError;

#[path = "flow_sweep.rs"]
mod flow_sweep;
#[path = "tc_return.rs"]
mod tc_return;
use flow_sweep::SweepState;
pub use flow_sweep::{
    CurrentSweeper, ReturnRouteSweep, StoreSweeper, FAILURE_MAP_ASSIGN, FAILURE_MAP_RETURN,
    FAILURE_MAP_RETURN_FRAGMENT, RETURN_SWEEP_MIN_MAX_IDLE, SWEEP_MIN_MAX_IDLE,
};
pub use tc_return::{
    same_tc_return_route, ReleasedReturn, ReturnError, ReturnMap, ReturnState, TcReturnHandle, TcReturnReference,
    TcReturnStore, RELEASED_RETURN_RETRIES, RETURN_FRAGMENT_LIFETIME, RETURN_FRAGMENT_SCAN_CAPACITY,
    TC_RETURN_RETIRING,
};

/// abi.go `ProtocolTCP` / `ProtocolUDP`
pub const PROTOCOL_TCP: u8 = 6;
pub const PROTOCOL_UDP: u8 = 17;

/// bpf(2) update flags (`bpfNoExist`, cilium `UpdateExist`).
pub const BPF_NOEXIST: u64 = 1;
pub const BPF_EXIST: u64 = 2;

/// tc_assignment.go:69 `tcReleasedAssignmentGrace`
pub const RELEASED_ASSIGNMENT_GRACE: Duration = Duration::from_secs(2);
/// tc_return.go:43 `tcReleasedReturnGrace`
pub const RELEASED_RETURN_GRACE: Duration = Duration::from_secs(2);
/// tc_assignment.go:74 `tcAssignmentPublishChecks`
pub const ASSIGNMENT_PUBLISH_CHECKS: u32 = 10;
/// tc_assignment.go:75 `tcAssignmentPublishInterval`
pub const ASSIGNMENT_PUBLISH_INTERVAL: Duration = Duration::from_micros(20);

const ENOENT: Errno = Errno(libc::ENOENT);

/// One BPF map as the store uses it, by key and value type.
pub trait ElemMap<K, V>: Send + Sync {
    /// `lookupMap`
    fn lookup(&self, key: &K) -> Result<V, Errno>;
    /// `updateMapWithFlags`
    fn update(&self, key: &K, value: &V, flags: u64) -> Result<(), Errno>;
    /// `deleteMap`
    fn delete(&self, key: &K) -> Result<(), Errno>;
    /// One element command (`BPF_MAP_LOOKUP_ELEM` or `BPF_MAP_LOOKUP_AND_DELETE_ELEM`): the
    /// operation `consumeMapElementWith` runs.
    fn command(&self, command: u32, key: &K, value: &mut V) -> Result<(), Errno>;
    /// `BPF_MAP_GET_NEXT_KEY` (the scan's per-key fallback).
    fn next_key(&self, current: Option<&K>, next: &mut K) -> Result<(), Errno>;
    /// cilium `BatchLookup` (the scan's batch path), as [`core_ebpf_maps::sys::batch_lookup`].
    fn batch_lookup(&self, cursor: &mut BatchCursor, keys: &mut [K], values: &mut [V]) -> (u32, Result<(), Errno>);
}

impl<K, V, M: ElemMap<K, V> + ?Sized> ElemMap<K, V> for Arc<M> {
    fn lookup(&self, key: &K) -> Result<V, Errno> {
        (**self).lookup(key)
    }
    fn update(&self, key: &K, value: &V, flags: u64) -> Result<(), Errno> {
        (**self).update(key, value, flags)
    }
    fn delete(&self, key: &K) -> Result<(), Errno> {
        (**self).delete(key)
    }
    fn command(&self, command: u32, key: &K, value: &mut V) -> Result<(), Errno> {
        (**self).command(command, key, value)
    }
    fn next_key(&self, current: Option<&K>, next: &mut K) -> Result<(), Errno> {
        (**self).next_key(current, next)
    }
    fn batch_lookup(&self, cursor: &mut BatchCursor, keys: &mut [K], values: &mut [V]) -> (u32, Result<(), Errno>) {
        (**self).batch_lookup(cursor, keys, values)
    }
}

pub type AssignMap = Box<dyn ElemMap<TcAssignKey, TcAssignValue>>;
pub type ClaimMap = Box<dyn ElemMap<TcAssignKey, TcAssignmentClaim>>;

/// map.go::consumeMapElement over an [`ElemMap`].
pub fn consume_element<K, V>(
    support: &CommandSupport,
    map: &dyn ElemMap<K, V>,
    key: &K,
    value: &mut V,
) -> Result<bool, Errno> {
    consume_map_element_with(support, |command| map.command(command, key, value))
}

/// The maps of a loaded TC object the assignment paths read (`b.runtime.maps`).
pub struct AssignmentMaps {
    /// `tc_assignment` (`flowStore.assignment.mapFD`)
    pub assignment: AssignMap,
    /// `tc_udp_lookup` (`flowStore.assignment.udpLookupFD`): the listener mirror, keyed with
    /// interface index 0.
    pub udp_lookup: AssignMap,
    /// `tc_assignment_claim`; `None` when the object has none (`b.runtime.maps[...] == nil`).
    pub claim: Option<ClaimMap>,
    /// The return-route store over `tc_return`; `None` when the object has no `tc_return` map
    /// (`SweepFlows` then fails closed on "sb_tc_return", tc_return.go:252-257).
    pub returns: Option<Box<dyn ReturnRouteSweep>>,
}

/// `b.runtime` plus `b.control.NetworkGeneration`.
struct Runtime {
    maps: AssignmentMaps,
    network_generation: u32,
}

/// The errors of the assignment calls, as upstream distinguishes them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssignmentError {
    /// `makeTCAssignKey`: "invalid TC eBPF assignment tuple"
    Invalid(String),
    /// `errBackendClosed` (EBADF)
    Closed,
    /// `ErrTCAssignmentNotFound` wrapping the kernel errno (ENOENT)
    NotFound(Errno),
    /// `ErrTCAssignmentStale` wrapping ENOENT: found, but of another network incarnation
    Stale,
    /// "TC assignment claim map is unavailable"
    ClaimUnavailable,
    /// Any other kernel errno, unwrapped
    Kernel(Errno),
}

impl AssignmentError {
    /// `errors.Is(err, unix.ENOENT)` and the like: the errno the error carries.
    pub fn errno(&self) -> Option<Errno> {
        match self {
            Self::NotFound(e) | Self::Kernel(e) => Some(*e),
            Self::Stale => Some(ENOENT),
            Self::Closed => Some(Errno(libc::EBADF)),
            Self::Invalid(_) | Self::ClaimUnavailable => None,
        }
    }
}

/// Go's `syscall.Errno.Error()` text (syscall_unix.go:110-118 over the linux/arm64 table
/// zerrors_linux_arm64.go:1633-1765), independent of the C library (musl words several errnos
/// differently, and has no "errno N" form).
pub fn errno_text(e: Errno) -> String {
    core_ebpf_probe::go_errno::go_errno_text(e.0 as i64)
}

impl fmt::Display for AssignmentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(m) => f.write_str(m),
            Self::Closed => f.write_str(&errno_text(Errno(libc::EBADF))),
            Self::NotFound(e) => write!(f, "TC eBPF assignment not found: {}", errno_text(*e)),
            Self::Stale => write!(f, "TC eBPF assignment is stale: {}", errno_text(ENOENT)),
            Self::ClaimUnavailable => f.write_str("TC assignment claim map is unavailable"),
            Self::Kernel(e) => f.write_str(&errno_text(*e)),
        }
    }
}

impl std::error::Error for AssignmentError {}

/// tc_assignment.go:151 `tcReleasedAssignment`: an incarnation its session released.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReleasedAssignment {
    pub key: TcAssignKey,
    pub generation: u64,
    pub released_ns: u64,
}

impl Released for ReleasedAssignment {
    fn released_at(&self) -> u64 {
        self.released_ns
    }
}

/// cgroup_socket.go:490 `monotonicNowNS`: CLOCK_MONOTONIC (the clock of `bpf_ktime_get_ns`), 0 on
/// error.
pub fn monotonic_now_ns() -> u64 {
    let mut now = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: `now` is a valid timespec for the call.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) } != 0 {
        return 0;
    }
    (now.tv_sec as u64).wrapping_mul(1_000_000_000).wrapping_add(now.tv_nsec as u64)
}

/// tc_assignment.go:65 `TCAssignment.hasMirror`
pub fn has_mirror(value: &TcAssignValue, protocol: u8) -> bool {
    protocol == PROTOCOL_UDP && value.path & PATH_NO_MIRROR == 0
}

/// The held sweep lock (`sweepAccess`), see [`TcAssignmentStore::lock_sweep`].
pub struct SweepGuard<'a>(std::sync::MutexGuard<'a, SweepState>);

/// The store's `access` held by [`crate::backend::TcBackend::close`].
pub(crate) struct CloseGuard<'a>(std::sync::RwLockWriteGuard<'a, Option<Runtime>>);

/// tc_assignment.go:135 `tcAssignmentStore` with the parts of `TCBackend` its calls guard.
pub struct TcAssignmentStore {
    /// `b.access` over `b.runtime` and `b.control.NetworkGeneration`
    access: RwLock<Option<Runtime>>,
    /// `capacity`: the assignment map's max entries (the release queue's limit)
    capacity: u32,
    /// `consumeMode`
    consume: CommandSupport,
    /// `removeAccess`: held while a record is out of its map to be checked
    remove_access: Mutex<()>,
    /// `releaseAccess` + the embedded `tcReleaseQueue`
    release: Mutex<ReleaseQueue<ReleasedAssignment>>,
    /// `sweepAccess` with what it guards (`sweepRemoved`, `sweepScratch`, `candidates`)
    sweep: Mutex<SweepState>,
    /// `monotonicNowNS` ([`monotonic_now_ns`]; tests inject another through `with_clock`)
    clock: fn() -> u64,
}

impl TcAssignmentStore {
    pub fn new(maps: AssignmentMaps, capacity: u32, network_generation: u32) -> Self {
        Self::build(maps, capacity, network_generation, monotonic_now_ns)
    }

    /// [`new`](Self::new) on an injected clock in place of `monotonicNowNS`
    /// (cgroup_socket.go:490) for deterministic tests; the store's behaviour is the same, only
    /// where "now" comes from differs. Test-only: compiled for `cfg(test)`, so no product build
    /// exposes it (no integration test in this crate needs it; add a `test-clock` feature like
    /// core-ebpf-udp-nat's when one does).
    #[cfg(test)]
    pub fn with_clock(maps: AssignmentMaps, capacity: u32, network_generation: u32, clock: fn() -> u64) -> Self {
        Self::build(maps, capacity, network_generation, clock)
    }

    fn build(maps: AssignmentMaps, capacity: u32, network_generation: u32, clock: fn() -> u64) -> Self {
        Self {
            access: RwLock::new(Some(Runtime { maps, network_generation })),
            capacity,
            consume: CommandSupport::new(),
            remove_access: Mutex::new(()),
            release: Mutex::new(ReleaseQueue::new()),
            sweep: Mutex::new(SweepState::new()),
            clock,
        }
    }

    /// `consumeMode` (its selection is `tcp_assignment_consume` in the diagnostics).
    pub fn consume_support(&self) -> &CommandSupport {
        &self.consume
    }

    pub fn capacity(&self) -> u32 {
        self.capacity
    }

    /// `sweepScratch.lookupSupport` (selection.go:122 `assignment_batch`). Upstream reads an
    /// atomic; here the scratch sits under the sweep lock, taken briefly. Callers holding the
    /// backend's `access` must not call it (the lock order is sweep → access, tc.go:1454-1462).
    pub fn assignment_batch_mode(&self) -> core_ebpf_maps::SupportMode {
        self.sweep.lock().unwrap_or_else(|e| e.into_inner()).lookup_mode()
    }

    /// tc.go:766 `TCBackend.SetNetworkGeneration` with the store's copy of the generation (X3); a
    /// closed store is EBADF first, writing nothing (map.go:424-427):
    /// under the store's write lock (`b.access.Lock()`), `control` normalizes the value, checks it
    /// is usable and writes `tc_control`, rolling itself back on a failed write (tc.go:796-800);
    /// only after the write succeeded does the store take the new value, so a lookup or a sweep
    /// never sees a generation the kernel does not have, and a failure leaves both unchanged.
    pub fn set_network_generation_with(
        &self,
        control: &mut TcControlState,
        writer: &mut dyn ControlWriter,
        generation: u32,
    ) -> Result<(), TcError> {
        let mut guard = self.access.write().unwrap_or_else(|e| e.into_inner());
        // requireUsableLocked (tc.go:770 → map.go:424-427): `b.runtime == nil` is EBADF before the
        // rebuild marker and before anything is written; the store's runtime is that runtime.
        if guard.is_none() {
            return Err(TcError::closed());
        }
        control.set_network_generation(writer, generation)?;
        if let Some(rt) = guard.as_mut() {
            rt.network_generation = control.control().network_generation;
        }
        Ok(())
    }

    /// `b.control.NetworkGeneration = generation` under `b.access`, as given (the tests' direct
    /// struct writes); the backend goes through [`Self::set_network_generation_with`].
    #[cfg(test)]
    pub(crate) fn set_network_generation(&self, generation: u32) {
        if let Some(rt) = self.access.write().unwrap_or_else(|e| e.into_inner()).as_mut() {
            rt.network_generation = generation;
        }
    }

    /// `b.runtime = nil` + `b.flowStore.reset()` under `b.access` (tc.go:1471-1473): every later
    /// call answers [`AssignmentError::Closed`]; the consume mode forgets the kernel's answer, the
    /// released-assignment queue is emptied (tc_flow_store.go:22, 26-28) and the return-route
    /// state reset (31-38). Locks in Close's order (tc.go:1457-1461): the sweep, then `access`
    /// (the order the sweep itself takes them).
    pub fn close(&self) {
        let mut sweep = self.lock_sweep();
        self.close_with_sweep(&mut sweep);
    }

    /// tc.go:1457 `b.flowStore.assignment.sweepAccess.Lock()`, for a caller that takes its own
    /// locks between this one and the store's `access` ([`crate::backend::TcBackend::close`]).
    pub fn lock_sweep(&self) -> SweepGuard<'_> {
        SweepGuard(self.sweep.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// [`Self::close`] with the sweep lock already held.
    pub fn close_with_sweep(&self, sweep: &mut SweepGuard<'_>) {
        let guard = self.lock_for_close();
        self.close_locked(guard, sweep);
    }

    /// tc.go:1459-1462: the flow store's `access` (and with it the return-route state, which is
    /// only reached through it) taken by Close before it touches the object, so no lookup, release
    /// or return-route call is in flight while the object's maps are closed.
    pub(crate) fn lock_for_close(&self) -> CloseGuard<'_> {
        CloseGuard(self.access.write().unwrap_or_else(|e| e.into_inner()))
    }

    /// tc.go:1473 `flowStore.reset()` under the locks Close holds.
    pub(crate) fn close_locked(&self, mut guard: CloseGuard<'_>, sweep: &mut SweepGuard<'_>) {
        if let Some(rt) = guard.0.take() {
            if let Some(returns) = rt.maps.returns.as_deref() {
                returns.reset();
            }
        }
        self.consume.reset();
        *self.release.lock().unwrap_or_else(|e| e.into_inner()) = ReleaseQueue::new();
        // tc_flow_store.go:23-25 (sweepRemoved, sweepScratch, candidates)
        *sweep.0 = SweepState::new();
    }

    pub fn released_pending(&self) -> usize {
        self.release.lock().unwrap_or_else(|e| e.into_inner()).pending()
    }

    /// tc_assignment.go:186 `TCBackend.LookupAssignment`: `remove` atomically consumes a TCP
    /// record (a kernel without LOOKUP_AND_DELETE keeps it for maintenance); a removing lookup of
    /// another protocol deletes the record and, for UDP with a mirror, the listener mirror after
    /// the generation check. A released record of the current incarnation is still found.
    pub fn lookup_assignment(
        &self,
        protocol: u8,
        source: SocketAddr,
        destination: SocketAddr,
        interface_index: u32,
        remove: bool,
    ) -> Result<TcAssignValue, AssignmentError> {
        let key =
            make_tc_assign_key(protocol, source, destination, interface_index).map_err(AssignmentError::Invalid)?;
        let guard = self.access.read().unwrap_or_else(|e| e.into_inner());
        let rt = guard.as_ref().ok_or(AssignmentError::Closed)?;
        let mut assignment = TcAssignValue::default();
        let result = if remove && protocol == PROTOCOL_TCP {
            consume_element(&self.consume, rt.maps.assignment.as_ref(), &key, &mut assignment).map(|_| ())
        } else {
            match rt.maps.assignment.lookup(&key) {
                Ok(v) => {
                    assignment = v;
                    Ok(())
                }
                Err(e) if e == ENOENT => self.lookup_unsettled(rt, &key, &mut assignment),
                Err(e) => Err(e),
            }
        };
        if let Err(e) = result {
            if e == ENOENT {
                return Err(AssignmentError::NotFound(e));
            }
            return Err(AssignmentError::Kernel(e));
        }
        // A released record still describes datagrams delivered before its close.
        assignment.network_generation &= NETWORK_GENERATION_MASK;
        if assignment.network_generation != rt.network_generation {
            return Err(AssignmentError::Stale);
        }
        if remove && protocol != PROTOCOL_TCP {
            let _ = rt.maps.assignment.delete(&key);
            if has_mirror(&assignment, protocol) {
                let mut lookup_key = key;
                lookup_key.interface_index = 0;
                let _ = rt.maps.udp_lookup.delete(&lookup_key);
            }
        }
        assignment.path &= !PATH_NO_MIRROR;
        Ok(assignment)
    }

    /// tc_assignment.go:233 `lookupUnsettledAssignment`: waits for a removal in progress, then
    /// looks again while a publisher holds the claim (at most [`ASSIGNMENT_PUBLISH_CHECKS`] times,
    /// [`ASSIGNMENT_PUBLISH_INTERVAL`] apart). The claim is read first: once it is gone, the record
    /// is final.
    fn lookup_unsettled(&self, rt: &Runtime, key: &TcAssignKey, assignment: &mut TcAssignValue) -> Result<(), Errno> {
        drop(self.remove_access.lock().unwrap_or_else(|e| e.into_inner()));
        for _ in 0..ASSIGNMENT_PUBLISH_CHECKS {
            let publishing = rt
                .maps
                .claim
                .as_ref()
                .is_some_and(|claims| claims.lookup(key).is_ok_and(|c| c.state == ASSIGNMENT_CLAIM_PUBLISH));
            let result = rt.maps.assignment.lookup(key).map(|v| *assignment = v);
            if !publishing || result != Err(ENOENT) {
                return result;
            }
            std::thread::sleep(ASSIGNMENT_PUBLISH_INTERVAL);
        }
        Err(ENOENT)
    }

    /// tc_assignment.go:261 `TCBackend.RemoveAssignmentIfMatch`: marks the record released when it
    /// is still `expected`'s incarnation, fenced by a retirement claim between the first lookup and
    /// the release, and queues it for maintenance. `Ok(false)` for a missing, changed or claimed
    /// record.
    pub fn remove_assignment_if_match(
        &self,
        protocol: u8,
        source: SocketAddr,
        destination: SocketAddr,
        interface_index: u32,
        expected: TcAssignValue,
    ) -> Result<bool, AssignmentError> {
        let key =
            make_tc_assign_key(protocol, source, destination, interface_index).map_err(AssignmentError::Invalid)?;
        let guard = self.access.read().unwrap_or_else(|e| e.into_inner());
        let rt = guard.as_ref().ok_or(AssignmentError::Closed)?;
        let current = match rt.maps.assignment.lookup(&key) {
            Ok(v) => v,
            Err(e) if e == ENOENT => return Ok(false),
            Err(e) => return Err(AssignmentError::Kernel(e)),
        };
        if !same_tc_assignment(current, expected) {
            return Ok(false);
        }
        let claims = rt.maps.claim.as_ref().ok_or(AssignmentError::ClaimUnavailable)?;
        let claim = TcAssignmentClaim {
            socket_cookie: current.socket_cookie,
            generation: current.generation,
            state: ASSIGNMENT_CLAIM_RETIRE,
            reserved: 0,
        };
        match claims.update(&key, &claim, BPF_NOEXIST) {
            Ok(()) => {}
            Err(e) if e.0 == libc::EEXIST => return Ok(false),
            Err(e) => return Err(AssignmentError::Kernel(e)),
        }
        // `defer deleteMap(claimMap.FD(), &key)`
        let result = self.release_fenced(rt, &key, expected);
        let _ = claims.delete(&key);
        result
    }

    /// tc_assignment.go:293-315, under the retirement claim.
    fn release_fenced(
        &self,
        rt: &Runtime,
        key: &TcAssignKey,
        expected: TcAssignValue,
    ) -> Result<bool, AssignmentError> {
        let mut fenced = match rt.maps.assignment.lookup(key) {
            Ok(v) => v,
            Err(e) if e == ENOENT => return Ok(false),
            Err(e) => return Err(AssignmentError::Kernel(e)),
        };
        if !same_tc_assignment(fenced, expected) {
            return Ok(false);
        }
        fenced.network_generation |= ASSIGNMENT_RELEASED;
        fenced.last_seen_ns = (self.clock)();
        match rt.maps.assignment.update(key, &fenced, BPF_EXIST) {
            Ok(()) => {}
            Err(e) if e == ENOENT => return Ok(false),
            Err(e) => return Err(AssignmentError::Kernel(e)),
        }
        self.release.lock().unwrap_or_else(|e| e.into_inner()).queue(
            ReleasedAssignment { key: *key, generation: fenced.generation, released_ns: fenced.last_seen_ns },
            self.capacity,
        );
        Ok(true)
    }
}

// The sweep's record removal (tc_assignment.go:342-527). Each runs, as upstream, with `b.access`
// read-held (`rt` is the runtime under that guard) and, from `SweepFlows`, the sweep lock.
impl TcAssignmentStore {
    /// tc_assignment.go:344 `removeReclaimableAssignment`: deletes `candidate` unless its record is
    /// gone (missing), changed since the scan found it (superseded: another generation or
    /// identity), or used since (in flight, decided by [`Self::remove_current_assignment`]).
    fn remove_reclaimable_assignment(
        &self,
        rt: &Runtime,
        claims: &dyn ElemMap<TcAssignKey, TcAssignmentClaim>,
        candidate: &AssignmentSweepEntry,
        stale_before: u64,
        released_before: u64,
        result: &mut TcFlowSweepResult,
    ) -> Result<bool, Errno> {
        let current = match rt.maps.assignment.lookup(&candidate.key) {
            Ok(v) => v,
            Err(e) if e == ENOENT => {
                result.missing += 1;
                return Ok(false);
            }
            Err(e) => {
                result.failure = FAILURE_LOOKUP;
                return Err(e);
            }
        };
        if current.generation != candidate.value.generation || !same_tc_assignment(current, candidate.value) {
            result.superseded += 1;
            return Ok(false);
        }
        self.remove_current_assignment(rt, claims, &candidate.key, current, stale_before, released_before, result)
    }

    /// tc_assignment.go:364 `removeCurrentAssignment`: removes a record that was just read, if it
    /// is still reclaimable. With an atomic removal (the consume mode is not unsupported) a record
    /// under any claim is in flight, and [`Self::take_assignment`] removes it without a claim; when
    /// that is not handled, or without the command, a retirement claim fences the record (a packet
    /// meanwhile is delivered but cannot publish), the fenced re-read must match `current` with
    /// its release mark and still be reclaimable, and the record, its mirror and the claim are
    /// deleted. Every exit after the claim was written deletes it.
    #[allow(clippy::too_many_arguments)]
    fn remove_current_assignment(
        &self,
        rt: &Runtime,
        claims: &dyn ElemMap<TcAssignKey, TcAssignmentClaim>,
        key: &TcAssignKey,
        current: TcAssignValue,
        stale_before: u64,
        released_before: u64,
        result: &mut TcFlowSweepResult,
    ) -> Result<bool, Errno> {
        let generation = rt.network_generation;
        if !assignment_reclaimable(&current, generation, stale_before, released_before) {
            result.in_flight += 1;
            return Ok(false);
        }
        if self.consume.mode() != SupportMode::Unsupported {
            // Any claim, publish or retire; a lookup error counts as no claim, as upstream.
            if claims.lookup(key).is_ok() {
                result.in_flight += 1;
                return Ok(false);
            }
            if let Some(out) = self.take_assignment(rt, key, current, stale_before, released_before, result) {
                return out;
            }
        }
        let claim = TcAssignmentClaim {
            socket_cookie: current.socket_cookie,
            generation: current.generation,
            state: ASSIGNMENT_CLAIM_RETIRE,
            reserved: 0,
        };
        match claims.update(key, &claim, BPF_NOEXIST) {
            Ok(()) => {}
            Err(e) if e.0 == libc::EEXIST => {
                result.in_flight += 1;
                return Ok(false);
            }
            Err(e) => {
                // Go classifies a failed claim write as a lookup failure.
                result.failure = FAILURE_LOOKUP;
                return Err(e);
            }
        }
        let fenced = match rt.maps.assignment.lookup(key) {
            Ok(v) => v,
            Err(e) => {
                let _ = claims.delete(key);
                if e == ENOENT {
                    result.missing += 1;
                    return Ok(false);
                }
                result.failure = FAILURE_LOOKUP;
                return Err(e);
            }
        };
        // The release mark is part of this check: a packet that republished a released record
        // cleared it with a new generation.
        if !same_tc_assignment(fenced, current)
            || fenced.network_generation != current.network_generation
            || !assignment_reclaimable(&fenced, generation, stale_before, released_before)
        {
            let _ = claims.delete(key);
            result.in_flight += 1;
            return Ok(false);
        }
        match rt.maps.assignment.delete(key) {
            Err(e) if e != ENOENT => {
                let _ = claims.delete(key);
                result.failure = FAILURE_DELETE;
                return Err(e);
            }
            _ => {}
        }
        if has_mirror(&fenced, key.protocol) {
            let mut lookup_key = *key;
            lookup_key.interface_index = 0;
            let _ = rt.maps.udp_lookup.delete(&lookup_key);
        }
        let _ = claims.delete(key);
        result.removed += 1;
        Ok(true)
    }

    /// tc_assignment.go:480 `reclaimReleasedAssignments`: removes, in release order, the released
    /// records whose grace has passed, at most `budget` queue entries per pass (a skipped entry
    /// counts). An entry whose record is gone, was republished (another generation) or lost its
    /// release mark is dropped; one still in flight is dropped too (the scan reclaims it later).
    /// Returns whether due entries remain after the budget. On success the queue's pending count
    /// and oldest deadline go into `result` (`recordReleased`); an error returns before that.
    #[allow(clippy::too_many_arguments)]
    fn reclaim_released_assignments(
        &self,
        rt: &Runtime,
        claims: &dyn ElemMap<TcAssignKey, TcAssignmentClaim>,
        now: u64,
        stale_before: u64,
        released_before: u64,
        grace: Duration,
        budget: u32,
        result: &mut TcFlowSweepResult,
    ) -> Result<bool, Errno> {
        // Go: uint64(grace) of a positive time.Duration.
        let grace = grace.as_nanos() as u64;
        let mut due = false;
        let mut processed: u32 = 0;
        loop {
            let entry = {
                let mut queue = self.release.lock().unwrap_or_else(|e| e.into_inner());
                if processed >= budget {
                    due = queue.due(now, grace);
                    break;
                }
                queue.next_due(now, grace)
            };
            let Some(entry) = entry else { break };
            // Go counts in the loop's post statement, so a `continue` counts too.
            processed += 1;
            let current = match rt.maps.assignment.lookup(&entry.key) {
                Ok(v) => v,
                Err(e) if e == ENOENT => continue,
                Err(e) => {
                    result.failure = FAILURE_LOOKUP;
                    return Err(e);
                }
            };
            // A packet that republished the record gave it a new generation and a session of its
            // own.
            if current.generation != entry.generation || current.network_generation & ASSIGNMENT_RELEASED == 0 {
                continue;
            }
            self.remove_current_assignment(rt, claims, &entry.key, current, stale_before, released_before, result)?;
        }
        let queue = self.release.lock().unwrap_or_else(|e| e.into_inner());
        result.record_released(queue.pending(), queue.oldest_due(now, grace));
        Ok(due)
    }

    /// tc_assignment.go:518 `releasedGraces`: how long released return routes and assignments stay,
    /// each shortened when its own queue is busy against the assignment map's capacity.
    ///
    /// Decision: the return store's pending count comes in as `return_pending`. Reference:
    /// tc_assignment.go:518-527 reads it under `returns.access` and lets go before it takes
    /// `releaseAccess`; the two locks never nest, so a count read just before is the same
    /// observation. Reason: the return-route store (`tc_return.go`) is not ported yet; `SweepFlows`
    /// passes it from there.
    pub fn released_graces(&self, return_pending: usize) -> (Duration, Duration) {
        let returns = tc_release_grace(RELEASED_RETURN_GRACE, return_pending, self.capacity);
        let pending = self.release.lock().unwrap_or_else(|e| e.into_inner()).pending();
        (returns, tc_release_grace(RELEASED_ASSIGNMENT_GRACE, pending, self.capacity))
    }

    /// tc_assignment.go:429 `takeAssignment`: takes the record and its listener mirror out of their
    /// maps (LOOKUP_AND_DELETE, no claim, so a packet is never kept from publishing) and puts back
    /// what a packet published since `current` was read. `None` is Go's `handled == false`: the
    /// kernel cannot take it (the consume fell back to a lookup that found the record). A handled
    /// error never removed anything (Go returns `removed == false` with every error).
    fn take_assignment(
        &self,
        rt: &Runtime,
        key: &TcAssignKey,
        current: TcAssignValue,
        stale_before: u64,
        released_before: u64,
        result: &mut TcFlowSweepResult,
    ) -> Option<Result<bool, Errno>> {
        let _removing = self.remove_access.lock().unwrap_or_else(|e| e.into_inner());
        let mut taken = TcAssignValue::default();
        match consume_element(&self.consume, rt.maps.assignment.as_ref(), key, &mut taken) {
            Err(e) if e == ENOENT => {
                result.missing += 1;
                return Some(Ok(false));
            }
            Err(e) => {
                result.failure = FAILURE_DELETE;
                return Some(Err(e));
            }
            Ok(false) => return None,
            Ok(true) => {}
        }
        if !same_tc_assignment(taken, current)
            || taken.network_generation != current.network_generation
            || !assignment_reclaimable(&taken, rt.network_generation, stale_before, released_before)
        {
            result.in_flight += 1;
            return Some(restore_assignment(rt.maps.assignment.as_ref(), key, &taken, result).map(|()| false));
        }
        if has_mirror(&taken, key.protocol) {
            let mut mirror_key = *key;
            mirror_key.interface_index = 0;
            let mut mirror = TcAssignValue::default();
            // Go ignores the error of the mirror's consume.
            if consume_element(&self.consume, rt.maps.udp_lookup.as_ref(), &mirror_key, &mut mirror) == Ok(true)
                && mirror.generation != taken.generation
            {
                // The mirror is published first; its record follows.
                if let Err(e) = restore_assignment(rt.maps.udp_lookup.as_ref(), &mirror_key, &mirror, result) {
                    return Some(Err(e));
                }
            }
        }
        result.removed += 1;
        Some(Ok(true))
    }
}

/// tc_assignment.go:125 `tcAssignmentSweepEntry`: a record the scan found reclaimable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AssignmentSweepEntry {
    key: TcAssignKey,
    value: TcAssignValue,
}

/// tc_assignment.go:468 `restoreAssignment`: puts back a record that was taken (BPF_NOEXIST),
/// unless a packet already published another (EEXIST is success); any other error is a delete
/// failure.
fn restore_assignment(
    map: &dyn ElemMap<TcAssignKey, TcAssignValue>,
    key: &TcAssignKey,
    value: &TcAssignValue,
    result: &mut TcFlowSweepResult,
) -> Result<(), Errno> {
    match map.update(key, value, BPF_NOEXIST) {
        Err(e) if e.0 != libc::EEXIST => {
            result.failure = FAILURE_DELETE;
            Err(e)
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
#[path = "assignment_store_tests.rs"]
pub(crate) mod tests;

#[cfg(test)]
#[path = "assignment_sweep_tests.rs"]
mod sweep_tests;

#[cfg(test)]
#[path = "flow_sweep_tests.rs"]
mod flow_sweep_tests;

#[cfg(test)]
#[path = "tc_return_tests.rs"]
mod tc_return_tests;
