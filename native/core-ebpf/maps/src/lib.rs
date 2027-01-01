//! core-ebpf-maps: raw BPF map operations shared by the eBPF runtimes.
//!
//! Ported from reF1nd/sing-ebpf @ c897f17c110c `internal/core/map.go`:
//! `mapOperation`, `lookupMap`, `updateMap`, `updateMapWithFlags`, `deleteMap`,
//! `consumeMapElement` / `consumeMapElementWith`, `mapLookupAndDeleteUnavailable`,
//! `updateMapBatch` / `updateMapBatchChunk`, `deleteMapBatch` / `deleteMapBatchChunk`,
//! `mapBatchUnsupportedError`, `mapBatchSupport`, `mapScanScratch::{scan, scanBatch,
//! completeBatchScan, scanFallback, completeFallbackScan, resetFallbackScan}`, `mapScanResult`,
//! and `selection.go::mapBatchSupport.selection`. The cilium/ebpf `Map.BatchLookup`,
//! `BatchUpdate` and `BatchDelete` it calls are the `BPF_MAP_*_BATCH` commands here
//! ([`sys`]); cilium's `ErrKeyNotExist` is `ENOENT`.
//!
//! Keys and values are plain fixed-layout types ([`Plain`]); a slice of them is passed to the
//! kernel as one contiguous buffer, as Go passes `[]K`.

pub mod sys;

use std::collections::HashSet;
use std::hash::Hash;
use std::sync::atomic::{AtomicI32, Ordering};

pub use sys::{Errno, MapFd};

/// map.go::mapBatchMaxEntries
pub const MAP_BATCH_MAX_ENTRIES: u32 = 1024;

/// map.go::linuxErrnoNotSupported — ENOTSUPP, returned directly by some Android kernels.
pub const LINUX_ERRNO_NOT_SUPPORTED: i32 = 524;

/// map.go::errBackendClosed (`syscall.EBADF`)
pub const ERR_BACKEND_CLOSED: Errno = Errno(libc::EBADF);

/// A fixed-layout key or value the kernel reads and writes byte for byte.
///
/// # Safety
/// The type must have no padding the kernel could leave uninitialised and no invalid bit
/// patterns (integers, byte arrays and `#[repr(C)]` structs of them).
pub unsafe trait Plain: Copy + Default + 'static {}

unsafe impl Plain for u8 {}
unsafe impl Plain for u16 {}
unsafe impl Plain for u32 {}
unsafe impl Plain for u64 {}
unsafe impl Plain for i32 {}
unsafe impl Plain for i64 {}
unsafe impl<const N: usize> Plain for [u8; N] where [u8; N]: Default {}

const MODE_UNKNOWN: i32 = 0;
const MODE_SUPPORTED: i32 = 1;
const MODE_UNSUPPORTED: i32 = 2;

/// map.go::mapBatchSupport / mapLookupAndDelete* — the tri-state result of the actual command,
/// not a kernel-version guess: unknown until a command answered, then supported or unsupported.
#[derive(Debug, Default)]
pub struct CommandSupport {
    mode: AtomicI32,
}

/// The state of a [`CommandSupport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupportMode {
    Unknown,
    Supported,
    Unsupported,
}

impl CommandSupport {
    pub const fn new() -> Self {
        Self { mode: AtomicI32::new(MODE_UNKNOWN) }
    }

    /// `mode.Store(...Unknown)`: forget what the kernel answered (a store reset).
    pub fn reset(&self) {
        self.mode.store(MODE_UNKNOWN, Ordering::Release);
    }

    pub fn mode(&self) -> SupportMode {
        match self.mode.load(Ordering::Acquire) {
            MODE_SUPPORTED => SupportMode::Supported,
            MODE_UNSUPPORTED => SupportMode::Unsupported,
            _ => SupportMode::Unknown,
        }
    }

    fn mark_supported(&self) {
        let _ = self.mode.compare_exchange(MODE_UNKNOWN, MODE_SUPPORTED, Ordering::AcqRel, Ordering::Acquire);
    }

    /// `mode.Store(mapBatchUnsupported)`: also how a test forces the per-key path.
    pub fn mark_unsupported(&self) {
        self.mode.store(MODE_UNSUPPORTED, Ordering::Release);
    }

    fn unsupported(&self) -> bool {
        self.mode() == SupportMode::Unsupported
    }

    /// selection.go::mapBatchSupport.selection — requested "batch"; verified once the command
    /// answered; after a fallback the selected backend is "per_key" with one rejection of "batch"
    /// (reason "batch_unavailable").
    pub fn selection(&self) -> BatchSelection {
        match self.mode() {
            SupportMode::Unknown => BatchSelection { verified: false, selected: "", rejected: None },
            SupportMode::Supported => BatchSelection { verified: true, selected: "batch", rejected: None },
            SupportMode::Unsupported => {
                BatchSelection { verified: true, selected: "per_key", rejected: Some(("batch", "batch_unavailable")) }
            }
        }
    }
}

/// The parts of sing-ebpf `BackendSelection` a batch operation reports (stage "operation").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchSelection {
    pub verified: bool,
    pub selected: &'static str,
    /// The one fallback attempt: (candidate, reason).
    pub rejected: Option<(&'static str, &'static str)>,
}

/// map.go::mapBatchUnsupportedError (cilium's ErrNotSupported surfaces as one of these errnos).
pub fn map_batch_unsupported_error(err: Errno) -> bool {
    matches!(err.0, libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP | LINUX_ERRNO_NOT_SUPPORTED)
}

/// map.go::mapLookupAndDeleteUnavailable
pub fn map_lookup_and_delete_unavailable(err: Errno) -> bool {
    matches!(err.0, libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP | LINUX_ERRNO_NOT_SUPPORTED)
}

/// map.go::consumeMapElementWith — LOOKUP_AND_DELETE when the kernel has it; otherwise a plain
/// lookup that leaves the value for bounded cleanup (a lookup followed by delete could remove a
/// concurrent publisher's newer value). `Ok(true)` only when the element was consumed.
pub fn consume_map_element_with(
    support: &CommandSupport,
    mut operation: impl FnMut(u32) -> Result<(), Errno>,
) -> Result<bool, Errno> {
    let mode = support.mode();
    if mode != SupportMode::Unsupported {
        match operation(sys::BPF_MAP_LOOKUP_AND_DELETE_ELEM) {
            Ok(()) => {
                support.mark_supported();
                return Ok(true);
            }
            Err(e) if e.0 == libc::ENOENT => {
                support.mark_supported();
                return Err(e);
            }
            Err(e) if !map_lookup_and_delete_unavailable(e) => return Err(e),
            Err(_) => support.mark_unsupported(),
        }
    }
    operation(sys::BPF_MAP_LOOKUP_ELEM).map(|()| false)
}

/// map.go::consumeMapElement
pub fn consume_map_element<K: Plain, V: Plain>(
    support: &CommandSupport,
    map: &MapFd,
    key: &K,
    value: &mut V,
) -> Result<bool, Errno> {
    let value: *mut V = value;
    consume_map_element_with(support, |command| {
        // SAFETY: key and value are Plain and live across the call.
        unsafe { sys::map_operation(command, map.raw(), (key as *const K).cast(), value.cast(), 0) }
    })
}

/// map.go::updateMapBatch — chunks of at most [`MAP_BATCH_MAX_ENTRIES`]; returns how many entries
/// were written (also on error).
pub fn update_map_batch<K: Plain, V: Plain>(
    map: Option<&MapFd>,
    keys: &[K],
    values: &[V],
    flags: u64,
    support: &CommandSupport,
) -> (u32, Result<(), Errno>) {
    let Some(map) = map else {
        return (0, Err(ERR_BACKEND_CLOSED));
    };
    if keys.len() != values.len() {
        return (0, Err(Errno(libc::EINVAL)));
    }
    let mut total = 0usize;
    while total < keys.len() {
        let end = total + (keys.len() - total).min(MAP_BATCH_MAX_ENTRIES as usize);
        let (processed, result) = update_map_batch_chunk(
            |k, v| sys::batch_update(map, k, v, flags),
            |k, v| map.update(k, v, flags),
            &keys[total..end],
            &values[total..end],
            support,
        );
        total += processed as usize;
        if result.is_err() {
            return (total as u32, result);
        }
    }
    (total as u32, Ok(()))
}

/// map.go::updateMapBatchChunk with the batch command and the per-entry update injected.
pub fn update_map_batch_chunk<K, V>(
    batch: impl FnOnce(&[K], &[V]) -> (u32, Result<(), Errno>),
    mut single: impl FnMut(&K, &V) -> Result<(), Errno>,
    keys: &[K],
    values: &[V],
    support: &CommandSupport,
) -> (u32, Result<(), Errno>) {
    if !support.unsupported() {
        let (processed, result) = batch(keys, values);
        match result {
            Ok(()) => {
                if processed as usize != keys.len() {
                    return (processed, Err(Errno(libc::EIO)));
                }
                support.mark_supported();
                return (processed, Ok(()));
            }
            Err(e) if !map_batch_unsupported_error(e) => return (processed, Err(e)),
            Err(_) => support.mark_unsupported(),
        }
    }
    for (index, (k, v)) in keys.iter().zip(values).enumerate() {
        if let Err(e) = single(k, v) {
            return (index as u32, Err(e));
        }
    }
    (keys.len() as u32, Ok(()))
}

/// map.go::deleteMapBatch
pub fn delete_map_batch<K: Plain>(
    map: Option<&MapFd>,
    keys: &[K],
    support: &CommandSupport,
) -> (u32, Result<(), Errno>) {
    let Some(map) = map else {
        return (0, Err(ERR_BACKEND_CLOSED));
    };
    let mut total = 0usize;
    while total < keys.len() {
        let end = total + (keys.len() - total).min(MAP_BATCH_MAX_ENTRIES as usize);
        let (processed, result) =
            delete_map_batch_chunk(|k| sys::batch_delete(map, k), |k| map.delete(k), &keys[total..end], support);
        total += processed as usize;
        if result.is_err() {
            return (total as u32, result);
        }
    }
    (total as u32, Ok(()))
}

/// map.go::deleteMapBatchChunk with the batch command and the per-entry delete injected.
pub fn delete_map_batch_chunk<K>(
    batch: impl FnOnce(&[K]) -> (u32, Result<(), Errno>),
    mut single: impl FnMut(&K) -> Result<(), Errno>,
    keys: &[K],
    support: &CommandSupport,
) -> (u32, Result<(), Errno>) {
    if !support.unsupported() {
        let (processed, result) = batch(keys);
        match result {
            Ok(()) => {
                if processed as usize != keys.len() {
                    return (processed, Err(Errno(libc::EIO)));
                }
                support.mark_supported();
                return (processed, Ok(()));
            }
            Err(e) if !map_batch_unsupported_error(e) => return (processed, Err(e)),
            Err(_) => support.mark_unsupported(),
        }
    }
    for (index, k) in keys.iter().enumerate() {
        if let Err(e) = single(k) {
            return (index as u32, Err(e));
        }
    }
    (keys.len() as u32, Ok(()))
}

/// map.go::mapScanResult
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MapScanResult {
    /// Traversal restarted after switching from batch to per-key lookup.
    pub restarted: bool,
    pub scanned: u32,
    pub entries: u32,
    pub complete: bool,
}

/// cilium `MapBatchCursor`: the kernel's opaque batch token, kept between calls.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BatchCursor {
    /// None before the first call (`in_batch = NULL`).
    pub token: Option<Vec<u8>>,
}

/// map.go::mapScanScratch — a bounded, resumable scan: `BPF_MAP_LOOKUP_BATCH` by budget with a
/// cursor, falling back for good to `GET_NEXT_KEY` iteration when the kernel lacks batch lookup or
/// a hash bucket exceeds the budget (`ENOSPC`).
#[derive(Debug, Default)]
pub struct MapScanScratch<K, V> {
    pub lookup_support: CommandSupport,
    batch_cursor: BatchCursor,
    batch_entries: u32,
    restart_pending: bool,
    keys: Vec<K>,
    values: Vec<V>,
    seen: HashSet<K>,
    cursor: Option<K>,
    fallback_active: bool,
}

/// The three map commands a [`MapScanScratch`] scan runs (cilium `BatchLookup`, `NextKey` and
/// `Lookup`), so the scan of `map.go::mapScanScratch.scan` runs over any map: a [`MapFd`], a typed
/// wrapper or an in-memory test map.
pub trait ScanSource<K, V> {
    /// cilium `Map.BatchLookup(cursor, keys, values, nil)`, as [`sys::batch_lookup`].
    fn batch_lookup(&self, cursor: &mut BatchCursor, keys: &mut [K], values: &mut [V]) -> (u32, Result<(), Errno>);
    /// `BPF_MAP_GET_NEXT_KEY`
    fn next_key(&self, current: Option<&K>, next: &mut K) -> Result<(), Errno>;
    /// `BPF_MAP_LOOKUP_ELEM`
    fn lookup(&self, key: &K, value: &mut V) -> Result<(), Errno>;
}

impl<K: Plain, V: Plain> ScanSource<K, V> for MapFd {
    fn batch_lookup(&self, cursor: &mut BatchCursor, keys: &mut [K], values: &mut [V]) -> (u32, Result<(), Errno>) {
        sys::batch_lookup(self, cursor, keys, values)
    }
    fn next_key(&self, current: Option<&K>, next: &mut K) -> Result<(), Errno> {
        MapFd::next_key(self, current, next)
    }
    fn lookup(&self, key: &K, value: &mut V) -> Result<(), Errno> {
        MapFd::lookup(self, key, value)
    }
}

impl<K: Plain + Eq + Hash, V: Plain> MapScanScratch<K, V> {
    /// mapScanScratch::scan over a raw map fd.
    pub fn scan(
        &mut self,
        map: Option<&MapFd>,
        capacity: u32,
        budget: u32,
        visit: impl FnMut(K, V),
    ) -> Result<MapScanResult, (MapScanResult, Errno)> {
        self.scan_source(map.map(|m| m as &dyn ScanSource<K, V>), capacity, budget, visit)
    }
}

impl<K: Copy + Default + Eq + Hash, V: Copy + Default> MapScanScratch<K, V> {
    pub fn new() -> Self {
        Self {
            lookup_support: CommandSupport::new(),
            batch_cursor: BatchCursor::default(),
            batch_entries: 0,
            restart_pending: false,
            keys: Vec::new(),
            values: Vec::new(),
            seen: HashSet::new(),
            cursor: None,
            fallback_active: false,
        }
    }

    /// Entries the batch traversal has counted so far (`s.batchEntries`).
    pub fn batch_entries(&self) -> u32 {
        self.batch_entries
    }

    /// mapScanScratch::scan over any [`ScanSource`].
    pub fn scan_source(
        &mut self,
        map: Option<&dyn ScanSource<K, V>>,
        capacity: u32,
        budget: u32,
        mut visit: impl FnMut(K, V),
    ) -> Result<MapScanResult, (MapScanResult, Errno)> {
        let restarted = std::mem::take(&mut self.restart_pending);
        let with_restart = |mut r: MapScanResult| {
            r.restarted = restarted;
            r
        };
        let Some(map) = map else {
            return Err((with_restart(MapScanResult::default()), ERR_BACKEND_CLOSED));
        };
        if capacity == 0 || budget == 0 {
            return Err((with_restart(MapScanResult::default()), Errno(libc::EINVAL)));
        }
        if !self.lookup_support.unsupported() {
            match self.scan_batch(capacity, budget, |cursor, k, v| map.batch_lookup(cursor, k, v), &mut visit) {
                Ok(r) => return Ok(with_restart(r)),
                Err((r, e)) if !map_batch_unsupported_error(e) && e.0 != libc::ENOSPC => {
                    return Err((with_restart(r), e))
                }
                Err((r, _)) => {
                    // A hash bucket may exceed the caller's budget. Use the bounded key iterator
                    // instead of enlarging the batch or retrying forever.
                    self.lookup_support.mark_unsupported();
                    self.batch_cursor = BatchCursor::default();
                    self.batch_entries = 0;
                    self.restart_pending = true;
                    self.reset_fallback_scan();
                    return Ok(with_restart(r));
                }
            }
        }
        self.scan_fallback(|cur, next| map.next_key(cur, next), |k, v| map.lookup(k, v), capacity, budget, &mut visit)
            .map(with_restart)
            .map_err(|(r, e)| (with_restart(r), e))
    }

    /// mapScanScratch::scanBatch with cilium `BatchLookup` injected: it fills the slices and
    /// returns how many it filled, with `ENOENT` (ErrKeyNotExist) at the end of the map.
    pub fn scan_batch(
        &mut self,
        capacity: u32,
        budget: u32,
        mut lookup: impl FnMut(&mut BatchCursor, &mut [K], &mut [V]) -> (u32, Result<(), Errno>),
        mut visit: impl FnMut(K, V),
    ) -> Result<MapScanResult, (MapScanResult, Errno)> {
        let max = MAP_BATCH_MAX_ENTRIES as usize;
        self.keys.resize(max, K::default());
        self.values.resize(max, V::default());
        let mut scanned = 0u32;
        while scanned < budget && self.batch_entries < capacity {
            let batch_size = MAP_BATCH_MAX_ENTRIES.min(budget - scanned).min(capacity - self.batch_entries) as usize;
            let (count, result) =
                lookup(&mut self.batch_cursor, &mut self.keys[..batch_size], &mut self.values[..batch_size]);
            let count = count.min(batch_size as u32);
            for index in 0..count as usize {
                visit(self.keys[index], self.values[index]);
            }
            scanned += count;
            self.batch_entries += count;
            match result {
                Err(e) if e.0 == libc::ENOENT => {
                    self.lookup_support.mark_supported();
                    return Ok(self.complete_batch_scan(scanned));
                }
                Err(e) => return Err((MapScanResult { scanned, ..Default::default() }, e)),
                Ok(()) => {}
            }
            if count == 0 {
                return Err((MapScanResult { scanned, ..Default::default() }, Errno(libc::EIO)));
            }
            self.lookup_support.mark_supported();
            // A short successful batch is not terminal. Yield with its cursor instead of spending a
            // tiny remainder on a hash bucket that may not fit, unnecessarily forcing the whole
            // scan into per-key fallback.
            if (count as usize) < batch_size {
                return Ok(MapScanResult { scanned, ..Default::default() });
            }
        }
        if self.batch_entries >= capacity {
            return Ok(self.complete_batch_scan(scanned));
        }
        Ok(MapScanResult { scanned, ..Default::default() })
    }

    fn complete_batch_scan(&mut self, scanned: u32) -> MapScanResult {
        let result = MapScanResult { scanned, entries: self.batch_entries, complete: true, restarted: false };
        self.batch_cursor = BatchCursor::default();
        self.batch_entries = 0;
        result
    }

    /// mapScanScratch::scanFallback with `GET_NEXT_KEY` and the element lookup injected.
    pub fn scan_fallback(
        &mut self,
        mut next_key: impl FnMut(Option<&K>, &mut K) -> Result<(), Errno>,
        mut lookup: impl FnMut(&K, &mut V) -> Result<(), Errno>,
        capacity: u32,
        budget: u32,
        mut visit: impl FnMut(K, V),
    ) -> Result<MapScanResult, (MapScanResult, Errno)> {
        if !self.fallback_active {
            self.fallback_active = true;
            self.cursor = None;
        }
        if !self.seen.is_empty() && self.cursor.is_none() {
            self.seen.clear();
        }
        let mut scanned = 0u32;
        let mut attempts = 0u32;
        while (self.seen.len() as u32) < capacity && scanned < budget && attempts < budget.saturating_mul(2) {
            attempts += 1;
            let mut next = K::default();
            match next_key(self.cursor.as_ref(), &mut next) {
                Err(e) if e.0 == libc::ENOENT => return Ok(self.complete_fallback_scan(scanned)),
                Err(e) => return Err((MapScanResult { scanned, ..Default::default() }, e)),
                Ok(()) => {}
            }
            self.cursor = Some(next);
            if !self.seen.insert(next) {
                continue;
            }
            scanned += 1;
            let mut value = V::default();
            match lookup(&next, &mut value) {
                Err(e) if e.0 == libc::ENOENT => continue,
                Err(e) => return Err((MapScanResult { scanned, ..Default::default() }, e)),
                Ok(()) => visit(next, value),
            }
        }
        if self.seen.len() as u32 >= capacity {
            return Ok(self.complete_fallback_scan(scanned));
        }
        Ok(MapScanResult { scanned, ..Default::default() })
    }

    fn complete_fallback_scan(&mut self, scanned: u32) -> MapScanResult {
        let entries = self.seen.len() as u32;
        self.reset_fallback_scan();
        MapScanResult { scanned, entries, complete: true, restarted: false }
    }

    fn reset_fallback_scan(&mut self) {
        self.fallback_active = false;
        self.cursor = None;
        self.seen.clear();
    }
}

#[cfg(test)]
mod tests;
