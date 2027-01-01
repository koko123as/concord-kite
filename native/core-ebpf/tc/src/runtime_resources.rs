//! The kernel-runtime inspection behind `GET /ebpf?deep` (R27 B): sing-ebpf @57b271b
//! `internal/core/runtime_resources.go` (`RuntimeResources`, `add`, `merge`,
//! `InspectRuntimeResourcesContext`), `runtime_state.go` (`RuntimeProgram`, `RuntimeState`),
//! `map_occupancy.go` (semantics, pressure, status, bounded scans, allocation / reason tables),
//! `map_count.go:19-72` (the kernel counter request's guards) and sing-box reF1nd e04d310
//! `protocol/ebpf/kernel_runtime_adapter.go:14-25` (`kernelRuntimeOwner`,
//! `inspectKernelRuntimeOwners`) and `diagnostics_api.go:103-156` (`kernelRuntimeForAPI`).
//!
//! The kernel is behind [`RuntimeKernel`] / [`InspectedMap`], so every rule here is tested
//! without one; the production kernel is the caller's.
//!
//! Behaviour list (one test each below):
//! - RR1 `add`: a program / map whose info read failed adds its error (joined, `errors.Join`:
//!   one per line); one without an id is skipped; a map keeps its loader metadata, normalized
//!   (runtime_resources.go:32-60).
//! - RR2 `merge` appends programs, maps and errors (:62-66).
//! - RR3 inspect: programs sorted by id and deduplicated; maps sorted and deduplicated, a
//!   duplicate id with other metadata adds `conflicting semantic metadata for eBPF map id <id>`
//!   (:178-189).
//! - RR4 inspect: an owner error is `programs_error` and the occupancy error, and any occupancy
//!   error turns the status `unknown` (:190, :202-204, :226-228).
//! - RR5 inspect: a map that cannot be opened is `unavailable` with the open error; one without
//!   an info snapshot is `unavailable` with `map metadata snapshot unavailable` (:208-218).
//! - RR6 inspect: kernel counts are requested for the Hash / LRUHash maps that are not socket
//!   metadata; a failed request sets the `kernel_count_unavailable` fallback (:191-201;
//!   map_count.go:70-72).
//! - RR7 a cancelled or expired request reports the context error joined after the owner error
//!   and status `unknown` (:223-228); the request is bounded by 2s (map_occupancy.go:318).
//! - MO1 `inspectMapOccupancyBudget`: not enumerable types are `not_applicable` with their reason;
//!   a kernel count (clamped to max entries) is `kernel_count` mode; a Hash / LRUHash without a
//!   count records the fallback (`kernel_count_missing` when the request itself succeeded); a
//!   failed scan is `partial_scan` and `unavailable` (map_occupancy.go:233-268).
//! - MO2 `mapPressure` (:286-310), MO3 `mapOccupancyStatus` (:270-284), MO4 `semantics`
//!   (:57-86), MO5 `mapAllocationMode` / `mapOccupancyReason` / `occupancySupported` (:466-502).
//! - MO6 `inspectMapEntriesBudget` key walk: budget / context checked per key, one budget unit per
//!   key, `map key iteration aborted` past max entries, the end of the map ends the walk
//!   (:361-391).
//! - MO7 socket-metadata maps: ABI check (8-byte key, 4-byte value), bounded batch scan with one
//!   extra slot, kinds by flag (`socketMetadataEntryKind`), a restart clears the counts, more
//!   entries than capacity aborts (:368-372, :393-464).
//! - MC1 the kernel counter request: context checked first, none for no id, more than 256 ids
//!   refused (map_count.go:19-28).
//! - KA1 `kernelRuntimeForAPI`: program ids / names / cilium type names / map ids, the maps, the
//!   status and error, `programs_error` (diagnostics_api.go:103-156).
//! - KA2 `inspectKernelRuntimeOwners` asks each owner for its resources (kernel_runtime_adapter.go
//!   :18-25).

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use core_ebpf_abi::abi::{
    SOCKET_METADATA_POLICY_BYPASS, SOCKET_METADATA_POLICY_INTERCEPT, SOCKET_METADATA_SELF_BYPASS,
};
use core_ebpf_config::runtime_diagnostics::{
    CancelToken, EbpfKernelRuntimeDiagnostics, EbpfMapDiagnostics, EbpfMapEntryCount, EbpfMapOccupancyDiagnostics,
    EbpfMapSemantics, EbpfProgramDiagnostics, Timestamp, CONTEXT_DEADLINE_EXCEEDED,
};
use core_ebpf_loader::plan::{MapCategory, MapEviction, MapMetadata};
use core_ebpf_maps::{Errno, MapScanScratch, ScanSource, MAP_BATCH_MAX_ENTRIES};

/// map_occupancy.go:318 `mapInspectionTimeout`
pub const MAP_INSPECTION_TIMEOUT: Duration = Duration::from_secs(2);
/// map_occupancy.go:319 `mapInspectionEntries`
pub const MAP_INSPECTION_ENTRIES: u32 = 262_144;
/// map_occupancy.go:53-54
pub const MAP_WARNING_PERCENT: u32 = 85;
pub const MAP_CRITICAL_PERCENT: u32 = 95;
/// map_occupancy.go:313 `errMapKeyIterationAborted`
pub const ERR_MAP_KEY_ITERATION_ABORTED: &str = "map key iteration aborted";
/// map_occupancy.go:314 `errMapInspectionBudget`
pub const ERR_MAP_INSPECTION_BUDGET: &str = "map inspection work budget exhausted";
/// map_count.go:26 the iterator request map's capacity.
pub const MAX_KERNEL_COUNT_IDS: usize = 256;
/// loader.go:20 `bpfFlagNoPrealloc`
const BPF_F_NO_PREALLOC: u32 = 1;

/// Linux `BPF_MAP_TYPE_*` the tables below name.
pub mod map_type {
    pub const HASH: u32 = 1;
    pub const ARRAY: u32 = 2;
    pub const PERCPU_ARRAY: u32 = 6;
    pub const LRU_HASH: u32 = 9;
    pub const LPM_TRIE: u32 = 11;
    pub const SOCKMAP: u32 = 15;
    pub const SOCKHASH: u32 = 18;
    pub const SK_STORAGE: u32 = 24;
    pub const RINGBUF: u32 = 27;
}

/// cilium `MapType` names in enum order (types_string.go:61, `_MapType_name_0`), indexed by the
/// Linux `BPF_MAP_TYPE_*` value.
const MAP_TYPE_NAMES: [&str; 34] = [
    "UnspecifiedMap",
    "Hash",
    "Array",
    "ProgramArray",
    "PerfEventArray",
    "PerCPUHash",
    "PerCPUArray",
    "StackTrace",
    "CGroupArray",
    "LRUHash",
    "LRUCPUHash",
    "LPMTrie",
    "ArrayOfMaps",
    "HashOfMaps",
    "DevMap",
    "SockMap",
    "CPUMap",
    "XSKMap",
    "SockHash",
    "CGroupStorage",
    "ReusePortSockArray",
    "PerCPUCGroupStorage",
    "Queue",
    "Stack",
    "SkStorage",
    "DevMapHash",
    "StructOpsMap",
    "RingBuf",
    "InodeStorage",
    "TaskStorage",
    "BloomFilter",
    "UserRingbuf",
    "CgroupStorage",
    "Arena",
];

/// cilium `MapType.String()` for the Linux types; anything else `MapType(<n>)`.
pub fn map_type_name(t: u32) -> String {
    MAP_TYPE_NAMES.get(t as usize).map_or_else(|| format!("MapType({t})"), |n| (*n).to_string())
}

/// runtime_state.go:8-14 `RuntimeProgram` (`MapCount` is `map_ids.len()`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeProgram {
    pub id: u32,
    pub name: String,
    /// Linux `BPF_PROG_TYPE_*`
    pub program_type: u32,
    pub map_ids: Vec<u32>,
}

/// The part of cilium `MapInfo` the inspection reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeMapInfo {
    pub name: String,
    /// Linux `BPF_MAP_TYPE_*`
    pub map_type: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub flags: u32,
}

/// runtime_resources.go:26-30 `RuntimeMapResource`: the metadata stays private to this module, so
/// only an owner's [`RuntimeResources::add_map`] classifies a map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeMapResource {
    pub id: u32,
    metadata: MapMetadata,
    info: Option<RuntimeMapInfo>,
}

impl RuntimeMapResource {
    /// Tests of the owners ([`crate::owner_resources`]): the metadata an owner classified.
    #[cfg(test)]
    pub(crate) fn metadata(&self) -> MapMetadata {
        self.metadata
    }
}

/// runtime_resources.go:17-21 `RuntimeResources`: what one owner holds (`Error` is `errors.Join`
/// of its info reads, kept as the joined lines).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuntimeResources {
    pub programs: Vec<RuntimeProgram>,
    pub maps: Vec<RuntimeMapResource>,
    pub errors: Vec<String>,
}

impl RuntimeResources {
    /// RR1: runtime_resources.go:33-46 for one program: `Ok(None)` is a program without an id.
    pub fn add_program(&mut self, info: Result<Option<RuntimeProgram>, String>) {
        match info {
            Ok(Some(p)) => self.programs.push(p),
            Ok(None) => {}
            Err(e) => self.errors.push(e),
        }
    }

    /// RR1: runtime_resources.go:47-59 for one map with its loader metadata (`metadata[name]`,
    /// normalized: [`MapMetadata`] is always normalized).
    pub fn add_map(&mut self, info: Result<Option<(u32, RuntimeMapInfo)>, String>, metadata: MapMetadata) {
        match info {
            Ok(Some((id, info))) => self.maps.push(RuntimeMapResource { id, metadata, info: Some(info) }),
            Ok(None) => {}
            Err(e) => self.errors.push(e),
        }
    }

    /// RR2: runtime_resources.go:62-66
    pub fn merge(&mut self, other: RuntimeResources) {
        self.programs.extend(other.programs);
        self.maps.extend(other.maps);
        self.errors.extend(other.errors);
    }

    fn error(&self) -> Option<String> {
        (!self.errors.is_empty()).then(|| self.errors.join("\n"))
    }
}

/// kernel_runtime_adapter.go:14-16 `kernelRuntimeOwner`.
pub trait KernelRuntimeOwner: Send + Sync {
    fn runtime_resources(&self) -> RuntimeResources;
}

/// runtime_state.go:17-21 `RuntimeState`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuntimeState {
    pub programs: Vec<RuntimeProgram>,
    pub programs_error: Option<String>,
    pub map_occupancy: EbpfMapOccupancyDiagnostics,
}

/// One map opened by id (`CiliumEBPF.NewMapFromID`), closed when dropped.
pub trait InspectedMap {
    /// `Map.NextKey(key, &next)`: `None` asks for the first key; `ENOENT` ends the map.
    fn next_key(&self, current: Option<&[u8]>, next: &mut [u8]) -> Result<(), Errno>;
    /// `Map.ValueSize()`
    fn value_size(&self) -> u32;
    /// The map as the batch scanner reads a socket-metadata map (`u64` cookie → `u32` flags).
    fn socket_metadata(&self) -> &dyn ScanSource<u64, u32>;
}

/// The kernel the inspection reads.
pub trait RuntimeKernel {
    type Map: InspectedMap;
    /// `CiliumEBPF.NewMapFromID(id)`
    fn open_map(&self, id: u32) -> Result<Self::Map, String>;
    /// map_count.go:29-67 past its guards ([`read_kernel_map_counts`]): the `bpf_map` iterator's
    /// element counts of `ids`, clamped to each map's capacity.
    fn kernel_map_counts(&self, ids: &[u32]) -> Result<BTreeMap<u32, u32>, String>;
}

/// map_occupancy.go:324-343 `mapInspectionBudget`: one per request, with the request's context
/// and its 2s deadline (`context.WithTimeout`).
pub struct InspectionBudget<'a> {
    ctx: &'a CancelToken,
    deadline: Instant,
    pub remaining: u32,
    pub kernel_counts: BTreeMap<u32, u32>,
    pub counter_fallback: &'static str,
}

impl<'a> InspectionBudget<'a> {
    pub fn new(ctx: &'a CancelToken, deadline: Instant) -> Self {
        InspectionBudget {
            ctx,
            deadline,
            remaining: MAP_INSPECTION_ENTRIES,
            kernel_counts: BTreeMap::new(),
            counter_fallback: "",
        }
    }

    /// `ctx.Err()` of the request's timeout context: the caller's error first, then the deadline.
    pub fn ctx_err(&self) -> Option<String> {
        self.ctx.err().or_else(|| (Instant::now() >= self.deadline).then(|| CONTEXT_DEADLINE_EXCEEDED.to_string()))
    }

    /// map_occupancy.go:335-343 `check`
    pub fn check(&self) -> Result<(), String> {
        if let Some(e) = self.ctx_err() {
            return Err(e);
        }
        if self.remaining == 0 {
            return Err(ERR_MAP_INSPECTION_BUDGET.into());
        }
        Ok(())
    }
}

/// MC1: map_count.go:19-28 the guards of `readKernelMapCounts` before the kernel is asked.
pub fn read_kernel_map_counts<K: RuntimeKernel>(
    budget: &InspectionBudget<'_>,
    kernel: &K,
    ids: &[u32],
) -> Result<BTreeMap<u32, u32>, String> {
    if let Some(e) = budget.ctx_err() {
        return Err(e);
    }
    if ids.is_empty() {
        return Ok(BTreeMap::new());
    }
    if ids.len() > MAX_KERNEL_COUNT_IDS {
        return Err(format!("too many maps for kernel counter request: {}", ids.len()));
    }
    let counts = kernel.kernel_map_counts(ids)?;
    // map_count.go:64-66: a request that expired while reading reports the context error
    if let Some(e) = budget.ctx_err() {
        return Err(e);
    }
    Ok(counts)
}

/// map_count.go:70-72 `kernelCountSupported`
pub fn kernel_count_supported(t: u32) -> bool {
    t == map_type::HASH || t == map_type::LRU_HASH
}

/// map_occupancy.go:495-502 `occupancySupported`
pub fn occupancy_supported(t: u32) -> bool {
    matches!(t, map_type::HASH | map_type::LRU_HASH | map_type::LPM_TRIE)
}

/// map_occupancy.go:466-480 `mapAllocationMode`
pub fn map_allocation_mode(info: &RuntimeMapInfo) -> &'static str {
    match info.map_type {
        map_type::HASH | map_type::LRU_HASH | map_type::LPM_TRIE => {
            if info.flags & BPF_F_NO_PREALLOC != 0 {
                "dynamic"
            } else {
                "preallocated"
            }
        }
        map_type::ARRAY | map_type::PERCPU_ARRAY => "preallocated",
        map_type::SK_STORAGE => "kernel_managed",
        _ => "not_applicable",
    }
}

/// map_occupancy.go:482-493 `mapOccupancyReason`
pub fn map_occupancy_reason(t: u32) -> &'static str {
    match t {
        map_type::SK_STORAGE => "socket_lifetime_managed",
        map_type::SOCKMAP | map_type::SOCKHASH => "socket_registry_not_enumerable",
        map_type::ARRAY | map_type::PERCPU_ARRAY => "fixed_index_map",
        _ => "map_type_not_enumerable",
    }
}

/// map_occupancy.go:57-86 `mapMetadata.semantics`
pub fn map_semantics(m: MapMetadata, info: &RuntimeMapInfo) -> EbpfMapSemantics {
    let observable = occupancy_supported(info.map_type);
    let mut r = EbpfMapSemantics {
        purpose: m.category.as_str().to_string(),
        lifecycle: "owner".into(),
        observable,
        observation: if observable { "bounded_scan" } else { "non_observable" }.into(),
        warning_percent: 0,
        critical_percent: 0,
    };
    let set = |r: &mut EbpfMapSemantics, purpose: &str, lifecycle: &str| {
        r.purpose = purpose.into();
        r.lifecycle = lifecycle.into();
    };
    if m.category == MapCategory::ConfiguredPolicy {
        r.lifecycle = "configuration".into();
    } else if m.socket_metadata {
        set(&mut r, "socket_metadata", "socket");
    } else if info.map_type == map_type::SK_STORAGE {
        set(&mut r, "socket_storage", "socket");
    } else if info.map_type == map_type::RINGBUF {
        set(&mut r, "event_buffer", "kernel");
    } else if info.map_type == map_type::ARRAY || info.map_type == map_type::PERCPU_ARRAY {
        r.purpose = "control_or_counters".into();
    } else if m.eviction == MapEviction::LruSafeCache {
        set(&mut r, "cache", "eviction");
    } else if m.category == MapCategory::Runtime {
        set(&mut r, "runtime_state", "flow");
    }
    if m.category == MapCategory::Runtime && observable && m.eviction != MapEviction::LruSafeCache {
        r.warning_percent = MAP_WARNING_PERCENT;
        r.critical_percent = MAP_CRITICAL_PERCENT;
    }
    r
}

/// MO2: map_occupancy.go:286-310 `mapPressure`
pub fn map_pressure(m: MapMetadata, entries: u32, max_entries: u32, failed: bool) -> &'static str {
    if failed {
        return "unavailable";
    }
    match (m.category, m.eviction) {
        (MapCategory::Unknown, _) => return "unknown",
        (MapCategory::ConfiguredPolicy, _) => return "configured",
        (_, MapEviction::LruSafeCache) => return "managed",
        _ => {}
    }
    if max_entries == 0 {
        return "unknown";
    }
    let (used, max) = (u64::from(entries) * 100, u64::from(max_entries));
    if used >= max * u64::from(MAP_CRITICAL_PERCENT) {
        "degraded"
    } else if used >= max * u64::from(MAP_WARNING_PERCENT) {
        "warning"
    } else {
        "healthy"
    }
}

/// MO3: map_occupancy.go:270-284 `mapOccupancyStatus`
pub fn map_occupancy_status(maps: &[EbpfMapDiagnostics]) -> &'static str {
    let mut status = "pass";
    for m in maps {
        match m.pressure.as_str() {
            "degraded" | "recovery_failed" => return "degraded",
            "unavailable" | "unknown" if status == "pass" => status = "unknown",
            "warning" if status == "pass" => status = "warning",
            _ => {}
        }
    }
    status
}

/// map_occupancy.go:435-452 `socketMetadataEntryKind`
pub fn socket_metadata_entry_kind(value: u32) -> &'static str {
    let known = SOCKET_METADATA_SELF_BYPASS | SOCKET_METADATA_POLICY_BYPASS | SOCKET_METADATA_POLICY_INTERCEPT;
    if value & !known != 0 {
        return "unknown_flags";
    }
    match value {
        0 => "zero_value",
        SOCKET_METADATA_SELF_BYPASS => "self_bypass",
        SOCKET_METADATA_POLICY_BYPASS => "policy_bypass",
        SOCKET_METADATA_POLICY_INTERCEPT => "policy_intercept",
        _ => "combined",
    }
}

/// map_occupancy.go:454-464 `mapEntryCounts`: sorted by kind.
fn map_entry_counts(counts: &BTreeMap<&'static str, u32>) -> Vec<EbpfMapEntryCount> {
    counts.iter().map(|(kind, entries)| EbpfMapEntryCount { kind: (*kind).to_string(), entries: *entries }).collect()
}

/// The walk's result: entries, the breakdown and the error that stopped it.
pub type EntryScan = (u32, Vec<EbpfMapEntryCount>, Option<String>);

/// MO6 / MO7: map_occupancy.go:361-391 `inspectMapEntriesBudget`.
pub fn inspect_map_entries_budget<M: InspectedMap>(
    map: &M,
    key_size: u32,
    max_entries: u32,
    socket_metadata: bool,
    budget: &mut InspectionBudget<'_>,
) -> EntryScan {
    if let Err(e) = budget.check() {
        return (0, Vec::new(), Some(e));
    }
    if socket_metadata {
        if key_size != 8 || map.value_size() != 4 {
            return (0, Vec::new(), Some("socket metadata map ABI mismatch".into()));
        }
        return inspect_socket_metadata(map.socket_metadata(), max_entries, budget);
    }
    let mut key = vec![0u8; key_size as usize];
    let mut next = vec![0u8; key_size as usize];
    let mut result = map.next_key(None, &mut next);
    let mut entries = 0u32;
    while result.is_ok() {
        if let Err(e) = budget.check() {
            return (entries, Vec::new(), Some(e));
        }
        budget.remaining -= 1;
        if entries >= max_entries {
            return (entries, Vec::new(), Some(ERR_MAP_KEY_ITERATION_ABORTED.into()));
        }
        entries += 1;
        key.copy_from_slice(&next);
        result = map.next_key(Some(&key), &mut next);
    }
    match result {
        Err(Errno(libc::ENOENT)) => (entries, Vec::new(), None),
        // 推断: cilium `Map.NextKey` wraps the errno as `next key: <errno>`
        Err(e) => (entries, Vec::new(), Some(format!("next key: {e}"))),
        Ok(()) => unreachable!("the loop only ends on an error"),
    }
}

/// MO7: map_occupancy.go:393-433 `inspectSocketMetadata` / `inspectSocketMetadataScan`.
pub fn inspect_socket_metadata(
    source: &dyn ScanSource<u64, u32>,
    capacity: u32,
    budget: &mut InspectionBudget<'_>,
) -> EntryScan {
    let mut scratch = MapScanScratch::<u64, u32>::new();
    let mut entries = 0u32;
    let mut breakdown: BTreeMap<&'static str, u32> = BTreeMap::new();
    loop {
        if let Err(e) = budget.check() {
            return (entries, map_entry_counts(&breakdown), Some(e));
        }
        // Reaching capacity is not proof of completion on a changing map: one extra slot.
        let scan_capacity = capacity.saturating_add(1);
        let allowance = MAP_BATCH_MAX_ENTRIES.min(budget.remaining);
        let mut chunk: BTreeMap<&'static str, u32> = BTreeMap::new();
        let scanned = scratch.scan_source(Some(source), scan_capacity, allowance, |_, value| {
            *chunk.entry(socket_metadata_entry_kind(value)).or_default() += 1;
        });
        let (result, err) = match scanned {
            Ok(r) => (r, None),
            Err((r, e)) => (r, Some(e.to_string())),
        };
        // :405-408 `restartPending`: the scan restarted from the first key, so drop what the
        // abandoned traversal counted (its visits are in `chunk` only after the restart)
        if result.restarted {
            entries = 0;
            breakdown.clear();
        }
        for (kind, n) in chunk {
            *breakdown.entry(kind).or_default() += n;
        }
        // Reserve work even when churn makes the fallback revisit seen keys.
        budget.remaining -= allowance;
        entries += result.scanned;
        if let Some(e) = err {
            return (entries, map_entry_counts(&breakdown), Some(e));
        }
        if entries > capacity {
            return (entries, map_entry_counts(&breakdown), Some(ERR_MAP_KEY_ITERATION_ABORTED.into()));
        }
        if result.complete {
            return (result.entries, map_entry_counts(&breakdown), None);
        }
    }
}

/// MO1: map_occupancy.go:233-268 `inspectMapOccupancyBudget`.
pub fn inspect_map_occupancy_budget<M: InspectedMap>(
    map: &M,
    id: u32,
    info: &RuntimeMapInfo,
    metadata: MapMetadata,
    budget: &mut InspectionBudget<'_>,
) -> EbpfMapDiagnostics {
    let mut item = EbpfMapDiagnostics {
        metadata: map_semantics(metadata, info),
        id,
        name: info.name.clone(),
        category: metadata.category.as_str().into(),
        type_: map_type_name(info.map_type),
        max_entries: info.max_entries,
        key_size: info.key_size,
        value_size: info.value_size,
        flags: info.flags,
        occupancy_mode: "not_applicable".into(),
        allocation_mode: map_allocation_mode(info).into(),
        eviction_mode: metadata.eviction.as_str().into(),
        admission_critical: metadata.admission_critical,
        ..Default::default()
    };
    if !occupancy_supported(info.map_type) {
        item.pressure = "not_applicable".into();
        item.occupancy_reason = map_occupancy_reason(info.map_type).into();
        return item;
    }
    item.occupancy_mode = "exact_scan".into();
    item.supported = true;
    if let Some(count) = budget.kernel_counts.get(&id).filter(|_| !metadata.socket_metadata) {
        item.entries = (*count).min(info.max_entries);
        item.occupancy_mode = "kernel_count".into();
        item.metadata.observation = "kernel_count".into();
        item.pressure = map_pressure(metadata, item.entries, item.max_entries, false).into();
        return item;
    }
    if kernel_count_supported(info.map_type) && !metadata.socket_metadata {
        item.observation_fallback = budget.counter_fallback.into();
        if budget.counter_fallback.is_empty() && id != 0 {
            item.observation_fallback = "kernel_count_missing".into();
        }
    }
    let (entries, breakdown, err) =
        inspect_map_entries_budget(map, info.key_size, info.max_entries, metadata.socket_metadata, budget);
    item.entries = entries;
    item.entry_breakdown = breakdown;
    if let Some(e) = err {
        item.error = e;
        item.occupancy_mode = "partial_scan".into();
    }
    item.pressure = map_pressure(metadata, item.entries, item.max_entries, !item.error.is_empty()).into();
    item
}

/// RR3–RR7: runtime_resources.go:170-230 `InspectRuntimeResourcesContext`.
pub fn inspect_runtime_resources_context<K: RuntimeKernel>(
    ctx: &CancelToken,
    kernel: &K,
    owners: Vec<RuntimeResources>,
) -> RuntimeState {
    inspect_until(ctx, Instant::now() + MAP_INSPECTION_TIMEOUT, kernel, owners)
}

fn inspect_until<K: RuntimeKernel>(
    ctx: &CancelToken,
    deadline: Instant,
    kernel: &K,
    owners: Vec<RuntimeResources>,
) -> RuntimeState {
    let mut budget = InspectionBudget::new(ctx, deadline);
    let mut resources = RuntimeResources::default();
    for owner in owners {
        resources.merge(owner);
    }
    resources.programs.sort_by_key(|p| p.id);
    resources.programs.dedup_by_key(|p| p.id);
    resources.maps.sort_by_key(|m| m.id);
    let mut maps: Vec<RuntimeMapResource> = Vec::with_capacity(resources.maps.len());
    for m in std::mem::take(&mut resources.maps) {
        let duplicate = maps.last().map(|kept| (kept.id == m.id, kept.metadata != m.metadata));
        match duplicate {
            Some((true, conflict)) => {
                if conflict {
                    resources.errors.push(format!("conflicting semantic metadata for eBPF map id {}", m.id));
                }
            }
            _ => maps.push(m),
        }
    }
    let owner_error = resources.error();
    let mut state = RuntimeState {
        programs_error: owner_error.clone(),
        map_occupancy: EbpfMapOccupancyDiagnostics { status: "pass".into(), ..Default::default() },
        ..Default::default()
    };
    let count_ids: Vec<u32> = maps
        .iter()
        .filter(|m| m.info.as_ref().is_some_and(|i| kernel_count_supported(i.map_type)) && !m.metadata.socket_metadata)
        .map(|m| m.id)
        .collect();
    match read_kernel_map_counts(&budget, kernel, &count_ids) {
        Ok(counts) => budget.kernel_counts = counts,
        Err(_) => budget.counter_fallback = "kernel_count_unavailable",
    }
    if let Some(e) = &owner_error {
        state.map_occupancy.error = e.clone();
    }
    state.programs = resources.programs;
    for resource in &maps {
        let opened = match kernel.open_map(resource.id) {
            Ok(m) => m,
            Err(e) => {
                state.map_occupancy.maps.push(unavailable(resource.id, e));
                continue;
            }
        };
        let Some(info) = &resource.info else {
            drop(opened);
            state.map_occupancy.maps.push(unavailable(resource.id, "map metadata snapshot unavailable".into()));
            continue;
        };
        state.map_occupancy.maps.push(inspect_map_occupancy_budget(
            &opened,
            resource.id,
            info,
            resource.metadata,
            &mut budget,
        ));
    }
    state.map_occupancy.status = map_occupancy_status(&state.map_occupancy.maps).into();
    if let Some(e) = budget.ctx_err() {
        // errors.Join(resources.Error, err)
        state.map_occupancy.error = owner_error.map_or(e.clone(), |o| format!("{o}\n{e}"));
    }
    if !state.map_occupancy.error.is_empty() {
        state.map_occupancy.status = "unknown".into();
    }
    state
}

fn unavailable(id: u32, error: String) -> EbpfMapDiagnostics {
    EbpfMapDiagnostics { id, error, pressure: "unavailable".into(), ..Default::default() }
}

/// KA2: kernel_runtime_adapter.go:18-25 `inspectKernelRuntimeOwners`.
pub fn inspect_kernel_runtime_owners<K: RuntimeKernel>(
    ctx: &CancelToken,
    kernel: &K,
    owners: &[std::sync::Arc<dyn KernelRuntimeOwner>],
) -> RuntimeState {
    let resources = owners.iter().map(|o| o.runtime_resources()).collect();
    inspect_runtime_resources_context(ctx, kernel, resources)
}

/// KA1: diagnostics_api.go:103-156 `kernelRuntimeForAPI`.
pub fn kernel_runtime_for_api(observed_at: Timestamp, state: RuntimeState) -> EbpfKernelRuntimeDiagnostics {
    EbpfKernelRuntimeDiagnostics {
        observed_at,
        programs: state
            .programs
            .into_iter()
            .map(|p| EbpfProgramDiagnostics {
                id: p.id,
                name: p.name,
                type_: crate::delivery_hook_prod::program_type_name(p.program_type),
                map_count: p.map_ids.len() as i64,
                map_ids: p.map_ids,
            })
            .collect(),
        programs_error: state.programs_error.unwrap_or_default(),
        map_occupancy: state.map_occupancy,
    }
}

#[cfg(test)]
#[path = "runtime_resources_tests.rs"]
mod tests;
