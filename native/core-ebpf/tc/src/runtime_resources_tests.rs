//! RR / MO / MC / KA of [`super`] over an in-memory kernel (sing-ebpf @57b271b
//! `internal/core/runtime_resources.go`, `map_occupancy.go`, `map_count.go`; sing-box e04d310
//! `protocol/ebpf/diagnostics_api.go`, `kernel_runtime_adapter.go`).

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use core_ebpf_maps::BatchCursor;

use super::*;

type BatchAnswer = (Vec<(u64, u32)>, Result<(), Errno>);

/// One map: raw keys for the key walk, (cookie, flags) entries for the socket-metadata scan.
#[derive(Default)]
struct FakeMap {
    keys: Vec<Vec<u8>>,
    /// the key walk fails with this errno after this many keys
    fail_after: Option<(usize, Errno)>,
    value_size: u32,
    socket: Vec<(u64, u32)>,
    /// scripted batch answers; none left: `EINVAL` (batch unsupported, the fallback runs)
    batches: RefCell<VecDeque<BatchAnswer>>,
}

impl InspectedMap for FakeMap {
    fn next_key(&self, current: Option<&[u8]>, next: &mut [u8]) -> Result<(), Errno> {
        let at = match current {
            None => 0,
            Some(k) => self.keys.iter().position(|x| x == k).map_or(self.keys.len(), |p| p + 1),
        };
        if let Some((n, e)) = self.fail_after {
            if at >= n {
                return Err(e);
            }
        }
        let Some(k) = self.keys.get(at) else { return Err(Errno(libc::ENOENT)) };
        next.copy_from_slice(k);
        Ok(())
    }
    fn value_size(&self) -> u32 {
        self.value_size
    }
    fn socket_metadata(&self) -> &dyn ScanSource<u64, u32> {
        self
    }
}

impl ScanSource<u64, u32> for FakeMap {
    fn batch_lookup(&self, cursor: &mut BatchCursor, keys: &mut [u64], values: &mut [u32]) -> (u32, Result<(), Errno>) {
        let Some((entries, result)) = self.batches.borrow_mut().pop_front() else {
            return (0, Err(Errno(libc::EINVAL)));
        };
        cursor.token = Some(vec![1]);
        for (i, (k, v)) in entries.iter().enumerate() {
            keys[i] = *k;
            values[i] = *v;
        }
        (entries.len() as u32, result)
    }
    fn next_key(&self, current: Option<&u64>, next: &mut u64) -> Result<(), Errno> {
        let at = current.map_or(0, |c| self.socket.iter().position(|(k, _)| k == c).map_or(usize::MAX, |p| p + 1));
        let (k, _) = self.socket.get(at).ok_or(Errno(libc::ENOENT))?;
        *next = *k;
        Ok(())
    }
    fn lookup(&self, key: &u64, value: &mut u32) -> Result<(), Errno> {
        let (_, v) = self.socket.iter().find(|(k, _)| k == key).ok_or(Errno(libc::ENOENT))?;
        *value = *v;
        Ok(())
    }
}

struct FakeKernel {
    maps: BTreeMap<u32, Arc<FakeMap>>,
    counts: Result<BTreeMap<u32, u32>, String>,
    asked: RefCell<Vec<Vec<u32>>>,
}

impl Default for FakeKernel {
    fn default() -> Self {
        FakeKernel { maps: BTreeMap::new(), counts: Ok(BTreeMap::new()), asked: RefCell::default() }
    }
}

struct Opened(Arc<FakeMap>);

impl InspectedMap for Opened {
    fn next_key(&self, current: Option<&[u8]>, next: &mut [u8]) -> Result<(), Errno> {
        InspectedMap::next_key(&*self.0, current, next)
    }
    fn value_size(&self) -> u32 {
        self.0.value_size
    }
    fn socket_metadata(&self) -> &dyn ScanSource<u64, u32> {
        &*self.0
    }
}

impl RuntimeKernel for FakeKernel {
    type Map = Opened;
    fn open_map(&self, id: u32) -> Result<Opened, String> {
        self.maps.get(&id).cloned().map(Opened).ok_or_else(|| format!("map {id}: no such file or directory"))
    }
    fn kernel_map_counts(&self, ids: &[u32]) -> Result<BTreeMap<u32, u32>, String> {
        self.asked.borrow_mut().push(ids.to_vec());
        self.counts.clone()
    }
}

fn info(map_type: u32, max_entries: u32) -> RuntimeMapInfo {
    RuntimeMapInfo { name: format!("sb_m{map_type}"), map_type, key_size: 4, value_size: 4, max_entries, flags: 0 }
}

fn keys(n: u32) -> Vec<Vec<u8>> {
    (0..n).map(|i| i.to_ne_bytes().to_vec()).collect()
}

fn owner_with_map(id: u32, i: RuntimeMapInfo, md: MapMetadata) -> RuntimeResources {
    let mut r = RuntimeResources::default();
    r.add_map(Ok(Some((id, i))), md);
    r
}

fn far() -> Instant {
    Instant::now() + Duration::from_secs(3600)
}

// RR1 — runtime_resources.go:32-60
#[test]
fn rr1_add_collects_errors_and_skips_missing_ids() {
    let mut r = RuntimeResources::default();
    r.add_program(Ok(Some(RuntimeProgram { id: 7, name: "p".into(), program_type: 3, map_ids: vec![1] })));
    r.add_program(Ok(None));
    r.add_program(Err("program info: EBADF".into()));
    r.add_map(Ok(Some((1, info(map_type::HASH, 8)))), MapMetadata::RUNTIME);
    r.add_map(Ok(None), MapMetadata::RUNTIME);
    r.add_map(Err("map info: EBADF".into()), MapMetadata::RUNTIME);
    assert_eq!(r.programs.len(), 1);
    assert_eq!(r.maps.len(), 1);
    assert_eq!(r.maps[0].metadata, MapMetadata::RUNTIME);
    assert_eq!(r.error().as_deref(), Some("program info: EBADF\nmap info: EBADF"));
}

// RR2 — runtime_resources.go:62-66
#[test]
fn rr2_merge_appends() {
    let mut a = owner_with_map(1, info(map_type::HASH, 8), MapMetadata::RUNTIME);
    a.errors.push("a".into());
    let mut b = owner_with_map(2, info(map_type::HASH, 8), MapMetadata::RUNTIME);
    b.errors.push("b".into());
    a.merge(b);
    assert_eq!(a.maps.iter().map(|m| m.id).collect::<Vec<_>>(), [1, 2]);
    assert_eq!(a.errors, ["a", "b"]);
}

// RR3 — runtime_resources.go:178-189
#[test]
fn rr3_sorts_dedups_and_flags_conflicting_metadata() {
    let mut k = FakeKernel::default();
    for id in [3, 5] {
        k.maps.insert(id, Arc::new(FakeMap { keys: keys(1), ..Default::default() }));
    }
    let mut a = RuntimeResources::default();
    for id in [9, 2, 9] {
        a.add_program(Ok(Some(RuntimeProgram { id, name: format!("p{id}"), program_type: 3, map_ids: vec![] })));
    }
    a.merge(owner_with_map(5, info(map_type::HASH, 8), MapMetadata::RUNTIME));
    a.merge(owner_with_map(3, info(map_type::HASH, 8), MapMetadata::RUNTIME));
    let b = owner_with_map(5, info(map_type::HASH, 8), MapMetadata::RUNTIME);
    let c = owner_with_map(3, info(map_type::HASH, 8), MapMetadata::CONFIGURED_POLICY);
    let s = inspect_until(&CancelToken::default(), far(), &k, vec![a, b, c]);
    assert_eq!(s.programs.iter().map(|p| p.id).collect::<Vec<_>>(), [2, 9]);
    assert_eq!(s.map_occupancy.maps.iter().map(|m| m.id).collect::<Vec<_>>(), [3, 5]);
    assert_eq!(s.programs_error.as_deref(), Some("conflicting semantic metadata for eBPF map id 3"));
}

// RR4 — runtime_resources.go:190, 202-204, 226-228
#[test]
fn rr4_owner_error_is_programs_error_and_unknown_status() {
    let mut a = RuntimeResources::default();
    a.add_program(Err("program info: EBADF".into()));
    let s = inspect_until(&CancelToken::default(), far(), &FakeKernel::default(), vec![a]);
    assert_eq!(s.programs_error.as_deref(), Some("program info: EBADF"));
    assert_eq!((s.map_occupancy.status.as_str(), s.map_occupancy.error.as_str()), ("unknown", "program info: EBADF"));
    let clean = inspect_until(&CancelToken::default(), far(), &FakeKernel::default(), vec![]);
    assert_eq!((clean.map_occupancy.status.as_str(), clean.programs_error), ("pass", None));
}

// RR5 — runtime_resources.go:208-218
#[test]
fn rr5_unopenable_and_infoless_maps_are_unavailable() {
    let mut k = FakeKernel::default();
    k.maps.insert(2, Arc::new(FakeMap::default()));
    let mut r = owner_with_map(1, info(map_type::HASH, 8), MapMetadata::RUNTIME);
    r.maps.push(RuntimeMapResource { id: 2, metadata: MapMetadata::RUNTIME, info: None });
    let s = inspect_until(&CancelToken::default(), far(), &k, vec![r]);
    let m = &s.map_occupancy.maps;
    assert_eq!(
        (m[0].id, m[0].pressure.as_str(), m[0].error.as_str()),
        (1, "unavailable", "map 1: no such file or directory")
    );
    assert_eq!(
        (m[1].id, m[1].pressure.as_str(), m[1].error.as_str()),
        (2, "unavailable", "map metadata snapshot unavailable")
    );
    assert_eq!((s.map_occupancy.status.as_str(), s.map_occupancy.error.as_str()), ("unknown", ""));
}

// RR6 — runtime_resources.go:191-201; map_count.go:70-72
#[test]
fn rr6_kernel_counts_for_hash_maps_not_socket_metadata() {
    let mut k = FakeKernel::default();
    for id in 1..=4 {
        k.maps.insert(id, Arc::new(FakeMap { keys: keys(2), value_size: 4, ..Default::default() }));
    }
    k.counts = Ok(BTreeMap::from([(1, 50), (2, 3)]));
    let mut r = owner_with_map(1, info(map_type::HASH, 10), MapMetadata::RUNTIME);
    r.merge(owner_with_map(2, info(map_type::LRU_HASH, 10), MapMetadata::RUNTIME));
    r.merge(owner_with_map(3, info(map_type::LPM_TRIE, 10), MapMetadata::RUNTIME));
    r.merge(owner_with_map(4, RuntimeMapInfo { key_size: 8, ..info(map_type::HASH, 10) }, MapMetadata::SELF_BYPASS));
    let s = inspect_until(&CancelToken::default(), far(), &k, vec![r]);
    assert_eq!(*k.asked.borrow(), [vec![1, 2]]);
    let m = &s.map_occupancy.maps;
    assert_eq!((m[0].entries, m[0].occupancy_mode.as_str()), (10, "kernel_count"), "clamped to max entries");
    assert_eq!((m[1].entries, m[1].occupancy_mode.as_str()), (3, "kernel_count"));
    assert_eq!((m[2].entries, m[2].occupancy_mode.as_str(), m[2].observation_fallback.as_str()), (2, "exact_scan", ""));
    assert_eq!(m[3].occupancy_mode, "exact_scan", "socket metadata is scanned, never counted");
    k.counts = Err("BTF: no bpf_map_sum_elem_count".into());
    let mut r = owner_with_map(1, info(map_type::HASH, 10), MapMetadata::RUNTIME);
    r.merge(owner_with_map(2, info(map_type::HASH, 10), MapMetadata::RUNTIME));
    let s = inspect_until(&CancelToken::default(), far(), &k, vec![r]);
    assert_eq!(s.map_occupancy.maps[0].observation_fallback, "kernel_count_unavailable");
    assert_eq!((s.map_occupancy.maps[0].entries, s.map_occupancy.status.as_str()), (2, "pass"));
}

// RR7 — runtime_resources.go:171, 223-228; map_occupancy.go:318
#[test]
fn rr7_cancelled_or_expired_request_is_unknown() {
    let mut k = FakeKernel::default();
    k.maps.insert(1, Arc::new(FakeMap { keys: keys(3), ..Default::default() }));
    let ctx = CancelToken::default();
    ctx.cancel(core_ebpf_config::runtime_diagnostics::CONTEXT_CANCELED);
    let mut r = owner_with_map(1, info(map_type::LPM_TRIE, 10), MapMetadata::RUNTIME);
    r.errors.push("owner".into());
    let s = inspect_until(&ctx, far(), &k, vec![r]);
    assert_eq!(
        (s.map_occupancy.status.as_str(), s.map_occupancy.error.as_str()),
        ("unknown", "owner\ncontext canceled")
    );
    assert_eq!(s.map_occupancy.maps[0].occupancy_mode, "partial_scan");
    let r = owner_with_map(1, info(map_type::LPM_TRIE, 10), MapMetadata::RUNTIME);
    let s = inspect_until(&CancelToken::default(), Instant::now(), &k, vec![r]);
    assert_eq!(
        (s.map_occupancy.status.as_str(), s.map_occupancy.error.as_str()),
        ("unknown", CONTEXT_DEADLINE_EXCEEDED)
    );
    assert_eq!(MAP_INSPECTION_TIMEOUT, Duration::from_secs(2));
}

// MO1 — map_occupancy.go:233-268
#[test]
fn mo1_occupancy_modes() {
    let ctx = CancelToken::default();
    let map = FakeMap { keys: keys(3), fail_after: Some((2, Errno(libc::EPERM))), ..Default::default() };
    let mut b = InspectionBudget::new(&ctx, far());
    let sk = inspect_map_occupancy_budget(&map, 1, &info(map_type::SK_STORAGE, 0), MapMetadata::RUNTIME, &mut b);
    assert_eq!(
        (sk.pressure.as_str(), sk.occupancy_reason.as_str(), sk.supported),
        ("not_applicable", "socket_lifetime_managed", false)
    );
    assert_eq!((sk.occupancy_mode.as_str(), sk.allocation_mode.as_str()), ("not_applicable", "kernel_managed"));
    b.counter_fallback = "";
    let missing = inspect_map_occupancy_budget(&map, 2, &info(map_type::HASH, 10), MapMetadata::RUNTIME, &mut b);
    assert_eq!(missing.observation_fallback, "kernel_count_missing");
    assert_eq!(
        (missing.entries, missing.occupancy_mode.as_str(), missing.pressure.as_str()),
        (2, "partial_scan", "unavailable")
    );
    assert_eq!(missing.error, format!("next key: {}", Errno(libc::EPERM)));
    let zero = inspect_map_occupancy_budget(&map, 0, &info(map_type::HASH, 10), MapMetadata::RUNTIME, &mut b);
    assert_eq!(zero.observation_fallback, "", "id 0 records no missing count");
    b.kernel_counts.insert(3, 9);
    let counted = inspect_map_occupancy_budget(&map, 3, &info(map_type::HASH, 10), MapMetadata::RUNTIME, &mut b);
    assert_eq!(
        (counted.entries, counted.pressure.as_str(), counted.metadata.observation.as_str()),
        (9, "warning", "kernel_count")
    );
    assert_eq!(
        (counted.name.as_str(), counted.type_.as_str(), counted.category.as_str()),
        ("sb_m1", "Hash", "runtime")
    );
}

// MO2 — map_occupancy.go:286-310
#[test]
fn mo2_map_pressure() {
    assert_eq!(map_pressure(MapMetadata::RUNTIME, 1, 10, true), "unavailable");
    assert_eq!(map_pressure(MapMetadata::UNKNOWN, 1, 10, false), "unknown");
    assert_eq!(map_pressure(MapMetadata::CONFIGURED_POLICY, 10, 10, false), "configured");
    assert_eq!(map_pressure(MapMetadata::RUNTIME_CACHE, 10, 10, false), "managed");
    assert_eq!(map_pressure(MapMetadata::RUNTIME, 0, 0, false), "unknown");
    assert_eq!(map_pressure(MapMetadata::RUNTIME, 95, 100, false), "degraded");
    assert_eq!(map_pressure(MapMetadata::RUNTIME, 85, 100, false), "warning");
    assert_eq!(map_pressure(MapMetadata::CRITICAL_RUNTIME, 84, 100, false), "healthy");
}

// MO3 — map_occupancy.go:270-284
#[test]
fn mo3_map_occupancy_status() {
    let p = |s: &str| EbpfMapDiagnostics { pressure: s.into(), ..Default::default() };
    assert_eq!(map_occupancy_status(&[]), "pass");
    assert_eq!(map_occupancy_status(&[p("healthy"), p("warning")]), "warning");
    assert_eq!(map_occupancy_status(&[p("unknown"), p("warning")]), "unknown");
    assert_eq!(map_occupancy_status(&[p("warning"), p("unavailable")]), "warning");
    assert_eq!(map_occupancy_status(&[p("unknown"), p("recovery_failed")]), "degraded");
    assert_eq!(map_occupancy_status(&[p("degraded"), p("unknown")]), "degraded");
}

// MO4 — map_occupancy.go:57-86
#[test]
fn mo4_map_semantics() {
    let s = map_semantics(MapMetadata::RUNTIME, &info(map_type::HASH, 1));
    assert_eq!(
        (s.purpose.as_str(), s.lifecycle.as_str(), s.observation.as_str()),
        ("runtime_state", "flow", "bounded_scan")
    );
    assert_eq!((s.warning_percent, s.critical_percent), (85, 95));
    let s = map_semantics(MapMetadata::CONFIGURED_POLICY, &info(map_type::LPM_TRIE, 1));
    assert_eq!(
        (s.purpose.as_str(), s.lifecycle.as_str(), s.warning_percent),
        ("configured_policy", "configuration", 0)
    );
    let s = map_semantics(MapMetadata::SELF_BYPASS, &info(map_type::HASH, 1));
    assert_eq!((s.purpose.as_str(), s.lifecycle.as_str()), ("socket_metadata", "socket"));
    let s = map_semantics(MapMetadata::RUNTIME, &info(map_type::SK_STORAGE, 0));
    assert_eq!(
        (s.purpose.as_str(), s.lifecycle.as_str(), s.observable, s.observation.as_str()),
        ("socket_storage", "socket", false, "non_observable")
    );
    let s = map_semantics(MapMetadata::RUNTIME, &info(map_type::RINGBUF, 0));
    assert_eq!((s.purpose.as_str(), s.lifecycle.as_str(), s.warning_percent), ("event_buffer", "kernel", 0));
    let s = map_semantics(MapMetadata::RUNTIME, &info(map_type::PERCPU_ARRAY, 1));
    assert_eq!((s.purpose.as_str(), s.lifecycle.as_str()), ("control_or_counters", "owner"));
    let s = map_semantics(MapMetadata::RUNTIME_CACHE, &info(map_type::LRU_HASH, 1));
    assert_eq!((s.purpose.as_str(), s.lifecycle.as_str(), s.warning_percent), ("cache", "eviction", 0));
    let s = map_semantics(MapMetadata::UNKNOWN, &info(map_type::HASH, 1));
    assert_eq!((s.purpose.as_str(), s.lifecycle.as_str()), ("unknown", "owner"));
}

// MO5 — map_occupancy.go:466-502; cilium types_string.go:61
#[test]
fn mo5_type_tables() {
    let dynamic = RuntimeMapInfo { flags: 1, ..info(map_type::HASH, 1) };
    assert_eq!(map_allocation_mode(&dynamic), "dynamic");
    assert_eq!(map_allocation_mode(&info(map_type::LRU_HASH, 1)), "preallocated");
    assert_eq!(map_allocation_mode(&info(map_type::ARRAY, 1)), "preallocated");
    assert_eq!(map_allocation_mode(&info(map_type::RINGBUF, 1)), "not_applicable");
    assert_eq!(map_occupancy_reason(map_type::SOCKHASH), "socket_registry_not_enumerable");
    assert_eq!(map_occupancy_reason(map_type::ARRAY), "fixed_index_map");
    assert_eq!(map_occupancy_reason(map_type::RINGBUF), "map_type_not_enumerable");
    assert!(occupancy_supported(map_type::LPM_TRIE) && !occupancy_supported(map_type::ARRAY));
    assert!(kernel_count_supported(map_type::LRU_HASH) && !kernel_count_supported(map_type::LPM_TRIE));
    assert_eq!(map_type_name(map_type::LPM_TRIE), "LPMTrie");
    assert_eq!(map_type_name(33), "Arena");
    assert_eq!(map_type_name(34), "MapType(34)");
}

// MO6 — map_occupancy.go:361-391
#[test]
fn mo6_key_walk_budget_and_abort() {
    let ctx = CancelToken::default();
    let map = FakeMap { keys: keys(5), ..Default::default() };
    let mut b = InspectionBudget::new(&ctx, far());
    assert_eq!(inspect_map_entries_budget(&map, 4, 10, false, &mut b), (5, vec![], None));
    assert_eq!(b.remaining, MAP_INSPECTION_ENTRIES - 5, "one unit per key");
    assert_eq!(inspect_map_entries_budget(&map, 4, 3, false, &mut b).2.as_deref(), Some(ERR_MAP_KEY_ITERATION_ABORTED));
    b.remaining = 2;
    let (n, _, e) = inspect_map_entries_budget(&map, 4, 10, false, &mut b);
    assert_eq!((n, e.as_deref()), (2, Some(ERR_MAP_INSPECTION_BUDGET)));
    assert_eq!(inspect_map_entries_budget(&map, 4, 10, false, &mut b).2.as_deref(), Some(ERR_MAP_INSPECTION_BUDGET));
}

// MO7 — map_occupancy.go:368-372, 393-464
#[test]
fn mo7_socket_metadata_scan() {
    let ctx = CancelToken::default();
    let mut b = InspectionBudget::new(&ctx, far());
    let bad = FakeMap { value_size: 8, ..Default::default() };
    assert_eq!(
        inspect_map_entries_budget(&bad, 8, 4, true, &mut b).2.as_deref(),
        Some("socket metadata map ABI mismatch")
    );
    let socket = vec![(1, 0), (2, 1), (3, 2), (4, 3)];
    let map = FakeMap { value_size: 4, socket: socket.clone(), ..Default::default() };
    let (n, kinds, e) = inspect_map_entries_budget(&map, 8, 8, true, &mut b);
    assert_eq!((n, e), (4, None));
    let kinds: Vec<(String, u32)> = kinds.into_iter().map(|k| (k.kind, k.entries)).collect();
    assert_eq!(
        kinds,
        [("combined".into(), 1), ("policy_bypass".into(), 1), ("self_bypass".into(), 1), ("zero_value".into(), 1)]
    );
    // a batch pass that is abandoned for the key walk restarts: its counts are dropped
    let map = FakeMap {
        value_size: 4,
        socket: socket.clone(),
        batches: RefCell::new(VecDeque::from([(vec![(1, 0), (2, 1)], Ok(())), (vec![], Err(Errno(libc::EINVAL)))])),
        ..Default::default()
    };
    let (n, kinds, e) = inspect_map_entries_budget(&map, 8, 8, true, &mut b);
    assert_eq!((n, e), (4, None));
    assert_eq!(kinds.iter().map(|k| k.entries).sum::<u32>(), 4, "counted once after the restart: {kinds:?}");
    assert_eq!(socket_metadata_entry_kind(4), "policy_intercept");
    assert_eq!(socket_metadata_entry_kind(8), "unknown_flags");
}

// MC1 — map_count.go:19-28
#[test]
fn mc1_kernel_count_guards() {
    let k = FakeKernel::default();
    let ctx = CancelToken::default();
    let b = InspectionBudget::new(&ctx, far());
    assert_eq!(read_kernel_map_counts(&b, &k, &[]), Ok(BTreeMap::new()));
    let many: Vec<u32> = (0..257).collect();
    assert_eq!(read_kernel_map_counts(&b, &k, &many), Err("too many maps for kernel counter request: 257".into()));
    assert!(k.asked.borrow().is_empty(), "the kernel is not asked for none or too many");
    ctx.cancel("context canceled");
    assert_eq!(read_kernel_map_counts(&b, &k, &[1]), Err("context canceled".into()));
}

// KA1 — diagnostics_api.go:103-156
#[test]
fn ka1_kernel_runtime_for_api() {
    let state = RuntimeState {
        programs: vec![RuntimeProgram { id: 4, name: "sb_tc".into(), program_type: 3, map_ids: vec![1, 2] }],
        programs_error: Some("x".into()),
        map_occupancy: EbpfMapOccupancyDiagnostics { status: "warning".into(), ..Default::default() },
    };
    let d = kernel_runtime_for_api(Timestamp("t".into()), state);
    assert_eq!(d.observed_at, Timestamp("t".into()));
    let p = &d.programs[0];
    assert_eq!(
        (p.id, p.name.as_str(), p.type_.as_str(), p.map_count, p.map_ids.clone()),
        (4, "sb_tc", "SchedCLS", 2, vec![1, 2])
    );
    assert_eq!((d.programs_error.as_str(), d.map_occupancy.status.as_str()), ("x", "warning"));
    let empty = kernel_runtime_for_api(Timestamp::default(), RuntimeState::default());
    assert_eq!(empty.programs_error, "");
}

// KA2 — kernel_runtime_adapter.go:18-25
#[test]
fn ka2_owners_are_asked_for_resources() {
    struct Owner(u32);
    impl KernelRuntimeOwner for Owner {
        fn runtime_resources(&self) -> RuntimeResources {
            let mut r = RuntimeResources::default();
            r.add_program(Ok(Some(RuntimeProgram {
                id: self.0,
                name: String::new(),
                program_type: 0,
                map_ids: vec![],
            })));
            r
        }
    }
    let owners: Vec<Arc<dyn KernelRuntimeOwner>> = vec![Arc::new(Owner(2)), Arc::new(Owner(1))];
    let s = inspect_kernel_runtime_owners(&CancelToken::default(), &FakeKernel::default(), &owners);
    assert_eq!(s.programs.iter().map(|p| p.id).collect::<Vec<_>>(), [1, 2]);
    assert_eq!(s.map_occupancy.status, "pass");
}
