//! Behaviour list of `LookupAssignment` / `RemoveAssignmentIfMatch` (sing-ebpf @c897f17
//! `internal/core/tc_assignment.go`, `map.go`), one test each. The upstream tests
//! (`tc_assignment_test.go`, build tag `ebpf_integration`, real maps) are ported over an in-memory
//! map with kernel element semantics; `privileged_*` repeats the core of them on real bpf(2) maps
//! (ignored; run with sudo).
//!
//! | # | behaviour | Go source | test |
//! |---|---|---|---|
//! | L1 | an invalid tuple fails before the closed check | tc_assignment.go:187-190 | `invalid_tuple_before_closed` |
//! | L2 | closed backend → EBADF | tc_assignment.go:193-195, 268-270 | `closed_backend` |
//! | L3 | missing → not-found wrapping ENOENT; other lookup errors unwrapped | tc_assignment.go:201-210 | `classifies_missing_and_stale` (TestLookupAssignmentClassifiesMissingAndStale :69), `lookup_error_is_not_not_found` |
//! | L4 | another network incarnation → stale wrapping ENOENT, record kept | tc_assignment.go:213-216 | `classifies_missing_and_stale` |
//! | L5 | the released bit is masked: a released record of this incarnation is found, returned unmarked | tc_assignment.go:212-213 | `released_record_is_found` |
//! | L6 | the key includes the interface index | tc_assignment.go:168 | `key_includes_interface_index` (:110) |
//! | L7 | TCP remove consumes atomically (unknown→supported); the fallback leaves the record and marks lookup-only; a stale consumed record is gone; the UDP mirror is never touched by TCP; a new incarnation is accepted | tc_assignment.go:197-199, map.go:75-90 | `removes_entry_on_request` (:146), `tcp_consume_fallback_and_generation` (:174) |
//! | L8 | a UDP lookup without remove keeps the record and never attempts the consume command | tc_assignment.go:200-205 | `keeps_entry_when_not_asked` (:361) |
//! | L9 | a removing non-TCP lookup deletes the record and, for UDP without the no-mirror bit, the mirror at ifindex 0; with the bit the mirror stays; nothing is deleted on a stale record | tc_assignment.go:217-224 | `udp_remove_deletes_record_and_mirror` |
//! | L10 | the no-mirror path bit is stripped from the result | tc_assignment.go:225 | `no_mirror_bit_is_stripped` |
//! | L11 | a missing record is looked up again while a publisher holds the claim (10 checks, 20 µs apart); no claim / a retire claim / another error answer at once | tc_assignment.go:233-254 | `waits_for_its_publisher` (:768), `unsettled_answers_at_once_without_publisher` |
//! | L12 | the unsettled lookup waits for a removal in progress (`removeAccess`) | tc_assignment.go:235-237 | `unsettled_waits_for_removal` |
//! | L13 | consume: an error other than "unavailable" is returned as is; ENOSYS/EINVAL/EOPNOTSUPP/524 fall back to lookup for good | map.go:79-90 | `consume_error_classes` |
//! | L14 | concurrent publication and consumption: never torn, never consumed twice when atomic | tc_assignment.go:197-199 | `concurrent_publication_and_consumption` (:237) |
//! | R1 | remove: missing → false; another lookup error → error | tc_assignment.go:272-277 | `remove_missing_and_error` |
//! | R2 | remove: mismatch → false, no claim written, record kept | tc_assignment.go:278-280 | `remove_if_match` (:385) |
//! | R3 | remove: no claim map → "TC assignment claim map is unavailable" | tc_assignment.go:281-284 | `remove_without_claim_map` |
//! | R4 | remove: claim already held (EEXIST) → false; another claim error → error | tc_assignment.go:286-291 | `remove_claim_conflicts` |
//! | R5 | remove: the fenced re-read changed or vanished → false, claim deleted | tc_assignment.go:292-302 | `remove_fenced_reread` |
//! | R6 | remove: success marks released, stamps now, updates with BPF_EXIST, deletes the claim, queues (key, generation, now) | tc_assignment.go:303-315 | `remove_if_match`, `remove_marks_and_queues` |
//! | R7 | remove: the release update hitting ENOENT → false, nothing queued | tc_assignment.go:305-309 | `remove_update_enoent` |
//! | R8 | remove follows an activity refresh but not a new generation | tc_assignment.go:320-327 | `remove_follows_activity_refresh` (:470) |
//! | R9 | the release queue is bounded by the map capacity; capacity 0 queues nothing | tc_assignment.go:313, tc_release_queue.go:41-49 | `release_queue_bounded_by_capacity` |
//!
//! TestTCPAssignmentLookupOnlyFallbackIsReclaimed (:332) and the SweepFlows half of
//! TestRemoveAssignmentIfMatch (:420-441) are in `flow_sweep_tests.rs`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use core_ebpf_config::maintenance::MapUsage;
use core_ebpf_maps::sys::{BPF_MAP_LOOKUP_AND_DELETE_ELEM, BPF_MAP_LOOKUP_ELEM};
use core_ebpf_maps::SupportMode;

use super::*;
use crate::assignment::make_tc_assign_key;

type LookupHook<V> = Box<dyn FnMut(&mut HashMap<TcAssignKey, V>) + Send>;

/// A hash map with the kernel's element semantics: NOEXIST / EXIST flags, ENOENT, and an atomic
/// LOOKUP_AND_DELETE unless `lookup_and_delete_error` is set (then that errno, as a kernel without
/// the command answers).
#[derive(Default)]
pub(crate) struct FakeMap<V> {
    pub entries: Mutex<HashMap<TcAssignKey, V>>,
    pub lookup_and_delete_error: Mutex<Option<Errno>>,
    pub lookup_error: Mutex<Option<Errno>>,
    pub update_error: Mutex<Option<Errno>>,
    pub delete_error: Mutex<Option<Errno>>,
    pub commands: Mutex<Vec<u32>>,
    pub lookups: AtomicU32,
    /// Called on every lookup, before it reads (a hook to interleave a concurrent writer).
    pub on_lookup: Mutex<Option<LookupHook<V>>>,
    /// Called after a LOOKUP_AND_DELETE took its element (a hook to publish meanwhile).
    pub on_take: Mutex<Option<LookupHook<V>>>,
    /// The errno `BPF_MAP_LOOKUP_BATCH` answers (EINVAL: a kernel without it); `None` serves it.
    pub batch_error: Mutex<Option<Errno>>,
    /// The errno `BPF_MAP_GET_NEXT_KEY` answers; `None` serves it.
    pub next_key_error: Mutex<Option<Errno>>,
    /// The last key of each batch handed out; a batch token is an index here, and the next batch
    /// resumes after that key in iteration order (removals behind the cursor do not shift it).
    pub batch_tokens: Mutex<Vec<TcAssignKey>>,
}

/// The order the fake iterates in (a kernel hash map has some fixed order too).
pub(super) fn key_order(k: &TcAssignKey) -> impl Ord {
    (k.family, k.protocol, k.source_port, k.destination_port, k.interface_index, k.source_addr, k.destination_addr)
}

impl<V: Copy + Send + 'static> FakeMap<V> {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            entries: Mutex::new(HashMap::new()),
            lookup_and_delete_error: Mutex::new(None),
            lookup_error: Mutex::new(None),
            update_error: Mutex::new(None),
            delete_error: Mutex::new(None),
            commands: Mutex::new(Vec::new()),
            lookups: AtomicU32::new(0),
            on_lookup: Mutex::new(None),
            on_take: Mutex::new(None),
            batch_error: Mutex::new(None),
            next_key_error: Mutex::new(None),
            batch_tokens: Mutex::new(Vec::new()),
        })
    }
    fn sorted_keys(&self) -> Vec<TcAssignKey> {
        let mut keys: Vec<_> = self.entries.lock().unwrap().keys().copied().collect();
        keys.sort_by_key(key_order);
        keys
    }
    pub fn put(&self, key: TcAssignKey, value: V) {
        self.entries.lock().unwrap().insert(key, value);
    }
    pub fn get(&self, key: &TcAssignKey) -> Option<V> {
        self.entries.lock().unwrap().get(key).copied()
    }
    pub fn len(&self) -> usize {
        self.entries.lock().unwrap().len()
    }
}

impl<V: Copy + Send + 'static> ElemMap<TcAssignKey, V> for FakeMap<V> {
    fn lookup(&self, key: &TcAssignKey) -> Result<V, Errno> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        let mut entries = self.entries.lock().unwrap();
        if let Some(hook) = self.on_lookup.lock().unwrap().as_mut() {
            hook(&mut entries);
        }
        if let Some(e) = *self.lookup_error.lock().unwrap() {
            return Err(e);
        }
        entries.get(key).copied().ok_or(Errno(libc::ENOENT))
    }
    fn update(&self, key: &TcAssignKey, value: &V, flags: u64) -> Result<(), Errno> {
        if let Some(e) = *self.update_error.lock().unwrap() {
            return Err(e);
        }
        let mut entries = self.entries.lock().unwrap();
        let exists = entries.contains_key(key);
        if flags == BPF_NOEXIST && exists {
            return Err(Errno(libc::EEXIST));
        }
        if flags == BPF_EXIST && !exists {
            return Err(Errno(libc::ENOENT));
        }
        entries.insert(*key, *value);
        Ok(())
    }
    fn delete(&self, key: &TcAssignKey) -> Result<(), Errno> {
        if let Some(e) = *self.delete_error.lock().unwrap() {
            return Err(e);
        }
        self.entries.lock().unwrap().remove(key).map(|_| ()).ok_or(Errno(libc::ENOENT))
    }
    fn command(&self, command: u32, key: &TcAssignKey, value: &mut V) -> Result<(), Errno> {
        self.commands.lock().unwrap().push(command);
        match command {
            BPF_MAP_LOOKUP_AND_DELETE_ELEM => {
                if let Some(e) = *self.lookup_and_delete_error.lock().unwrap() {
                    return Err(e);
                }
                let mut entries = self.entries.lock().unwrap();
                *value = entries.remove(key).ok_or(Errno(libc::ENOENT))?;
                if let Some(hook) = self.on_take.lock().unwrap().as_mut() {
                    hook(&mut entries);
                }
                Ok(())
            }
            BPF_MAP_LOOKUP_ELEM => {
                *value = self.lookup(key)?;
                Ok(())
            }
            _ => Err(Errno(libc::EINVAL)),
        }
    }
    /// GET_NEXT_KEY: the first key for `None` or a key no longer in the map, else the one after it.
    fn next_key(&self, current: Option<&TcAssignKey>, next: &mut TcAssignKey) -> Result<(), Errno> {
        if let Some(e) = *self.next_key_error.lock().unwrap() {
            return Err(e);
        }
        let keys = self.sorted_keys();
        let index = current.and_then(|c| keys.iter().position(|k| k == c)).map_or(0, |i| i + 1);
        *next = *keys.get(index).ok_or(Errno(libc::ENOENT))?;
        Ok(())
    }
    /// LOOKUP_BATCH resuming after the token's key; ENOENT with the last entries.
    fn batch_lookup(
        &self,
        cursor: &mut core_ebpf_maps::BatchCursor,
        keys: &mut [TcAssignKey],
        values: &mut [V],
    ) -> (u32, Result<(), Errno>) {
        if let Some(e) = *self.batch_error.lock().unwrap() {
            return (0, Err(e));
        }
        let sorted = self.sorted_keys();
        let mut tokens = self.batch_tokens.lock().unwrap();
        let start = match cursor.token.as_ref() {
            None => 0,
            Some(t) => {
                let after = tokens[u64::from_le_bytes(t[..8].try_into().unwrap()) as usize];
                sorted.iter().position(|k| key_order(k) > key_order(&after)).unwrap_or(sorted.len())
            }
        };
        let n = keys.len().min(values.len()).min(sorted.len() - start);
        let entries = self.entries.lock().unwrap();
        for i in 0..n {
            keys[i] = sorted[start + i];
            values[i] = entries[&sorted[start + i]];
        }
        if n > 0 {
            tokens.push(sorted[start + n - 1]);
            cursor.token = Some(((tokens.len() - 1) as u64).to_le_bytes().to_vec());
        }
        let end = start + n >= sorted.len();
        (n as u32, if end { Err(Errno(libc::ENOENT)) } else { Ok(()) })
    }
}

/// The return-route store over an empty `tc_return` map (as `newTestAssignmentBackend` creates):
/// every pass is a complete scan of nothing. Records what `SweepFlows` passed; `fail` makes the
/// next pass fail with (failure, failure map, errno).
#[derive(Default)]
pub(super) struct FakeReturns {
    pub pending: std::sync::atomic::AtomicUsize,
    pub calls: Mutex<Vec<ReturnCall>>,
    pub fail: Mutex<Option<(&'static str, &'static str, Errno)>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ReturnCall {
    pub network_generation: u32,
    pub capacity: u32,
    pub max_idle: Duration,
    pub grace: Duration,
    pub budget: u32,
    pub failure_map: &'static str,
    pub failure: &'static str,
}

impl ReturnRouteSweep for Arc<FakeReturns> {
    fn released_pending(&self) -> usize {
        self.pending.load(Ordering::SeqCst)
    }
    fn sweep_return_routes(
        &self,
        _clock: fn() -> u64,
        network_generation: u32,
        capacity: u32,
        max_idle: Duration,
        grace: Duration,
        budget: u32,
        result: &mut TcFlowSweepResult,
    ) -> Result<(), Errno> {
        self.calls.lock().unwrap().push(ReturnCall {
            network_generation,
            capacity,
            max_idle,
            grace,
            budget,
            failure_map: result.failure_map,
            failure: result.failure,
        });
        if let Some((failure, map, e)) = self.fail.lock().unwrap().take() {
            result.failure = failure;
            result.failure_map = map;
            return Err(e);
        }
        result.return_usage_known = true;
        result.return_usage = MapUsage { capacity, entries: 0 };
        Ok(())
    }
}

pub(super) struct Fixture {
    pub store: TcAssignmentStore,
    pub returns: Arc<FakeReturns>,
    pub assignment: Arc<FakeMap<TcAssignValue>>,
    pub udp_lookup: Arc<FakeMap<TcAssignValue>>,
    pub claim: Arc<FakeMap<TcAssignmentClaim>>,
}

pub(super) static CLOCK: AtomicU32 = AtomicU32::new(0);
fn test_clock() -> u64 {
    5_000_000_000 + u64::from(CLOCK.load(Ordering::SeqCst))
}

pub(super) fn fixture_with(capacity: u32, generation: u32, with_claim: bool) -> Fixture {
    fixture_clocked(capacity, generation, with_claim, test_clock)
}

pub(super) fn fixture_clocked(capacity: u32, generation: u32, with_claim: bool, clock: fn() -> u64) -> Fixture {
    let returns = Arc::new(FakeReturns::default());
    let assignment = FakeMap::new();
    let udp_lookup = FakeMap::new();
    let claim = FakeMap::new();
    let maps = AssignmentMaps {
        assignment: Box::new(assignment.clone()),
        udp_lookup: Box::new(udp_lookup.clone()),
        claim: if with_claim { Some(Box::new(claim.clone()) as ClaimMap) } else { None },
        returns: Some(Box::new(returns.clone())),
    };
    Fixture {
        store: TcAssignmentStore::with_clock(maps, capacity, generation, clock),
        returns,
        assignment,
        udp_lookup,
        claim,
    }
}

/// newTestAssignmentBackend: 64 entries, claim map present, network generation 0.
pub(super) fn fixture() -> Fixture {
    fixture_with(0, 0, true)
}

pub(super) fn sa(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

pub(super) fn key(protocol: u8, s: &str, d: &str, ifindex: u32) -> TcAssignKey {
    make_tc_assign_key(protocol, sa(s), sa(d), ifindex).unwrap()
}

const ENOENT_E: Errno = Errno(libc::ENOENT);

#[test]
fn invalid_tuple_before_closed() {
    let f = fixture();
    f.store.close();
    let e = f.store.lookup_assignment(PROTOCOL_UDP, sa("10.0.0.1:1"), sa("[::1]:1"), 0, false).unwrap_err();
    assert_eq!(e, AssignmentError::Invalid("invalid TC eBPF assignment tuple".into()));
    let e = f
        .store
        .remove_assignment_if_match(PROTOCOL_UDP, sa("10.0.0.1:1"), sa("[::1]:1"), 0, TcAssignValue::default())
        .unwrap_err();
    assert!(matches!(e, AssignmentError::Invalid(_)));
}

#[test]
fn closed_backend() {
    let f = fixture();
    f.store.close();
    let e = f.store.lookup_assignment(PROTOCOL_UDP, sa("10.0.0.1:1"), sa("10.0.0.2:1"), 0, false).unwrap_err();
    assert_eq!(e, AssignmentError::Closed);
    assert_eq!(e.errno(), Some(Errno(libc::EBADF)));
    assert_eq!(e.to_string(), "bad file descriptor");
    let e = f
        .store
        .remove_assignment_if_match(PROTOCOL_UDP, sa("10.0.0.1:1"), sa("10.0.0.2:1"), 0, TcAssignValue::default())
        .unwrap_err();
    assert_eq!(e, AssignmentError::Closed);
}

/// TestLookupAssignmentClassifiesMissingAndStale (tc_assignment_test.go:69)
#[test]
fn classifies_missing_and_stale() {
    let f = fixture();
    let (s, d) = ("192.0.2.20:41010", "198.51.100.20:443");
    let e = f.store.lookup_assignment(PROTOCOL_UDP, sa(s), sa(d), 0, false).unwrap_err();
    assert_eq!(e, AssignmentError::NotFound(ENOENT_E));
    assert_eq!(e.errno(), Some(ENOENT_E));
    assert_eq!(e.to_string(), "TC eBPF assignment not found: no such file or directory");
    f.store.set_network_generation(7);
    let k = key(PROTOCOL_UDP, s, d, 0);
    f.assignment.put(k, TcAssignValue { network_generation: 6, ..Default::default() });
    let e = f.store.lookup_assignment(PROTOCOL_UDP, sa(s), sa(d), 0, false).unwrap_err();
    assert_eq!(e, AssignmentError::Stale);
    assert_eq!(e.errno(), Some(ENOENT_E));
    assert_eq!(e.to_string(), "TC eBPF assignment is stale: no such file or directory");
    assert!(f.assignment.get(&k).is_some(), "a stale non-removing lookup keeps the record");
}

#[test]
fn lookup_error_is_not_not_found() {
    let f = fixture();
    *f.assignment.lookup_error.lock().unwrap() = Some(Errno(libc::EPERM));
    let e = f.store.lookup_assignment(PROTOCOL_UDP, sa("10.0.0.1:1"), sa("10.0.0.2:1"), 0, false).unwrap_err();
    assert_eq!(e, AssignmentError::Kernel(Errno(libc::EPERM)));
    assert_eq!(e.to_string(), "operation not permitted");
}

#[test]
fn released_record_is_found() {
    let f = fixture_with(64, 3, true);
    let k = key(PROTOCOL_UDP, "10.0.0.2:1000", "1.1.1.1:53", 4);
    let v = TcAssignValue { socket_cookie: 5, network_generation: 3 | ASSIGNMENT_RELEASED, ..Default::default() };
    f.assignment.put(k, v);
    let got = f.store.lookup_assignment(PROTOCOL_UDP, sa("10.0.0.2:1000"), sa("1.1.1.1:53"), 4, false).unwrap();
    assert_eq!(got.network_generation, 3);
    assert_eq!(got.socket_cookie, 5);
}

/// TestLookupAssignmentKeyIncludesInterfaceIndex (tc_assignment_test.go:110)
#[test]
fn key_includes_interface_index() {
    let f = fixture();
    let (s, d) = ("10.0.0.2:41000", "10.0.0.1:53");
    let written = TcAssignValue {
        socket_cookie: 0x1111,
        ifindex: 5,
        source_mac: [0xaa, 0, 0, 0, 0, 1],
        path: core_ebpf_abi::tc::PATH_SHARED,
        source_mac_valid: 1,
        ..Default::default()
    };
    f.assignment.put(key(PROTOCOL_UDP, s, d, 5), written);
    assert_eq!(f.store.lookup_assignment(PROTOCOL_UDP, sa(s), sa(d), 5, false).unwrap().socket_cookie, 0x1111);
    assert!(f.store.lookup_assignment(PROTOCOL_UDP, sa(s), sa(d), 6, false).is_err());
}

/// TestLookupAssignmentRemovesEntryOnRequest (tc_assignment_test.go:146), both kernels.
#[test]
fn removes_entry_on_request() {
    for fallback in [false, true] {
        let f = fixture();
        if fallback {
            *f.assignment.lookup_and_delete_error.lock().unwrap() = Some(Errno(libc::EINVAL));
        }
        let (s, d) = ("10.0.0.2:41001", "10.0.0.1:443");
        f.assignment.put(
            key(PROTOCOL_TCP, s, d, 0),
            TcAssignValue { socket_cookie: 0x2222, path: core_ebpf_abi::tc::PATH_DELIVERY, ..Default::default() },
        );
        assert_eq!(f.store.lookup_assignment(PROTOCOL_TCP, sa(s), sa(d), 0, true).unwrap().socket_cookie, 0x2222);
        let again = f.store.lookup_assignment(PROTOCOL_TCP, sa(s), sa(d), 0, false);
        if fallback {
            assert_eq!(f.store.consume_support().mode(), SupportMode::Unsupported);
            assert!(again.is_ok(), "lookup-only fallback lost the assignment");
        } else {
            assert_eq!(f.store.consume_support().mode(), SupportMode::Supported);
            assert!(again.is_err(), "the entry survived a lookup that was asked to remove it");
        }
    }
}

/// TestTCPAssignmentConsumeFallbackAndGeneration (tc_assignment_test.go:174)
#[test]
fn tcp_consume_fallback_and_generation() {
    for fallback in [false, true] {
        let f = fixture_with(64, 7, true);
        if fallback {
            f.store.consume_support().mark_unsupported();
        }
        let (s, d) = ("192.0.2.20:41011", "198.51.100.20:443");
        let k = key(PROTOCOL_TCP, s, d, 0);
        // TCP never owns a UDP listener mirror; a sentinel at the same key catches a deletion.
        let sentinel = TcAssignValue { generation: 99, ..Default::default() };
        f.udp_lookup.put(k, sentinel);
        for generation in [6u32, 7, 8] {
            let expected = TcAssignValue {
                generation: u64::from(generation),
                network_generation: generation,
                ..Default::default()
            };
            f.assignment.put(k, expected);
            let r = f.store.lookup_assignment(PROTOCOL_TCP, sa(s), sa(d), 0, true);
            if generation == 7 {
                assert_eq!(r.unwrap(), expected);
            } else {
                assert_eq!(r.unwrap_err(), AssignmentError::Stale, "stale generation {generation} accepted");
            }
            let retained = f.assignment.get(&k);
            if f.store.consume_support().mode() == SupportMode::Unsupported {
                assert_eq!(retained, Some(expected), "fallback must retain for maintenance");
            } else {
                assert_eq!(retained, None, "atomic consume retained a record");
            }
        }
        assert_eq!(f.udp_lookup.get(&k), Some(sentinel), "TCP touched the UDP mirror");
        // A network transition accepts only its new incarnation, also on the fallback.
        f.store.set_network_generation(8);
        let expected = TcAssignValue { generation: 10, network_generation: 8, ..Default::default() };
        f.assignment.put(k, expected);
        assert_eq!(f.store.lookup_assignment(PROTOCOL_TCP, sa(s), sa(d), 0, true).unwrap(), expected);
    }
}

/// TestLookupAssignmentKeepsEntryWhenNotAsked (tc_assignment_test.go:361)
#[test]
fn keeps_entry_when_not_asked() {
    let f = fixture();
    let (s, d) = ("10.0.0.2:41002", "10.0.0.1:53");
    f.assignment.put(
        key(PROTOCOL_UDP, s, d, 7),
        TcAssignValue { socket_cookie: 0x3333, path: core_ebpf_abi::tc::PATH_SHARED, ..Default::default() },
    );
    for _ in 0..3 {
        assert_eq!(f.store.lookup_assignment(PROTOCOL_UDP, sa(s), sa(d), 7, false).unwrap().socket_cookie, 0x3333);
    }
    assert_eq!(
        f.store.consume_support().mode(),
        SupportMode::Unknown,
        "read-only UDP lookup verified the consume command"
    );
    assert!(f.assignment.commands.lock().unwrap().is_empty());
    // a TCP lookup without remove does not consume either
    f.assignment.put(key(PROTOCOL_TCP, s, d, 7), TcAssignValue::default());
    f.store.lookup_assignment(PROTOCOL_TCP, sa(s), sa(d), 7, false).unwrap();
    assert_eq!(f.store.consume_support().mode(), SupportMode::Unknown);
}

#[test]
fn udp_remove_deletes_record_and_mirror() {
    let (s, d) = ("10.0.0.2:5000", "8.8.8.8:53");
    for (path, mirror_kept) in
        [(core_ebpf_abi::tc::PATH_SHARED, false), (core_ebpf_abi::tc::PATH_SHARED | PATH_NO_MIRROR, true)]
    {
        let f = fixture_with(64, 2, true);
        let k = key(PROTOCOL_UDP, s, d, 9);
        let mut mk = k;
        mk.interface_index = 0;
        f.assignment.put(k, TcAssignValue { path, network_generation: 2, ..Default::default() });
        f.udp_lookup.put(mk, TcAssignValue { generation: 1, ..Default::default() });
        let other = key(PROTOCOL_UDP, s, d, 9); // same key; the mirror at index 9 must never be used
        assert_eq!(other, k);
        f.store.lookup_assignment(PROTOCOL_UDP, sa(s), sa(d), 9, true).unwrap();
        assert_eq!(f.assignment.get(&k), None);
        assert_eq!(f.udp_lookup.get(&mk).is_some(), mirror_kept);
        assert!(f.assignment.commands.lock().unwrap().is_empty(), "UDP never consumes");
    }
    // a stale record: nothing deleted
    let f = fixture_with(64, 2, true);
    let k = key(PROTOCOL_UDP, s, d, 9);
    let mut mk = k;
    mk.interface_index = 0;
    f.assignment.put(k, TcAssignValue { network_generation: 1, ..Default::default() });
    f.udp_lookup.put(mk, TcAssignValue::default());
    assert_eq!(f.store.lookup_assignment(PROTOCOL_UDP, sa(s), sa(d), 9, true).unwrap_err(), AssignmentError::Stale);
    assert!(f.assignment.get(&k).is_some() && f.udp_lookup.get(&mk).is_some());
    // another protocol (not TCP, not UDP): record deleted, mirror untouched
    let f = fixture_with(64, 2, true);
    let k = key(1, s, d, 9);
    let mut mk = k;
    mk.interface_index = 0;
    f.assignment.put(k, TcAssignValue { network_generation: 2, ..Default::default() });
    f.udp_lookup.put(mk, TcAssignValue::default());
    f.store.lookup_assignment(1, sa(s), sa(d), 9, true).unwrap();
    assert!(f.assignment.get(&k).is_none() && f.udp_lookup.get(&mk).is_some());
}

#[test]
fn no_mirror_bit_is_stripped() {
    let f = fixture();
    let (s, d) = ("10.0.0.2:5001", "8.8.8.8:53");
    f.assignment.put(key(PROTOCOL_UDP, s, d, 0), TcAssignValue { path: 2 | PATH_NO_MIRROR, ..Default::default() });
    assert_eq!(f.store.lookup_assignment(PROTOCOL_UDP, sa(s), sa(d), 0, false).unwrap().path, 2);
}

/// TestLookupAssignmentWaitsForItsPublisher (tc_assignment_test.go:768)
#[test]
fn waits_for_its_publisher() {
    let f = Arc::new(fixture());
    let (s, d) = ("192.0.2.10:53000", "1.1.1.1:53");
    let k = key(PROTOCOL_UDP, s, d, 0);
    f.claim.put(k, TcAssignmentClaim { socket_cookie: 1, generation: 1, state: ASSIGNMENT_CLAIM_PUBLISH, reserved: 0 });
    let before = f.assignment.lookups.load(Ordering::SeqCst);
    assert_eq!(
        f.store.lookup_assignment(PROTOCOL_UDP, sa(s), sa(d), 0, false).unwrap_err(),
        AssignmentError::NotFound(ENOENT_E),
        "a publisher that never finishes"
    );
    // one first lookup and ten checks
    assert_eq!(f.assignment.lookups.load(Ordering::SeqCst) - before, 1 + ASSIGNMENT_PUBLISH_CHECKS);
    let found = Arc::new(AtomicBool::new(false));
    let started = Arc::new(AtomicBool::new(false));
    let t = {
        let (f, found, started) = (f.clone(), found.clone(), started.clone());
        std::thread::spawn(move || {
            started.store(true, Ordering::SeqCst);
            for _ in 0..1000 {
                if f.store.lookup_assignment(PROTOCOL_UDP, sa(s), sa(d), 0, false).is_ok() {
                    found.store(true, Ordering::SeqCst);
                    return;
                }
            }
        })
    };
    while !started.load(Ordering::SeqCst) {
        std::thread::yield_now();
    }
    f.assignment.put(k, TcAssignValue { socket_cookie: 1, generation: 1, last_seen_ns: 1, ..Default::default() });
    f.claim.delete(&k).unwrap();
    t.join().unwrap();
    assert!(found.load(Ordering::SeqCst), "the published record was not found");
}

#[test]
fn unsettled_answers_at_once_without_publisher() {
    let (s, d) = ("192.0.2.10:53001", "1.1.1.1:53");
    // no claim map
    let f = fixture_with(0, 0, false);
    f.store.lookup_assignment(PROTOCOL_UDP, sa(s), sa(d), 0, false).unwrap_err();
    assert_eq!(f.assignment.lookups.load(Ordering::SeqCst), 2, "first lookup and one check");
    // a retirement claim is not a publisher
    let f = fixture();
    let k = key(PROTOCOL_UDP, s, d, 0);
    f.claim.put(k, TcAssignmentClaim { state: ASSIGNMENT_CLAIM_RETIRE, ..Default::default() });
    f.store.lookup_assignment(PROTOCOL_UDP, sa(s), sa(d), 0, false).unwrap_err();
    assert_eq!(f.assignment.lookups.load(Ordering::SeqCst), 2);
    // a publisher, but the second lookup fails otherwise: that error, at once
    let f = fixture();
    f.claim.put(k, TcAssignmentClaim { state: ASSIGNMENT_CLAIM_PUBLISH, ..Default::default() });
    let errslot = Arc::new(Mutex::new(0u32));
    let e2 = errslot.clone();
    let fa = f.assignment.clone();
    *f.assignment.on_lookup.lock().unwrap() = Some(Box::new(move |_| {
        let mut n = e2.lock().unwrap();
        *n += 1;
        if *n == 2 {
            *fa.lookup_error.lock().unwrap() = Some(Errno(libc::EPERM));
        }
    }));
    assert_eq!(
        f.store.lookup_assignment(PROTOCOL_UDP, sa(s), sa(d), 0, false).unwrap_err(),
        AssignmentError::Kernel(Errno(libc::EPERM))
    );
    assert_eq!(*errslot.lock().unwrap(), 2);
}

#[test]
fn unsettled_waits_for_removal() {
    let f = Arc::new(fixture());
    let (s, d) = ("192.0.2.10:53002", "1.1.1.1:53");
    let k = key(PROTOCOL_UDP, s, d, 0);
    let held = f.store.remove_access.lock().unwrap();
    let t = {
        let f = f.clone();
        std::thread::spawn(move || f.store.lookup_assignment(PROTOCOL_UDP, sa(s), sa(d), 0, false))
    };
    // the first lookup misses; the retry blocks on the removal
    while f.assignment.lookups.load(Ordering::SeqCst) == 0 {
        std::thread::yield_now();
    }
    std::thread::sleep(Duration::from_millis(20));
    assert_eq!(f.assignment.lookups.load(Ordering::SeqCst), 1, "looked again during the removal");
    // the removal puts the record back before it lets go
    f.assignment.put(k, TcAssignValue { socket_cookie: 3, ..Default::default() });
    drop(held);
    assert_eq!(t.join().unwrap().unwrap().socket_cookie, 3);
}

#[test]
fn consume_error_classes() {
    let (s, d) = ("10.0.0.2:41100", "10.0.0.1:443");
    let k = key(PROTOCOL_TCP, s, d, 0);
    // an error other than "unavailable" is returned as is; the mode stays unknown
    let f = fixture();
    f.assignment.put(k, TcAssignValue::default());
    *f.assignment.lookup_and_delete_error.lock().unwrap() = Some(Errno(libc::EPERM));
    assert_eq!(
        f.store.lookup_assignment(PROTOCOL_TCP, sa(s), sa(d), 0, true).unwrap_err(),
        AssignmentError::Kernel(Errno(libc::EPERM))
    );
    assert_eq!(f.store.consume_support().mode(), SupportMode::Unknown);
    // each "unavailable" errno falls back to a lookup for good
    for errno in [libc::ENOSYS, libc::EINVAL, libc::EOPNOTSUPP, 524] {
        let f = fixture();
        f.assignment.put(k, TcAssignValue { socket_cookie: 8, ..Default::default() });
        *f.assignment.lookup_and_delete_error.lock().unwrap() = Some(Errno(errno));
        assert_eq!(f.store.lookup_assignment(PROTOCOL_TCP, sa(s), sa(d), 0, true).unwrap().socket_cookie, 8);
        assert_eq!(f.store.consume_support().mode(), SupportMode::Unsupported, "errno {errno}");
        f.store.lookup_assignment(PROTOCOL_TCP, sa(s), sa(d), 0, true).unwrap();
        assert_eq!(
            *f.assignment.commands.lock().unwrap(),
            vec![BPF_MAP_LOOKUP_AND_DELETE_ELEM, BPF_MAP_LOOKUP_ELEM, BPF_MAP_LOOKUP_ELEM],
            "the command is not tried again"
        );
    }
    // a consume that finds nothing: not found, and the command is verified
    let f = fixture();
    assert_eq!(
        f.store.lookup_assignment(PROTOCOL_TCP, sa(s), sa(d), 0, true).unwrap_err(),
        AssignmentError::NotFound(ENOENT_E)
    );
    assert_eq!(f.store.consume_support().mode(), SupportMode::Supported);
    // the fallback missing: not found, no unsettled retry (TCP removal never waits for a publisher)
    let f = fixture();
    f.store.consume_support().mark_unsupported();
    f.claim.put(k, TcAssignmentClaim { state: ASSIGNMENT_CLAIM_PUBLISH, ..Default::default() });
    assert_eq!(
        f.store.lookup_assignment(PROTOCOL_TCP, sa(s), sa(d), 0, true).unwrap_err(),
        AssignmentError::NotFound(ENOENT_E)
    );
    assert_eq!(f.assignment.lookups.load(Ordering::SeqCst), 1);
}

/// TestTCPAssignmentConcurrentPublicationAndConsumption (tc_assignment_test.go:237)
#[test]
fn concurrent_publication_and_consumption() {
    for fallback in [false, true] {
        let f = Arc::new(fixture());
        if fallback {
            f.store.consume_support().mark_unsupported();
        }
        let (s, d) = ("192.0.2.20:41012", "198.51.100.20:443");
        let _ = f.store.lookup_assignment(PROTOCOL_TCP, sa(s), sa(d), 0, true);
        let atomic = f.store.consume_support().mode() == SupportMode::Supported;
        let k = key(PROTOCOL_TCP, s, d, 0);
        const COUNT: u64 = 256;
        let barrier = Arc::new(std::sync::Barrier::new(4));
        let mut handles = Vec::new();
        for publisher in 0..2u64 {
            let (f, barrier) = (f.clone(), barrier.clone());
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                for index in 0..COUNT {
                    let g = 1 + publisher * COUNT + index;
                    f.assignment.put(
                        k,
                        TcAssignValue { generation: g, socket_cookie: g, ifindex: g as u32, ..Default::default() },
                    );
                }
                Vec::new()
            }));
        }
        for _ in 0..2 {
            let (f, barrier) = (f.clone(), barrier.clone());
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                let mut seen = Vec::new();
                for _ in 0..2 * COUNT {
                    match f.store.lookup_assignment(PROTOCOL_TCP, sa(s), sa(d), 0, true) {
                        Err(AssignmentError::NotFound(_)) => continue,
                        Ok(v) => {
                            assert!(
                                v.generation != 0
                                    && v.generation == v.socket_cookie
                                    && u64::from(v.ifindex) == v.generation,
                                "torn {v:?}"
                            );
                            seen.push(v.generation);
                        }
                        Err(e) => panic!("{e}"),
                    }
                }
                seen
            }));
        }
        let mut seen = std::collections::HashSet::new();
        for h in handles {
            for g in h.join().unwrap() {
                assert!(!(atomic && !seen.insert(g)), "publication {g} consumed twice");
                seen.insert(g);
            }
        }
        match f.store.lookup_assignment(PROTOCOL_TCP, sa(s), sa(d), 0, true) {
            Ok(v) => {
                assert!(!(atomic && seen.contains(&v.generation)), "final publication consumed twice");
                seen.insert(v.generation);
            }
            Err(AssignmentError::NotFound(_)) => {}
            Err(e) => panic!("{e}"),
        }
        assert!(!seen.is_empty(), "no publication was consumed");
        if !atomic {
            let v = f.store.lookup_assignment(PROTOCOL_TCP, sa(s), sa(d), 0, false).unwrap();
            assert!(
                v.generation == COUNT || v.generation == 2 * COUNT,
                "lookup-only consumer deleted the final publication"
            );
        }
    }
}

#[test]
fn remove_missing_and_error() {
    let f = fixture();
    let (s, d) = ("192.0.2.10:53000", "1.1.1.1:443");
    assert_eq!(f.store.remove_assignment_if_match(PROTOCOL_UDP, sa(s), sa(d), 1, TcAssignValue::default()), Ok(false));
    *f.assignment.lookup_error.lock().unwrap() = Some(Errno(libc::EIO));
    assert_eq!(
        f.store.remove_assignment_if_match(PROTOCOL_UDP, sa(s), sa(d), 1, TcAssignValue::default()),
        Err(AssignmentError::Kernel(Errno(libc::EIO)))
    );
}

/// TestRemoveAssignmentIfMatch (tc_assignment_test.go:385), up to the SweepFlows half.
#[test]
fn remove_if_match() {
    let f = fixture_with(64, 0, true);
    let (s, d) = ("192.0.2.10:53000", "1.1.1.1:443");
    let expected = TcAssignValue {
        socket_cookie: 0x4444,
        ifindex: 17,
        path: core_ebpf_abi::tc::PATH_SHARED,
        ..Default::default()
    };
    let k = key(PROTOCOL_UDP, s, d, 17);
    f.assignment.put(k, expected);
    let mismatched = TcAssignValue { socket_cookie: 0x9999, ..Default::default() };
    assert_eq!(f.store.remove_assignment_if_match(PROTOCOL_UDP, sa(s), sa(d), 17, mismatched), Ok(false));
    assert_eq!(f.claim.len(), 0, "a mismatch writes no claim");
    f.store
        .lookup_assignment(PROTOCOL_UDP, sa(s), sa(d), 17, false)
        .expect("mismatched removal deleted the assignment");
    assert_eq!(f.store.remove_assignment_if_match(PROTOCOL_UDP, sa(s), sa(d), 17, expected), Ok(true));
    // a datagram delivered before the close still finds its metadata
    let v = f.store.lookup_assignment(PROTOCOL_UDP, sa(s), sa(d), 17, false).unwrap();
    assert!(same_tc_assignment(v, expected) && v.network_generation & ASSIGNMENT_RELEASED == 0);
    let released = f.assignment.get(&k).unwrap();
    assert_ne!(released.network_generation & ASSIGNMENT_RELEASED, 0, "not marked released");
    assert_eq!(f.claim.len(), 0, "the retirement claim is deleted");
}

#[test]
fn remove_without_claim_map() {
    let f = fixture_with(64, 0, false);
    let (s, d) = ("192.0.2.10:53000", "1.1.1.1:443");
    f.assignment.put(key(PROTOCOL_UDP, s, d, 1), TcAssignValue::default());
    let e = f.store.remove_assignment_if_match(PROTOCOL_UDP, sa(s), sa(d), 1, TcAssignValue::default()).unwrap_err();
    assert_eq!(e, AssignmentError::ClaimUnavailable);
    assert_eq!(e.to_string(), "TC assignment claim map is unavailable");
    // a mismatch answers before the claim map is needed
    assert_eq!(
        f.store.remove_assignment_if_match(
            PROTOCOL_UDP,
            sa(s),
            sa(d),
            1,
            TcAssignValue { generation: 1, ..Default::default() }
        ),
        Ok(false)
    );
}

#[test]
fn remove_claim_conflicts() {
    let (s, d) = ("192.0.2.10:53000", "1.1.1.1:443");
    let f = fixture_with(64, 0, true);
    let k = key(PROTOCOL_UDP, s, d, 1);
    let v = TcAssignValue { socket_cookie: 2, generation: 3, ..Default::default() };
    f.assignment.put(k, v);
    let publisher = TcAssignmentClaim { state: ASSIGNMENT_CLAIM_PUBLISH, ..Default::default() };
    f.claim.put(k, publisher);
    assert_eq!(f.store.remove_assignment_if_match(PROTOCOL_UDP, sa(s), sa(d), 1, v), Ok(false));
    assert_eq!(f.claim.get(&k), Some(publisher), "another's claim is left alone");
    assert_eq!(f.assignment.get(&k), Some(v));
    let f = fixture_with(64, 0, true);
    f.assignment.put(k, v);
    *f.claim.update_error.lock().unwrap() = Some(Errno(libc::E2BIG));
    assert_eq!(
        f.store.remove_assignment_if_match(PROTOCOL_UDP, sa(s), sa(d), 1, v),
        Err(AssignmentError::Kernel(Errno(libc::E2BIG)))
    );
}

#[test]
fn remove_fenced_reread() {
    let (s, d) = ("192.0.2.10:53000", "1.1.1.1:443");
    let k = key(PROTOCOL_UDP, s, d, 1);
    let v = TcAssignValue { socket_cookie: 2, generation: 3, ..Default::default() };
    // a packet republishes between the first lookup and the fenced one
    for (republish, label) in [(Some(TcAssignValue { generation: 4, ..v }), "changed"), (None, "vanished")] {
        let f = fixture_with(64, 0, true);
        f.assignment.put(k, v);
        let n = Arc::new(AtomicU32::new(0));
        let n2 = n.clone();
        *f.assignment.on_lookup.lock().unwrap() = Some(Box::new(move |entries| {
            if n2.fetch_add(1, Ordering::SeqCst) == 1 {
                match republish {
                    Some(r) => {
                        entries.insert(k, r);
                    }
                    None => {
                        entries.remove(&k);
                    }
                }
            }
        }));
        assert_eq!(f.store.remove_assignment_if_match(PROTOCOL_UDP, sa(s), sa(d), 1, v), Ok(false), "{label}");
        assert_eq!(f.claim.len(), 0, "{label}: claim left behind");
        assert_eq!(f.store.released_pending(), 0);
    }
    // the fenced re-read fails otherwise: the error, claim deleted
    let f = fixture_with(64, 0, true);
    f.assignment.put(k, v);
    let n = Arc::new(AtomicU32::new(0));
    let (n2, fa) = (n.clone(), f.assignment.clone());
    *f.assignment.on_lookup.lock().unwrap() = Some(Box::new(move |_| {
        if n2.fetch_add(1, Ordering::SeqCst) == 1 {
            *fa.lookup_error.lock().unwrap() = Some(Errno(libc::EIO));
        }
    }));
    assert_eq!(
        f.store.remove_assignment_if_match(PROTOCOL_UDP, sa(s), sa(d), 1, v),
        Err(AssignmentError::Kernel(Errno(libc::EIO)))
    );
    assert_eq!(f.claim.len(), 0);
}

#[test]
fn remove_marks_and_queues() {
    CLOCK.store(777, Ordering::SeqCst);
    let f = fixture_with(64, 5, true);
    let (s, d) = ("192.0.2.10:53000", "1.1.1.1:443");
    let k = key(PROTOCOL_UDP, s, d, 1);
    let v = TcAssignValue {
        socket_cookie: 2,
        generation: 3,
        last_seen_ns: 10,
        path: 1 | PATH_NO_MIRROR,
        network_generation: 5,
        ..Default::default()
    };
    f.assignment.put(k, v);
    // expected without the kernel-only bit and with an older stamp still matches
    let expected = TcAssignValue { path: 1, last_seen_ns: 1, ..v };
    assert_eq!(f.store.remove_assignment_if_match(PROTOCOL_UDP, sa(s), sa(d), 1, expected), Ok(true));
    let now = 5_000_000_000 + 777;
    let got = f.assignment.get(&k).unwrap();
    assert_eq!(got, TcAssignValue { network_generation: 5 | ASSIGNMENT_RELEASED, last_seen_ns: now, ..v });
    let mut q = f.store.release.lock().unwrap();
    assert_eq!(q.pending(), 1);
    assert_eq!(q.next_due(u64::MAX, 0), Some(ReleasedAssignment { key: k, generation: 3, released_ns: now }));
    drop(q);
    // a second release of the released record matches again (identity ignores the released bit)
    assert_eq!(f.store.remove_assignment_if_match(PROTOCOL_UDP, sa(s), sa(d), 1, expected), Ok(true));
}

#[test]
fn remove_update_enoent() {
    let f = fixture_with(64, 0, true);
    let (s, d) = ("192.0.2.10:53000", "1.1.1.1:443");
    let k = key(PROTOCOL_UDP, s, d, 1);
    f.assignment.put(k, TcAssignValue::default());
    *f.assignment.update_error.lock().unwrap() = Some(ENOENT_E);
    assert_eq!(f.store.remove_assignment_if_match(PROTOCOL_UDP, sa(s), sa(d), 1, TcAssignValue::default()), Ok(false));
    assert_eq!(f.store.released_pending(), 0);
    assert_eq!(f.claim.len(), 0);
    *f.assignment.update_error.lock().unwrap() = Some(Errno(libc::ENOMEM));
    assert_eq!(
        f.store.remove_assignment_if_match(PROTOCOL_UDP, sa(s), sa(d), 1, TcAssignValue::default()),
        Err(AssignmentError::Kernel(Errno(libc::ENOMEM)))
    );
    assert_eq!(f.claim.len(), 0);
}

/// TestRemoveAssignmentIfMatchFollowsActivityRefresh (tc_assignment_test.go:470)
#[test]
fn remove_follows_activity_refresh() {
    let f = fixture_with(64, 0, true);
    let (s, d) = ("192.0.2.10:53000", "1.1.1.1:443");
    let k = key(PROTOCOL_UDP, s, d, 17);
    let written = TcAssignValue {
        socket_cookie: 0x4444,
        last_seen_ns: 100,
        ifindex: 17,
        path: core_ebpf_abi::tc::PATH_SHARED,
        generation: 1,
        ..Default::default()
    };
    f.assignment.put(k, written);
    let expected = f.store.lookup_assignment(PROTOCOL_UDP, sa(s), sa(d), 17, false).unwrap();
    f.assignment.put(k, TcAssignValue { last_seen_ns: 300, generation: 2, ..written });
    assert_eq!(
        f.store.remove_assignment_if_match(PROTOCOL_UDP, sa(s), sa(d), 17, expected),
        Ok(false),
        "a newer generation was removed"
    );
    f.assignment.put(k, TcAssignValue { last_seen_ns: 200, ..written });
    assert_eq!(f.store.remove_assignment_if_match(PROTOCOL_UDP, sa(s), sa(d), 17, expected), Ok(true));
    let released = f.assignment.get(&k).unwrap();
    assert!(released.network_generation & ASSIGNMENT_RELEASED != 0 && released.generation == written.generation);
}

#[test]
fn release_queue_bounded_by_capacity() {
    let (s, d) = ("192.0.2.10:53000", "1.1.1.1:443");
    for (capacity, want) in [(0u32, 0usize), (2, 2)] {
        let f = fixture_with(capacity, 0, true);
        for ifindex in 1..=3 {
            f.assignment.put(key(PROTOCOL_UDP, s, d, ifindex), TcAssignValue::default());
            assert_eq!(
                f.store.remove_assignment_if_match(PROTOCOL_UDP, sa(s), sa(d), ifindex, TcAssignValue::default()),
                Ok(true)
            );
        }
        assert_eq!(f.store.released_pending(), want, "capacity {capacity}");
    }
}

/// The core of the upstream tests on real maps (needs CAP_BPF: `sudo -E cargo test -- --ignored`).
#[test]
#[ignore = "needs bpf(2): run with sudo"]
fn privileged_lookup_and_release_on_real_maps() {
    use core_ebpf_maps::sys::BPF_MAP_TYPE_HASH;
    use core_ebpf_maps::MapFd;

    use crate::sys::TypedMap;
    const NO_PREALLOC: u32 = 1;
    let mk = |value_size: u32| MapFd::create(BPF_MAP_TYPE_HASH, 44, value_size, 64, NO_PREALLOC).expect("create map");
    let assignment = TypedMap::<TcAssignValue>::new(mk(40));
    let udp_lookup = TypedMap::<TcAssignValue>::new(mk(40));
    let claim = TypedMap::<TcAssignmentClaim>::new(mk(24));
    let store = TcAssignmentStore::new(
        AssignmentMaps {
            assignment: Box::new(assignment),
            udp_lookup: Box::new(udp_lookup),
            claim: Some(Box::new(claim)),
            returns: None,
        },
        64,
        0,
    );
    let raw = |store: &TcAssignmentStore| -> &AssignMap {
        // the store's own map, as the upstream tests read `flowStore.assignment.mapFD`
        let g = store.access.read().unwrap();
        let p: *const AssignMap = &g.as_ref().unwrap().maps.assignment;
        drop(g);
        // SAFETY: the runtime is not replaced while the test holds the store.
        unsafe { &*p }
    };
    let (s, d) = ("192.0.2.10:53000", "1.1.1.1:443");
    let k = key(PROTOCOL_UDP, s, d, 17);
    let expected = TcAssignValue {
        socket_cookie: 0x4444,
        ifindex: 17,
        path: core_ebpf_abi::tc::PATH_SHARED,
        ..Default::default()
    };
    assert_eq!(
        store.lookup_assignment(PROTOCOL_UDP, sa(s), sa(d), 17, false).unwrap_err(),
        AssignmentError::NotFound(ENOENT_E)
    );
    raw(&store).update(&k, &expected, 0).unwrap();
    assert_eq!(store.lookup_assignment(PROTOCOL_UDP, sa(s), sa(d), 17, false).unwrap(), expected);
    assert_eq!(store.remove_assignment_if_match(PROTOCOL_UDP, sa(s), sa(d), 17, expected), Ok(true));
    assert_ne!(raw(&store).lookup(&k).unwrap().network_generation & ASSIGNMENT_RELEASED, 0);
    // TCP consumption on this kernel
    let tk = key(PROTOCOL_TCP, s, d, 0);
    raw(&store).update(&tk, &TcAssignValue { socket_cookie: 0x2222, ..Default::default() }, 0).unwrap();
    assert_eq!(store.lookup_assignment(PROTOCOL_TCP, sa(s), sa(d), 0, true).unwrap().socket_cookie, 0x2222);
    match store.consume_support().mode() {
        SupportMode::Supported => assert_eq!(raw(&store).lookup(&tk), Err(ENOENT_E)),
        SupportMode::Unsupported => assert!(raw(&store).lookup(&tk).is_ok()),
        SupportMode::Unknown => panic!("the consume command was not verified"),
    }
}
