use std::cell::RefCell;
use std::io::Read;
use std::rc::Rc;

use super::*;

type Log = Rc<RefCell<Vec<String>>>;

fn record(id: u32, capacity: u32, count: i64) -> Vec<u8> {
    let mut r = Vec::with_capacity(16);
    r.extend_from_slice(&id.to_ne_bytes());
    r.extend_from_slice(&capacity.to_ne_bytes());
    r.extend_from_slice(&count.to_ne_bytes());
    r
}

#[derive(Default, Clone)]
struct Fake {
    log: Log,
    load_err: Option<String>,
    put_err_at: Option<u32>,
    open_err: Option<String>,
    read_err: bool,
    stream: Vec<u8>,
}

struct FakeSession(Fake);

impl Drop for FakeSession {
    fn drop(&mut self) {
        self.0.log.borrow_mut().push("close objects".into());
    }
}

struct FakeStream {
    log: Log,
    data: std::io::Cursor<Vec<u8>>,
    fail: bool,
    read: Rc<RefCell<usize>>,
}

impl Read for FakeStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.fail {
            return Err(std::io::Error::other("iter read failed"));
        }
        // at most 7 bytes a call, to exercise a looping reader
        let n = buf.len().min(7);
        let n = self.data.read(&mut buf[..n])?;
        *self.read.borrow_mut() += n;
        Ok(n)
    }
}

impl Drop for FakeStream {
    fn drop(&mut self) {
        self.log.borrow_mut().push("close stream".into());
    }
}

impl CounterLoader for Fake {
    type Session = FakeSession;
    fn load(&self) -> Result<FakeSession, String> {
        self.log.borrow_mut().push("load".into());
        match &self.load_err {
            Some(e) => Err(e.clone()),
            None => Ok(FakeSession(self.clone())),
        }
    }
}

thread_local! {
    static READ: Rc<RefCell<usize>> = Rc::new(RefCell::new(0));
}

impl CounterSession for FakeSession {
    fn put(&mut self, id: u32) -> Result<(), String> {
        self.0.log.borrow_mut().push(format!("put {id}=1"));
        if self.0.put_err_at == Some(id) {
            return Err(format!("put {id} failed"));
        }
        Ok(())
    }
    fn open(&mut self) -> Result<Box<dyn Read>, String> {
        self.0.log.borrow_mut().push("open".into());
        if let Some(e) = &self.0.open_err {
            return Err(e.clone());
        }
        Ok(Box::new(FakeStream {
            log: self.0.log.clone(),
            data: std::io::Cursor::new(self.0.stream.clone()),
            fail: self.0.read_err,
            read: READ.with(|r| r.clone()),
        }))
    }
}

fn log(f: &Fake) -> Vec<String> {
    f.log.borrow().clone()
}

// MK1 — map_count.go:23-28
#[test]
fn mk1_guards_before_loading() {
    let f = Fake::default();
    assert_eq!(read_kernel_map_counts_with(&f, &[]), Ok(BTreeMap::new()));
    let many: Vec<u32> = (1..=257).collect();
    assert_eq!(read_kernel_map_counts_with(&f, &many), Err("too many maps for kernel counter request: 257".into()));
    assert!(log(&f).is_empty(), "nothing loads for none or too many: {:?}", log(&f));
    // 256 is the request map's capacity and still allowed (boundary)
    let full: Vec<u32> = (1..=256).collect();
    assert_eq!(read_kernel_map_counts_with(&f, &full), Ok(BTreeMap::new()));
}

// MK2 — map_count.go:29-38
#[test]
fn mk2_failed_load_is_the_error() {
    let f = Fake { load_err: Some("kernel BTF has no function bpf_map_sum_elem_count".into()), ..Default::default() };
    assert_eq!(read_kernel_map_counts_with(&f, &[1]), Err("kernel BTF has no function bpf_map_sum_elem_count".into()));
    assert_eq!(log(&f), ["load"], "nothing put after a failed load");
}

// MK3 — map_count.go:40-49
#[test]
fn mk3_every_id_put_with_one_requested_set_distinct() {
    let f = Fake { stream: [record(4, 8, 2), record(9, 8, 3)].concat(), ..Default::default() };
    let counts = read_kernel_map_counts_with(&f, &[9, 4, 9]).unwrap();
    assert_eq!(counts, BTreeMap::from([(4, 2), (9, 3)]));
    assert_eq!(log(&f)[..4], ["load", "put 9=1", "put 4=1", "put 9=1"]);
}

// MK4 — map_count.go:45-47
#[test]
fn mk4_failed_put_stops_before_attach() {
    let f = Fake { put_err_at: Some(4), ..Default::default() };
    assert_eq!(read_kernel_map_counts_with(&f, &[3, 4, 5]), Err("put 4 failed".into()));
    assert_eq!(log(&f), ["load", "put 3=1", "put 4=1", "close objects"]);
}

// MK5 — map_count.go:50-59
#[test]
fn mk5_failed_attach_or_open_is_the_error() {
    let f = Fake { open_err: Some("attach sb_map_count iterator: EPERM".into()), ..Default::default() };
    assert_eq!(read_kernel_map_counts_with(&f, &[3]), Err("attach sb_map_count iterator: EPERM".into()));
    assert_eq!(log(&f), ["load", "put 3=1", "open", "close objects"]);
}

// MK6 — map_count.go:60, :75
#[test]
fn mk6_read_bounded_by_distinct_ids() {
    // two distinct ids (three given) allow 33 bytes; a stream of five records stops there
    let stream: Vec<u8> = (1..=5).flat_map(|id| record(id, 8, 1)).collect();
    let f = Fake { stream, ..Default::default() };
    READ.with(|r| *r.borrow_mut() = 0);
    assert_eq!(read_kernel_map_counts_with(&f, &[1, 2, 2]), Err("invalid kernel map counter record length: 33".into()));
    assert_eq!(READ.with(|r| *r.borrow()), 33, "never read past distinct * 16 + 1");
    // exactly the requested records pass
    let f = Fake { stream: [record(1, 8, 1), record(2, 8, 1)].concat(), ..Default::default() };
    assert_eq!(read_kernel_map_counts_with(&f, &[1, 2]), Ok(BTreeMap::from([(1, 1), (2, 1)])));
}

// MK7 — map_count.go:61-63
#[test]
fn mk7_read_error_is_the_error() {
    let f = Fake { read_err: true, ..Default::default() };
    assert_eq!(read_kernel_map_counts_with(&f, &[1]), Err("read kernel map counters: iter read failed".into()));
}

// MK8 — map_count.go:74-91
#[test]
fn mk8_decoding_rules() {
    let run = |stream: Vec<u8>, ids: &[u32]| read_kernel_map_counts_with(&Fake { stream, ..Default::default() }, ids);
    // clamped to 0..=capacity (:86-87): -1 -> 0, 7 of 8, 100 of 8 -> 8, capacity itself
    for (used, want) in [(-1i64, 0u32), (0, 0), (7, 7), (8, 8), (100, 8), (i64::MIN, 0), (i64::MAX, 8)] {
        assert_eq!(run(record(42, 8, used), &[42]), Ok(BTreeMap::from([(42, want)])), "used={used}");
    }
    // a record of 15 bytes, not a multiple of 16 (:75-76)
    assert_eq!(run(record(42, 8, 1)[..15].to_vec(), &[42]), Err("invalid kernel map counter record length: 15".into()));
    // an id not requested (:83-84)
    assert_eq!(run(record(41, 8, 1), &[42, 43]), Err("unexpected kernel map counter id: 41".into()));
    // a repeated id (:83-84)
    assert_eq!(
        run([record(42, 8, 1), record(42, 8, 1)].concat(), &[42, 43]),
        Err("unexpected kernel map counter id: 42".into())
    );
    // a requested map without a record has no count, not a zero; an empty stream is no counts
    assert_eq!(run(record(42, 8, 1), &[42, 43]), Ok(BTreeMap::from([(42, 1)])));
    assert_eq!(run(vec![], &[42]), Ok(BTreeMap::new()));
}

// MK9 — map_count.go:39, :54, :59
#[test]
fn mk9_everything_released_whatever_the_outcome() {
    let f = Fake { stream: record(1, 8, 1), ..Default::default() };
    read_kernel_map_counts_with(&f, &[1]).unwrap();
    assert_eq!(log(&f), ["load", "put 1=1", "open", "close stream", "close objects"]);
    let f = Fake { stream: record(7, 8, 1), ..Default::default() };
    read_kernel_map_counts_with(&f, &[1]).unwrap_err();
    assert_eq!(log(&f)[3..], ["close stream", "close objects"], "released before a decode error returns");
}

// MK10 — map_count.go:33-34
#[test]
fn mk10_upstream_kernel_names() {
    assert_eq!((REQUEST_MAP_NAME, PROGRAM_NAME), ("sb_count_req", "sb_map_count"));
    assert_eq!((REQUEST_MAP_ENTRIES as usize, RECORD_SIZE), (MAX_KERNEL_COUNT_IDS, 16));
}

fn privileged() -> bool {
    if std::env::var("KITE_EBPF_PRIV").as_deref() == Ok("1") {
        return true;
    }
    eprintln!("skipped: set KITE_EBPF_PRIV=1 (needs CAP_BPF / root)");
    false
}

// MK2 / MK3 / MK8 on the running kernel — map_count_integration_test.go:14-66 (map_count.go:29-67,
// map_count.bpf.c:34-46): a Hash map of 37 entries counts 37; an LPM trie (no elem_count) and an
// Array write no record, never a healthy zero. A kernel whose BTF lacks the counter pieces fails
// the request (pre-6.6: bounded enumeration stays), a skip unless
// `KITE_EBPF_TEST_KERNEL_COUNT=required` (upstream `SING_EBPF_TEST_KERNEL_COUNT`, :33-36).
#[test]
#[ignore]
fn mk_privileged_counts_on_this_kernel() {
    use crate::runtime_resources::{map_type, RuntimeKernel};
    use crate::runtime_resources_prod::{map_info_by_fd, ProdRuntimeKernel};
    use std::os::fd::BorrowedFd;
    if !privileged() {
        return;
    }
    let hash = MapFd::create(map_type::HASH, 4, 4, 64, 0).expect("BPF_MAP_CREATE (privileged run)");
    for k in 0u32..37 {
        hash.update(&k, &k, 0).expect("update");
    }
    let id = |m: &MapFd| {
        // SAFETY: the map fd is open for this borrow
        map_info_by_fd(unsafe { BorrowedFd::borrow_raw(m.raw()) }).unwrap().unwrap().0
    };
    let hash_id = id(&hash);
    let counts = match ProdRuntimeKernel.kernel_map_counts(&[hash_id]) {
        Ok(c) => c,
        Err(e) => {
            assert_ne!(
                std::env::var("KITE_EBPF_TEST_KERNEL_COUNT").as_deref(),
                Ok("required"),
                "kernel map counter required: {e}"
            );
            assert!(kernel_map_count_btf().is_err(), "the counter BTF is present, so the request must work: {e}");
            return eprintln!("skipped: optional counter unavailable: {e}");
        }
    };
    assert_eq!(counts, BTreeMap::from([(hash_id, 37)]));
    // LRUHash, the other type the counter stands for (map_count.go:70-72 kernelCountSupported; upstream
    // map_count_integration_test.go covers Hash only): the kernel's LRU update / delete paths move the
    // same per-cpu elem_count (htab_lru_map_update_elem / htab_lru_map_delete_elem, Linux 6.6+). A
    // capacity far above the 37 entries keeps the common LRU from evicting while other CPUs hold free
    // nodes, so the count is exact.
    let lru = MapFd::create(map_type::LRU_HASH, 4, 4, 4096, 0).expect("lru");
    for k in 0u32..37 {
        lru.update(&k, &k, 0).expect("lru update");
    }
    let lru_id = id(&lru);
    assert_eq!(
        ProdRuntimeKernel.kernel_map_counts(&[hash_id, lru_id]),
        Ok(BTreeMap::from([(hash_id, 37), (lru_id, 37)])),
        "LRUHash counted by the kernel like Hash"
    );
    lru.update(&7u32, &70u32, 0).expect("lru overwrite");
    lru.delete(&0u32).expect("lru delete");
    assert_eq!(
        ProdRuntimeKernel.kernel_map_counts(&[lru_id]),
        Ok(BTreeMap::from([(lru_id, 36)])),
        "an LRU overwrite keeps the count, a delete lowers it"
    );
    // BPF_F_NO_PREALLOC LPM trie (8-byte key) and an Array: no elem_count, no record
    let lpm = MapFd::create(map_type::LPM_TRIE, 8, 4, 64, 1).expect("lpm");
    let mut key = [0u8; 8];
    key[..4].copy_from_slice(&32u32.to_ne_bytes());
    key[4..].copy_from_slice(&1u32.to_ne_bytes());
    lpm.update(&key, &1u32, 0).expect("lpm update");
    let array = MapFd::create(map_type::ARRAY, 4, 8, 4, 0).expect("array");
    assert_eq!(ProdRuntimeKernel.kernel_map_counts(&[id(&lpm), id(&array)]), Ok(BTreeMap::new()));
    // each request loads its own object and leaves nothing behind: a deletion is seen next time
    hash.delete(&0u32).expect("delete");
    assert_eq!(ProdRuntimeKernel.kernel_map_counts(&[hash_id]), Ok(BTreeMap::from([(hash_id, 36)])));
}
