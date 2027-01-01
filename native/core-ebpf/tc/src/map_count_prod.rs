//! The kernel element-count request behind [`crate::runtime_resources::RuntimeKernel::kernel_map_counts`]
//! (R28 c2): sing-ebpf @57b271b `internal/core/map_count.go:19-91` (`readKernelMapCounts`,
//! `decodeKernelMapCounts`) over the hand-built `sb_map_count` iterator program
//! (`core_ebpf_asm::map_count`, the Rust form of `native/map_count.bpf.c`) and the kernel BTF
//! reader (`core_ebpf_loader::kernel_btf`, what cilium/ebpf's CO-RE / kfunc resolution reads).
//!
//! The request steps are behind [`CounterLoader`] / [`CounterSession`], so every rule is tested
//! without a kernel; [`ProdCounterLoader`] is the running kernel.
//!
//! Counting (what one record means, map_count.bpf.c:34-46): the `bpf_map` iterator visits every
//! map of the kernel; a map whose id is in the request map and that keeps a per-CPU element
//! counter (`bpf_map.elem_count`, Hash / LRUHash since Linux 6.6) writes `{id, max_entries,
//! bpf_map_sum_elem_count(map)}`; any other requested map writes nothing (the caller reports it
//! `kernel_count_missing`, map_occupancy.go:254-258).
//!
//! Behaviour list (one test each, `map_count_prod_tests.rs`):
//! - MK1 guards: no id asks nothing and returns no counts; more than 256 ids is refused with
//!   `too many maps for kernel counter request: <n>` before anything loads (map_count.go:23-28).
//! - MK2 a failed load of the counter object (kernel BTF without `bpf_map.elem_count` /
//!   `bpf_map_sum_elem_count`, a refused map or program) is the request's error, nothing is put
//!   (:29-38).
//! - MK3 every id is put into the request map with value 1, in order; the requested set is the
//!   distinct ids (:40-49).
//! - MK4 a failed put stops the request with that error; the iterator is not attached (:45-47).
//! - MK5 a failed attach / open of the iterator is the request's error (:50-59).
//! - MK6 the stream is read up to `distinct ids * 16 + 1` bytes, so a stream longer than the
//!   requested records is an invalid length, never an unbounded read (:60, :75).
//! - MK7 a read error is the request's error (:61-63).
//! - MK8 decoding (:74-91): records of 16 bytes (`id u32, capacity u32, count i64`, native
//!   endian); a length not a multiple of 16 or more records than distinct ids is
//!   `invalid kernel map counter record length: <n>`; an id not requested or repeated is
//!   `unexpected kernel map counter id: <id>`; the count is clamped to `0..=capacity` (per-CPU
//!   sums can cross the bounds during churn, :86-87); a requested map without a record has no
//!   count (not a zero).
//! - MK9 the counter object, the iterator link and the stream are released when the request
//!   ends, whatever its outcome (`defer Close`, :39, :54, :59): no FD outlives the diagnostic
//!   request (:16-18).
//! - MK10 the object is named as upstream renames it: request map `sb_count_req`, program
//!   `sb_map_count` (:33-34).
//!
//! Decisions (参考 map_count.go, 理由):
//! - D1 the per-id context check (:42-44) and the checks before / after the request (:20-22,
//!   :64-66) are the caller's [`crate::runtime_resources::read_kernel_map_counts`], which checks
//!   the request context before asking and after the counts come back; the [`RuntimeKernel`]
//!   signature (c1's `runtime_resources.rs`) stays unchanged. At most 256 puts sit between the two
//!   checks, and a request that expired meanwhile still ends with the context error, the same
//!   observable result as upstream (the caller then records `kernel_count_unavailable`).
//! - D2 the kernel BTF layout / ids are read once per process and kept (success or failure):
//!   cilium/ebpf caches `btf.LoadKernelSpec` the same way, and the running kernel's BTF does not
//!   change under the process.
//!
//! [`RuntimeKernel`]: crate::runtime_resources::RuntimeKernel

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::OnceLock;

use core_ebpf_asm::map_count::{
    decode_kernel_map_counts, map_count_instructions, MapCountLayout, PROGRAM_NAME, RECORD_SIZE, REQUEST_MAP_ENTRIES,
    REQUEST_MAP_NAME,
};
use core_ebpf_loader::kernel_btf::{KernelBtf, MapCountIds};
use core_ebpf_maps::{Errno, MapFd};

use crate::runtime_resources::MAX_KERNEL_COUNT_IDS;

/// One loaded counter object (map_count.go:29-39 `objects`): the request map and the program.
pub trait CounterSession {
    /// map_count.go:45 `objects.Maps["count_requests"].Put(uint32(id), uint32(1))`
    fn put(&mut self, id: u32) -> Result<(), String>;
    /// map_count.go:50-59 `link.AttachIter` + `iterator.Open()`: the stream owns the link.
    fn open(&mut self) -> Result<Box<dyn Read>, String>;
}

/// map_count.go:29-38 `BPFGen.LoadMapCount` + renames + `NewCollection`.
pub trait CounterLoader {
    type Session: CounterSession;
    fn load(&self) -> Result<Self::Session, String>;
}

/// MK1-MK9: map_count.go:19-67 past the context checks (D1).
pub fn read_kernel_map_counts_with<L: CounterLoader>(loader: &L, ids: &[u32]) -> Result<BTreeMap<u32, u32>, String> {
    if ids.is_empty() {
        return Ok(BTreeMap::new());
    }
    if ids.len() > MAX_KERNEL_COUNT_IDS {
        return Err(format!("too many maps for kernel counter request: {}", ids.len()));
    }
    let mut session = loader.load()?;
    let mut requested = BTreeSet::new();
    for &id in ids {
        session.put(id)?;
        requested.insert(id);
    }
    let data = {
        let stream = session.open()?;
        let mut data = Vec::new();
        stream
            .take((requested.len() * RECORD_SIZE + 1) as u64)
            .read_to_end(&mut data)
            .map_err(|e| format!("read kernel map counters: {e}"))?;
        data
    };
    drop(session);
    let requested: Vec<u32> = requested.into_iter().collect();
    let counts = decode_kernel_map_counts(&data, &requested).map_err(|e| e.to_string())?;
    Ok(counts.into_iter().map(|c| (c.id, c.count)).collect())
}

// ---- the running kernel ----

const BPF_MAP_CREATE: i64 = 0;
const BPF_PROG_LOAD: i64 = 5;
const BPF_LINK_CREATE: i64 = 28;
const BPF_ITER_CREATE: i64 = 33;
const BPF_MAP_TYPE_HASH: u32 = 1;
const BPF_PROG_TYPE_TRACING: u32 = 26;
const BPF_TRACE_ITER: u32 = 28;

fn bpf(command: i64, attr: &mut [u8]) -> Result<OwnedFd, Errno> {
    // SAFETY: attr is a zero-padded bpf_attr; embedded pointers are the caller's buffers, alive
    // across the call.
    let r = unsafe { libc::syscall(libc::SYS_bpf, command, attr.as_mut_ptr(), attr.len() as u32) };
    if r < 0 {
        return Err(Errno(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
    }
    // SAFETY: the commands used here return a new descriptor we own.
    Ok(unsafe { OwnedFd::from_raw_fd(r as RawFd) })
}

fn put(a: &mut [u8], off: usize, v: &[u8]) {
    a[off..off + v.len()].copy_from_slice(v);
}

/// What the kernel BTF resolves for `sb_map_count` (D2), or why it cannot.
pub fn kernel_map_count_btf() -> Result<(MapCountLayout, MapCountIds), String> {
    static BTF: OnceLock<Result<(MapCountLayout, MapCountIds), String>> = OnceLock::new();
    BTF.get_or_init(|| {
        let k = KernelBtf::load().map_err(|e| e.to_string())?;
        Ok((k.map_count_layout().map_err(|e| e.to_string())?, k.map_count_ids().map_err(|e| e.to_string())?))
    })
    .clone()
}

/// The running kernel's counter object.
#[derive(Debug, Default, Clone, Copy)]
pub struct ProdCounterLoader;

/// `count_requests` and `sb_map_count`, closed on drop (MK9).
pub struct ProdCounterSession {
    requests: MapFd,
    program: OwnedFd,
}

impl CounterLoader for ProdCounterLoader {
    type Session = ProdCounterSession;
    fn load(&self) -> Result<ProdCounterSession, String> {
        let (layout, ids) = kernel_map_count_btf().map_err(|e| format!("load kernel map counter: {e}"))?;
        // count_requests: BPF_MAP_TYPE_HASH u32 -> u32, 256 entries, named sb_count_req (MK10)
        let mut a = [0u8; 72];
        put(&mut a, 0, &BPF_MAP_TYPE_HASH.to_ne_bytes());
        put(&mut a, 4, &4u32.to_ne_bytes());
        put(&mut a, 8, &4u32.to_ne_bytes());
        put(&mut a, 12, &REQUEST_MAP_ENTRIES.to_ne_bytes());
        put(&mut a, 28, REQUEST_MAP_NAME.as_bytes());
        let requests =
            MapFd::from_owned(bpf(BPF_MAP_CREATE, &mut a).map_err(|e| format!("map {REQUEST_MAP_NAME}: {e}"))?);
        let insns = map_count_instructions(layout, requests.raw(), ids.kfunc as i32)
            .to_bytes()
            .map_err(|e| format!("program {PROGRAM_NAME}: {e:?}"))?;
        let license = b"GPL\0";
        let mut a = [0u8; 144];
        put(&mut a, 0, &BPF_PROG_TYPE_TRACING.to_ne_bytes());
        put(&mut a, 4, &((insns.len() / 8) as u32).to_ne_bytes());
        put(&mut a, 8, &(insns.as_ptr() as u64).to_ne_bytes());
        put(&mut a, 16, &(license.as_ptr() as u64).to_ne_bytes());
        put(&mut a, 48, PROGRAM_NAME.as_bytes());
        put(&mut a, 68, &BPF_TRACE_ITER.to_ne_bytes());
        put(&mut a, 108, &ids.iter_target.to_ne_bytes());
        let program = bpf(BPF_PROG_LOAD, &mut a).map_err(|e| format!("program {PROGRAM_NAME}: {e}"))?;
        Ok(ProdCounterSession { requests, program })
    }
}

impl CounterSession for ProdCounterSession {
    fn put(&mut self, id: u32) -> Result<(), String> {
        self.requests.update(&id, &1u32, 0).map_err(|e| format!("put kernel map counter request {id}: {e}"))
    }
    fn open(&mut self) -> Result<Box<dyn Read>, String> {
        let mut a = [0u8; 64];
        put(&mut a, 0, &(self.program.as_raw_fd() as u32).to_ne_bytes());
        put(&mut a, 8, &BPF_TRACE_ITER.to_ne_bytes());
        let link = bpf(BPF_LINK_CREATE, &mut a).map_err(|e| format!("attach {PROGRAM_NAME} iterator: {e}"))?;
        let mut a = [0u8; 64];
        put(&mut a, 0, &(link.as_raw_fd() as u32).to_ne_bytes());
        let stream = bpf(BPF_ITER_CREATE, &mut a).map_err(|e| format!("open {PROGRAM_NAME} iterator: {e}"))?;
        Ok(Box::new(IterStream { stream: File::from(stream), _link: link }))
    }
}

/// The iterator's seq file; the link closes after it (MK9).
struct IterStream {
    stream: File,
    _link: OwnedFd,
}

impl Read for IterStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.stream.read(buf)
    }
}

#[cfg(test)]
#[path = "map_count_prod_tests.rs"]
mod tests;
