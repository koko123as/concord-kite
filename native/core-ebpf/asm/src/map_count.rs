//! sing-ebpf `native/map_count.bpf.c::sing_ebpf_map_count`, hand-built.
//!
//! The C object is an `iter/bpf_map` tracing program with CO-RE field accesses on
//! `struct bpf_map` and a call to the `bpf_map_sum_elem_count` kfunc. aya-ebpf cannot express
//! either, so the program is assembled here instead, from the field offsets and the kfunc BTF
//! id the loader resolves in the running kernel's BTF (`/sys/kernel/btf/vmlinux`), which is
//! what the CO-RE relocations of the C object resolve to.
//!
//! ```c
//! struct bpf_map *map = ctx->map;
//! if (map == 0) return 0;
//! __u32 id = map->id;
//! if (lookup_count_request(&count_requests, &id) == 0 || map->elem_count == 0) return 0;
//! struct { __u32 id; __u32 capacity; __s64 count; } record =
//!     {id, map->max_entries, bpf_map_sum_elem_count(map)};
//! write_count_record(ctx->meta->seq, &record, sizeof(record));
//! return 0;
//! ```
//!
//! Load as `BPF_PROG_TYPE_TRACING` with `expected_attach_type = BPF_TRACE_ITER`, attach BTF id
//! of `bpf_iter_bpf_map`, kernel name `sb_map_count`; `count_requests` is a
//! `BPF_MAP_TYPE_HASH` `u32 -> u32` of 256 entries named `sb_count_req`
//! (`map_count.go::readKernelMapCounts`).

use crate::insn::{call, call_kfunc, exit, func, load_map_ptr, load_mem, store_mem, Alu, Jmp, Program, Reg, Size, RFP};

/// Kernel name of the program (`map_count.go`).
pub const PROGRAM_NAME: &str = "sb_map_count";
/// Kernel name of the request map (`map_count.go`).
pub const REQUEST_MAP_NAME: &str = "sb_count_req";
/// `count_requests` capacity.
pub const REQUEST_MAP_ENTRIES: u32 = 256;
/// Bytes per record (`decodeKernelMapCounts`).
pub const RECORD_SIZE: usize = 16;
/// The kfunc the program calls.
pub const KFUNC: &str = "bpf_map_sum_elem_count";
/// The iterator target whose BTF id is the attach BTF id.
pub const ITER_TARGET: &str = "bpf_iter_bpf_map";

/// The offsets the C object's CO-RE relocations resolve, read from kernel BTF.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MapCountLayout {
    /// `offsetof(struct bpf_iter__bpf_map, meta)`.
    pub iter_meta: i16,
    /// `offsetof(struct bpf_iter__bpf_map, map)`.
    pub iter_map: i16,
    /// `offsetof(struct bpf_iter_meta, seq)`.
    pub meta_seq: i16,
    /// `offsetof(struct bpf_map, id)`.
    pub map_id: i16,
    /// `offsetof(struct bpf_map, max_entries)`.
    pub map_max_entries: i16,
    /// `offsetof(struct bpf_map, elem_count)`.
    pub map_elem_count: i16,
}

impl MapCountLayout {
    /// The iterator context and metadata offsets are fixed by the iterator ABI
    /// (`DEFINE_BPF_ITER_FUNC(bpf_map, struct bpf_iter_meta *meta, struct bpf_map *map)`:
    /// each argument is a `__bpf_md_ptr`, 8 bytes); only `struct bpf_map` varies by kernel.
    pub const fn with_map_fields(map_id: i16, map_max_entries: i16, map_elem_count: i16) -> Self {
        Self { iter_meta: 0, iter_map: 8, meta_seq: 0, map_id, map_max_entries, map_elem_count }
    }
}

/// Stack slots: `id` at fp-4, `record` at fp-24 (`id`, `capacity`, `count`).
const ID: i16 = -4;
const RECORD: i16 = -24;

/// The `sing_ebpf_map_count` instructions. `request_map_fd` is the `count_requests` map,
/// `kfunc_btf_id` the vmlinux BTF id of `bpf_map_sum_elem_count`.
pub fn map_count_instructions(layout: MapCountLayout, request_map_fd: i32, kfunc_btf_id: i32) -> Program {
    [
        // r6 = ctx; r7 = ctx->map; if (map == 0) return 0
        Alu::Mov.reg(Reg::R6, Reg::R1),
        load_mem(Reg::R7, Reg::R6, layout.iter_map, Size::DWord),
        Jmp::JEq.imm(Reg::R7, 0, "out"),
        // id = map->id
        load_mem(Reg::R1, Reg::R7, layout.map_id, Size::Word),
        store_mem(RFP, ID, Reg::R1, Size::Word),
        // lookup_count_request(&count_requests, &id) == 0 -> return 0
        load_map_ptr(Reg::R1, request_map_fd),
        Alu::Mov.reg(Reg::R2, RFP),
        Alu::Add.imm(Reg::R2, ID as i32),
        call(func::MAP_LOOKUP_ELEM),
        Jmp::JEq.imm(Reg::R0, 0, "out"),
        // map->elem_count == 0 -> return 0
        load_mem(Reg::R1, Reg::R7, layout.map_elem_count, Size::DWord),
        Jmp::JEq.imm(Reg::R1, 0, "out"),
        // record = {id, map->max_entries, bpf_map_sum_elem_count(map)}
        load_mem(Reg::R1, RFP, ID, Size::Word),
        store_mem(RFP, RECORD, Reg::R1, Size::Word),
        load_mem(Reg::R1, Reg::R7, layout.map_max_entries, Size::Word),
        store_mem(RFP, RECORD + 4, Reg::R1, Size::Word),
        Alu::Mov.reg(Reg::R1, Reg::R7),
        call_kfunc(kfunc_btf_id, 0),
        store_mem(RFP, RECORD + 8, Reg::R0, Size::DWord),
        // write_count_record(ctx->meta->seq, &record, sizeof(record))
        load_mem(Reg::R1, Reg::R6, layout.iter_meta, Size::DWord),
        load_mem(Reg::R1, Reg::R1, layout.meta_seq, Size::DWord),
        Alu::Mov.reg(Reg::R2, RFP),
        Alu::Add.imm(Reg::R2, RECORD as i32),
        Alu::Mov.imm(Reg::R3, RECORD_SIZE as i32),
        call(func::SEQ_WRITE),
        // return 0
        Alu::Mov.imm(Reg::R0, 0).sym("out"),
        exit(),
    ]
    .into_iter()
    .collect()
}

/// One decoded record: `map_count.go::decodeKernelMapCounts` (count clamped to
/// `0..=capacity`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MapCount {
    pub id: u32,
    pub count: u32,
}

/// Why a counter stream was rejected (`decodeKernelMapCounts` errors).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodeError {
    InvalidLength(usize),
    UnexpectedId(u32),
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DecodeError::InvalidLength(n) => write!(f, "invalid kernel map counter record length: {n}"),
            DecodeError::UnexpectedId(id) => write!(f, "unexpected kernel map counter id: {id}"),
        }
    }
}

impl std::error::Error for DecodeError {}

/// map_count.go::decodeKernelMapCounts
pub fn decode_kernel_map_counts(mut data: &[u8], requested: &[u32]) -> Result<Vec<MapCount>, DecodeError> {
    if data.len() % RECORD_SIZE != 0 || data.len() / RECORD_SIZE > requested.len() {
        return Err(DecodeError::InvalidLength(data.len()));
    }
    let mut counts: Vec<MapCount> = Vec::with_capacity(data.len() / RECORD_SIZE);
    while !data.is_empty() {
        let id = u32::from_ne_bytes(data[0..4].try_into().unwrap());
        let capacity = u32::from_ne_bytes(data[4..8].try_into().unwrap());
        let used = i64::from_ne_bytes(data[8..16].try_into().unwrap());
        if !requested.contains(&id) || counts.iter().any(|c| c.id == id) {
            return Err(DecodeError::UnexpectedId(id));
        }
        counts.push(MapCount { id, count: used.clamp(0, capacity as i64) as u32 });
        data = &data[RECORD_SIZE..];
    }
    Ok(counts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::insn::BPF_PSEUDO_KFUNC_CALL;

    #[test]
    fn program_shape() {
        let layout = MapCountLayout::with_map_fields(48, 36, 256);
        let raw = map_count_instructions(layout, 9, 777).assemble().unwrap();
        // The map pointer takes two slots.
        assert_eq!(raw.len(), 28);
        // Every early return lands on `r0 = 0; exit`.
        let out = raw.len() - 2;
        for (slot, i) in raw.iter().enumerate() {
            if i.code == 0x15 {
                assert_eq!(slot as i64 + 1 + i.off as i64, out as i64);
            }
        }
        assert!(raw.iter().any(|i| i.code == 0x85 && i.src == BPF_PSEUDO_KFUNC_CALL && i.imm == 777));
        assert!(raw.iter().any(|i| i.code == 0x85 && i.src == 0 && i.imm == func::SEQ_WRITE));
        assert!(raw.iter().any(|i| i.code == 0x18 && i.imm == 9));
        assert_eq!(raw[1].off, 8); // ctx->map
        assert_eq!(raw[3].off, 48); // map->id
    }

    #[test]
    fn decode_like_upstream() {
        let mut data = Vec::new();
        for (id, cap, used) in [(5u32, 10u32, 20i64), (6, 10, -3)] {
            data.extend_from_slice(&id.to_ne_bytes());
            data.extend_from_slice(&cap.to_ne_bytes());
            data.extend_from_slice(&used.to_ne_bytes());
        }
        let counts = decode_kernel_map_counts(&data, &[5, 6]).unwrap();
        assert_eq!(counts, vec![MapCount { id: 5, count: 10 }, MapCount { id: 6, count: 0 }]);
        assert_eq!(decode_kernel_map_counts(&data[..15], &[5, 6]), Err(DecodeError::InvalidLength(15)));
        assert_eq!(decode_kernel_map_counts(&data, &[5]), Err(DecodeError::InvalidLength(32)));
        assert_eq!(decode_kernel_map_counts(&data, &[5, 7]), Err(DecodeError::UnexpectedId(6)));
        let mut dup = data[..16].to_vec();
        dup.extend_from_slice(&data[..16]);
        assert_eq!(decode_kernel_map_counts(&dup, &[5, 6]), Err(DecodeError::UnexpectedId(5)));
    }
}
