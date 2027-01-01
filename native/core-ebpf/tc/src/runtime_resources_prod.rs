//! The production kernel of [`crate::runtime_resources`] (R27 B2): cilium/ebpf
//! `Program.Info()` / `Map.Info()` (`BPF_OBJ_GET_INFO_BY_FD`, info.go), `NewMapFromID`
//! (`BPF_MAP_GET_FD_BY_ID`), `Map.NextKey` (`BPF_MAP_GET_NEXT_KEY`) as sing-ebpf @57b271b
//! `runtime_resources.go:32-60, :209` and `map_occupancy.go:361-391` use them.
//!
//! Behaviour list (the privileged tests below, `KITE_EBPF_PRIV=1`):
//! - RP1 a map's info by fd: type, id, key / value size, max entries, flags and the kernel name up
//!   to its NUL; id 0 is "no id" (cilium `MapInfo.ID()` `ok == false`).
//! - RP2 a program's info by fd: type, id, name and its map ids (a second info call sized by
//!   `nr_map_ids`, as cilium `ProgramInfo.MapIDs`).
//! - RP3 `open_map(id)` opens the map by id and walks its keys to the end (`ENOENT`).
//! - RP4 the kernel element counts: `map_count.go:19-91` through [`crate::map_count_prod`] (the
//!   hand-built `core_ebpf_asm::map_count` iterator program on this kernel's BTF). A kernel
//!   without the BTF / kfunc fails the request, so each Hash / LRUHash map reports the
//!   `kernel_count_unavailable` fallback and is enumerated within the bounded budget
//!   (map_count.go:16-18); otherwise the counted maps are `kernel_count` mode. (R27 left this
//!   unwired; R28 c2 wires it.)

use std::collections::BTreeMap;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};

use core_ebpf_maps::sys::{map_operation, BPF_MAP_GET_NEXT_KEY};
use core_ebpf_maps::{Errno, MapFd, ScanSource};

use crate::runtime_resources::{InspectedMap, RuntimeKernel, RuntimeMapInfo, RuntimeProgram};

const BPF_MAP_GET_FD_BY_ID: i64 = 14;
const BPF_OBJ_GET_INFO_BY_FD: i64 = 15;

fn bpf(command: i64, attr: &mut [u8; 64]) -> Result<i64, Errno> {
    // SAFETY: attr is a zero-padded bpf_attr of 64 bytes; embedded pointers are the caller's
    // buffers, alive across the call.
    let r = unsafe { libc::syscall(libc::SYS_bpf, command, attr.as_mut_ptr(), attr.len() as u32) };
    if r < 0 {
        Err(Errno(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)))
    } else {
        Ok(r)
    }
}

fn put_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_ne_bytes());
}

fn get_u32(b: &[u8], off: usize) -> u32 {
    u32::from_ne_bytes(b[off..off + 4].try_into().unwrap())
}

fn obj_info(fd: RawFd, info: &mut [u8]) -> Result<(), Errno> {
    let mut attr = [0u8; 64];
    put_u32(&mut attr, 0, fd as u32);
    put_u32(&mut attr, 4, info.len() as u32);
    attr[8..16].copy_from_slice(&(info.as_mut_ptr() as u64).to_ne_bytes());
    bpf(BPF_OBJ_GET_INFO_BY_FD, &mut attr).map(drop)
}

fn kernel_name(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

/// `struct bpf_map_info` (uapi bpf.h): type, id, key_size, value_size, max_entries, map_flags,
/// name[16].
fn parse_map_info(b: &[u8]) -> (u32, RuntimeMapInfo) {
    (
        get_u32(b, 4),
        RuntimeMapInfo {
            map_type: get_u32(b, 0),
            key_size: get_u32(b, 8),
            value_size: get_u32(b, 12),
            max_entries: get_u32(b, 16),
            flags: get_u32(b, 20),
            name: kernel_name(&b[24..40]),
        },
    )
}

/// RP1: cilium `Map.Info()` (推断 text: `get map info: <errno>`).
pub fn map_info_by_fd(fd: BorrowedFd<'_>) -> Result<Option<(u32, RuntimeMapInfo)>, String> {
    map_info_by_raw_fd(fd.as_raw_fd())
}

/// RP1 on a bare descriptor number the caller does not own (R29 c3b-M1: the process tracker's
/// `metadata`, the SelfBypass's fd number): `BPF_OBJ_GET_INFO_BY_FD` only reads, so a number
/// closed or reused since fails (`EBADF` / `EINVAL`) or answers another object's info, which the
/// caller tells apart by the id (no `BorrowedFd` is claimed for it).
pub fn map_info_by_raw_fd(fd: RawFd) -> Result<Option<(u32, RuntimeMapInfo)>, String> {
    let mut b = [0u8; 80];
    obj_info(fd, &mut b).map_err(|e| format!("get map info: {e}"))?;
    let (id, info) = parse_map_info(&b);
    Ok((id != 0).then_some((id, info)))
}

/// RP2: cilium `Program.Info()` with `MapIDs()` (推断 text: `get program info: <errno>`).
pub fn program_info_by_fd(fd: BorrowedFd<'_>) -> Result<Option<RuntimeProgram>, String> {
    // `struct bpf_prog_info`: type 0, id 4, nr_map_ids 52, map_ids 56, name[16] 64
    let mut b = [0u8; 96];
    obj_info(fd.as_raw_fd(), &mut b).map_err(|e| format!("get program info: {e}"))?;
    let id = get_u32(&b, 4);
    if id == 0 {
        return Ok(None);
    }
    let count = get_u32(&b, 52) as usize;
    let mut map_ids = vec![0u32; count];
    if count > 0 {
        let mut again = [0u8; 96];
        put_u32(&mut again, 52, count as u32);
        again[56..64].copy_from_slice(&(map_ids.as_mut_ptr() as u64).to_ne_bytes());
        obj_info(fd.as_raw_fd(), &mut again).map_err(|e| format!("get program info: {e}"))?;
        // the kernel reports how many it had, and wrote at most `count`
        map_ids.truncate((get_u32(&again, 52) as usize).min(count));
    }
    Ok(Some(RuntimeProgram { id, name: kernel_name(&b[64..80]), program_type: get_u32(&b, 0), map_ids }))
}

/// A map opened by id.
pub struct ProdMap {
    fd: MapFd,
    value_size: u32,
}

impl InspectedMap for ProdMap {
    fn next_key(&self, current: Option<&[u8]>, next: &mut [u8]) -> Result<(), Errno> {
        let current = current.map_or(std::ptr::null(), |k| k.as_ptr());
        // SAFETY: both keys are buffers of the map's key size (the caller sizes them from the
        // map's info), alive across the call.
        unsafe { map_operation(BPF_MAP_GET_NEXT_KEY, self.fd.raw(), current, next.as_mut_ptr(), 0) }
    }
    fn value_size(&self) -> u32 {
        self.value_size
    }
    fn socket_metadata(&self) -> &dyn ScanSource<u64, u32> {
        &self.fd
    }
}

/// RP3: `CiliumEBPF.NewMapFromID(id)` (推断 text: `get map by id: <errno>`).
pub fn open_map_by_id(id: u32) -> Result<ProdMap, String> {
    let mut attr = [0u8; 64];
    put_u32(&mut attr, 0, id);
    let fd = bpf(BPF_MAP_GET_FD_BY_ID, &mut attr).map_err(|e| format!("get map by id: {e}"))?;
    // SAFETY: the kernel returned a new descriptor we own.
    let fd = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };
    let mut b = [0u8; 80];
    obj_info(fd.as_raw_fd(), &mut b).map_err(|e| format!("get map info: {e}"))?;
    let value_size = parse_map_info(&b).1.value_size;
    Ok(ProdMap { fd: MapFd::from_owned(fd), value_size })
}

/// The running kernel.
#[derive(Debug, Default, Clone, Copy)]
pub struct ProdRuntimeKernel;

impl RuntimeKernel for ProdRuntimeKernel {
    type Map = ProdMap;
    fn open_map(&self, id: u32) -> Result<ProdMap, String> {
        open_map_by_id(id)
    }
    /// RP4
    fn kernel_map_counts(&self, ids: &[u32]) -> Result<BTreeMap<u32, u32>, String> {
        crate::map_count_prod::read_kernel_map_counts_with(&crate::map_count_prod::ProdCounterLoader, ids)
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd;

    use super::*;
    use crate::runtime_resources::{map_type, InspectionBudget, RuntimeResources};
    use core_ebpf_config::runtime_diagnostics::CancelToken;
    use core_ebpf_loader::plan::MapMetadata;

    fn privileged() -> bool {
        if std::env::var("KITE_EBPF_PRIV").as_deref() == Ok("1") {
            return true;
        }
        eprintln!("skipped: set KITE_EBPF_PRIV=1 (needs CAP_BPF / root)");
        false
    }

    // RP1 / RP3 — runtime_resources.go:47-59, :209; map_occupancy.go:361-391
    #[test]
    #[ignore]
    fn rp1_rp3_map_info_open_by_id_and_walk() {
        if !privileged() {
            return;
        }
        let map = MapFd::create(map_type::HASH, 4, 8, 16, 0).expect("BPF_MAP_CREATE (privileged run)");
        for k in 0u32..3 {
            map.update(&k, &u64::from(k), 0).expect("update");
        }
        // SAFETY: the map fd is open for this borrow
        let fd = unsafe { BorrowedFd::borrow_raw(map.raw()) };
        let (id, info) = map_info_by_fd(fd).expect("info").expect("a kernel map has an id");
        assert_eq!((info.map_type, info.key_size, info.value_size, info.max_entries), (map_type::HASH, 4, 8, 16));
        let opened = open_map_by_id(id).expect("open by id");
        assert_eq!(opened.value_size(), 8);
        let ctx = CancelToken::default();
        let mut budget = InspectionBudget::new(&ctx, std::time::Instant::now() + std::time::Duration::from_secs(60));
        let scan = crate::runtime_resources::inspect_map_entries_budget(&opened, 4, 16, false, &mut budget);
        assert_eq!(scan, (3, vec![], None));
        // RP4 through the whole inspection: a kernel count where the kernel BTF has the counter,
        // bounded enumeration instead where it does not
        let mut owner = RuntimeResources::default();
        owner.add_map(Ok(Some((id, info))), MapMetadata::RUNTIME);
        let state = crate::runtime_resources::inspect_runtime_resources_context(&ctx, &ProdRuntimeKernel, vec![owner]);
        let m = &state.map_occupancy.maps[0];
        let counted = crate::map_count_prod::kernel_map_count_btf().is_ok();
        assert_eq!(
            (m.entries, m.occupancy_mode.as_str(), m.observation_fallback.as_str(), m.pressure.as_str()),
            if counted {
                (3, "kernel_count", "", "healthy")
            } else {
                (3, "exact_scan", "kernel_count_unavailable", "healthy")
            }
        );
        assert_eq!(state.map_occupancy.status, "pass");
    }

    // RP2 — runtime_resources.go:33-46: a socket filter with no map, by fd
    #[test]
    #[ignore]
    fn rp2_program_info_by_fd() {
        if !privileged() {
            return;
        }
        // r0 = 0; exit
        let insns: [u64; 2] = [0x0000_0000_0000_00b7, 0x0000_0000_0000_0095];
        let license = b"GPL\0";
        let name = b"sb_rp2";
        let mut attr = [0u8; 128];
        put_u32(&mut attr, 0, 1); // BPF_PROG_TYPE_SOCKET_FILTER
        put_u32(&mut attr, 4, insns.len() as u32);
        attr[8..16].copy_from_slice(&(insns.as_ptr() as u64).to_ne_bytes());
        attr[16..24].copy_from_slice(&(license.as_ptr() as u64).to_ne_bytes());
        attr[48..48 + name.len()].copy_from_slice(name);
        // SAFETY: attr is a zeroed bpf_attr; the pointers are alive across the call.
        let r = unsafe { libc::syscall(libc::SYS_bpf, 5i64, attr.as_mut_ptr(), attr.len() as u32) };
        assert!(r >= 0, "BPF_PROG_LOAD: {}", std::io::Error::last_os_error());
        // SAFETY: the kernel returned a new descriptor we own.
        let prog = unsafe { OwnedFd::from_raw_fd(r as RawFd) };
        let p = program_info_by_fd(prog.as_fd()).expect("info").expect("a loaded program has an id");
        assert_eq!((p.name.as_str(), p.program_type, p.map_ids.len()), ("sb_rp2", 1, 0));
        assert!(p.id > 0);
    }

    // RP1 — the info layout, without a kernel
    #[test]
    fn rp1_parse_map_info_layout() {
        let mut b = [0u8; 80];
        for (off, v) in [(0, 9u32), (4, 42), (8, 4), (12, 8), (16, 1024), (20, 1)] {
            put_u32(&mut b, off, v);
        }
        b[24..30].copy_from_slice(b"sb_tc\0");
        let (id, info) = parse_map_info(&b);
        assert_eq!(id, 42);
        assert_eq!(
            info,
            RuntimeMapInfo {
                name: "sb_tc".into(),
                map_type: 9,
                key_size: 4,
                value_size: 8,
                max_entries: 1024,
                flags: 1
            }
        );
        assert_eq!(kernel_name(&[b'a'; 16]), "a".repeat(16), "a full-width name has no NUL");
    }

    // RP4 — the production kernel asks nothing for no id (map_count.go:23-25)
    #[test]
    fn rp4_kernel_counts_wired_no_id_asks_nothing() {
        assert_eq!(ProdRuntimeKernel.kernel_map_counts(&[]), Ok(BTreeMap::new()));
    }
}
