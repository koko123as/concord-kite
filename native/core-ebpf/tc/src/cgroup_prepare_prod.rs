//! A3 PK: the production [`CgroupPrepareKernel`] — `PrepareCgroup`'s kernel and file effects over
//! this process (sing-ebpf 57b271b `internal/core/cgroup_backend.go:216-354`, `bpf_runtime.go:14-70`,
//! `cgroup_attachment.go:157-509`, `cgroup_maps.go:262-313`, `cgroup_getpeername.go:17-31`).
//!
//! Behaviour list (each has a test in `cgroup_prepare_prod_tests.rs`):
//! - PK1 the cgroup2 mount check is a `statfs` whose type must be CGROUP2_SUPER_MAGIC: a failed
//!   statfs is `check cgroup eBPF cgroup2 mount: …`, another type `eBPF data plane is not
//!   supported: <path> is not a cgroup2 mount` (bpf_runtime.go:61-70).
//! - PK2 the open is `os.Open`: its error reads `open <path>: <errno>` with the errno kept for
//!   eBPFOperationError (cgroup_backend.go:223-226).
//! - PK3 the cgroup file lock is `flock(LOCK_EX|LOCK_NB)` / `flock(LOCK_SH|LOCK_NB)` on the cgroup
//!   file (cgroup_attachment.go:179-211, O3/O4).
//! - PK4 the stale reclaim queries each hook with `BPF_PROG_QUERY` (count first, cilium
//!   link/query.go:64-110), reads the hook flags from the same query, opens each id with
//!   `BPF_PROG_GET_FD_BY_ID`, reads its name with `BPF_OBJ_GET_INFO_BY_FD` and detaches it with
//!   `BPF_PROG_DETACH` naming the program (cgroup_attachment.go:377-509; errors
//!   `query programs: …`, `get program by id: …`, `can't detach program: …`).
//! - NR1–NR3 the stale reclaim's netd restore (cgroup_netd.go:40-63, :288-334, :396-425): only the
//!   six socket-address hooks netd owns, only with `/sys/fs/bpf/netd_shared`; netd's pinned program
//!   (first `prog_netd_<hook>_*` pin under the netd roots that opens read-only as a program), else
//!   the `sb_hook_allow` pass-through, replaces the stale owner with the hook's own flags.
//! - PK5 sk_storage support is the storage map probe (EBADF from the bogus BTF fd means the type
//!   is known, cilium features/map.go:33-53) and the `bpf_sk_storage_get` helper probe for
//!   CGroupSockAddr (cgroup_backend.go:357-360).
//! - PK6 the socket release probe loads `r0 = 1; exit` as `sb_rel_probe` (CGroupSock,
//!   AttachCgroupInetSockRelease), attaches it with BPF_F_ALLOW_MULTI and detaches it; a refused
//!   load with EINVAL/ENOTSUP/EOPNOTSUPP/524/EPERM/EACCES and a refused attach of the same class are
//!   "unsupported" (false, no error), any other errno is returned (cgroup_maps.go:262-313).
//! - PK7 getpeername support is a successful load of `r0 = 1; exit` for the attach type
//!   (cgroup_getpeername.go:17-31).
//! - PK8 the maps are `prepareCgroupMaps` over aya with the sk_storage retry and the EPERM / ENOMEM
//!   wording (MP9/MP10); ring buffer support is the cilium RingBuf map probe (a page-sized ringbuf).
//! - PK9 the compiled policy fills `cgroup_force4/6`, `cgroup_uid_policy`, `cgroup_bypass_port`,
//!   `cgroup_bypass_ipv4/6` with scope `cgroup eBPF` (cgroup_backend.go:342-353).
//! - PK10 [`prepare_cgroup_runtime`]: the second half over this kernel, then the runtime with the
//!   host prefix maps `cgroup_host_ipv4/6` (their capacity read from the kernel).
//! - PK11 the netns cookie is `SO_NETNS_COOKIE` of a datagram socket of this namespace (AF_INET,
//!   else AF_INET6; `create netns cookie socket: …`) (cgroup_netns.go:22-36).
//! - PK12 the production checks' probes: the netns cookie helper, the LPM gate, the cgroup2 root;
//!   the bypass marks (cgroup_mark.go:38-47) run the kernel mark probe
//!   (`core_ebpf_selfbypass::real::SysMarkProbe`, cgroup_mark_probe.go:22-110) only for a valid,
//!   non-empty policy; an empty one needs none (PK12a-PK12c at [`prepare_bypass_marks_with`]).
//! - PK13 [`prepare_cgroup_backend`]: checks, second half, runtime, then the backend handle with
//!   generation 0, no port and no host addresses (cgroup_backend.go:314-330).

use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::path::PathBuf;
use std::time::Instant;

use core_ebpf_config::kernel_probe::{BpfHelper, BpfProgramType};
use core_ebpf_config::policy::CompiledPolicy;
use core_ebpf_loader::plan::CgroupSlot;
use core_ebpf_maps::MapFd;
use core_ebpf_probe::bpf::{have_program_helper, have_program_type, map_create, prog_load, program_type_attr, Insn};
use core_ebpf_probe::go_errno::go_errno_text;
use core_ebpf_runtime_core::ownership::{acquire_instance_slot, InstanceSlot, SlotError};

use crate::cgroup_attach_prod::{bpf, put_u32, query_cgroup_programs, slot_attach_type};
use crate::cgroup_aya::{AyaCgroupMapOps, AyaCgroupMaps, CgroupObjects};
use crate::cgroup_maps::{prepare_cgroup_maps_with_fallback, CgroupMapRequest};
use crate::cgroup_ownership::{
    cgroup_shared_across_network_namespaces, detach_owned_cgroup_programs, lock_cgroup_file, share_cgroup_lock,
    socket_release_unavailable_errno, CgroupFileLock, CgroupReclaimOps, ProcView, RealProc, CGROUP_SHARED_LOCK_TIMEOUT,
};
use crate::cgroup_prepare::CgroupPrepared;
use crate::cgroup_prepare_open::{prepare_cgroup_open, CgroupOpenConfig, CgroupOpened, CgroupPrepareKernel};
use crate::cgroup_program::CgroupLoadState;
use crate::cgroup_runtime_prod::ProdCgroupRuntime;
use crate::error::KernelError;
use crate::policy_update::{TcCidrMap, TcPortMap};
use crate::populate::populate_compiled_policy_maps;
use crate::populate_sys::{FdPolicyMaps, FdPrefixSet, CIDR_TARGETS, PORT_TARGETS};
use crate::{LpmCheck, TcError};

/// `unix.CGROUP2_SUPER_MAGIC`
pub const CGROUP2_SUPER_MAGIC: i64 = 0x6367_7270;
/// program_name.go:90 `kernelProgramNameReleaseProbe`
pub const RELEASE_PROBE_NAME: &str = "sb_rel_probe";
/// cgroup_backend.go:345 `Scope`
pub const CGROUP_POLICY_SCOPE: &str = "cgroup eBPF";
/// The cgroup host prefix maps (`runtimeState.maps["cgroup_host_ipv4/6"]`).
pub const CGROUP_HOST_MAPS: [&str; 2] = ["cgroup_host_ipv4", "cgroup_host_ipv6"];
/// PK9: cgroup_backend.go:342-351, the policy targets the cgroup maps fill.
pub const CGROUP_CIDR_TARGETS: [(TcCidrMap, &str); 4] = [
    (TcCidrMap::LocalForce4, "cgroup_force4"),
    (TcCidrMap::LocalForce6, "cgroup_force6"),
    (TcCidrMap::LocalBypass4, "cgroup_bypass_ipv4"),
    (TcCidrMap::LocalBypass6, "cgroup_bypass_ipv6"),
];
/// PK9
pub const CGROUP_UID_TARGET: &str = "cgroup_uid_policy";
/// PK9
pub const CGROUP_PORT_TARGET: (TcPortMap, &str) = (TcPortMap::Local, "cgroup_bypass_port");

const BPF_MAP_TYPE_SK_STORAGE: u32 = 24;
const BPF_MAP_TYPE_RINGBUF: u32 = 27;
const BPF_F_NO_PREALLOC: u32 = 1;
const BPF_F_ALLOW_MULTI: u32 = 1 << 1;
const BPF_PROG_TYPE_CGROUP_SOCK: u32 = 9;
const BPF_CGROUP_INET_SOCK_RELEASE: u32 = 34;
const BPF_FUNC_SK_STORAGE_GET: i32 = 107;
const BPF_PROG_LOAD: i64 = 5;
const BPF_PROG_ATTACH: i64 = 8;
const BPF_PROG_DETACH: i64 = 9;
const BPF_PROG_GET_FD_BY_ID: i64 = 13;
const BPF_OBJ_GET_INFO_BY_FD: i64 = 15;
/// ENOTSUPP (the classification matches 524 directly; the tests name it)
#[cfg(test)]
const ENOTSUPP: i32 = 524;
/// `r0 = 1` (BPF_ALU64 | BPF_MOV | BPF_K)
const MOV_R0_1: Insn = Insn { code: 0xb7, regs: 0, off: 0, imm: 1 };

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)
}

/// PK1: bpf_runtime.go:61-70 over a `statfs` answer.
pub fn cgroup2_mount_check(path: &str, statfs: Result<i64, i32>) -> Result<(), TcError> {
    match statfs {
        Err(e) => {
            Err(TcError::kernel(go_errno_text(e as i64)).with_errno(Some(e)).cause("check cgroup eBPF cgroup2 mount"))
        }
        Ok(t) if t != CGROUP2_SUPER_MAGIC => {
            Err(TcError::kernel(format!("eBPF data plane is not supported: {path} is not a cgroup2 mount")))
        }
        Ok(_) => Ok(()),
    }
}

/// PK2: the Go `*fs.PathError` of a failed `os.Open`.
pub fn open_error(path: &str, errno: i32) -> KernelError {
    KernelError { errno: Some(errno), message: format!("open {path}: {}", go_errno_text(errno as i64)) }
}

/// PK5: cilium features/map.go:33-53 `probeStorageMap` over the create's result.
pub fn storage_map_probe(result: Result<(), i32>) -> bool {
    matches!(result, Ok(()) | Err(libc::EBADF))
}

/// PK5: cilium `HaveProgramHelper` over the helper load's result: a load, or a refusal of the
/// probe's arguments (EACCES / E2BIG), means the helper exists (features/prog.go).
pub fn helper_probe_supported(result: Result<(), i32>) -> bool {
    matches!(result, Ok(()) | Err(libc::EACCES | libc::E2BIG))
}

/// PK6: cgroup_maps.go:302-313 `socketReleaseProbeUnavailable` / `socketReleaseAttachUnavailable`.
pub fn socket_release_probe_unavailable(errno: i32) -> bool {
    socket_release_unavailable_errno(errno) || matches!(errno, libc::EPERM | libc::EACCES)
}

/// PK6: cgroup_maps.go:262-300 `probeSocketReleaseSupport` over its steps.
pub fn probe_socket_release_with(
    load: impl FnOnce() -> Result<OwnedFd, i32>,
    attach: impl FnOnce(BorrowedFd<'_>) -> Result<(), i32>,
    detach: impl FnOnce(BorrowedFd<'_>) -> Result<(), i32>,
) -> Result<bool, KernelError> {
    let program = match load() {
        Ok(p) => p,
        Err(e) if socket_release_probe_unavailable(e) => return Ok(false),
        Err(e) => return Err(KernelError::errno(e)),
    };
    if let Err(e) = attach(program.as_fd()) {
        if socket_release_probe_unavailable(e) {
            return Ok(false);
        }
        return Err(KernelError { errno: Some(e), message: format!("attach program: {}", go_errno_text(e as i64)) });
    }
    if let Err(e) = detach(program.as_fd()) {
        return Err(KernelError {
            errno: Some(e),
            message: format!("can't detach program: {}", go_errno_text(e as i64)),
        });
    }
    Ok(true)
}

/// BPF_PROG_LOAD with a program name (`ProgramSpec.Name`).
fn prog_load_named(prog_type: u32, attach_type: u32, name: &str, insns: &[Insn]) -> Result<OwnedFd, i32> {
    let code: Vec<u8> = insns
        .iter()
        .flat_map(|i| {
            let mut b = [0u8; 8];
            b[0] = i.code;
            b[1] = i.regs;
            b[2..4].copy_from_slice(&i.off.to_ne_bytes());
            b[4..8].copy_from_slice(&i.imm.to_ne_bytes());
            b
        })
        .collect();
    let license = b"GPL\0";
    let mut attr = [0u8; 72];
    put_u32(&mut attr, 0, prog_type);
    put_u32(&mut attr, 4, insns.len() as u32);
    attr[8..16].copy_from_slice(&(code.as_ptr() as u64).to_ne_bytes());
    attr[16..24].copy_from_slice(&(license.as_ptr() as u64).to_ne_bytes());
    let n = name.len().min(15);
    attr[48..48 + n].copy_from_slice(&name.as_bytes()[..n]);
    put_u32(&mut attr, 68, attach_type);
    let fd = bpf(BPF_PROG_LOAD, &mut attr)?;
    // SAFETY: the kernel returned a new descriptor we own.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

fn prog_attach_detach(command: i64, cgroup: RawFd, program: RawFd, attach_type: u32, flags: u32) -> Result<(), i32> {
    let mut attr = [0u8; 72];
    put_u32(&mut attr, 0, cgroup as u32);
    put_u32(&mut attr, 4, program as u32);
    put_u32(&mut attr, 8, attach_type);
    put_u32(&mut attr, 12, flags);
    bpf(command, &mut attr).map(drop)
}

/// PK3: `flock` on the cgroup file.
pub struct FlockCgroupFile(pub RawFd);

impl CgroupFileLock for FlockCgroupFile {
    fn try_exclusive(&mut self) -> Result<(), i32> {
        // SAFETY: flock on a descriptor the caller keeps open.
        if unsafe { libc::flock(self.0, libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            Ok(())
        } else {
            Err(errno())
        }
    }
    fn try_shared(&mut self) -> Result<(), i32> {
        // SAFETY: as above.
        if unsafe { libc::flock(self.0, libc::LOCK_SH | libc::LOCK_NB) } == 0 {
            Ok(())
        } else {
            Err(errno())
        }
    }
}

/// PK4: the stale reclaim's syscalls on the cgroup file.
pub struct ProdCgroupReclaimOps {
    pub cgroup: RawFd,
}

fn query_error(e: i32) -> KernelError {
    KernelError { errno: Some(e), message: format!("query programs: {}", go_errno_text(e as i64)) }
}

/// `bpf_prog_info.name` of a program descriptor.
pub fn program_name(fd: BorrowedFd<'_>) -> Result<String, KernelError> {
    let mut info = [0u8; 256];
    let mut attr = [0u8; 72];
    put_u32(&mut attr, 0, fd.as_raw_fd() as u32);
    put_u32(&mut attr, 4, info.len() as u32);
    attr[8..16].copy_from_slice(&(info.as_mut_ptr() as u64).to_ne_bytes());
    bpf(BPF_OBJ_GET_INFO_BY_FD, &mut attr).map_err(|e| KernelError {
        errno: Some(e),
        message: format!("get program info: {}", go_errno_text(e as i64)),
    })?;
    // struct bpf_prog_info: name[16] at offset 64
    Ok(program_name_from_info(&info))
}

/// `bpf_prog_info.name` (offset 64, 16 bytes, NUL terminated).
pub fn program_name_from_info(info: &[u8]) -> String {
    let name = &info[64..80];
    let end = name.iter().position(|b| *b == 0).unwrap_or(name.len());
    String::from_utf8_lossy(&name[..end]).into_owned()
}

impl CgroupReclaimOps for ProdCgroupReclaimOps {
    type Program = OwnedFd;

    fn query_ids(&mut self, slot: CgroupSlot) -> Result<Vec<u32>, KernelError> {
        query_cgroup_programs(self.cgroup, slot_attach_type(slot).0).map(|(ids, _)| ids).map_err(query_error)
    }

    fn hook_flags(&mut self, slot: CgroupSlot) -> Result<u32, KernelError> {
        query_cgroup_programs(self.cgroup, slot_attach_type(slot).0).map(|(_, f)| f).map_err(query_error)
    }

    fn open(&mut self, id: u32) -> Result<OwnedFd, KernelError> {
        let mut attr = [0u8; 72];
        put_u32(&mut attr, 0, id);
        let fd = bpf(BPF_PROG_GET_FD_BY_ID, &mut attr).map_err(|e| KernelError {
            errno: Some(e),
            message: format!("get program by id: {}", go_errno_text(e as i64)),
        })?;
        // SAFETY: the kernel returned a new descriptor we own.
        Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
    }

    fn name(&mut self, program: &OwnedFd) -> Result<String, KernelError> {
        program_name(program.as_fd())
    }

    fn restore_netd_owner(&mut self, slot: CgroupSlot, hook_flags: u32) -> Result<bool, KernelError> {
        restore_netd_owner_for_stale_program(self.cgroup, slot, hook_flags)
    }

    fn detach(&mut self, slot: CgroupSlot, program: &OwnedFd) -> Result<(), KernelError> {
        prog_attach_detach(BPF_PROG_DETACH, self.cgroup, program.as_raw_fd(), slot_attach_type(slot).0, 0).map_err(
            |e| KernelError { errno: Some(e), message: format!("can't detach program: {}", go_errno_text(e as i64)) },
        )
    }
}

/// cgroup_netd.go:40 `netdPinnedProgramRoots`
pub const NETD_PINNED_PROGRAM_ROOTS: [&str; 3] =
    ["/sys/fs/bpf/netd_shared", "/sys/fs/bpf/netd_readonly", "/sys/fs/bpf"];
/// program_name.go:95 `kernelProgramNameHookPlaceholder`
pub const HOOK_PLACEHOLDER_NAME: &str = "sb_hook_allow";
const BPF_PROG_TYPE_CGROUP_SOCK_ADDR: u32 = 18;
const BPF_OBJ_GET: i64 = 7;
const BPF_F_RDONLY: u32 = 1 << 3;

/// NR1: cgroup_netd.go:56-63 `netdHookPinPrefixes` — the hooks the backend may take over from netd
/// (never socket release or getpeername).
pub fn netd_hook_pin_prefix(slot: CgroupSlot) -> Option<&'static str> {
    match slot {
        CgroupSlot::Connect4 => Some("prog_netd_connect4_"),
        CgroupSlot::Connect6 => Some("prog_netd_connect6_"),
        CgroupSlot::Udp4Sendmsg => Some("prog_netd_sendmsg4_"),
        CgroupSlot::Udp6Sendmsg => Some("prog_netd_sendmsg6_"),
        CgroupSlot::Udp4Recvmsg => Some("prog_netd_recvmsg4_"),
        CgroupSlot::Udp6Recvmsg => Some("prog_netd_recvmsg6_"),
        CgroupSlot::SocketRelease | CgroupSlot::Getpeername4 | CgroupSlot::Getpeername6 => None,
    }
}

/// NR2: cgroup_netd.go:396-425 `restoreNetdOwnerForStaleProgram` over its effects: not a
/// takeable hook or no netd → false; netd's pinned program for the hook, else a pass-through
/// placeholder (`load pass-through cgroup program: …`), replaces the stale owner with the hook's
/// own flags (`restore netd cgroup program: attach program: …`).
pub fn restore_netd_owner_with(
    slot: CgroupSlot,
    netd_present: impl FnOnce() -> bool,
    open_pinned: impl FnOnce(&str) -> Option<OwnedFd>,
    placeholder: impl FnOnce() -> Result<OwnedFd, i32>,
    replace: impl FnOnce(BorrowedFd<'_>) -> Result<(), i32>,
) -> Result<bool, KernelError> {
    let Some(prefix) = netd_hook_pin_prefix(slot) else { return Ok(false) };
    if !netd_present() {
        return Ok(false);
    }
    let program = match open_pinned(prefix) {
        Some(p) => p,
        None => placeholder().map_err(|e| KernelError {
            errno: Some(e),
            message: format!("load pass-through cgroup program: {}", go_errno_text(e as i64)),
        })?,
    };
    replace(program.as_fd()).map_err(|e| KernelError {
        errno: Some(e),
        message: format!("restore netd cgroup program: attach program: {}", go_errno_text(e as i64)),
    })?;
    Ok(true)
}

/// cgroup_netd.go:43-46 `netdPresent`
pub fn netd_present() -> bool {
    std::fs::metadata(NETD_PINNED_PROGRAM_ROOTS[0]).is_ok_and(|m| m.is_dir())
}

/// Whether `fd` is a BPF program (its fdinfo names a `prog_type`).
fn is_program_fd(fd: BorrowedFd<'_>) -> bool {
    std::fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd()))
        .is_ok_and(|s| s.lines().any(|l| l.starts_with("prog_type:")))
}

/// NR3: cgroup_netd.go:288-334 `openNetdPinnedProgram`: the first pin under the netd roots whose
/// name starts with `prefix` and opens read-only as a program.
pub fn open_netd_pinned_program(prefix: &str) -> Option<OwnedFd> {
    netd_pinned_programs(prefix).into_iter().next()
}

/// The programs pinned under the netd roots whose names start with `prefix`, in root then name
/// order (cgroup_netd.go:288-313 `forEachNetdPinnedProgram`); pins that do not open read-only as a
/// program are skipped.
pub fn netd_pinned_programs(prefix: &str) -> Vec<OwnedFd> {
    let mut out = Vec::new();
    for root in NETD_PINNED_PROGRAM_ROOTS {
        let Ok(entries) = std::fs::read_dir(root) else { continue };
        let mut names: Vec<String> = entries
            .flatten()
            .filter(|e| e.file_type().is_ok_and(|t| !t.is_dir()))
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(prefix))
            .collect();
        names.sort();
        for name in names {
            let Ok(path) = std::ffi::CString::new(format!("{root}/{name}")) else { continue };
            let mut attr = [0u8; 72];
            attr[0..8].copy_from_slice(&(path.as_ptr() as u64).to_ne_bytes());
            put_u32(&mut attr, 12, BPF_F_RDONLY);
            let Ok(fd) = bpf(BPF_OBJ_GET, &mut attr) else { continue };
            // SAFETY: the kernel returned a new descriptor we own.
            let fd = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };
            if is_program_fd(fd.as_fd()) {
                out.push(fd);
            }
        }
    }
    out
}

/// NR2 on `cgroup`.
pub fn restore_netd_owner_for_stale_program(cgroup: RawFd, slot: CgroupSlot, flags: u32) -> Result<bool, KernelError> {
    let attach = slot_attach_type(slot).0;
    restore_netd_owner_with(
        slot,
        netd_present,
        open_netd_pinned_program,
        || prog_load_named(BPF_PROG_TYPE_CGROUP_SOCK_ADDR, attach, HOOK_PLACEHOLDER_NAME, &[MOV_R0_1, Insn::EXIT]),
        |p| prog_attach_detach(BPF_PROG_ATTACH, cgroup, p.as_raw_fd(), attach, flags),
    )
}

/// PK5: `features.HaveMapType(SkStorage)`.
pub fn sk_storage_map_supported() -> bool {
    let mut attr = [0u8; 72];
    put_u32(&mut attr, 0, BPF_MAP_TYPE_SK_STORAGE);
    put_u32(&mut attr, 4, 4);
    put_u32(&mut attr, 8, 4);
    put_u32(&mut attr, 12, 0);
    put_u32(&mut attr, 16, BPF_F_NO_PREALLOC);
    put_u32(&mut attr, 48, u32::MAX); // btf_fd
    put_u32(&mut attr, 52, 1); // btf_key_type_id
    put_u32(&mut attr, 56, 1); // btf_value_type_id
    storage_map_probe(bpf(0, &mut attr).map(|fd| {
        // SAFETY: a created map is ours to close.
        drop(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
    }))
}

/// PK5: `features.HaveProgramHelper(CGroupSockAddr, FnSkStorageGet)`.
pub fn sk_storage_helper_supported() -> bool {
    if have_program_type(BpfProgramType::CgroupSockAddr).is_err() {
        return false;
    }
    let (t, attach) = program_type_attr(BpfProgramType::CgroupSockAddr);
    let insns = [Insn::call(BPF_FUNC_SK_STORAGE_GET), Insn::MOV_R0_0, Insn::EXIT];
    helper_probe_supported(prog_load(t, attach, &insns, true).map(drop).map_err(|(e, _)| e))
}

/// PK8: `features.HaveMapType(RingBuf)` (key and value 0, a page-sized power of two).
pub fn ringbuf_supported() -> bool {
    // SAFETY: sysconf has no preconditions.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as u32;
    map_create(BPF_MAP_TYPE_RINGBUF, 0, 0, page, 0).is_ok()
}

/// PK7: cgroup_getpeername.go:17-31.
pub fn getpeername_supported(ipv6: bool) -> bool {
    let attach = slot_attach_type(if ipv6 { CgroupSlot::Getpeername6 } else { CgroupSlot::Getpeername4 }).0;
    let (t, _) = program_type_attr(BpfProgramType::CgroupSockAddr);
    prog_load(t, attach, &[MOV_R0_1, Insn::EXIT], false).is_ok()
}

/// PK6 on `cgroup`.
pub fn probe_socket_release_support(cgroup: RawFd) -> Result<bool, KernelError> {
    probe_socket_release_with(
        || {
            prog_load_named(
                BPF_PROG_TYPE_CGROUP_SOCK,
                BPF_CGROUP_INET_SOCK_RELEASE,
                RELEASE_PROBE_NAME,
                &[MOV_R0_1, Insn::EXIT],
            )
        },
        |p| prog_attach_detach(BPF_PROG_ATTACH, cgroup, p.as_raw_fd(), BPF_CGROUP_INET_SOCK_RELEASE, BPF_F_ALLOW_MULTI),
        |p| prog_attach_detach(BPF_PROG_DETACH, cgroup, p.as_raw_fd(), BPF_CGROUP_INET_SOCK_RELEASE, 0),
    )
}

pub(crate) fn map_max_entries(fd: &MapFd) -> Result<u32, TcError> {
    let mut info = [0u8; 96];
    let mut attr = [0u8; 72];
    put_u32(&mut attr, 0, fd.raw() as u32);
    put_u32(&mut attr, 4, info.len() as u32);
    attr[8..16].copy_from_slice(&(info.as_mut_ptr() as u64).to_ne_bytes());
    bpf(BPF_OBJ_GET_INFO_BY_FD, &mut attr)
        .map_err(|e| TcError::kernel(format!("inspect eBPF policy map: {}", go_errno_text(e as i64))))?;
    // struct bpf_map_info: type, id, key_size, value_size, max_entries
    Ok(u32::from_ne_bytes(info[16..20].try_into().expect("4 bytes")))
}

/// PK9: the cgroup maps as `policyMapTargets` (cgroup_backend.go:342-351); absent maps are nil.
pub fn cgroup_policy_maps(maps: &AyaCgroupMaps) -> Result<FdPolicyMaps, TcError> {
    cgroup_policy_maps_with(|n| maps.map_fd(n), map_max_entries)
}

/// PK9 over a map lookup by C name.
pub fn cgroup_policy_maps_with(
    mut map_fd: impl FnMut(&str) -> Option<Result<MapFd, TcError>>,
    mut max_entries: impl FnMut(&MapFd) -> Result<u32, TcError>,
) -> Result<FdPolicyMaps, TcError> {
    let mut get = |n: &str| map_fd(n).transpose();
    let mut ports: [Option<MapFd>; 2] = Default::default();
    let pi = PORT_TARGETS.iter().position(|(m, _)| *m == CGROUP_PORT_TARGET.0).expect("local port target");
    ports[pi] = get(CGROUP_PORT_TARGET.1)?;
    let mut cidrs: [Option<FdPrefixSet>; 12] = Default::default();
    for (map, name) in CGROUP_CIDR_TARGETS {
        if let Some(fd) = get(name)? {
            let max_entries = max_entries(&fd)?;
            let i = CIDR_TARGETS.iter().position(|(m, _)| *m == map).expect("every CIDR map has a target");
            cidrs[i] = Some(FdPrefixSet { fd, max_entries });
        }
    }
    Ok(FdPolicyMaps { uid: get(CGROUP_UID_TARGET)?, ports, cidrs, macs: Default::default() })
}

/// The production kernel of `PrepareCgroup`'s second half.
pub struct ProdCgroupPrepareKernel<'a> {
    pub objects: CgroupObjects<'a>,
    /// `config.SelfBypassMap`
    pub self_bypass_map: Option<BorrowedFd<'a>>,
    /// a bpffs directory for the loader
    pub pin_dir: PathBuf,
    pub map_request: CgroupMapRequest,
    pub policy: &'a CompiledPolicy,
    pub lpm: LpmCheck<'a>,
    pub proc: &'a dyn ProcView,
}

impl<'a> ProdCgroupPrepareKernel<'a> {
    pub fn new(
        objects: CgroupObjects<'a>,
        self_bypass_map: Option<BorrowedFd<'a>>,
        pin_dir: PathBuf,
        map_request: CgroupMapRequest,
        policy: &'a CompiledPolicy,
        lpm: LpmCheck<'a>,
    ) -> Self {
        Self { objects, self_bypass_map, pin_dir, map_request, policy, lpm, proc: &RealProc }
    }
}

fn fstat(fd: RawFd) -> Result<(u64, u64), i32> {
    // SAFETY: a zeroed stat buffer for fstat to fill.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fstat on a descriptor the caller keeps open.
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(errno());
    }
    Ok((st.st_dev as u64, st.st_ino as u64))
}

impl CgroupPrepareKernel for ProdCgroupPrepareKernel<'_> {
    type File = OwnedFd;
    type Slot = InstanceSlot;
    type Maps = AyaCgroupMaps;

    fn raise_memlock(&mut self) -> Option<std::io::Error> {
        core_ebpf_selfbypass::bpf_permission::raise_memlock_limit().err()
    }

    fn validate_cgroup2_mount(&mut self, path: &str) -> Result<(), TcError> {
        let c = std::ffi::CString::new(path).map_err(|_| TcError::invalid(format!("invalid cgroup path {path}")))?;
        // SAFETY: a zeroed statfs buffer for statfs to fill; `c` is NUL terminated.
        let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: as above.
        let r = if unsafe { libc::statfs(c.as_ptr(), &mut fs) } == 0 { Ok(fs.f_type as i64) } else { Err(errno()) };
        cgroup2_mount_check(path, r)
    }

    fn open(&mut self, path: &str) -> Result<OwnedFd, KernelError> {
        std::fs::File::open(path)
            .map(OwnedFd::from)
            .map_err(|e| open_error(path, e.raw_os_error().unwrap_or(libc::EIO)))
    }

    fn stat(&mut self, file: &OwnedFd) -> Result<(u64, u64), KernelError> {
        fstat(file.as_raw_fd()).map_err(KernelError::errno)
    }

    fn acquire_slot(&mut self, name: &dyn Fn(usize) -> String) -> Result<InstanceSlot, SlotError> {
        acquire_instance_slot(name)
    }

    fn slot_index(&self, slot: &InstanceSlot) -> usize {
        slot.index()
    }

    fn lock(&mut self, file: &OwnedFd) -> Result<bool, TcError> {
        lock_cgroup_file(
            &mut FlockCgroupFile(file.as_raw_fd()),
            CGROUP_SHARED_LOCK_TIMEOUT,
            &mut Instant::now,
            &mut std::thread::sleep,
        )
    }

    fn share_lock(&mut self, file: &OwnedFd) -> Result<(), TcError> {
        share_cgroup_lock(
            &mut FlockCgroupFile(file.as_raw_fd()),
            CGROUP_SHARED_LOCK_TIMEOUT,
            &mut Instant::now,
            &mut std::thread::sleep,
        )
    }

    fn shared_across_netns(&mut self, file: &OwnedFd) -> bool {
        cgroup_shared_across_network_namespaces(fstat(file.as_raw_fd()).ok(), self.proc)
    }

    fn detach_stale(&mut self, file: &OwnedFd, slot: i32) -> Result<(), KernelError> {
        detach_owned_cgroup_programs(&mut ProdCgroupReclaimOps { cgroup: file.as_raw_fd() }, slot)
    }

    fn sk_storage_supported(&mut self) -> bool {
        sk_storage_map_supported() && sk_storage_helper_supported()
    }

    fn coarse_time_supported(&mut self) -> bool {
        have_program_helper(BpfProgramType::CgroupSockAddr, BpfHelper::KtimeGetCoarseNs).is_ok()
    }

    fn probe_socket_release(&mut self, file: &OwnedFd) -> Result<bool, KernelError> {
        probe_socket_release_support(file.as_raw_fd())
    }

    fn probe_getpeername(&mut self, ipv6: bool) -> bool {
        getpeername_supported(ipv6)
    }

    fn prepare_maps(
        &mut self,
        state: &mut CgroupLoadState,
        memlock: Option<&std::io::Error>,
    ) -> Result<AyaCgroupMaps, TcError> {
        let mut ops = AyaCgroupMapOps {
            objects: self.objects,
            self_bypass_map: self.self_bypass_map,
            pin_dir: self.pin_dir.clone(),
            ringbuf_supported: Box::new(ringbuf_supported),
        };
        prepare_cgroup_maps_with_fallback(
            state,
            &mut ops,
            &self.map_request,
            memlock,
            crate::bpf_permission::explain_tc_bpf_permission_error,
        )
    }

    fn populate_policy(&mut self, maps: &AyaCgroupMaps) -> Result<(), TcError> {
        let mut targets = cgroup_policy_maps(maps)?;
        populate_compiled_policy_maps(&mut targets, CGROUP_POLICY_SCOPE, self.policy, self.lpm)
    }
}

/// PK10: the host prefix maps of the runtime.
pub fn cgroup_host_maps(maps: &AyaCgroupMaps) -> Result<(FdPrefixSet, FdPrefixSet), TcError> {
    let get = |n: &str| -> Result<FdPrefixSet, TcError> {
        let fd = maps.map_fd(n).ok_or_else(|| TcError::invalid(format!("eBPF object is missing map {n}")))??;
        let max_entries = map_max_entries(&fd)?;
        Ok(FdPrefixSet { fd, max_entries })
    };
    Ok((get(CGROUP_HOST_MAPS[0])?, get(CGROUP_HOST_MAPS[1])?))
}

/// PK10: `PrepareCgroup`'s second half over this kernel, then the backend's runtime.
pub fn prepare_cgroup_runtime(
    kernel: &mut ProdCgroupPrepareKernel<'_>,
    checked: &CgroupPrepared,
    config: &CgroupOpenConfig,
) -> Result<(ProdCgroupRuntime, CgroupOpenedInfo), TcError> {
    let CgroupOpened { file, slot, maps, state, probes, path, netns_cookie } =
        prepare_cgroup_open(kernel, checked, config)?;
    let (host4, host6) = cgroup_host_maps(&maps)?;
    Ok((ProdCgroupRuntime::new(file, slot, maps, state, host4, host6), CgroupOpenedInfo { probes, path, netns_cookie }))
}

/// What [`prepare_cgroup_runtime`] reports besides the runtime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CgroupOpenedInfo {
    pub probes: crate::cgroup_prepare_open::CgroupProbes,
    pub path: String,
    pub netns_cookie: u64,
}

/// PK11: `currentNetnsCookie` (cgroup_netns.go:22-36) — `SO_NETNS_COOKIE` of a datagram socket made
/// in this network namespace (AF_INET, AF_INET6 when IPv4 sockets are unavailable).
pub fn current_netns_cookie() -> Result<u64, String> {
    // SAFETY: plain socket(2) calls; the descriptor is closed below.
    let mut fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 && matches!(errno(), libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT) {
        // SAFETY: as above.
        fd = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    }
    if fd < 0 {
        return Err(format!("create netns cookie socket: {}", go_errno_text(errno() as i64)));
    }
    // SAFETY: the new descriptor is ours.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut cookie = 0u64;
    let mut len = std::mem::size_of::<u64>() as libc::socklen_t;
    // SAFETY: getsockopt into a u64 with its size.
    let r = unsafe {
        libc::getsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, SO_NETNS_COOKIE, (&mut cookie as *mut u64).cast(), &mut len)
    };
    if r != 0 {
        return Err(go_errno_text(errno() as i64));
    }
    Ok(cookie)
}

/// `SO_NETNS_COOKIE`
const SO_NETNS_COOKIE: libc::c_int = 71;

/// PK12: the production [`crate::cgroup_prepare::CgroupPrepareProbes`] (cgroup_backend.go:152-213).
pub struct ProdCgroupPrepareProbes;

impl crate::cgroup_prepare::CgroupPrepareProbes for ProdCgroupPrepareProbes {
    fn probe_netns_cookie_helper(&self) -> Result<(), String> {
        have_program_helper(BpfProgramType::CgroupSockAddr, BpfHelper::GetNetnsCookie).map_err(|e| e.message)
    }
    fn read_netns_cookie(&self) -> Result<u64, String> {
        current_netns_cookie()
    }
    fn prepare_bypass_marks(
        &self,
        rules: &[core_ebpf_abi::MarkMatch],
        enable_udp: bool,
        enable_ipv6: bool,
    ) -> Result<Vec<core_ebpf_abi::MarkMatch>, String> {
        prepare_bypass_marks_with(rules, enable_udp, enable_ipv6, &core_ebpf_selfbypass::real::SysMarkProbe)
    }
    fn check_lpm(&self, scope: &str, entries: usize) -> Result<(), String> {
        crate::process_lpm_check(scope, entries)
    }
    fn detect_cgroup2_root(&self) -> Result<String, String> {
        let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").map_err(|e| e.to_string())?;
        core_ebpf_config::cgroup_mount::detect_cgroup2_root(&mountinfo)
    }
}

/// PK12: cgroup_mark.go:38-47 `prepareCgroupBypassMarks` with `probe` as `probeCgroupGetsockopt`
/// (cgroup_mark.go:11):
/// - PK12a the marks are normalized first (order-preserving dedup; a zero mask, a mark outside its
///   mask or too many entries fail without probing);
/// - PK12b an empty policy returns empty without probing, so the ordinary backend never needs
///   `SO_MARK`;
/// - PK12c a non-empty policy runs the probe once with the listener's UDP / IPv6 switches; its
///   failure is `cgroup bypass mark requires bpf_getsockopt(SO_MARK) on the selected
///   connect/sendmsg hooks (Linux 5.12+ or a backport): <probe error>` (E.Cause), success returns
///   the normalized marks.
pub fn prepare_bypass_marks_with(
    rules: &[core_ebpf_abi::MarkMatch],
    enable_udp: bool,
    enable_ipv6: bool,
    probe: &dyn core_ebpf_selfbypass::cgroup_mark::MarkProbe,
) -> Result<Vec<core_ebpf_abi::MarkMatch>, String> {
    use core_ebpf_selfbypass::cgroup_mark::{prepare_cgroup_bypass_marks, MarkMatch};
    let rules: Vec<MarkMatch> = rules.iter().map(|r| MarkMatch { mark: r.mark, mask: r.mask }).collect();
    prepare_cgroup_bypass_marks(&rules, enable_udp, enable_ipv6, probe)
        .map(|v| v.into_iter().map(|r| core_ebpf_abi::MarkMatch { mark: r.mark, mask: r.mask }).collect())
        .map_err(|e| e.to_string())
}

/// PK13: `PrepareCgroup` (cgroup_backend.go:152-354) over this kernel: the checks, the second half
/// and the runtime, as the listener's backend handle (network generation 0, no port, no host
/// addresses until the start publishes them, cgroup_backend.go:314-330).
pub fn prepare_cgroup_backend(
    kernel: &mut ProdCgroupPrepareKernel<'_>,
    config: &crate::cgroup_prepare::CgroupPrepareConfig,
    open: &CgroupOpenConfig,
    recovery_reset: Box<dyn FnMut() + Send>,
) -> Result<std::sync::Arc<crate::cgroup_lifecycle::CgroupBackend<ProdCgroupRuntime>>, TcError> {
    let checked = crate::cgroup_prepare::prepare_cgroup_checks(config, &ProdCgroupPrepareProbes)?;
    let (runtime, _) = prepare_cgroup_runtime(kernel, &checked, open)?;
    Ok(std::sync::Arc::new(prod_cgroup_backend(runtime, recovery_reset)))
}

/// PK13: the backend handle over a prepared runtime.
pub fn prod_cgroup_backend(
    runtime: ProdCgroupRuntime,
    recovery_reset: Box<dyn FnMut() + Send>,
) -> crate::cgroup_lifecycle::CgroupBackend<ProdCgroupRuntime> {
    crate::cgroup_lifecycle::CgroupBackend::new(
        core_ebpf_config::cgroup_network::CgroupNetworkState {
            runtime: Some(runtime),
            rebuild_required: None,
            network_generation: 0,
            listener_port: 0,
            host: Default::default(),
        },
        recovery_reset,
    )
}

#[cfg(test)]
#[path = "cgroup_prepare_prod_tests.rs"]
mod tests;
