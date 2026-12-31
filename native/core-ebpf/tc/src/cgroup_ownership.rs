//! A3 O: who owns the cgroup — the instance slot, the cgroup file lock, the cross-netns check and
//! the stale program reclaim (sing-ebpf 57b271b `internal/core/cgroup_attachment.go:157-497`,
//! `program_name.go:12-17`).
//!
//! The syscalls (flock, `BPF_PROG_QUERY`, `BPF_PROG_GET_FD_BY_ID` + info, raw detach, the netd
//! placeholder restore) are behind [`CgroupFileLock`] and [`CgroupReclaimOps`]; this module keeps
//! the decisions, the order and the texts.
//!
//! Behaviour list (each has a test in `cgroup_ownership_tests.rs`):
//! - O1 the slot base is `@sing-ebpf-cgroup-<dev hex>-<ino hex>` (:239-246).
//! - O2 slots exhausted: `cgroup is already managed by 16 sing-ebpf interception backends`; any
//!   other slot error `lock cgroup slot: …` (:219-236).
//! - O3 `LOCK_EX|LOCK_NB` taken → exclusive; EWOULDBLOCK → the shared lock; any other error
//!   `lock cgroup` through eBPFOperationError (:179-189).
//! - O4 the shared lock is retried every 5ms until 2s, then `lock cgroup: the exclusive lock on
//!   this cgroup is already held, …: device or resource busy` (EBUSY) (:162, :191-211).
//! - O5 a `/proc/locks` FLOCK line on the cgroup's `MM:mm:ino` held by another live process whose
//!   netns differs (or cannot be read) is foreign; own pid, other files, waiters' other columns,
//!   exited holders (ENOENT) are not (:286-316).
//! - O6 the cgroup's lock id is `%02x:%02x:%d` of major / minor / inode; unreadable listings report
//!   false (:262-284).
//! - O7 a program name's slot: `sing_ebpf_*` → 0, a definition's base name → 0, base + `_<1 hex
//!   digit 1..15>` → that slot, anything else -1 (:332-349).
//! - O8 reclaimable: an owned name (`sb_ebpf_` / `sing_ebpf_`) for all slots or its own slot, none
//!   for no slot; an `sb_proc_` tracker only as the single program of a non-multi hook (:416-421,
//!   :495-497).
//! - O9 the reclaim walks the definitions in order; a query error on sock_release (socket release
//!   unavailable) or getpeername (getpeername unavailable) skips that hook, any other is returned;
//!   an empty hook is skipped; unknown hook flags count as multi; the ids must be the same on a
//!   second query (ESTALE); each reclaimable program is detached (ENOENT ignored, a link owner);
//!   a sole non-multi reclaimable program gets netd's placeholder back instead when the restore
//!   says so (:425-490).

use std::time::{Duration, Instant};

use core_ebpf_loader::plan::CgroupSlot;
use core_ebpf_runtime_core::ownership::{SlotError, INSTANCE_MUTEX_RETRY_INTERVAL, MAX_INSTANCE_SLOTS};

use crate::error::{ebpf_operation_error, KernelError};
use crate::TcError;

/// cgroup_attachment.go:162 `cgroupSharedLockTimeout`
pub const CGROUP_SHARED_LOCK_TIMEOUT: Duration = Duration::from_secs(2);
/// program_name.go:12
pub const KERNEL_PROGRAM_PREFIX_CGROUP: &str = "sb_ebpf_";
/// program_name.go:15
pub const KERNEL_PROGRAM_PREFIX_LEGACY_CGROUP: &str = "sing_ebpf_";
/// program_name.go:17
pub const KERNEL_PROGRAM_PREFIX_PROCESS_TRACKER: &str = "sb_proc_";
/// `cgroupReclaimAllSlots`
pub const RECLAIM_ALL_SLOTS: i32 = -1;
/// `cgroupReclaimNoSlot`
pub const RECLAIM_NO_SLOT: i32 = -2;
const BPF_F_ALLOW_MULTI: u32 = 1 << 1;
const ENOTSUPP: i32 = 524;

/// O1: cgroup_attachment.go:239-246.
pub fn cgroup_slot_base(dev: u64, ino: u64) -> String {
    format!("@sing-ebpf-cgroup-{dev:x}-{ino:x}")
}

/// O2: cgroup_attachment.go:219-236 `acquireCgroupSlot` over the slot acquisition.
pub fn acquire_cgroup_slot<S>(
    base: &str,
    acquire: impl FnOnce(&dyn Fn(usize) -> String) -> Result<S, SlotError>,
) -> Result<S, TcError> {
    let name = |slot: usize| core_ebpf_runtime_core::ownership::instance_slot_name(base, slot);
    match acquire(&name) {
        Ok(s) => Ok(s),
        Err(SlotError::Exhausted) => Err(TcError::kernel(format!(
            "cgroup is already managed by {MAX_INSTANCE_SLOTS} sing-ebpf interception backends"
        ))),
        Err(e) => Err(TcError::kernel(e.to_string()).cause("lock cgroup slot")),
    }
}

/// `unix.Flock(fd, how|LOCK_NB)` on the cgroup file.
pub trait CgroupFileLock {
    fn try_exclusive(&mut self) -> Result<(), i32>;
    fn try_shared(&mut self) -> Result<(), i32>;
}

fn lock_error(errno: i32) -> TcError {
    ebpf_operation_error("lock cgroup", &KernelError::errno(errno))
}

/// O4: cgroup_attachment.go:191-211 `shareCgroupLock`; `now` / `sleep` are the clock.
pub fn share_cgroup_lock<L: CgroupFileLock>(
    lock: &mut L,
    timeout: Duration,
    now: &mut dyn FnMut() -> Instant,
    sleep: &mut dyn FnMut(Duration),
) -> Result<(), TcError> {
    let deadline = now() + timeout;
    loop {
        match lock.try_shared() {
            Ok(()) => return Ok(()),
            Err(e) if e != libc::EWOULDBLOCK => return Err(lock_error(e)),
            Err(_) => {}
        }
        if now() >= deadline {
            return Err(TcError::kernel(format!(
                "lock cgroup: the exclusive lock on this cgroup is already held, either by an active instance of a \
                 sing-ebpf build without multi-instance support or by an earlier close of one that did not finish: {}",
                KernelError::errno(libc::EBUSY).message
            ))
            .with_errno(Some(libc::EBUSY)));
        }
        sleep(INSTANCE_MUTEX_RETRY_INTERVAL);
    }
}

/// O3: cgroup_attachment.go:179-189 `lockCgroupFile`: whether the lock is exclusive.
pub fn lock_cgroup_file<L: CgroupFileLock>(
    lock: &mut L,
    timeout: Duration,
    now: &mut dyn FnMut() -> Instant,
    sleep: &mut dyn FnMut(Duration),
) -> Result<bool, TcError> {
    match lock.try_exclusive() {
        Ok(()) => Ok(true),
        Err(e) if e != libc::EWOULDBLOCK => Err(lock_error(e)),
        Err(_) => share_cgroup_lock(lock, timeout, now, sleep).map(|()| false),
    }
}

/// O6: the `/proc/locks` id of the cgroup file (`%02x:%02x:%d`).
pub fn proc_locks_file_id(dev: u64, ino: u64) -> String {
    format!("{:02x}:{:02x}:{ino}", libc::major(dev), libc::minor(dev))
}

/// What reading a holder's netns gave (`os.Readlink("/proc/<pid>/ns/net")`).
pub enum NetnsRead {
    Ok(String),
    /// `errors.Is(err, os.ErrNotExist)`: the holder exited.
    NotExist,
    Other,
}

/// O5: cgroup_attachment.go:286-316 `foreignNetworkNamespaceLockHolder`.
pub fn foreign_network_namespace_lock_holder(
    locks: &str,
    file: &str,
    own_pid: i32,
    own: &str,
    network_namespace: &mut dyn FnMut(i32) -> NetnsRead,
) -> bool {
    for line in locks.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let Some(index) = fields.iter().position(|f| *f == "FLOCK") else { continue };
        if fields.len() < index + 5 || fields[index + 4] != file {
            continue;
        }
        let pid = match fields[index + 3].parse::<i32>() {
            Ok(p) if p > 0 && p != own_pid => p,
            _ => continue,
        };
        match network_namespace(pid) {
            NetnsRead::NotExist => continue,
            NetnsRead::Ok(ns) if ns == own => {}
            _ => return true,
        }
    }
    false
}

/// O6: cgroup_attachment.go:262-284 over this process's `/proc`; `dev` / `ino` from the cgroup
/// file's fstat (`None`: fstat failed → false).
pub fn cgroup_shared_across_network_namespaces(stat: Option<(u64, u64)>, procfs: &dyn ProcView) -> bool {
    let Some((dev, ino)) = stat else { return false };
    let own = match procfs.readlink("/proc/thread-self/ns/net").or_else(|_| procfs.readlink("/proc/self/ns/net")) {
        Ok(o) => o,
        Err(_) => return false,
    };
    let Ok(locks) = procfs.read("/proc/locks") else { return false };
    let file = proc_locks_file_id(dev, ino);
    foreign_network_namespace_lock_holder(&locks, &file, procfs.pid(), &own, &mut |pid| match procfs
        .readlink(&format!("/proc/{pid}/ns/net"))
    {
        Ok(s) => NetnsRead::Ok(s),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => NetnsRead::NotExist,
        Err(_) => NetnsRead::Other,
    })
}

/// The `/proc` reads O6 makes.
pub trait ProcView {
    fn readlink(&self, path: &str) -> std::io::Result<String>;
    fn read(&self, path: &str) -> std::io::Result<String>;
    fn pid(&self) -> i32;
}

/// This process's `/proc`.
pub struct RealProc;

impl ProcView for RealProc {
    fn readlink(&self, path: &str) -> std::io::Result<String> {
        std::fs::read_link(path).map(|p| p.to_string_lossy().into_owned())
    }
    fn read(&self, path: &str) -> std::io::Result<String> {
        std::fs::read_to_string(path)
    }
    fn pid(&self) -> i32 {
        std::process::id() as i32
    }
}

/// O7: cgroup_attachment.go:332-349 `cgroupProgramSlot`.
pub fn cgroup_program_slot(name: &str) -> i32 {
    if name.starts_with(KERNEL_PROGRAM_PREFIX_LEGACY_CGROUP) {
        return 0;
    }
    for slot in CgroupSlot::ALL {
        let base = slot.kernel_program_name();
        if name == base {
            return 0;
        }
        let Some(suffix) = name.strip_prefix(base).and_then(|s| s.strip_prefix('_')) else { continue };
        if suffix.len() != 1 {
            continue;
        }
        if let Ok(n) = u8::from_str_radix(suffix, 16) {
            if n > 0 && usize::from(n) < MAX_INSTANCE_SLOTS {
                return i32::from(n);
            }
        }
    }
    -1
}

/// O8: cgroup_attachment.go:495-497 `ownedCgroupProgramName`.
pub fn owned_cgroup_program_name(name: &str) -> bool {
    name.starts_with(KERNEL_PROGRAM_PREFIX_CGROUP) || name.starts_with(KERNEL_PROGRAM_PREFIX_LEGACY_CGROUP)
}

/// O8: cgroup_attachment.go:416-421 `reclaimableCgroupProgram`.
pub fn reclaimable_cgroup_program(name: &str, slot: i32, hook_flags: u32, program_count: usize) -> bool {
    if owned_cgroup_program_name(name) {
        return slot == RECLAIM_ALL_SLOTS || slot >= 0 && cgroup_program_slot(name) == slot;
    }
    name.starts_with(KERNEL_PROGRAM_PREFIX_PROCESS_TRACKER) && hook_flags & BPF_F_ALLOW_MULTI == 0 && program_count == 1
}

/// cgroup_maps.go:306-309 `socketReleaseUnavailable` over an errno.
pub fn socket_release_unavailable_errno(errno: i32) -> bool {
    matches!(errno, libc::EINVAL | libc::EOPNOTSUPP | ENOTSUPP)
}

/// cgroup_getpeername.go `getpeernameUnavailable` over an errno.
pub fn getpeername_unavailable_errno(errno: i32) -> bool {
    matches!(errno, libc::EINVAL | libc::EOPNOTSUPP | ENOTSUPP | libc::EPERM | libc::EACCES | libc::ENOSYS)
}

/// The syscalls of `detachOwnedCgroupPrograms`.
pub trait CgroupReclaimOps {
    /// `CiliumEBPF.NewProgramFromID`'s handle; dropping it closes it.
    type Program;
    /// `queryCgroupProgramIDs`
    fn query_ids(&mut self, slot: CgroupSlot) -> Result<Vec<u32>, KernelError>;
    /// `queryCgroupHookFlags`
    fn hook_flags(&mut self, slot: CgroupSlot) -> Result<u32, KernelError>;
    fn open(&mut self, id: u32) -> Result<Self::Program, KernelError>;
    /// `program.Info().Name`
    fn name(&mut self, program: &Self::Program) -> Result<String, KernelError>;
    /// `restoreNetdOwnerForStaleProgram(cgroupFD, attach, hookFlags)` (cgroup_netd.go)
    fn restore_netd_owner(&mut self, slot: CgroupSlot, hook_flags: u32) -> Result<bool, KernelError>;
    /// `rawDetachProgram(cgroupFD, program, attach)`
    fn detach(&mut self, slot: CgroupSlot, program: &Self::Program) -> Result<(), KernelError>;
}

/// O9: cgroup_attachment.go:425-490 `detachOwnedCgroupPrograms`.
pub fn detach_owned_cgroup_programs<O: CgroupReclaimOps>(ops: &mut O, slot: i32) -> Result<(), KernelError> {
    for hook in CgroupSlot::ALL {
        let first = match ops.query_ids(hook) {
            Ok(ids) => ids,
            Err(e) => {
                let errno = e.errno.unwrap_or(0);
                if hook == CgroupSlot::SocketRelease && socket_release_unavailable_errno(errno) {
                    continue;
                }
                if matches!(hook, CgroupSlot::Getpeername4 | CgroupSlot::Getpeername6)
                    && getpeername_unavailable_errno(errno)
                {
                    continue;
                }
                return Err(e);
            }
        };
        if first.is_empty() {
            continue;
        }
        let hook_flags = ops.hook_flags(hook).unwrap_or(BPF_F_ALLOW_MULTI);
        let second = ops.query_ids(hook)?;
        if first != second {
            return Err(KernelError::errno(libc::ESTALE));
        }
        for id in &first {
            let program = ops.open(*id)?;
            let name = ops.name(&program)?;
            if !reclaimable_cgroup_program(&name, slot, hook_flags, first.len()) {
                continue;
            }
            if hook_flags & BPF_F_ALLOW_MULTI == 0 && first.len() == 1 && ops.restore_netd_owner(hook, hook_flags)? {
                continue;
            }
            match ops.detach(hook, &program) {
                Err(e) if e.errno != Some(libc::ENOENT) => return Err(e),
                _ => {}
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "cgroup_ownership_tests.rs"]
mod tests;
