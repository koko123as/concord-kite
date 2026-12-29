//! Real `/proc` and socket-option implementations.
//!
//! Ported from sing-ebpf `internal/core/self_bypass.go`: `processCgroupExclusive`,
//! `readExclusiveCgroupMembers`, `inspectExclusiveCgroupDescendants`, `cgroupHasMembers`,
//! `selfBypassOwnerTGID`, `inNestedPIDNamespace`, `openSocketCookies`, `SocketCookie`.
//! Nothing here touches `bpf(2)`; the kernel TGID probe (`kernelCurrentTGID`, a raw tracepoint
//! program) is a [`KernelTgid`] supplied by the loader.

use std::collections::HashSet;
use std::fs;
use std::io::{self, BufRead, BufReader};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crate::direct::{resolve_owner_tgid, KernelTgid, OpenSockets};
use crate::error::{cause, new};
use crate::{RawSock, SocketCookies};

/// self_bypass.go::initialPIDNamespaceInode (`PROC_PID_INIT_INO`).
pub const INITIAL_PID_NAMESPACE_INODE: u64 = 0xEFFF_FFFC;

/// self_bypass.go::processCgroupExclusive for `pid` (upstream: `os.Getpid()`).
pub fn process_cgroup_exclusive(path: &Path, pid: u32) -> io::Result<bool> {
    let (found, exclusive) = read_exclusive_cgroup_members(path, pid)?;
    if !exclusive || !found {
        return Ok(found && exclusive);
    }
    inspect_exclusive_cgroup_descendants(path)
}

/// self_bypass.go::readExclusiveCgroupMembers → (found, exclusive).
fn read_exclusive_cgroup_members(path: &Path, pid: u32) -> io::Result<(bool, bool)> {
    let file = fs::File::open(path.join("cgroup.procs")).map_err(|e| cause(e, "read process cgroup members"))?;
    let mut found = false;
    for line in BufReader::new(file).lines() {
        let line = line.map_err(|e| cause(e, "read process cgroup members"))?;
        if line.is_empty() {
            continue;
        }
        let member: i64 = line.parse().map_err(|e: std::num::ParseIntError| {
            cause(io::Error::new(io::ErrorKind::InvalidData, e.to_string()), "parse process cgroup member")
        })?;
        if member != pid as i64 {
            return Ok((found, false));
        }
        found = true;
    }
    Ok((found, true))
}

/// self_bypass.go::inspectExclusiveCgroupDescendants
fn inspect_exclusive_cgroup_descendants(path: &Path) -> io::Result<bool> {
    let entries = fs::read_dir(path).map_err(|e| cause(e, "read process cgroup children"))?;
    let mut dirs: Vec<_> = entries
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
        .map(|e| e.path())
        .collect();
    dirs.sort(); // os.ReadDir returns entries sorted by name
    for child in dirs {
        if cgroup_has_members(&child)? {
            return Ok(false);
        }
        if !inspect_exclusive_cgroup_descendants(&child)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// self_bypass.go::cgroupHasMembers
fn cgroup_has_members(path: &Path) -> io::Result<bool> {
    let file = fs::File::open(path.join("cgroup.procs")).map_err(|e| cause(e, "read child cgroup members"))?;
    for line in BufReader::new(file).lines() {
        if !line.map_err(|e| cause(e, "read child cgroup members"))?.is_empty() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// self_bypass.go::inNestedPIDNamespace
pub fn in_nested_pid_namespace() -> bool {
    match fs::metadata("/proc/self/ns/pid") {
        Ok(m) => m.ino() != INITIAL_PID_NAMESPACE_INODE,
        Err(_) => false,
    }
}

/// self_bypass.go::selfBypassOwnerTGID: `/proc/self/status` NSpid, nested-namespace check and
/// the kernel probe as fallback.
pub fn self_bypass_owner_tgid(kernel: &dyn KernelTgid) -> io::Result<u32> {
    let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
    resolve_owner_tgid(std::process::id() as i64, &status, in_nested_pid_namespace(), kernel)
}

/// `getsockopt(SOL_SOCKET, SO_COOKIE)`; 0 is returned as read.
pub fn so_cookie(fd: RawSock) -> io::Result<u64> {
    let mut cookie: u64 = 0;
    let mut len = std::mem::size_of::<u64>() as libc::socklen_t;
    // SAFETY: valid out pointer and length for a u64 option value.
    let r = unsafe {
        libc::getsockopt(
            fd as libc::c_int,
            libc::SOL_SOCKET,
            libc::SO_COOKIE,
            &mut cookie as *mut u64 as *mut libc::c_void,
            &mut len,
        )
    };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(cookie)
}

/// [`SocketCookies`] through `getsockopt(SO_COOKIE)`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SoCookie;

impl SocketCookies for SoCookie {
    fn cookie(&self, socket: RawSock) -> io::Result<u64> {
        so_cookie(socket)
    }
}

/// self_bypass.go::openSocketCookies: cookies of every socket open in this process.
#[derive(Clone, Copy, Debug, Default)]
pub struct ProcSelfFd;

impl OpenSockets for ProcSelfFd {
    fn open_cookies(&self) -> io::Result<HashSet<u64>> {
        let mut open = HashSet::new();
        for entry in fs::read_dir("/proc/self/fd")? {
            let Ok(entry) = entry else { continue };
            let Ok(fd) = entry.file_name().to_string_lossy().parse::<i32>() else { continue };
            if let Ok(c) = so_cookie(fd as RawSock) {
                if c != 0 {
                    open.insert(c);
                }
            }
        }
        Ok(open)
    }
}

/// Kernel TGID probe that is never available (no BPF): nested namespaces then rely on NSpid.
pub fn no_kernel_tgid() -> io::Result<u32> {
    Err(new("kernel TGID probe is unavailable"))
}
