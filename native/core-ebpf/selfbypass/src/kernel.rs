//! Kernel side of self-bypass and the process tracker, behind traits.
//!
//! sing-ebpf creates maps, loads programs and attaches them to cgroups through cilium/ebpf
//! (`CiliumEBPF.NewMap`, `NewProgram`, `attachCgroupProgram[Shared]`, `cgroupProgramLink`).
//! Those calls are the `bpf(2)` half and sit behind [`CgroupPrograms`], [`SelfBypassKernel`]
//! and the map traits; [`crate::memory`] is the in-memory implementation used by tests and
//! by configuration checks without privilege. The real implementation is [`crate::real`]
//! (raw `bpf(2)` in [`crate::sys`]); the instructions come from `core-ebpf-asm`
//! ([`ProgramSpec::instructions`]).

use std::any::Any;
use std::io;

use crate::RawSock;

/// cilium `AttachType` values used by self-bypass and the process tracker.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AttachType {
    /// `AttachCGroupInetSockCreate`
    InetSockCreate,
    /// `AttachCgroupInetSockRelease`
    InetSockRelease,
    /// `AttachCGroupInet4Connect`
    Inet4Connect,
    /// `AttachCGroupInet6Connect`
    Inet6Connect,
    /// `AttachCGroupUDP4Sendmsg`
    Udp4Sendmsg,
    /// `AttachCGroupUDP6Sendmsg`
    Udp6Sendmsg,
}

/// sing-ebpf `program_name.go` kernel program names (one table, in `core-ebpf-asm`).
pub use core_ebpf_asm::program_name;

/// sing-ebpf `selfBypassSocketAddrHook` / `processTrackerHook`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CgroupHook {
    pub hook_name: &'static str,
    pub kernel_program_name: &'static str,
    pub attach_type: AttachType,
}

/// What to load. Map arguments are kernel map FDs (`-1` = absent), exactly what the asm
/// builders of sing-ebpf take (`newSelfBypass*Program`, `newProcessTracker*Program`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProgramSpec {
    /// `newSelfBypassCreateProgram(mapFD, ownerTGID, storageFD)`: cgroup/sock_create.
    SelfCreate { map_fd: i32, owner_tgid: u32, storage_fd: i32 },
    /// `newSelfBypassReleaseProgram(mapFD)`: cgroup/sock_release.
    SelfRelease { map_fd: i32 },
    /// `newSelfBypassSocketAddrProgram(mapFD, hook, ownerTGID, storageFD)`.
    SelfSocketAddr { map_fd: i32, hook: CgroupHook, owner_tgid: u32, storage_fd: i32 },
    /// `newProcessTrackerProgram(hook, owner, stats, policyUID, metadata, defaultBypass)`.
    ProcessTracker {
        hook: CgroupHook,
        owner_map_fd: i32,
        stats_map_fd: i32,
        policy_uid_map_fd: i32,
        metadata_map_fd: i32,
        default_bypass: bool,
    },
    /// `newProcessTrackerReleaseProgram(ownerMapFD, metadataMapFD)`.
    ProcessRelease { owner_map_fd: i32, metadata_map_fd: i32 },
}

impl ProgramSpec {
    /// The instructions sing-ebpf's `newSelfBypass*Program` / `newProcessTracker*Program` load,
    /// from `core-ebpf-asm` (`self_bypass.go` / `process_tracker.go` builders).
    pub fn instructions(&self) -> core_ebpf_asm::insn::Program {
        use core_ebpf_asm::{process_tracker as pt, self_bypass as sb};
        let storage = |fd: i32| (fd >= 0).then_some(fd);
        match *self {
            ProgramSpec::SelfCreate { map_fd, owner_tgid, storage_fd } => {
                sb::create_instructions(map_fd, owner_tgid, storage(storage_fd))
            }
            ProgramSpec::SelfRelease { map_fd } => sb::release_instructions(map_fd),
            ProgramSpec::SelfSocketAddr { map_fd, owner_tgid, storage_fd, .. } => {
                sb::socket_addr_instructions(map_fd, owner_tgid, storage(storage_fd))
            }
            ProgramSpec::ProcessTracker {
                owner_map_fd,
                stats_map_fd,
                policy_uid_map_fd,
                metadata_map_fd,
                default_bypass,
                ..
            } => {
                pt::tracker_instructions(owner_map_fd, stats_map_fd, policy_uid_map_fd, metadata_map_fd, default_bypass)
            }
            ProgramSpec::ProcessRelease { owner_map_fd, metadata_map_fd } => {
                pt::release_instructions(owner_map_fd, metadata_map_fd)
            }
        }
    }
}

/// A loaded, not yet attached program (cilium `*Program`). Dropping it closes it.
pub trait LoadedProgram: Send + Sync {
    fn close(self: Box<Self>) -> io::Result<()>;
    /// Lets a kernel implementation get its own type back in [`CgroupPrograms::attach`].
    fn into_any(self: Box<Self>) -> Box<dyn Any + Send>;
}

/// sing-ebpf `cgroupProgramLink` together with the program it keeps attached.
pub trait CgroupLink: Send + Sync {
    /// Detach and close the program. A failed legacy detach keeps the target for a retry.
    fn close(&mut self) -> io::Result<()>;
    /// `retryableCgroupProgramLink.IsClosed`; links that cannot be retried report `true`.
    fn is_closed(&self) -> bool {
        true
    }
    /// cgroup_attachment.go::cgroupProgramLinkMechanism: `bpf_link` or `legacy_attach`.
    fn mechanism(&self) -> &'static str;
    /// `legacyCgroupProgramLink.fallbackErr`: why BPF_LINK_CREATE was not used.
    fn legacy_fallback_error(&self) -> Option<String> {
        None
    }
    /// runtime_resources.go:33-45: the descriptor of the program the link keeps attached (Go keeps
    /// it in the owner's `programs`); `None` once the link closed it.
    fn program_fd(&self) -> Option<i32> {
        None
    }
}

/// cgroup_attachment.go::cgroupProgramLinkCloseComplete
pub fn link_close_complete(link: &dyn CgroupLink, result: &io::Result<()>) -> bool {
    result.is_ok() || link.is_closed()
}

/// process_tracker.go::lenOpenCgroupProgramLinks
pub fn open_links(links: &[Option<Box<dyn CgroupLink>>]) -> usize {
    links.iter().filter(|l| l.is_some()).count()
}

/// `attachCgroupProgram` (may end in the kernel's single-program mode on an owned cgroup) vs
/// `attachCgroupProgramShared` (never single-program).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttachPolicy {
    AllowExclusive,
    Shared,
}

/// Program loading and cgroup attachment.
pub trait CgroupPrograms: Send + Sync {
    fn load(&self, spec: &ProgramSpec) -> io::Result<Box<dyn LoadedProgram>>;
    /// On failure the program has been closed.
    fn attach(
        &self,
        cgroup_path: &str,
        program: Box<dyn LoadedProgram>,
        attach: AttachType,
        policy: AttachPolicy,
    ) -> io::Result<Box<dyn CgroupLink>>;
}

/// `sb_self_sockets`: BPF hash, cookie (u64) -> metadata bits (u32), `BPF_F_NO_PREALLOC`.
///
/// The original two methods are what the userspace registration path needs; the rest have
/// defaults so plain fakes stay small.
pub trait CookieMap: Send + Sync {
    /// Update with [`crate::direct::SOCKET_METADATA_SELF_BYPASS`].
    fn insert(&self, cookie: u64) -> io::Result<()>;
    /// ENOENT is reported as an `io::Error` with that errno.
    fn delete(&self, cookie: u64) -> io::Result<()>;
    /// `Map.Update(cookie, value, UpdateAny)` with another value (process tracker policy bits).
    fn update(&self, cookie: u64, value: u32) -> io::Result<()> {
        if value == crate::direct::SOCKET_METADATA_SELF_BYPASS {
            self.insert(cookie)
        } else {
            Err(io::Error::from(io::ErrorKind::Unsupported))
        }
    }
    /// `Map.Lookup`; `Ok(None)` for a missing key.
    fn lookup(&self, _cookie: u64) -> io::Result<Option<u32>> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
    /// `Map.Iterate`.
    fn entries(&self) -> io::Result<Vec<(u64, u32)>> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
    /// Kernel FD for program builders, `-1` when there is none.
    fn fd(&self) -> i32 {
        -1
    }
    fn close(&self) -> io::Result<()> {
        Ok(())
    }
}

/// `sb_self_store`: BPF_MAP_TYPE_SK_STORAGE keyed by socket FD from userspace (needs BTF).
pub trait StorageMap: Send + Sync {
    fn update(&self, socket: RawSock, value: u32) -> io::Result<()>;
    fn lookup(&self, socket: RawSock) -> io::Result<Option<u32>>;
    fn fd(&self) -> i32 {
        -1
    }
    fn close(&self) -> io::Result<()> {
        Ok(())
    }
}

/// A socket opened by `verifyOwnerSocketCreate` / `verifyOwnerSocketAddr` after the hook ran.
/// Dropping it closes the descriptor.
pub trait ProbeSocket {
    fn cookie(&self) -> io::Result<u64>;
    /// The FD, the storage map key.
    fn fd(&self) -> RawSock;
}

/// Which probe socket to create.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeKind {
    /// `unix.Socket(family, SOCK_DGRAM|SOCK_CLOEXEC, 0)`.
    SocketCreate { ipv6: bool },
    /// TCP connect or UDP sendto to loopback port 9 (`selfBypassProbePort`); ECONNREFUSED is fine.
    SocketAddr { ipv6: bool, stream: bool },
}

/// Why a probe socket could not be produced; [`crate::self_bypass`] adds the upstream wording.
#[derive(Debug)]
pub enum ProbeError {
    Create(io::Error),
    Trigger(io::Error),
}

/// What [`crate::self_bypass::SelfBypass`] needs from the kernel besides program loading.
pub trait SelfBypassKernel: CgroupPrograms {
    /// `CiliumEBPF.NewMap(sb_self_sockets)` after `raiseMemlockLimit`; the error is already
    /// explained (`explainBPFPermissionError`).
    fn create_socket_map(&self, capacity: u32) -> io::Result<Box<dyn CookieMap>>;
    /// `CiliumEBPF.NewMap(selfBypassStorageMapSpec())`.
    fn create_storage_map(&self) -> io::Result<Box<dyn StorageMap>>;
    /// cgroup_mount.go::DetectProcessCgroup2Path
    fn process_cgroup2_path(&self) -> io::Result<String>;
    /// self_bypass.go::processCgroupExclusive (real: [`crate::procfs::process_cgroup_exclusive`]).
    fn process_cgroup_exclusive(&self, path: &str) -> io::Result<bool>;
    /// self_bypass.go::selfBypassOwnerTGID (real: [`crate::procfs::self_bypass_owner_tgid`]).
    fn owner_tgid(&self) -> io::Result<u32>;
    /// `features.HaveProgramHelper(CGroupSockAddr, FnGetCurrentPidTgid) == nil`.
    fn have_current_pid_tgid_helper(&self) -> bool;
    fn probe_socket(&self, kind: ProbeKind) -> Result<Box<dyn ProbeSocket>, ProbeError>;
}

/// `sb_proc_owner`: LRU hash, cookie -> [`crate::process_tracker::ProcessSocketOwner`].
pub trait OwnerMap: Send + Sync {
    fn lookup(&self, cookie: u64) -> io::Result<Option<crate::process_tracker::ProcessSocketOwner>>;
    fn fd(&self) -> i32 {
        -1
    }
    fn close(&self) -> io::Result<()> {
        Ok(())
    }
}

/// `sb_proc_stats`: per-CPU array of u64 counters.
pub trait PerCpuStats: Send + Sync {
    fn lookup(&self, index: u32) -> io::Result<Vec<u64>>;
    fn fd(&self) -> i32 {
        -1
    }
    fn close(&self) -> io::Result<()> {
        Ok(())
    }
}

/// `sb_proc_uid`: LPM trie of [`crate::process_tracker::UidLpmKey`] -> u8.
pub trait UidPolicyMap: Send + Sync {
    /// sing-ebpf `populateUIDPolicyMap`.
    fn populate(&self, entries: &[crate::process_tracker::UidLpmKey]) -> io::Result<()>;
    fn fd(&self) -> i32 {
        -1
    }
    fn close(&self) -> io::Result<()> {
        Ok(())
    }
}

/// What [`crate::process_tracker::ProcessTracker`] needs from the kernel.
pub trait ProcessTrackerKernel: CgroupPrograms {
    /// cgroup_mount.go::DetectCgroup2Root
    fn cgroup2_root(&self) -> io::Result<String>;
    fn create_owner_map(&self, capacity: u32) -> io::Result<Box<dyn OwnerMap>>;
    fn create_stats_map(&self, entries: u32) -> io::Result<Box<dyn PerCpuStats>>;
    /// sing-ebpf `checkLPMTriePolicyCompatibility(label, entries)` (6.6.0–6.6.46 rejection).
    fn check_lpm_policy(&self, label: &str, entries: usize) -> io::Result<()>;
    fn create_uid_policy_map(&self, max_entries: u32) -> io::Result<Box<dyn UidPolicyMap>>;
    /// The kernel id of the map behind `fd` (cilium `Map.Info()` → `MapInfo.ID()`): the process
    /// tracker records the shared metadata map's id at attach (R29 c3b-M1, §217).
    fn map_id(&self, fd: i32) -> io::Result<u32>;
}

#[cfg(test)]
mod program_spec_tests {
    use super::*;
    use core_ebpf_asm::{process_tracker as pt, self_bypass as sb};

    // formerly programs_tests.rs::program_spec_selects_the_upstream_builder
    #[test]
    fn program_spec_selects_the_upstream_builder() {
        let hook = CgroupHook {
            hook_name: "connect4",
            kernel_program_name: program_name::SELF_CONNECT4,
            attach_type: AttachType::Inet4Connect,
        };
        assert_eq!(
            ProgramSpec::SelfCreate { map_fd: 5, owner_tgid: 9, storage_fd: 6 }.instructions(),
            sb::create_instructions(5, 9, Some(6))
        );
        assert_eq!(
            ProgramSpec::SelfCreate { map_fd: 5, owner_tgid: 9, storage_fd: -1 }.instructions(),
            sb::create_instructions(5, 9, None)
        );
        assert_eq!(ProgramSpec::SelfRelease { map_fd: 5 }.instructions(), sb::release_instructions(5));
        assert_eq!(
            ProgramSpec::SelfSocketAddr { map_fd: 5, hook, owner_tgid: 9, storage_fd: -1 }.instructions(),
            sb::socket_addr_instructions(5, 9, None)
        );
        assert_eq!(
            ProgramSpec::ProcessTracker {
                hook,
                owner_map_fd: 1,
                stats_map_fd: 2,
                policy_uid_map_fd: 3,
                metadata_map_fd: 4,
                default_bypass: true
            }
            .instructions(),
            pt::tracker_instructions(1, 2, 3, 4, true)
        );
        assert_eq!(
            ProgramSpec::ProcessRelease { owner_map_fd: 1, metadata_map_fd: -1 }.instructions(),
            pt::release_instructions(1, -1)
        );
    }

    /// The user-space constants (taken from core-ebpf-asm, one source) keep sing-ebpf's values.
    #[test]
    fn metadata_and_stat_constants_keep_the_upstream_values() {
        use crate::process_tracker as upt;
        assert_eq!(crate::direct::SOCKET_METADATA_SELF_BYPASS, 1);
        assert_eq!(crate::self_bypass::BPF_SOCK_ADDR_SOCKET_OFFSET, 64);
        assert_eq!(upt::SOCKET_METADATA_POLICY_BYPASS, 2);
        assert_eq!(upt::SOCKET_METADATA_POLICY_INTERCEPT, 4);
        assert_eq!((upt::STAT_OWNER_UPDATE_FAILURE, upt::STAT_METADATA_UPDATE_FAILURE), (0, 1));
        assert!(upt::STAT_METADATA_UPDATE_FAILURE < upt::STAT_COUNT);
        let table = [(false, false, 4), (false, true, 2), (true, false, 2), (true, true, 4)];
        for (d, m, want) in table {
            assert_eq!(upt::process_tracker_policy_metadata(d, m), want, "default_bypass={d} matched={m}");
        }
    }

    /// Every kernel name user space loads is in the asm name table.
    #[test]
    fn program_names_come_from_the_asm_table() {
        for n in [
            program_name::SELF_CREATE,
            program_name::SELF_RELEASE,
            program_name::SELF_CONNECT4,
            program_name::SELF_CONNECT6,
            program_name::SELF_SENDMSG4,
            program_name::SELF_SENDMSG6,
            program_name::PROCESS_CONNECT4,
            program_name::PROCESS_CONNECT6,
            program_name::PROCESS_SENDMSG4,
            program_name::PROCESS_SENDMSG6,
            program_name::PROCESS_RELEASE,
        ] {
            assert!(program_name::ASM_PROGRAM_NAMES.contains(&n), "{n}");
        }
    }
}
