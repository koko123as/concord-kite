//! A3 PO: `PrepareCgroup` after its checks — memlock, the cgroup2 mount check, open, instance slot,
//! file lock, stale reclaim scope, feature probes, the runtime state, the maps and the compiled
//! policy (sing-ebpf 57b271b `internal/core/cgroup_backend.go:216-354`).
//!
//! The kernel and file effects are behind [`CgroupPrepareKernel`] (production: the cgroup file,
//! [`crate::cgroup_ownership`], the probes and [`crate::cgroup_maps`] over [`crate::cgroup_aya`]).
//! Dropping the file / slot closes them (`closeCgroup`), dropping the maps closes them.
//!
//! Behaviour list (each has a test in `cgroup_prepare_open_tests.rs`):
//! - PO1 the memlock limit is raised first; a failed mount check is returned joined to `remove
//!   memlock limit: …` when raising failed (:216-222).
//! - PO2 a failed open is `open cgroup` through eBPFOperationError (:223-226).
//! - PO3 the slot is taken on the cgroup's base before the lock (O1/O2); a failed lock closes the
//!   file and the slot (:227-240).
//! - PO4 the reclaim scope: exclusive → all slots, else a lock holder in another netns → none, else
//!   the own slot (:241-246); a failed reclaim is `detach stale cgroup programs` through
//!   eBPFOperationError (:247-250); exclusive then downgrades to the shared lock (:251-256).
//! - PO5 sk_storage is probed always; coarse time and socket release only with UDP; a failed
//!   socket release probe is `probe socket release attachment` through eBPFOperationError
//!   (:257-267); getpeername4/6 are probed (:289-290).
//! - PO6 the runtime state: TCP/UDP, the policy switches from the policy sizes, the bypass marks,
//!   the probes, the instance slot, the redirects and the UDP timeout; direct TGID is
//!   `selfBypassTGID != 0` (:268-291, :314-341).
//! - PO7 the maps (with the sk_storage retry and the EPERM / ENOMEM wording, MP9/MP10); a failure
//!   closes the cgroup (:292-313).
//! - PO8 the compiled policy fills the maps; a failure closes the backend (maps, file, slot)
//!   (:342-353).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use core_ebpf_runtime_core::ownership::SlotError;

use crate::cgroup_ownership::{acquire_cgroup_slot, cgroup_slot_base, RECLAIM_ALL_SLOTS, RECLAIM_NO_SLOT};
use crate::cgroup_prepare::CgroupPrepared;
use crate::cgroup_program::CgroupLoadState;
use crate::error::{ebpf_operation_error, join, KernelError};
use crate::TcError;

/// The `CgroupConfig` / policy facts the second half reads besides [`CgroupPrepared`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CgroupOpenConfig {
    pub enable_tcp: bool,
    pub enable_udp: bool,
    pub enable_ipv6: bool,
    /// `len(policy.uidEntries)`, `policy.uidDefaultBypass`
    pub uid_entries: usize,
    pub uid_default_bypass: bool,
    /// `len(policy.localInitialBypass.ipv4/ipv6)`
    pub local_bypass_ipv4: usize,
    pub local_bypass_ipv6: usize,
    /// `len(policy.localBypassPortEntries)`
    pub local_bypass_ports: usize,
    /// `len(policy.localForce.ipv4/ipv6)`
    pub local_force_ipv4: usize,
    pub local_force_ipv6: usize,
    /// `config.selfBypassTGID`
    pub self_bypass_tgid: u32,
}

/// What the probes reported (`selections[...].Probed` at stage `probe`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CgroupProbes {
    pub sk_storage: bool,
    pub coarse_time: bool,
    pub socket_release: bool,
}

/// The kernel and file side of `PrepareCgroup`'s second half.
pub trait CgroupPrepareKernel {
    /// The open cgroup directory.
    type File;
    /// The instance slot.
    type Slot;
    type Maps;
    /// `raiseMemlockLimit()`
    fn raise_memlock(&mut self) -> Option<std::io::Error>;
    /// `validateCgroup2Mount("cgroup", path)`
    fn validate_cgroup2_mount(&mut self, path: &str) -> Result<(), TcError>;
    /// `os.Open(path)`
    fn open(&mut self, path: &str) -> Result<Self::File, KernelError>;
    /// `unix.Fstat`: (dev, ino)
    fn stat(&mut self, file: &Self::File) -> Result<(u64, u64), KernelError>;
    /// `ownership.AcquireInstanceSlot(name)`
    fn acquire_slot(&mut self, name: &dyn Fn(usize) -> String) -> Result<Self::Slot, SlotError>;
    fn slot_index(&self, slot: &Self::Slot) -> usize;
    /// `lockCgroupFile` (O3/O4): exclusive?
    fn lock(&mut self, file: &Self::File) -> Result<bool, TcError>;
    /// `shareCgroupLock` (O4)
    fn share_lock(&mut self, file: &Self::File) -> Result<(), TcError>;
    /// `cgroupSharedAcrossNetworkNamespaces` (O5/O6)
    fn shared_across_netns(&mut self, file: &Self::File) -> bool;
    /// `detachOwnedCgroupPrograms(fd, slot)` (O9)
    fn detach_stale(&mut self, file: &Self::File, slot: i32) -> Result<(), KernelError>;
    /// `cgroupSocketStorageSupported()`
    fn sk_storage_supported(&mut self) -> bool;
    /// `features.HaveProgramHelper(CGroupSockAddr, FnKtimeGetCoarseNs) == nil`
    fn coarse_time_supported(&mut self) -> bool;
    /// `probeSocketReleaseSupport(fd)`
    fn probe_socket_release(&mut self, file: &Self::File) -> Result<bool, KernelError>;
    /// `probeGetpeernameSupport(AttachCgroupInet4/6GetPeername)`
    fn probe_getpeername(&mut self, ipv6: bool) -> bool;
    /// `prepareCgroupMaps` with the sk_storage retry and the error wording (MP1–MP10).
    fn prepare_maps(
        &mut self,
        state: &mut CgroupLoadState,
        memlock: Option<&std::io::Error>,
    ) -> Result<Self::Maps, TcError>;
    /// `populateCompiledPolicyMaps` over the cgroup maps.
    fn populate_policy(&mut self, maps: &Self::Maps) -> Result<(), TcError>;
}

/// What `PrepareCgroup` hands to the backend (`*CgroupBackend` with its `cgroupRuntime`).
pub struct CgroupOpened<K: CgroupPrepareKernel> {
    pub file: K::File,
    pub slot: K::Slot,
    pub maps: K::Maps,
    pub state: CgroupLoadState,
    pub probes: CgroupProbes,
    pub path: String,
    pub netns_cookie: u64,
}

fn memlock_join(err: TcError, memlock: Option<&std::io::Error>) -> TcError {
    match memlock {
        Some(m) => {
            let memlock = TcError::kernel(m.to_string()).with_errno(m.raw_os_error()).cause("remove memlock limit");
            join([Some(err), Some(memlock)]).expect("present")
        }
        None => err,
    }
}

fn v4(p: &core_ebpf_config::prefix::Prefix) -> Option<(Ipv4Addr, u8)> {
    match p.addr() {
        IpAddr::V4(a) => Some((a, p.bits())),
        IpAddr::V6(_) => None,
    }
}

fn v6(p: &core_ebpf_config::prefix::Prefix) -> Option<Ipv6Addr> {
    match p.addr() {
        IpAddr::V6(a) => Some(a),
        IpAddr::V4(_) => None,
    }
}

/// PO6: the runtime state (cgroup_backend.go:268-291, :314-341).
pub fn cgroup_runtime_state(
    checked: &CgroupPrepared,
    config: &CgroupOpenConfig,
    probes: CgroupProbes,
    getpeername: (bool, bool),
    instance_slot: u8,
) -> CgroupLoadState {
    CgroupLoadState {
        enable_tcp: config.enable_tcp,
        enable_udp: config.enable_udp,
        enable_ipv6: config.enable_ipv6,
        uid_policy: config.uid_entries > 0 || config.uid_default_bypass,
        uid_default_bypass: config.uid_default_bypass,
        bypass_ipv4_policy: config.local_bypass_ipv4 > 0,
        bypass_ipv6_policy: config.local_bypass_ipv6 > 0,
        bypass_port_policy: config.local_bypass_ports > 0,
        bypass_marks: checked.bypass_marks.clone(),
        socket_release_supported: probes.socket_release,
        sk_storage: probes.sk_storage,
        coarse_time_supported: probes.coarse_time,
        sk_storage_probed: probes.sk_storage,
        coarse_time_probed: probes.coarse_time,
        getpeername4_supported: getpeername.0,
        getpeername6_supported: getpeername.1,
        instance_slot,
        redirect_ipv4: checked.redirect_ipv4.as_ref().and_then(v4),
        redirect_ipv6: checked.redirect_ipv6.as_ref().and_then(v6),
        force_ipv4: config.local_force_ipv4 > 0,
        force_ipv6: config.local_force_ipv6 > 0,
        udp_timeout_seconds: checked.udp_timeout_seconds,
        self_bypass_tgid: config.self_bypass_tgid,
        direct_tgid: config.self_bypass_tgid != 0,
        ..Default::default()
    }
}

/// PO4: cgroup_attachment.go / cgroup_backend.go:241-246.
pub fn reclaim_scope(exclusive: bool, shared_across_netns: impl FnOnce() -> bool, own_slot: usize) -> i32 {
    if exclusive {
        RECLAIM_ALL_SLOTS
    } else if shared_across_netns() {
        RECLAIM_NO_SLOT
    } else {
        own_slot as i32
    }
}

/// cgroup_backend.go:216-354 (PO1–PO8).
pub fn prepare_cgroup_open<K: CgroupPrepareKernel>(
    kernel: &mut K,
    checked: &CgroupPrepared,
    config: &CgroupOpenConfig,
) -> Result<CgroupOpened<K>, TcError> {
    // PO1
    let memlock = kernel.raise_memlock();
    if let Err(e) = kernel.validate_cgroup2_mount(&checked.path) {
        return Err(memlock_join(e, memlock.as_ref()));
    }
    // PO2
    let file = kernel.open(&checked.path).map_err(|e| ebpf_operation_error("open cgroup", &e))?;
    // PO3
    let (dev, ino) = kernel.stat(&file).map_err(|e| ebpf_operation_error("inspect cgroup", &e))?;
    let base = cgroup_slot_base(dev, ino);
    let slot = acquire_cgroup_slot(&base, |name| kernel.acquire_slot(name))?;
    let exclusive = kernel.lock(&file)?;
    // PO4
    let own = kernel.slot_index(&slot);
    let scope = reclaim_scope(exclusive, || kernel.shared_across_netns(&file), own);
    kernel.detach_stale(&file, scope).map_err(|e| ebpf_operation_error("detach stale cgroup programs", &e))?;
    if exclusive {
        kernel.share_lock(&file)?;
    }
    // PO5
    let sk_storage = kernel.sk_storage_supported();
    let (mut coarse_time, mut socket_release) = (false, false);
    if config.enable_udp {
        coarse_time = kernel.coarse_time_supported();
        socket_release = kernel
            .probe_socket_release(&file)
            .map_err(|e| ebpf_operation_error("probe socket release attachment", &e))?;
    }
    let probes = CgroupProbes { sk_storage, coarse_time, socket_release };
    let getpeername = (kernel.probe_getpeername(false), kernel.probe_getpeername(true));
    // PO6
    let mut state = cgroup_runtime_state(checked, config, probes, getpeername, own as u8);
    // PO7: on error the file and the slot are dropped (closeCgroup)
    let maps = kernel.prepare_maps(&mut state, memlock.as_ref())?;
    // PO8: backend.Close() — maps, file, slot all dropped
    kernel.populate_policy(&maps)?;
    Ok(CgroupOpened { file, slot, maps, state, probes, path: checked.path.clone(), netns_cookie: checked.netns_cookie })
}

#[cfg(test)]
#[path = "cgroup_prepare_open_tests.rs"]
mod tests;
