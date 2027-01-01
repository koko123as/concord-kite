//! A3 RP: the cgroup backend's production runtime (`cgroupRuntime` with its cgroup file, slot, maps,
//! programs and attachments) — what [`crate::cgroup_lifecycle::CgroupBackend`] runs on.
//!
//! sing-ebpf 57b271b: `cgroup_runtime.go` (the runtime fields), `cgroup_program.go:15-51`
//! (`LoadPrograms` on the runtime), `cgroup_attachment.go:511-617` (`Attach` /
//! `detachProgramsLocked` on its cgroup fd), `cgroup_network_state.go` / `cgroup_backend.go`
//! `updateCgroupControl` (the control write the network state asks for), `cgroup_lifecycle.go`
//! (its close steps).
//!
//! Behaviour list (each has a test in `cgroup_runtime_prod_tests.rs`):
//! - RP1 a network control update sets the generation, the listener port and the host flags of the
//!   load state and writes the full control from it (`updateCgroupControl`,
//!   cgroup_program.go:288-330).
//! - RP2 the load runs [`crate::cgroup_program::load_programs`] over aya on this runtime's maps and
//!   keeps the programs by slot; the attachment state learns which slots have a program.
//! - RP3 the attach runs [`crate::cgroup_attach::attach`] over raw bpf(2) on this cgroup with the
//!   loaded programs' descriptors; the detach on close uses the same attachments.
//! - RP4 the close steps: the reader once, the detach (only with attachments), then programs and
//!   maps, the cgroup file, the slot (cgroup_lifecycle.go:18-32).
//! - RP5 the backend handle's load keeps the network state's generation in the control and records
//!   the port there; a closed handle answers EBADF (cgroup_program.go:20-36).

use std::os::fd::{AsRawFd, OwnedFd};
use std::path::PathBuf;

use core_ebpf_abi::abi::CgroupControl;
use core_ebpf_config::cgroup_network::{CgroupControlUpdate, CgroupNetworkRuntime};
use core_ebpf_config::ruleset::PrefixSetMap;
use core_ebpf_runtime_core::ownership::InstanceSlot;

use crate::cgroup_attach::{attach, detach_programs, CgroupAttachState};
use crate::cgroup_attach_prod::ProdCgroupAttachOps;
use crate::cgroup_aya::{AyaCgroupMaps, AyaCgroupProgramOps, CgroupObjects, CgroupProgramFd, CgroupSelfBypass};
use crate::cgroup_lifecycle::CgroupRuntimeClose;
use crate::cgroup_program::{load_programs, CgroupLoadState, CGROUP_PROGRAM_COUNT};
use crate::cgroup_socket::{prod_socket_maps, CgroupSocketState, ProdSocketMaps};
use crate::populate_sys::FdPrefixSet;
use crate::TcError;

/// RP1: the load state after a network control update and the control it writes.
pub fn apply_control_update(state: &mut CgroupLoadState, update: CgroupControlUpdate) -> CgroupControl {
    state.network_generation = update.network_generation;
    state.listener_port = update.listener_port;
    state.host_ipv4 = update.host_ipv4;
    state.host_ipv6 = update.host_ipv6;
    state.control(update.listener_port)
}

/// RP2: the attachment state's `programs[slot] != nil` from the loaded set.
pub fn attach_programs_present<P>(programs: &[Option<P>]) -> [bool; CGROUP_PROGRAM_COUNT] {
    let mut out = [false; CGROUP_PROGRAM_COUNT];
    for (o, p) in out.iter_mut().zip(programs) {
        *o = p.is_some();
    }
    out
}

/// `cgroupRuntime` over the kernel.
pub struct ProdCgroupRuntime {
    pub file: Option<OwnedFd>,
    pub slot: InstanceSlot,
    pub maps: Option<AyaCgroupMaps>,
    pub load: CgroupLoadState,
    pub programs: Vec<Option<CgroupProgramFd>>,
    pub attach: CgroupAttachState,
    attach_ops: Option<ProdCgroupAttachOps>,
    host4: FdPrefixSet,
    host6: FdPrefixSet,
    /// A3 S: the connection-side queries' backend fields and maps (cgroup_socket.go).
    pub socket: CgroupSocketState,
    socket_maps: Result<ProdSocketMaps, TcError>,
}

impl ProdCgroupRuntime {
    pub fn new(
        file: OwnedFd,
        slot: InstanceSlot,
        maps: AyaCgroupMaps,
        load: CgroupLoadState,
        host4: FdPrefixSet,
        host6: FdPrefixSet,
    ) -> Self {
        let socket_maps = prod_socket_maps(|n| maps.map_fd(n));
        let udp_redirect_capacity = socket_maps
            .as_ref()
            .ok()
            .and_then(|m| crate::cgroup_prepare_prod::map_max_entries(&m.udp_redirect).ok())
            .unwrap_or(0);
        let socket = CgroupSocketState {
            redirect_ipv4: load.redirect_ipv4,
            redirect_ipv6: load.redirect_ipv6,
            udp_redirect_capacity,
            socket_release_supported: load.socket_release_supported,
            sk_storage: load.sk_storage,
            ..Default::default()
        };
        let attach = CgroupAttachState {
            enable_udp: load.enable_udp,
            socket_release_supported: load.socket_release_supported,
            ..Default::default()
        };
        Self {
            file: Some(file),
            slot,
            maps: Some(maps),
            load,
            programs: Vec::new(),
            attach,
            attach_ops: None,
            host4,
            host6,
            socket,
            socket_maps,
        }
    }

    /// The sweep state with the maps it scans, borrowed apart.
    pub fn socket_parts(&mut self) -> Result<(&mut CgroupSocketState, &ProdSocketMaps), TcError> {
        let maps = self.socket_maps.as_ref().map_err(Clone::clone)?;
        Ok((&mut self.socket, maps))
    }

    /// The queries' maps (an error when the object lacks one of them).
    pub fn socket_maps(&self) -> Result<&ProdSocketMaps, TcError> {
        self.socket_maps.as_ref().map_err(Clone::clone)
    }

    /// A3 RC: the maps with the reclaim store (disjoint borrows).
    pub fn socket_maps_and_store(
        &mut self,
    ) -> Result<(&ProdSocketMaps, &mut crate::cgroup_udp_reclaim::ReclaimStore), TcError> {
        let maps = self.socket_maps.as_ref().map_err(Clone::clone)?;
        Ok((maps, &mut self.socket.reclaim))
    }

    /// RP2: `LoadPrograms(port)` on this runtime.
    pub fn load_programs(
        &mut self,
        port: u16,
        objects: CgroupObjects<'_>,
        pin_dir: PathBuf,
        netns_cookie: u64,
        self_bypass: Option<&dyn CgroupSelfBypass>,
    ) -> Result<(), TcError> {
        let loaded = self.programs.iter().any(Option::is_some);
        self.load.closed = self.maps.is_none();
        let maps = self.maps.as_mut().ok_or_else(TcError::closed)?;
        let mut ops = AyaCgroupProgramOps { objects, maps, netns_cookie, pin_dir, self_bypass };
        let programs = load_programs(&mut self.load, &mut ops, loaded, port)?;
        self.attach.programs = attach_programs_present(&programs);
        self.programs = programs;
        Ok(())
    }

    /// RP3: `Attach()` on this runtime's cgroup.
    pub fn attach_programs(&mut self) -> Result<(), TcError> {
        let file = self.file.as_ref().ok_or_else(TcError::closed)?;
        let mut fds = [None; CGROUP_PROGRAM_COUNT];
        for (fd, p) in fds.iter_mut().zip(&self.programs) {
            *fd = p.as_ref().map(CgroupProgramFd::raw);
        }
        let ops = self.attach_ops.get_or_insert_with(|| ProdCgroupAttachOps::new(file.as_raw_fd(), fds));
        ops.programs = fds;
        attach(&mut self.attach, ops)
    }
}

impl CgroupNetworkRuntime for ProdCgroupRuntime {
    fn host_maps(&mut self) -> (&mut dyn PrefixSetMap, &mut dyn PrefixSetMap) {
        (&mut self.host4, &mut self.host6)
    }
    fn update_control(&mut self, update: CgroupControlUpdate) -> Result<(), String> {
        let control = apply_control_update(&mut self.load, update);
        let maps = self.maps.as_ref().ok_or_else(|| core_ebpf_config::cgroup_network::ERR_BACKEND_CLOSED.to_owned())?;
        crate::cgroup_aya::write_cgroup_control(maps, &control).map_err(|e| e.message)
    }
}

/// CG1 ([`crate::owner_resources`]): runtime_resources.go:107 `add(b.runtime.programs,
/// b.runtime.maps, b.runtime.mapMetadata)`: each loaded program's info (an empty slot is Go's
/// nil), each map's by C name; closed objects report nothing.
impl crate::owner_resources::RuntimeInfos for ProdCgroupRuntime {
    fn runtime_infos(&self) -> crate::owner_resources::OwnerInfos {
        use std::os::fd::AsFd;
        crate::owner_resources::OwnerInfos {
            programs: self
                .programs
                .iter()
                .flatten()
                .map(|p| crate::runtime_resources_prod::program_info_by_fd(p.0.as_fd()))
                .collect(),
            maps: self.maps.as_ref().map(AyaCgroupMaps::map_infos).unwrap_or_default(),
        }
    }
    fn map_metadata(&self) -> std::collections::BTreeMap<String, core_ebpf_loader::plan::MapMetadata> {
        self.maps.as_ref().map(|m| m.map_metadata().clone()).unwrap_or_default()
    }
}

impl CgroupRuntimeClose for ProdCgroupRuntime {
    fn close_release_reader(&mut self) -> Option<Result<(), String>> {
        let reader = self.maps.as_mut()?.take_release_reader()?;
        drop(reader);
        Some(Ok(()))
    }
    fn detach_programs(&mut self) -> Result<(), String> {
        match self.attach_ops.as_mut() {
            Some(ops) => detach_programs(&mut self.attach, ops).map_err(|e| e.to_string()),
            None => Ok(()),
        }
    }
    fn close_objects(&mut self) -> Result<(), String> {
        self.attach_ops = None;
        self.socket_maps = Err(TcError::closed());
        self.programs.clear();
        self.maps = None;
        Ok(())
    }
    fn close_file(&mut self) -> Result<(), String> {
        self.file = None;
        Ok(())
    }
    fn close_slot(&mut self) -> Result<(), String> {
        self.slot.close();
        Ok(())
    }
}

/// RP5: `LoadPrograms(port)` / `Attach()` on the listener's backend handle, under `b.access`. A
/// successful load also records the port in the network state (`b.listenerPort`,
/// cgroup_program.go:36), which every later control rewrite (host addresses, network reset)
/// writes again.
impl crate::cgroup_lifecycle::CgroupBackend<ProdCgroupRuntime> {
    pub fn load_programs(
        &self,
        port: u16,
        objects: CgroupObjects<'_>,
        pin_dir: PathBuf,
        netns_cookie: u64,
        self_bypass: Option<&dyn CgroupSelfBypass>,
    ) -> Result<(), TcError> {
        self.with_state(|s| {
            let rt = s.network.runtime.as_mut().ok_or_else(TcError::closed)?;
            rt.load.network_generation = s.network.network_generation;
            rt.load_programs(port, objects, pin_dir, netns_cookie, self_bypass)?;
            s.network.listener_port = port;
            Ok(())
        })
    }

    pub fn attach(&self) -> Result<(), TcError> {
        self.with_state(|s| s.network.runtime.as_mut().ok_or_else(TcError::closed)?.attach_programs())
    }
}

#[cfg(test)]
#[path = "cgroup_runtime_prod_tests.rs"]
mod tests;
