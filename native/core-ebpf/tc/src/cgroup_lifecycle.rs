//! A3 L: the cgroup backend's lifecycle (sing-ebpf 57b271b `internal/core/cgroup_lifecycle.go:7-76`)
//! and the backend handle the ext listener holds ([`CgroupBackend`], `*CgroupBackend`).
//!
//! The runtime's own effects (closing the release reader, `detachProgramsLocked`,
//! `closeObjectResources`, the cgroup file, the slot) are behind [`CgroupRuntimeClose`]; the host
//! address / network generation updates are [`core_ebpf_config::cgroup_network`]'s, over the same
//! runtime.
//!
//! Behaviour list (each has a test in `cgroup_lifecycle_tests.rs`):
//! - L1 a closed backend closes as Ok and stays closed (:15-17).
//! - L2 the release reader is closed (once: it is gone afterwards) before the detach (:18-22).
//! - L3 a failed detach keeps the runtime (the backend stays open for a later retry) and answers
//!   `E.Errors(readerErr, "detach eBPF cgroup programs: " + err)` (:23-25).
//! - L4 otherwise programs + maps, then the cgroup file, then the slot are closed, every error
//!   joined in that order, and the runtime is gone (:26-33).
//! - L5 the recovery state is reset with the close (:48), under the recovery lock taken before the
//!   backend lock (:11-14).
//! - L6 `IsClosed` is "no runtime" (:52-59); `RequiresRebuild` is "a rebuild reason is recorded"
//!   (:69-76).

use std::net::IpAddr;
use std::sync::Mutex;

use core_ebpf_config::cgroup_network::{CgroupNetworkBackend, CgroupNetworkRuntime, CgroupNetworkState};
use core_ebpf_runtime_core::cleanup::{cause, join_errors};

/// The runtime's close steps.
pub trait CgroupRuntimeClose {
    /// `udp_release_reader.Close()`; `None` when there is no reader (any more).
    fn close_release_reader(&mut self) -> Option<Result<(), String>>;
    /// `b.detachProgramsLocked()`
    fn detach_programs(&mut self) -> Result<(), String>;
    /// `closeObjectResources(programs, maps)`
    fn close_objects(&mut self) -> Result<(), String>;
    /// `cgroupFile.Close()`
    fn close_file(&mut self) -> Result<(), String>;
    /// `slot.Close()`
    fn close_slot(&mut self) -> Result<(), String>;
}

/// cgroup_lifecycle.go:15-49 (L1–L4) over the runtime slot (`b.runtime`).
pub fn close_cgroup_runtime<R: CgroupRuntimeClose>(runtime: &mut Option<R>) -> Result<(), String> {
    let Some(r) = runtime.as_mut() else { return Ok(()) };
    let reader = r.close_release_reader().and_then(Result::err);
    if let Err(e) = r.detach_programs() {
        let detach = cause(e, "detach eBPF cgroup programs");
        return Err(join_errors([reader, Some(detach)]).expect("present").to_string());
    }
    let objects = r.close_objects().err();
    let file = r.close_file().err();
    let slot = r.close_slot().err();
    *runtime = None;
    join_errors([reader, objects, file, slot]).map_or(Ok(()), |e| Err(e.to_string()))
}

/// The cgroup backend's state under `b.access`: the network state (host addresses, generation)
/// over the runtime, which also closes.
pub struct CgroupBackendState<R> {
    pub network: CgroupNetworkState<R>,
}

/// `*CgroupBackend` as the listener holds it.
pub struct CgroupBackend<R> {
    /// `b.recovery.access` with the recovery reset (L5); taken before `access`.
    recovery: Mutex<Box<dyn FnMut() + Send>>,
    access: Mutex<CgroupBackendState<R>>,
}

impl<R: CgroupNetworkRuntime + CgroupRuntimeClose + Send> CgroupBackend<R> {
    pub fn new(network: CgroupNetworkState<R>, recovery_reset: Box<dyn FnMut() + Send>) -> Self {
        Self { recovery: Mutex::new(recovery_reset), access: Mutex::new(CgroupBackendState { network }) }
    }

    /// `b.access` (for the load / attach steps that run on the runtime).
    pub fn with_state<T>(&self, f: impl FnOnce(&mut CgroupBackendState<R>) -> T) -> T {
        f(&mut self.access.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// `b.recovery.access` then `b.access` (the UDP recovery queries, cgroup_socket.go:65-68).
    pub fn with_recovery_and_state<T>(&self, f: impl FnOnce(&mut CgroupBackendState<R>) -> T) -> T {
        let _recovery = self.recovery.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut self.access.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// cgroup_lifecycle.go:7-50 `Close` (L1–L5).
    pub fn close_backend(&self) -> Result<(), String> {
        let mut recovery = self.recovery.lock().unwrap_or_else(|e| e.into_inner());
        let mut s = self.access.lock().unwrap_or_else(|e| e.into_inner());
        if s.network.runtime.is_none() {
            return Ok(());
        }
        let r = close_cgroup_runtime(&mut s.network.runtime);
        if s.network.runtime.is_none() {
            s.network.host = Default::default();
            s.network.listener_port = 0;
            (recovery)();
        }
        r
    }

    /// cgroup_lifecycle.go:52-59 (L6)
    pub fn closed(&self) -> bool {
        self.access.lock().unwrap_or_else(|e| e.into_inner()).network.runtime.is_none()
    }

    /// cgroup_lifecycle.go:69-76 (L6)
    pub fn requires_rebuild(&self) -> bool {
        self.access.lock().unwrap_or_else(|e| e.into_inner()).network.rebuild_required.is_some()
    }
}

impl<R: CgroupNetworkRuntime + CgroupRuntimeClose + Send> CgroupNetworkBackend for CgroupBackend<R> {
    fn update_host_addresses(&self, addresses: &[IpAddr]) -> Result<(), String> {
        self.access.lock().unwrap_or_else(|e| e.into_inner()).network.update_host_addresses(addresses)
    }
    fn reset_network_state(&self) -> Result<(), String> {
        self.access.lock().unwrap_or_else(|e| e.into_inner()).network.reset_network_state()
    }
    fn close(&self) -> Result<(), String> {
        self.close_backend()
    }
    fn is_closed(&self) -> bool {
        self.closed()
    }
}

impl<R: crate::owner_resources::RuntimeInfos> CgroupBackend<R> {
    /// CG1/CG2: runtime_resources.go:100-110 `RuntimeResources` under `b.access`.
    pub fn runtime_resources(&self) -> crate::runtime_resources::RuntimeResources {
        let s = self.access.lock().unwrap_or_else(|e| e.into_inner());
        crate::owner_resources::runtime_owner_resources(s.network.runtime.as_ref())
    }
}

/// CG3: diagnostics_api.go:83 `i.cgroupBackendInstance()` as a `kernelRuntimeOwner`.
impl<R: crate::owner_resources::RuntimeInfos + Send> crate::runtime_resources::KernelRuntimeOwner for CgroupBackend<R> {
    fn runtime_resources(&self) -> crate::runtime_resources::RuntimeResources {
        CgroupBackend::runtime_resources(self)
    }
}

#[cfg(test)]
#[path = "cgroup_lifecycle_tests.rs"]
mod tests;
