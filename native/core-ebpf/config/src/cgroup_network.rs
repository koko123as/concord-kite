//! B1c (review §153 K6/K7): the cgroup backend's network operations an interface change drives,
//! from sing-ebpf 57b271b `internal/core/{cgroup_policy_runtime.go::UpdateHostAddresses,
//! cgroup_network_state.go::ResetNetworkState, network_generation.go, map.go::backendHealth}` and
//! sing-box e04d310 `protocol/ebpf/{cgroup_recovery.go (expiry-sweep request),
//! lifecycle_start.go::startCgroupDataPlane (host address initialization)}`.
//!
//! The kernel side (the `cgroup_host_ipv4/6` maps and `updateCgroupControl`) is behind
//! [`CgroupNetworkRuntime`]; the cgroup backend that loads and attaches the programs implements it
//! (B1c data plane, not in this build yet). The ext listener reaches the backend through
//! [`CgroupNetworkBackend`] (K6 `updateCgroupHostAddresses`, K7 `ResetNetworkState`).
//!
//! Behaviour list (each has a test below):
//! - C1 network generations skip 0 and keep the high bit clear (network_generation.go:9-21).
//! - C2 more than 4096 host addresses of either family are refused before the backend is read:
//!   `eBPF cgroup host address policy exceeds map capacity` (cgroup_policy_runtime.go:114-117,
//!   policy.go:19).
//! - C3 a closed backend answers EBADF (`bad file descriptor`, map.go:417) and one that requires a
//!   rebuild answers that error (map.go:430-435; cgroup_policy_runtime.go:128-130,
//!   cgroup_network_state.go:27-29).
//! - C4 the addresses become /32 and /128 prefixes, unmapped, deduplicated and sorted
//!   (host_policy.go `compileHostAddresses`, cgroup_policy_runtime.go:118-125); an unchanged set
//!   writes no map and leaves the control alone (policy_runtime.go:166-169, :148).
//! - C5 a changed set writes the maps (IPv6 first), is recorded, and rewrites the control only
//!   while a listener port is set (cgroup_policy_runtime.go:131-148); the control sees the new
//!   host presence.
//! - C6 a failed map update whose rollback succeeded is returned as is and keeps the previous
//!   set (:138-143).
//! - C7 a failed map rollback invalidates the backend: `E.Errors(err, invalidate("cgroup", "host
//!   address policy"))`, after which every operation answers the rebuild error (:139-141,
//!   map.go:437-440).
//! - C8 a failed control update puts the maps back (`next → previous`, policy name `host address
//!   rollback`) and the previous set, and answers `update cgroup host address control: …`; when
//!   that rollback fails too: `E.Errors(err, rollbackErr, invalidate("cgroup", "host address
//!   control"))` (:149-162).
//! - C9 `ResetNetworkState` advances the generation and rewrites the control; a failed control
//!   update restores the generation and answers `advance cgroup eBPF network generation: …`
//!   (cgroup_network_state.go:22-38). Redirect tokens, peers and socket storage are not touched
//!   (:9-21): nothing else is written.
//! - C10 the expiry sweep a successful reset asks for (interface_events.go:61-67) is held as
//!   pending while no recovery scheduler runs (cgroup_recovery.go:72-82), requested once when one
//!   starts (:39-43), a second start while one runs is ignored (:34-37), and stopping clears the
//!   pending request (:50-58).
//! - C11 the host addresses read at start initialize the policy under `initialize cgroup eBPF host
//!   address policy` (lifecycle_start.go:283-285).

use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use crate::policy::{compile_host_addresses, DualStackCidrPrefixes};
use crate::prefix::Prefix;
use crate::ruleset::{replace_dual_stack_cidr_policy, PolicyUpdateError, PrefixSetMap};

/// policy.go:19 `maxHostAddressPolicyEntries`
pub const MAX_HOST_ADDRESS_POLICY_ENTRIES: usize = 4096;

/// map.go:417 `errBackendClosed = syscall.EBADF`, as Go prints it.
pub const ERR_BACKEND_CLOSED: &str = "bad file descriptor";

/// network_generation.go:9 `networkGenerationMask`
pub const NETWORK_GENERATION_MASK: u32 = 0x7fff_ffff;

/// network_generation.go:11-17 `normalizeNetworkGeneration` (C1).
pub fn normalize_network_generation(generation: u32) -> u32 {
    match generation & NETWORK_GENERATION_MASK {
        0 => 1,
        g => g,
    }
}

/// network_generation.go:19-21 `nextNetworkGeneration` (C1).
pub fn next_network_generation(current: u32) -> u32 {
    normalize_network_generation(current.wrapping_add(1))
}

/// sing `E.Errors(...)` over the members it expands: a policy rollback error contributes its
/// update and rollback errors, each member joined with ` | `.
fn join_errors(members: &[&dyn ErrorMembers]) -> String {
    members.iter().flat_map(|m| m.members()).collect::<Vec<_>>().join(" | ")
}

trait ErrorMembers {
    fn members(&self) -> Vec<String>;
}

impl ErrorMembers for String {
    fn members(&self) -> Vec<String> {
        vec![self.clone()]
    }
}

impl ErrorMembers for PolicyUpdateError {
    fn members(&self) -> Vec<String> {
        if self.parts.is_empty() {
            vec![self.message.clone()]
        } else {
            self.parts.clone()
        }
    }
}

/// The values `updateCgroupControl` writes that the network operations change
/// (cgroup_program.go:288-330: `NetworkGeneration`, the `HostIPv4` / `HostIPv6` flags,
/// `ListenerPort`); the runtime fills in the rest from its own configuration.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CgroupControlUpdate {
    pub network_generation: u32,
    pub listener_port: u16,
    pub host_ipv4: bool,
    pub host_ipv6: bool,
}

/// The loaded cgroup runtime (`b.runtime`): its host maps and its control.
pub trait CgroupNetworkRuntime {
    /// `b.runtime.maps["cgroup_host_ipv4"]`, `["cgroup_host_ipv6"]`
    fn host_maps(&mut self) -> (&mut dyn PrefixSetMap, &mut dyn PrefixSetMap);
    /// `updateCgroupControl(listenerPort)`
    fn update_control(&mut self, update: CgroupControlUpdate) -> Result<(), String>;
}

/// The part of sing-ebpf `CgroupBackend` the network operations own (under `b.access`).
pub struct CgroupNetworkState<R> {
    /// `b.runtime` (None once closed)
    pub runtime: Option<R>,
    /// `b.health.rebuildRequired`
    pub rebuild_required: Option<String>,
    /// `b.networkGeneration`
    pub network_generation: u32,
    /// `b.listenerPort` (0 until the programs are loaded)
    pub listener_port: u16,
    /// `b.hostIPv4` / `b.hostIPv6`
    pub host: DualStackCidrPrefixes,
}

impl<R: CgroupNetworkRuntime> CgroupNetworkState<R> {
    pub fn new(runtime: R, network_generation: u32) -> Self {
        CgroupNetworkState {
            runtime: Some(runtime),
            rebuild_required: None,
            network_generation,
            listener_port: 0,
            host: DualStackCidrPrefixes::default(),
        }
    }

    /// map.go:430-435 `requireUsable` (C3).
    fn require_usable(&self) -> Result<(), String> {
        if self.runtime.is_none() {
            return Err(ERR_BACKEND_CLOSED.into());
        }
        match &self.rebuild_required {
            Some(e) => Err(e.clone()),
            None => Ok(()),
        }
    }

    /// map.go:437-440 `invalidate` (C7, C8).
    fn invalidate(&mut self, scope: &str, operation: &str) -> String {
        let e = format!("{scope} backend requires rebuild after failed {operation} rollback");
        self.rebuild_required = Some(e.clone());
        e
    }

    fn control(&self) -> CgroupControlUpdate {
        CgroupControlUpdate {
            network_generation: self.network_generation,
            listener_port: self.listener_port,
            host_ipv4: !self.host.ipv4.is_empty(),
            host_ipv6: !self.host.ipv6.is_empty(),
        }
    }

    /// cgroup_policy_runtime.go:110-165 `UpdateHostAddresses` (C2–C8).
    pub fn update_host_addresses(&mut self, addresses: &[IpAddr]) -> Result<(), String> {
        let (ipv4, ipv6) = compile_host_addresses(addresses);
        if ipv4.len() > MAX_HOST_ADDRESS_POLICY_ENTRIES || ipv6.len() > MAX_HOST_ADDRESS_POLICY_ENTRIES {
            return Err("eBPF cgroup host address policy exceeds map capacity".into());
        }
        let next = DualStackCidrPrefixes {
            ipv4: ipv4.into_iter().filter_map(|a| Prefix::new(IpAddr::from(a), 32)).collect(),
            ipv6: ipv6.into_iter().filter_map(|a| Prefix::new(IpAddr::from(a), 128)).collect(),
        };
        self.require_usable()?;
        let previous = self.host.clone();
        let runtime = self.runtime.as_mut().expect("require_usable checked the runtime");
        let (m4, m6) = runtime.host_maps();
        let changed = match replace_dual_stack_cidr_policy(m4, m6, &previous, &next, "eBPF cgroup ", "host address") {
            Ok(changed) => changed,
            Err(e) if e.rollback_failed => {
                let invalidated = self.invalidate("cgroup", "host address policy");
                return Err(join_errors(&[&e, &invalidated]));
            }
            Err(e) => return Err(e.message),
        };
        self.host = next.clone();
        if changed && self.listener_port != 0 {
            let control = self.control();
            let runtime = self.runtime.as_mut().expect("require_usable checked the runtime");
            if let Err(err) = runtime.update_control(control) {
                let (m4, m6) = runtime.host_maps();
                let rollback =
                    replace_dual_stack_cidr_policy(m4, m6, &next, &previous, "eBPF cgroup ", "host address rollback");
                self.host = previous;
                if let Err(rollback) = rollback {
                    let invalidated = self.invalidate("cgroup", "host address control");
                    return Err(join_errors(&[&err, &rollback, &invalidated]));
                }
                return Err(format!("update cgroup host address control: {err}"));
            }
        }
        Ok(())
    }

    /// cgroup_network_state.go:22-38 `ResetNetworkState` (C9).
    pub fn reset_network_state(&mut self) -> Result<(), String> {
        self.require_usable()?;
        let previous = self.network_generation;
        self.network_generation = next_network_generation(previous);
        let control = self.control();
        let runtime = self.runtime.as_mut().expect("require_usable checked the runtime");
        if let Err(e) = runtime.update_control(control) {
            self.network_generation = previous;
            return Err(format!("advance cgroup eBPF network generation: {e}"));
        }
        Ok(())
    }
}

/// What the ext listener holds of the cgroup backend (`i.cgroupBackendInstance()`).
pub trait CgroupNetworkBackend: Send + Sync {
    /// `backend.UpdateHostAddresses` (K6)
    fn update_host_addresses(&self, addresses: &[IpAddr]) -> Result<(), String>;
    /// `backend.ResetNetworkState` (K7)
    fn reset_network_state(&self) -> Result<(), String>;
    /// `backend.Close` (lifecycle_close.go:115): detaches and releases the backend's programs.
    /// The default is for a backend that owns no kernel object (the network state alone).
    fn close(&self) -> Result<(), String> {
        Ok(())
    }
    /// `backend.IsClosed` (lifecycle_close.go:120): false while a detach still has to be retried.
    fn is_closed(&self) -> bool {
        true
    }
}

/// [`CgroupNetworkState`] under its lock (`b.access`).
pub struct LockedCgroupNetwork<R>(pub Mutex<CgroupNetworkState<R>>);

impl<R: CgroupNetworkRuntime + Send> CgroupNetworkBackend for LockedCgroupNetwork<R> {
    fn update_host_addresses(&self, addresses: &[IpAddr]) -> Result<(), String> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).update_host_addresses(addresses)
    }
    fn reset_network_state(&self) -> Result<(), String> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).reset_network_state()
    }
}

/// lifecycle_start.go:283-285 (C11): the start's host addresses into a fresh backend.
pub fn initialize_cgroup_host_addresses(backend: &dyn CgroupNetworkBackend, host: &[IpAddr]) -> Result<(), String> {
    backend.update_host_addresses(host).map_err(|e| format!("initialize cgroup eBPF host address policy: {e}"))
}

/// The recovery scheduler's expiry sweep (`UDPRecoveryScheduler.RequestExpirySweep`).
pub trait ExpirySweeper: Send + Sync {
    fn request_expiry_sweep(&self);
    /// `UDPRecoveryScheduler.Stop` (cgroup_recovery.go:55-57).
    fn stop(&self) {}
    /// `UDPRecoveryScheduler.Enqueue` (cgroup_recovery.go:60-64).
    fn enqueue(&self, _event: crate::udp_recovery::UdpReleaseEvent) -> bool {
        false
    }
    /// `UDPRecoveryScheduler.RequestSweep` (cgroup_recovery.go:66-70).
    fn request_sweep(&self) {}
    /// `UDPRecoveryScheduler.ReaderFailed` (cgroup_recovery.go:84-88).
    fn reader_failed(&self) {}
    /// `UDPRecoveryScheduler.Diagnostics` (diagnostics_snapshot.go:336-337).
    fn diagnostics(&self) -> Option<crate::udp_recovery::UdpRecoveryDiagnostics> {
        None
    }
}

#[derive(Default)]
struct RecoveryState {
    scheduler: Option<Arc<dyn ExpirySweeper>>,
    expiry_pending: bool,
    /// `i.cgroupReleaseWait`: the release readers started (lifecycle_start.go:468).
    release_readers: Vec<std::thread::JoinHandle<()>>,
}

/// `i.cgroupRecoveryScheduler` with `i.cgroupRecoveryExpiryPending` under
/// `i.cgroupRecoveryAccess` (C10).
#[derive(Default)]
pub struct CgroupRecoverySlot(Mutex<RecoveryState>);

impl CgroupRecoverySlot {
    fn lock(&self) -> std::sync::MutexGuard<'_, RecoveryState> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// cgroup_recovery.go:33-45 (after the scheduler is built): ignored while one runs; otherwise a
    /// pending expiry sweep is requested, `start` runs, and the scheduler is kept. Returns whether
    /// it was kept.
    pub fn start(&self, scheduler: Arc<dyn ExpirySweeper>, start: impl FnOnce()) -> bool {
        self.try_start(scheduler, || {
            start();
            Ok(())
        })
        .unwrap_or(false)
    }

    /// [`Self::start`] with a start that can fail (UR20, a worker thread not spawned): then the
    /// scheduler is not kept and the expiry sweep it took stays pending for the next one (推断:
    /// `Start` cannot fail in Go). C17.
    pub fn try_start(
        &self,
        scheduler: Arc<dyn ExpirySweeper>,
        start: impl FnOnce() -> Result<(), String>,
    ) -> Result<bool, String> {
        let mut s = self.lock();
        if s.scheduler.is_some() {
            return Ok(false);
        }
        let pending = std::mem::take(&mut s.expiry_pending);
        if pending {
            scheduler.request_expiry_sweep();
        }
        if let Err(e) = start() {
            s.expiry_pending = pending;
            return Err(e);
        }
        s.scheduler = Some(scheduler);
        Ok(true)
    }

    /// cgroup_recovery.go:48-58 `stopCgroupRecoveryScheduler`: the scheduler to stop, if any.
    pub fn stop(&self) -> Option<Arc<dyn ExpirySweeper>> {
        let mut s = self.lock();
        s.expiry_pending = false;
        s.scheduler.take()
    }

    /// cgroup_recovery.go:72-82 `requestCgroupRecoveryExpirySweep`.
    pub fn request_expiry_sweep(&self) {
        let scheduler = {
            let mut s = self.lock();
            match &s.scheduler {
                Some(scheduler) => scheduler.clone(),
                None => {
                    s.expiry_pending = true;
                    return;
                }
            }
        };
        scheduler.request_expiry_sweep();
    }

    /// cgroup_recovery.go:48-58 `stopCgroupRecoveryScheduler` as a whole: the slot emptied and its
    /// pending expiry dropped under the lock, then the scheduler stopped outside it (C12).
    pub fn stop_scheduler(&self) -> bool {
        match self.stop() {
            Some(scheduler) => {
                scheduler.stop();
                true
            }
            None => false,
        }
    }

    /// cgroup_recovery.go:90-94 `cgroupRecovery`.
    fn scheduler(&self) -> Option<Arc<dyn ExpirySweeper>> {
        self.lock().scheduler.clone()
    }

    /// RL5: cgroup_recovery.go:60-64 `enqueueCgroupRecoveryEvent`.
    pub fn enqueue_event(&self, event: crate::udp_recovery::UdpReleaseEvent) {
        if let Some(scheduler) = self.scheduler() {
            scheduler.enqueue(event);
        }
    }

    /// RL5: cgroup_recovery.go:66-70 `requestCgroupRecoverySweep`.
    pub fn request_sweep(&self) {
        if let Some(scheduler) = self.scheduler() {
            scheduler.request_sweep();
        }
    }

    /// RL5: cgroup_recovery.go:84-88 `signalCgroupRecoveryReaderError`.
    pub fn signal_reader_error(&self) {
        if let Some(scheduler) = self.scheduler() {
            scheduler.reader_failed();
        }
    }

    /// RL1: `i.cgroupReleaseWait.Add(1)` with the reader's thread.
    pub fn add_release_reader(&self, reader: std::thread::JoinHandle<()>) {
        self.lock().release_readers.push(reader);
    }

    /// RL4: `i.cgroupReleaseWait.Wait()` (lifecycle_close.go:116), outside the slot's lock.
    pub fn wait_release_readers(&self) {
        let readers = std::mem::take(&mut self.lock().release_readers);
        for reader in readers {
            let _ = reader.join();
        }
    }

    /// C18: diagnostics_snapshot.go:336-337 `if scheduler := i.cgroupRecovery(); scheduler != nil
    /// { state := scheduler.Diagnostics() ... }`: None without a running scheduler.
    pub fn diagnostics(&self) -> Option<crate::udp_recovery::UdpRecoveryDiagnostics> {
        self.scheduler().and_then(|s| s.diagnostics())
    }

    /// Whether a scheduler is kept (`i.cgroupRecovery() != nil`).
    pub fn is_running(&self) -> bool {
        self.lock().scheduler.is_some()
    }

    /// Whether an expiry sweep waits for a scheduler.
    pub fn expiry_pending(&self) -> bool {
        self.lock().expiry_pending
    }
}

/// The kept owner's half of `closeCgroupBackendOwner` (lifecycle_close.go:108-127, C13-C16): the
/// recovery scheduler stopped (:114), the backend closed (:115), and the backend handed back when
/// it is still open (:119-125) so a later close retries the detach; an open backend with no close
/// error reports `cgroup eBPF backend remained open after close`. Without a backend nothing runs,
/// not even the scheduler stop (:110-112). Returns the backend to keep and the close error.
pub fn close_cgroup_backend_owner(
    backend: Option<Arc<dyn CgroupNetworkBackend>>,
    recovery: &CgroupRecoverySlot,
) -> (Option<Arc<dyn CgroupNetworkBackend>>, Result<(), String>) {
    let Some(backend) = backend else { return (None, Ok(())) };
    recovery.stop_scheduler();
    let result = backend.close();
    // RL4 (review 定案④): the release readers end with the closed backend's ring buffer and are
    // joined before the owner decides whether it is closed (lifecycle_close.go:115-120).
    recovery.wait_release_readers();
    if backend.is_closed() {
        return (None, result);
    }
    let result = result.and(Err("cgroup eBPF backend remained open after close".to_string()));
    (Some(backend), result)
}

#[cfg(test)]
#[path = "cgroup_network_tests.rs"]
mod tests;
