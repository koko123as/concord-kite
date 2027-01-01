//! `startTCDataPlane`, `TCBackend.Enable` and the TC data-plane slot of the inbound (B2d wiring,
//! docs/next-gaps/06 D2–D7, D11): sing-box e04d310 `protocol/ebpf/lifecycle_start.go::
//! {startTCDataPlane (289-361), startInbound (137-141)}`, `lifecycle_resources.go::{tcBackend
//! (50-57), setTCDataPlane (167-172), closeTakenTCDataPlane / closeTCDataPlane (204-221)}` and
//! sing-ebpf @57b271b `runtime/api.go::{NewUnstartedTCRuntime, Backend} (130-141)`,
//! `runtime/tc_dataplane.go::{IsClosed, Close} (1098-1143)`.
//!
//! The steps are an [`TcStartOps`] so the order and the error joins are tested without a kernel;
//! ext's executor implements it over the listener's slots and [`crate::prepare_prod`].
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | D2 | the `TCConfig` of the start (ports, paths, families, policy, marks, netns filter, process tracking, ICMP, network generation, Android compact capacity) | lifecycle_start.go:295-314; interface_events.go:73-89 |
//! | D3 | neither path enabled: no PrepareTC, nothing registered, no runtime | lifecycle_start.go:315-319, 339-341 |
//! | D4 | PrepareTC failed with a process tracker: close it; still open → joined error with `cleanup eBPF process tracker`, no retry; closed → retry without process tracking, Debug line on success | lifecycle_start.go:320-338 |
//! | D5 | registering the listeners failed: an unstarted runtime over the backend is set and closed, errors joined | lifecycle_start.go:342-345 |
//! | D6 | the runtime is set whatever `newTCRuntime` returned; its error is returned; on success the FakeIP ICMP IPv6 route warning runs | lifecycle_start.go:346-360 |
//! | D7 | `Enable` only with a backend, its error as is | lifecycle_start.go:137-141 |
//! | D11 | closing the slot's runtime: taken out, closed, put back when still open (`TC eBPF data plane remained open after close` when Close said nothing) | lifecycle_resources.go:204-221 |
//! | D11a | the slot's backend is the runtime's, gone once the runtime closed it | lifecycle_resources.go:50-57; api.go:134-141 |
//! | D5a | an unstarted runtime's Close: `Disable`, then `Close`; the backend stays held when Close fails | tc_dataplane.go:1108-1143 |

use std::net::IpAddr;
use std::sync::Arc;

use core_ebpf_config::policy::{CompiledPolicy, MarkMatch};
use core_ebpf_config::runtime_diagnostics::EbpfAttachmentDiagnostics;
use core_ebpf_config::tc_flags::TcPathConfig;

use crate::backend::TcBackend;
use crate::config::TcConfig;
use crate::error::join;
use crate::interfaces::{tc_network_generation, TcDataPlaneOps};
use crate::TcError;

/// sing-ebpf tc.go:36 `CompactTCAssignmentCapacity`
pub const COMPACT_TC_ASSIGNMENT_CAPACITY: u32 = 8192;

/// What `startTCDataPlane` reads off the inbound.
#[derive(Clone, Debug, Default)]
pub struct TcStartInputs {
    /// `i.tcListeners.selectedPort()`
    pub listener_port: u16,
    /// `localEnabled` / `sharedEnabled` (the socket_assign paths)
    pub local_enabled: bool,
    pub shared_enabled: bool,
    pub local_ipv6: bool,
    pub shared_ipv6: bool,
    pub enable_tcp: bool,
    pub enable_udp: bool,
    pub policy: CompiledPolicy,
    pub bypass_marks: Vec<MarkMatch>,
    pub filter_netns: bool,
    /// `i.processTracker != nil`
    pub track_process: bool,
    /// `i.fakeIPICMPReply`
    pub icmp_echo_reply: bool,
    /// `i.ensureNetworkGeneration()` (0 reads as 1)
    pub network_generation: u64,
    /// `runtime.GOOS == "android"` (N1: `cfg!(target_os = "android")` in production)
    pub android: bool,
}

/// `commonEBPF.TCConfig` as `startTCDataPlane` builds it: the validated part ([`TcConfig`]) plus
/// what only the object load reads.
#[derive(Clone, Debug, Default)]
pub struct TcStartConfig {
    pub tc: TcConfig,
    pub track_process: bool,
    pub icmp_echo_reply: bool,
}

impl TcStartConfig {
    /// D3: `localEnabled || sharedEnabled`
    pub fn enabled(&self) -> bool {
        self.tc.enable_local || self.tc.enable_shared
    }
}

/// D2: lifecycle_start.go:295-314.
pub fn tc_start_config(i: &TcStartInputs) -> TcStartConfig {
    TcStartConfig {
        tc: TcConfig {
            enable_local: i.local_enabled,
            enable_shared: i.shared_enabled,
            path: TcPathConfig {
                enable_tcp: i.enable_tcp,
                enable_udp: i.enable_udp,
                enable_ipv4: true,
                enable_local_ipv6: i.local_enabled && i.local_ipv6,
                enable_shared_ipv6: i.shared_enabled && i.shared_ipv6,
            },
            bypass_marks: i.bypass_marks.clone(),
            filter_netns: i.filter_netns,
            netns_cookie: 0,
            assignment_capacity: if i.android { COMPACT_TC_ASSIGNMENT_CAPACITY } else { 0 },
            delivery_interface: 0,
            routing_mark: 0,
            listener_port: i.listener_port,
            network_generation: tc_network_generation(i.network_generation.max(1)),
            policy: i.policy.clone(),
        },
        track_process: i.track_process,
        icmp_echo_reply: i.icmp_echo_reply,
    }
}

/// The inbound's parts `startTCDataPlane` uses.
pub trait TcStartOps {
    /// `*commonEBPF.TCBackend` as the caller shares it.
    type Backend: Clone;
    /// `commonEBPF.PrepareTC(config)`
    fn prepare(&mut self, config: &TcStartConfig) -> Result<Self::Backend, TcError>;
    /// `i.processTracker != nil`
    fn has_process_tracker(&self) -> bool;
    /// `setProcessTracker(nil)` + `closeProcessTrackerOwner` + `setProcessTracker(tracker)`:
    /// `Ok(close error)` once the tracker is gone, `Err(close error)` while it is still held.
    fn close_process_tracker(&mut self) -> Result<Option<TcError>, TcError>;
    /// `i.tcListeners.registerTCListeners(backend)`
    fn register_listeners(&mut self, backend: &Self::Backend) -> Result<(), TcError>;
    /// `i.setTCDataPlane(newUnstartedTCRuntime(backend))`
    fn set_unstarted_runtime(&mut self, backend: Self::Backend);
    /// `i.closeTCDataPlane()`
    fn close_runtime(&mut self) -> Result<(), TcError>;
    /// `newTCRuntime(backend, …)` followed by `i.setTCDataPlane(dataPlane)` whatever it returned.
    fn start_runtime(&mut self, backend: Self::Backend) -> Result<(), TcError>;
    /// `i.warnIfLocalFakeIPICMPIPv6Unroutable(localInterface)`
    fn warn_if_local_fakeip_icmp_ipv6_unroutable(&mut self);
    /// `i.logger.Debug(...)`
    fn debug(&mut self, line: String);
}

/// D3–D6: lifecycle_start.go:315-360. `Ok(None)` when neither path is enabled.
pub fn start_tc_data_plane<O: TcStartOps>(
    ops: &mut O,
    mut config: TcStartConfig,
) -> Result<Option<O::Backend>, TcError> {
    if !config.enabled() {
        return Ok(None);
    }
    let mut prepared = ops.prepare(&config);
    if let Err(prepare_err) = &prepared {
        if ops.has_process_tracker() {
            let tracking = match ops.close_process_tracker() {
                Err(close_err) => {
                    // :326-328 E.Errors(trackingErr, E.Cause(closeErr, "cleanup eBPF process tracker"))
                    return Err(join([
                        Some(prepare_err.clone()),
                        Some(close_err.cause("cleanup eBPF process tracker")),
                    ])
                    .expect("the error is present"));
                }
                Ok(close_err) => join([Some(prepare_err.clone()), close_err]).expect("the error is present"),
            };
            config.track_process = false;
            prepared = ops.prepare(&config);
            if prepared.is_ok() {
                ops.debug(format!(
                    "eBPF cgroup process tracking unavailable; using userspace process search: {}",
                    tracking.message
                ));
            }
        }
    }
    let backend = prepared?;
    if let Err(register_err) = ops.register_listeners(&backend) {
        ops.set_unstarted_runtime(backend);
        let close = ops.close_runtime().err();
        return Err(join([Some(register_err), close]).expect("the error is present"));
    }
    ops.start_runtime(backend.clone())?;
    ops.warn_if_local_fakeip_icmp_ipv6_unroutable();
    Ok(Some(backend))
}

/// `TCBackend.Enable`
pub trait EnableBackend {
    fn enable(&self) -> Result<(), TcError>;
}

impl EnableBackend for TcBackend {
    fn enable(&self) -> Result<(), TcError> {
        TcBackend::enable(self)
    }
}

impl<B: EnableBackend + ?Sized> EnableBackend for Arc<B> {
    fn enable(&self) -> Result<(), TcError> {
        (**self).enable()
    }
}

/// D7: lifecycle_start.go:137-141.
pub fn enable_tc_backend<B: EnableBackend>(backend: Option<&B>) -> Result<(), TcError> {
    match backend {
        Some(b) => b.enable(),
        None => Ok(()),
    }
}

/// The runtime the inbound's TC slot holds (`tcRuntime`): the interface loop's view plus what the
/// lifecycle needs.
pub trait TcRuntime: TcDataPlaneOps + Send {
    /// D11a: `Backend()`; `None` once Close released it.
    fn backend(&self) -> Option<Arc<TcBackend>>;
    /// `Close()`
    fn close(&mut self) -> Result<(), TcError>;
    /// The interface loop's view (no trait upcasting needed by the caller's toolchain).
    fn as_ops(&mut self) -> &mut dyn TcDataPlaneOps;
    /// api.go:143-230 `TCDiagnostics` (tc_diagnostics.rs). The default is the zero snapshot the
    /// test runtimes answer (sing-box runtime_test_fixture_test.go:23-25 sets only what a test
    /// needs); both production runtimes implement it.
    fn tc_diagnostics(&self) -> crate::tc_diagnostics::TcDiagnostics {
        crate::tc_diagnostics::TcDiagnostics::default()
    }
    /// RT1/DP1 ([`crate::owner_resources`]): runtime/api.go:55-72 `RuntimeResources`. The default
    /// is the empty set the test runtimes answer (sing-box inbound_lifecycle_test.go:265-267);
    /// both production runtimes implement it.
    fn runtime_resources(&self) -> crate::runtime_resources::RuntimeResources {
        crate::runtime_resources::RuntimeResources::default()
    }
}

/// D11: lifecycle_resources.go:204-217 `closeTakenTCDataPlane`: `Ok(())` with the slot empty, or
/// the error with the runtime put back when it is still open.
pub fn close_taken_tc_runtime<R: TcRuntime + ?Sized>(slot: &mut Option<Box<R>>) -> Result<(), TcError> {
    let Some(mut runtime) = slot.take() else { return Ok(()) };
    let mut result = runtime.close();
    if !runtime.is_closed() {
        *slot = Some(runtime);
        if result.is_ok() {
            result = Err(TcError::kernel("TC eBPF data plane remained open after close"));
        }
    }
    result
}

/// D11a: lifecycle_resources.go:50-57 `tcBackend()`.
pub fn current_backend<R: TcRuntime + ?Sized>(slot: &Option<Box<R>>) -> Option<Arc<TcBackend>> {
    slot.as_ref().and_then(|r| r.backend())
}

/// D11a / D8w / W3: `tcDataPlaneAccess` (lifecycle_resources.go:50-57, 167-180): the current TC
/// backend under its own lock, so the janitor and the rule sets' backend lookup never take the
/// interface lock (`lifecycleAccess`, ext `Interfaces`) the loop and the start hold while they call
/// into them (review §113). Whoever sets or takes the slot's runtime publishes its backend here in
/// the same step ([`CurrentTcBackend::set`] with [`current_backend`]).
#[derive(Clone, Default)]
pub struct CurrentTcBackend(Arc<std::sync::Mutex<Option<Arc<TcBackend>>>>);

impl CurrentTcBackend {
    pub fn set(&self, backend: Option<Arc<TcBackend>>) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = backend;
    }
    /// `i.tcBackend()`: `None` without a runtime or once its backend is closed.
    pub fn get(&self) -> Option<Arc<TcBackend>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clone().filter(|b| !b.is_closed())
    }
    /// The janitor's [`crate::flow_sweep::CurrentSweeper`] source: the current backend's store.
    pub fn store(&self) -> Option<Arc<crate::assignment_store::TcAssignmentStore>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|b| b.store().clone())
    }
}

/// The calls an unstarted runtime's Close makes on its backend.
pub trait UnstartedBackend: Send {
    fn disable(&self) -> Result<(), TcError>;
    fn close(&self) -> Result<(), TcError>;
}

impl UnstartedBackend for Arc<TcBackend> {
    fn disable(&self) -> Result<(), TcError> {
        TcBackend::disable(self)
    }
    fn close(&self) -> Result<(), TcError> {
        TcBackend::close(self)
    }
}

/// D5a: `NewUnstartedTCRuntime(backend)` = `&tcDataPlane{backend: backend}` (api.go:130-132): a
/// runtime holding only the backend, so the backend is closed through the slot like a started one.
pub struct UnstartedTcRuntime<B> {
    backend: Option<B>,
}

impl<B> UnstartedTcRuntime<B> {
    pub fn new(backend: B) -> Self {
        Self { backend: Some(backend) }
    }
    pub fn backend_ref(&self) -> Option<&B> {
        self.backend.as_ref()
    }
}

fn not_started() -> TcError {
    // 推断: an unstarted runtime has no routing, delivery or attachments to work on.
    TcError::invalid("TC eBPF data plane is not started")
}

impl<B: UnstartedBackend> UnstartedTcRuntime<B> {
    /// D5a: tc_dataplane.go:1108-1143 with no attachments, routing or delivery: `Disable`, then
    /// `Close`, the backend dropped only when Close succeeded.
    pub fn close_backend(&mut self) -> Result<(), TcError> {
        let Some(backend) = &self.backend else { return Ok(()) };
        let disable = backend.disable().err();
        let close = backend.close().err();
        if close.is_none() {
            self.backend = None;
        }
        join([disable, close]).map_or(Ok(()), Err)
    }
}

impl<B: UnstartedBackend> TcDataPlaneOps for UnstartedTcRuntime<B> {
    fn is_closed(&self) -> bool {
        self.backend.is_none()
    }
    fn health_check(&mut self, _local: &str, _shared: &[String], _host: &[IpAddr]) -> Result<bool, TcError> {
        Err(not_started())
    }
    fn repair_infrastructure(&mut self) -> Result<bool, TcError> {
        Err(not_started())
    }
    fn attachment_state_changed(&mut self, _local: &str, _shared: &[String]) -> Result<bool, TcError> {
        Ok(false)
    }
    fn attachment_diagnostics(&self) -> Option<Vec<EbpfAttachmentDiagnostics>> {
        None
    }
    fn reconcile(&mut self, _local: &str, _shared: &[String], _host: &[IpAddr]) -> Result<(), TcError> {
        Err(not_started())
    }
    fn update_host_addresses(&mut self, _host: &[IpAddr]) -> Result<(), TcError> {
        Err(not_started())
    }
    fn set_network_generation(&mut self, _generation: u32) -> Result<(), TcError> {
        Err(not_started())
    }
}

/// api.go:143-230 for `newUnstartedTCRuntime(backend)`: only the backend is set (no namespace,
/// delivery, routing or attachments, priority 0), so only its snapshot is read (T1, T4).
pub fn unstarted_tc_diagnostics(
    backend: Option<crate::tc_diagnostics::BackendSnapshot>,
) -> crate::tc_diagnostics::TcDiagnostics {
    crate::tc_diagnostics::tc_diagnostics(crate::tc_diagnostics::TcDiagnosticsInput { backend, ..Default::default() })
}

impl TcRuntime for UnstartedTcRuntime<Arc<TcBackend>> {
    fn backend(&self) -> Option<Arc<TcBackend>> {
        self.backend.clone()
    }
    fn tc_diagnostics(&self) -> crate::tc_diagnostics::TcDiagnostics {
        unstarted_tc_diagnostics(self.backend.as_deref().map(crate::tc_diagnostics::BackendSnapshot::of))
    }
    /// RT1/DP1: `newUnstartedTCRuntime(backend)` has no delivery link, so only the backend's.
    fn runtime_resources(&self) -> crate::runtime_resources::RuntimeResources {
        crate::owner_resources::plane_resources(self.backend.as_deref(), None)
    }
    fn close(&mut self) -> Result<(), TcError> {
        self.close_backend()
    }
    fn as_ops(&mut self) -> &mut dyn TcDataPlaneOps {
        self
    }
}

impl TcRuntime for crate::dataplane_prod::ProdTcDataPlane {
    fn backend(&self) -> Option<Arc<TcBackend>> {
        self.plane.parts.backend.as_ref().map(|b| b.0.clone())
    }
    fn tc_diagnostics(&self) -> crate::tc_diagnostics::TcDiagnostics {
        crate::dataplane_prod::ProdTcDataPlane::tc_diagnostics(self)
    }
    /// RT1/DP1: the backend's, then the current delivery link's (`d.delivery`, not the retired).
    fn runtime_resources(&self) -> crate::runtime_resources::RuntimeResources {
        let parts = &self.plane.parts;
        crate::owner_resources::plane_resources(
            parts.backend.as_ref().map(|b| &*b.0),
            parts.delivery.as_ref().map(|d| &d.link.hooks),
        )
    }
    fn close(&mut self) -> Result<(), TcError> {
        crate::dataplane_prod::ProdTcDataPlane::close(self)
    }
    fn as_ops(&mut self) -> &mut dyn TcDataPlaneOps {
        self
    }
}

#[cfg(test)]
#[path = "tc_start_tests.rs"]
mod tests;
