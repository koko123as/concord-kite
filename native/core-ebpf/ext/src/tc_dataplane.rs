//! The TC stages of `startInbound` over the listener's slots (B2d wiring, docs/next-gaps/06):
//! `startTCListeners` (L2), `startTCDataPlane` (D2–D6, W0) over
//! [`core_ebpf_tc::tc_start::start_tc_data_plane`], the TC part of `closeResources` and
//! `closeTCDataPlane` (D11). The rules are ported and tested in `core-ebpf-tc` (`tc_start`,
//! `tc_listeners`, `prepare_prod`); this module only connects them to ext's state.
//!
//! Locks: the current TC backend is published to a [`CurrentTcBackend`] (upstream's separate
//! `tcDataPlaneAccess`) every time the slot changes, so the janitor's sweeper and the rule sets'
//! backend lookup never take the [`Interfaces`] lock (review §113).

use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};

use core_ebpf_runtime_core::lifecycle::Resource;
use core_ebpf_selfbypass::process_tracker::ProcessTracker;
use core_ebpf_selfbypass::{SelfBypass, SocketRegistry};
use core_ebpf_tc::backend::TcBackend;
use core_ebpf_tc::dataplane_prod::{ProdTcDataPlane, TcRuntimeConfig};
use core_ebpf_tc::delivery_prod::TcNamespace;
use core_ebpf_tc::pin_dir::ReplacementPinDir;
use core_ebpf_tc::prepare_prod::{
    built_in_tc_objects, prepare_tc_backend, prepare_tc_with_self_bypass, probe_netns_cookie, probe_redirect_peer,
    PrepareEnv, SelfBypassTc,
};
use core_ebpf_tc::tc_listeners::{
    register_listener_socket, unregister_listener_socket, InternalListener, InternalListenerSet, ProdListener,
};
use core_ebpf_tc::tc_start::{
    close_taken_tc_runtime, current_backend, CurrentTcBackend, TcStartConfig, TcStartOps, UnstartedTcRuntime,
};
use core_ebpf_tc::TcError;

use crate::interfaces::{Interfaces, SharedInterfaces};

/// The resource names (also how the executor sees one is already held).
pub const TC_HOOK: &str = "eBPF TC data plane";
pub const TC_NAMESPACE: &str = "eBPF TC namespace";

/// `i.tcListeners`
pub type TcListeners = Arc<Mutex<InternalListenerSet<ProdListener>>>;

/// `i.processTracker` (`setProcessTracker` / `closeProcessTrackerOwner`), shared by the start's
/// retry (D4) and the dependency that closes it.
pub type SharedTracker = Arc<Mutex<Option<Arc<ProcessTracker>>>>;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// lifecycle_close.go:137-149 `closeProcessTrackerOwner` on the shared slot: `Ok(close error)`
/// once closed (slot emptied), `Err` while the tracker is still open (kept).
pub fn close_process_tracker_owner(slot: &SharedTracker) -> Result<Option<String>, String> {
    let Some(tracker) = lock(slot).take() else { return Ok(None) };
    let err = tracker.close().err().map(|e| e.to_string());
    if tracker.is_closed() {
        return Ok(err);
    }
    *lock(slot) = Some(tracker);
    Err(err.unwrap_or_else(|| "eBPF process tracker remained open after close".into()))
}

/// The process tracker as a closeable dependency.
pub struct TrackerSlotResource(pub SharedTracker);

impl Resource for TrackerSlotResource {
    fn name(&self) -> &str {
        "eBPF process tracker"
    }
    fn close(&mut self) -> Result<(), String> {
        match close_process_tracker_owner(&self.0)? {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

/// D11: lifecycle_resources.go:204-221 `closeTCDataPlane` on the interface state: taken out (the
/// pending generation dropped), closed, put back when still open; the backend republished.
pub fn close_tc_data_plane(i: &mut Interfaces) -> Result<(), TcError> {
    let mut taken = i.take_tc_data_plane();
    let result = close_taken_tc_runtime(&mut taken);
    if let Some(plane) = taken {
        i.set_tc_data_plane(plane);
    }
    result
}

/// The TC hooks of `closeResources` (lifecycle_close.go:31-47): the runtime taken and disabled,
/// the listeners closed with their self-bypass registrations removed (`closeListeners`,
/// inbound_connection.go:26-31), then the runtime closed (kept when still open).
pub struct TcHookResource {
    pub interfaces: SharedInterfaces,
    pub listeners: TcListeners,
    /// `i.selfBypass` for `unregisterListenerSockets`
    pub self_bypass: Option<Arc<SelfBypass>>,
}

/// inbound_connection.go:26-31 `closeListeners` for the TC set:
/// `tcListeners.closeWithCleanup(unregisterListenerSockets)` (listener.go:194-215,
/// inbound_connection.go:33-59); without a self-bypass nothing is unregistered.
pub fn close_tc_listeners<L: InternalListener>(
    listeners: &mut InternalListenerSet<L>,
    self_bypass: Option<&dyn SocketRegistry>,
) -> Result<(), TcError> {
    let mut unregister = |l: &L| match self_bypass {
        Some(r) => unregister_listener_socket(r, l.fd()),
        None => Ok(()),
    };
    listeners.close_with_cleanup(Some(&mut unregister))
}

impl Resource for TcHookResource {
    fn name(&self) -> &str {
        TC_HOOK
    }
    fn close(&mut self) -> Result<(), String> {
        let mut i = lock(&self.interfaces);
        let mut taken = i.take_tc_data_plane();
        let disable = taken.as_ref().and_then(|p| p.backend()).and_then(|b| b.disable().err());
        let registry = self.self_bypass.as_deref().map(|b| b as &dyn SocketRegistry);
        let listeners = close_tc_listeners(&mut lock(&self.listeners), registry).err();
        let closed = close_taken_tc_runtime(&mut taken).err();
        if let Some(plane) = taken {
            i.set_tc_data_plane(plane);
        }
        core_ebpf_tc::error::join([disable, listeners, closed]).map_or(Ok(()), |e| Err(e.message))
    }
}

/// The TC namespace as a dependency (lifecycle_close.go:49-57): closed only once no hook holds it.
pub struct TcNamespaceResource(pub Arc<Mutex<Option<Arc<TcNamespace>>>>);

impl Resource for TcNamespaceResource {
    fn name(&self) -> &str {
        TC_NAMESPACE
    }
    fn close(&mut self) -> Result<(), String> {
        let Some(ns) = lock(&self.0).take() else { return Ok(()) };
        ns.close().map_err(|e| e.message)
    }
}

/// L2: listener.go:80-100 `startTCListeners`: the namespace on first use, then the set in it,
/// each listener registered with the self-bypass (L8).
pub fn start_tc_listeners(
    namespace: &Arc<Mutex<Option<Arc<TcNamespace>>>>,
    listeners: &TcListeners,
    plan: core_ebpf_tc::tc_listeners::ListenerPlan,
    self_bypass: Option<Arc<SelfBypass>>,
) -> Result<(), String> {
    let ns = {
        let mut slot = lock(namespace);
        match slot.as_ref() {
            Some(ns) => ns.clone(),
            None => {
                let ns = Arc::new(TcNamespace::new().map_err(|e| e.message)?);
                *slot = Some(ns.clone());
                ns
            }
        }
    };
    let mut new = |network, ipv6, port| ns.with(move || ProdListener::open(network, ipv6, port));
    let mut register = |l: &ProdListener| match &self_bypass {
        Some(r) => register_listener_socket(&**r, &[l.fd()]),
        None => Ok(()),
    };
    lock(listeners).start(plan, &mut new, Some(&mut register)).map_err(|e| e.message)
}

/// What `newTCRuntime` takes besides the backend (lifecycle_start.go:346-354).
pub struct RuntimeInputs {
    pub namespace: Option<Arc<TcNamespace>>,
    pub ipv6_enabled: bool,
    pub local_interface: String,
    pub shared_interfaces: Vec<String>,
    pub host_addresses: Vec<IpAddr>,
    pub shared_source_mac_policy: bool,
    pub priority: u16,
}

/// [`TcStartOps`] over the listener's state.
pub struct ExtTcStart<'a> {
    pub interfaces: SharedInterfaces,
    pub listeners: &'a TcListeners,
    pub tracker: &'a SharedTracker,
    pub self_bypass: Option<Arc<SelfBypass>>,
    pub runtime: RuntimeInputs,
    /// D6a: the inbound's fakeip-icmp fields (`fakeIPICMPReply`, `localIPv6`, `fakeIPIPv6Prefix`).
    pub fakeip_icmp_route: crate::fakeip_icmp_route::LocalFakeIpIcmpRoute,
    /// D6a: the inbound's interface warning limiters (`interfaceWarnings`), for `fakeIPICMPRoute`.
    pub warnings: Arc<core_ebpf_tc::interfaces::InterfaceWarnings>,
}

fn pin_dir() -> Result<ReplacementPinDir, TcError> {
    ReplacementPinDir::create()
}

impl TcStartOps for ExtTcStart<'_> {
    type Backend = Arc<TcBackend>;

    fn prepare(&mut self, config: &TcStartConfig) -> Result<Arc<TcBackend>, TcError> {
        let env = PrepareEnv {
            probe_netns_cookie: &probe_netns_cookie,
            probe_redirect_peer: &probe_redirect_peer,
            lpm: &core_ebpf_tc::process_lpm_check,
            pin_dir: &pin_dir,
        };
        let bypass = self.self_bypass.as_deref().map(|b| b as &dyn SelfBypassTc);
        prepare_tc_with_self_bypass(config, bypass, |c, map, storage| {
            prepare_tc_backend(c, built_in_tc_objects(), map, storage, &env)
        })
    }
    fn has_process_tracker(&self) -> bool {
        lock(self.tracker).is_some()
    }
    fn close_process_tracker(&mut self) -> Result<Option<TcError>, TcError> {
        close_process_tracker_owner(self.tracker).map(|e| e.map(TcError::kernel)).map_err(TcError::kernel)
    }
    fn register_listeners(&mut self, backend: &Arc<TcBackend>) -> Result<(), TcError> {
        lock(self.listeners).register_tc_listeners(&**backend)
    }
    fn set_unstarted_runtime(&mut self, backend: Arc<TcBackend>) {
        lock(&self.interfaces).set_tc_data_plane(Box::new(UnstartedTcRuntime::new(backend)));
    }
    fn close_runtime(&mut self) -> Result<(), TcError> {
        close_tc_data_plane(&mut lock(&self.interfaces))
    }
    fn start_runtime(&mut self, backend: Arc<TcBackend>) -> Result<(), TcError> {
        let r = &self.runtime;
        let (plane, result) = ProdTcDataPlane::start(TcRuntimeConfig {
            namespace: r.namespace.clone(),
            backend,
            ipv6_enabled: r.ipv6_enabled,
            local_interface: r.local_interface.clone(),
            shared_interfaces: r.shared_interfaces.clone(),
            host_addresses: r.host_addresses.clone(),
            shared_source_mac_policy: r.shared_source_mac_policy,
            priority: r.priority,
        });
        let mut i = lock(&self.interfaces);
        match plane {
            Some(plane) => i.set_tc_data_plane(Box::new(plane)),
            // setTCDataPlane(nil)
            None => drop(i.take_tc_data_plane()),
        }
        result
    }
    /// D6a: lifecycle_start.go:359 `i.warnIfLocalFakeIPICMPIPv6Unroutable(localInterface)` with
    /// the start's local interface (fakeip_icmp_route.rs F1–F5).
    fn warn_if_local_fakeip_icmp_ipv6_unroutable(&mut self) {
        self.fakeip_icmp_route.warn(&self.runtime.local_interface, &self.warnings.fakeip_icmp_route);
    }
    fn debug(&mut self, line: String) {
        tracing::debug!("{line}");
    }
}

/// D2: lifecycle_start.go:310 `NetworkGeneration: tcNetworkGeneration(i.ensureNetworkGeneration())`:
/// the start makes an unset (0) generation 1 and keeps it (interface_events.go:81-89), not just the
/// value passed to the TC config.
pub fn tc_start_network_generation(generation: &core_ebpf_tc::interfaces::NetworkGeneration) -> u64 {
    generation.ensure()
}

/// D8w: the janitor's source, the current backend's flow store (no interface lock).
pub fn janitor_store_source(
    backend: CurrentTcBackend,
) -> impl Fn() -> Option<Arc<core_ebpf_tc::assignment_store::TcAssignmentStore>> + Send + 'static {
    move || backend.store()
}

/// D11a: what the slot's runtime holds now.
pub fn slot_backend(i: &Interfaces) -> Option<Arc<TcBackend>> {
    current_backend(&i.tc)
}

#[cfg(test)]
#[path = "tc_dataplane_tests.rs"]
mod tests;
