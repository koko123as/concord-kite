//! The shared packet-rewrite data plane on the listener (B6, ext start): `startSharedRewriteDataPlane`,
//! the inbound's `sharedRewrite` owner and its close, the one runtime both the lifecycle and the
//! interface loop drive (review §153 K2), the monitor's start condition (K10) and the loop that
//! consumes what the runtime's hooks queued (K3).
//!
//! sing-box reF1nd @e04d310 `protocol/ebpf/lifecycle_start.go:123-127, 145, 363-367
//! (startSharedRewriteDataPlane)`, `lifecycle_resources.go:141-164 (sharedRewriteInstance /
//! setSharedRewrite / takeSharedRewrite)`, `lifecycle_close.go:32-34, 94-106
//! (closeSharedRewriteOwner)`, `shared_rewrite.go:208-226 (dataPlaneInstance / setDataPlane /
//! takeDataPlane)`, `shared_runtime.go:19-28`, `interface_retry.go:150-165`.
//!
//! Behaviour list (one test each, below):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | SR1 | the data plane `sharedRewrite` starts is published into [`Interfaces::shared`] under the interface lock (`setDataPlane`), so the interface loop reconciles that runtime and a 10-minute drift check applies (K2); the handle reconciles, reports enabled / backend through the same slot | shared_rewrite.go:83-87, 208-226; interface_reconcile.go:51-56, 136-152; interface_retry.go:150-165 |
//! | SR2 | the handle's Close closes the published plane and clears the slot only once it is closed (`takeDataPlane`, put back while open); IsClosed is an empty slot | shared_rewrite.go:170-182, 220-226 |
//! | SR3 | start: the owner is set (`setSharedRewrite`) and the run's runtime marks a shared rewrite (K10: the interface monitor starts for it) before `Start`; the owner's close hook is registered right after the inbound workers, ahead of every other hook | lifecycle_start.go:145, 363-367; lifecycle_close.go:32-34 |
//! | SR4 | the owner's close: `Close`; a rewrite that is not closed afterwards stays owned and its error (or `shared packet-rewrite runtime remained open after close`) is the close's; a missing owner closes nothing | lifecycle_close.go:94-106 |
//! | SR5 | the hook events are applied in order on the owner (purge, ready, purge warning); the loop ends once every sender is gone; an event without an owner is dropped | shared_runtime.go:19-28; shared_rewrite.go:128-148 |
//! | SR6 | the handle's backend for the listeners is the published plane's (`sharedBackendInstance`); none once the slot is empty | shared_rewrite.go:228-234 |
//!
//! Decisions (推断):
//! - SR3: Go keeps the owner in `i.sharedRewrite` and closes it first in `closeResources` (after the
//!   workers). Here the owner is a close hook placed right after [`crate::interfaces::WorkersResource`],
//!   so the order is the same; the error is reported `<hook name>: <err>` like the other hooks
//!   (runtime-core `Resources::close`), where Go joins it bare. Reference: NetProxy reads only
//!   whether the start / stop succeeded, not this text.
//! - SR5: Go dispatches the hook after the plane's lock is released, on the calling goroutine; here
//!   the hooks only queue (core_ebpf_tc::shared_rewrite K3-1) and one thread per started rewrite
//!   applies them, so the owner's lock is never taken under the interface lock. Lock order is
//!   owner → interfaces everywhere (start, ready, close), and the interface loop takes the
//!   interface lock alone.

use std::net::IpAddr;
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex};

use core_ebpf_config::warning_limiter::WarningLimiter;
use core_ebpf_runtime_core::lifecycle::{Resource, Resources};
use core_ebpf_runtime_core::start::RuntimeState;
use core_ebpf_tc::shared_rewrite::{
    SharedActiveFields, SharedHookEvent, SharedKernelRuntime, SharedPlaneRuntime, SharedRewrite, SharedRewriteParts,
    REMAINED_OPEN,
};
use core_ebpf_tc::TcError;

use crate::interfaces::SharedInterfaces;

/// SR1: `sharedRewrite.dataPlane` as a handle on [`crate::interfaces::Interfaces::shared`].
pub struct SharedPlaneHandle(pub SharedInterfaces);

/// SR1: `setDataPlane`: `plane` is the listener's shared data plane from now on.
pub fn install_shared_plane(interfaces: &SharedInterfaces, plane: Box<dyn SharedPlaneRuntime>) -> SharedPlaneHandle {
    interfaces.lock().unwrap_or_else(|e| e.into_inner()).shared = Some(plane);
    SharedPlaneHandle(interfaces.clone())
}

impl SharedPlaneHandle {
    fn with<T>(&self, f: impl FnOnce(&mut (dyn SharedPlaneRuntime + 'static)) -> T) -> Option<T> {
        let mut i = self.0.lock().unwrap_or_else(|e| e.into_inner());
        match i.shared.as_deref_mut() {
            Some(p) => Some(f(p)),
            None => None,
        }
    }
}

impl SharedKernelRuntime for SharedPlaneHandle {
    fn reconcile(&mut self, interfaces: &[String], host_addresses: &[IpAddr]) -> Result<(), TcError> {
        self.with(|p| SharedKernelRuntime::reconcile(p, interfaces, host_addresses))
            .unwrap_or_else(|| Err(TcError::kernel("shared packet-rewrite runtime is closed")))
    }
    /// SR2: shared_rewrite.go:170-182, 220-226.
    fn close(&mut self) -> Result<(), TcError> {
        let mut i = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let Some(plane) = i.shared.as_deref_mut() else { return Ok(()) };
        let result = SharedKernelRuntime::close(plane);
        if SharedKernelRuntime::is_closed(plane) {
            i.shared = None;
        }
        result
    }
    fn is_closed(&self) -> bool {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).shared.is_none()
    }
    fn enabled(&self) -> bool {
        self.with(|p| p.enabled()).unwrap_or(false)
    }
    fn has_backend(&self) -> bool {
        self.with(|p| p.has_backend()).unwrap_or(false)
    }
    /// SR6: shared_rewrite.go:228-234 `sharedBackendInstance`: the published plane's backend, none
    /// without a plane.
    fn flow_backend(&self) -> Option<Arc<dyn core_ebpf_tc::shared_backend_ops::SharedFlowBackend>> {
        self.with(|p| p.flow_backend()).flatten()
    }
    /// K6: the published plane's backend resources, none without a plane.
    fn runtime_resources(&self) -> core_ebpf_tc::runtime_resources::RuntimeResources {
        self.with(|p| SharedKernelRuntime::runtime_resources(p)).unwrap_or_default()
    }
}

/// `i.sharedRewrite` (lifecycle_resources.go:141-164).
pub type SharedRewriteOwner<P> = Arc<Mutex<Option<SharedRewrite<P>>>>;

/// [`SharedRewriteResource::name`]
pub const SHARED_REWRITE: &str = "eBPF shared packet-rewrite";

/// SR4: lifecycle_close.go:94-106 `closeSharedRewriteOwner` as a close hook.
pub struct SharedRewriteResource<P: SharedRewriteParts>(pub SharedRewriteOwner<P>);

impl<P> Resource for SharedRewriteResource<P>
where
    P: SharedRewriteParts + Send,
    P::Runtime: Send,
{
    fn name(&self) -> &str {
        SHARED_REWRITE
    }
    fn close(&mut self) -> Result<(), String> {
        let mut owner = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let Some(mut shared) = owner.take() else { return Ok(()) };
        let result = shared.close();
        if !shared.is_closed() {
            *owner = Some(shared);
            return Err(result.err().map_or_else(|| REMAINED_OPEN.to_owned(), |e| e.to_string()));
        }
        result.map_err(|e| e.to_string())
    }
}

/// SR3: lifecycle_start.go:363-367 `startSharedRewriteDataPlane`.
pub fn start_shared_rewrite_data_plane<P>(
    owner: &SharedRewriteOwner<P>,
    shared: SharedRewrite<P>,
    runtime: &mut RuntimeState,
    resources: &mut Resources,
    shared_interfaces: &[String],
    host_addresses: &[IpAddr],
) -> Result<(), String>
where
    P: SharedRewriteParts + Send + 'static,
    P::Runtime: Send,
{
    *owner.lock().unwrap_or_else(|e| e.into_inner()) = Some(shared);
    // K10: lifecycle_start.go:145 `i.sharedRewriteInstance() != nil`
    runtime.shared_rewrite = true;
    register_shared_rewrite_resource(owner, resources);
    let mut guard = owner.lock().unwrap_or_else(|e| e.into_inner());
    guard.as_mut().expect("just set").start(shared_interfaces, host_addresses).map_err(|e| e.to_string())
}

/// SR3: the owner's hook right after the inbound workers (`closeResources` order), once.
pub fn register_shared_rewrite_resource<P>(owner: &SharedRewriteOwner<P>, resources: &mut Resources)
where
    P: SharedRewriteParts + Send + 'static,
    P::Runtime: Send,
{
    if resources.hooks.iter().any(|r| r.name() == SHARED_REWRITE) {
        return;
    }
    let at = resources.hooks.iter().position(|r| r.name() == crate::interfaces::WORKERS).map_or(0, |w| w + 1);
    resources.hooks.insert(at, Box::new(SharedRewriteResource(owner.clone())));
}

/// What the hook loop needs besides the owner (`sharedRewriteReady`'s fields, `udpNat.Purge`,
/// `janitorWarnings`).
pub struct SharedHookContext {
    pub fields: SharedActiveFields,
    pub purge_udp: Box<dyn Fn() + Send>,
    pub warnings: Arc<WarningLimiter>,
    pub log: Box<dyn Fn(String) + Send>,
}

/// SR5: apply every queued event in order until every sender is gone.
pub fn run_shared_hook_events<P: SharedRewriteParts>(
    events: Receiver<SharedHookEvent>,
    owner: SharedRewriteOwner<P>,
    ctx: SharedHookContext,
) {
    for event in events {
        let mut owner = owner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(shared) = owner.as_mut() {
            shared.handle_hook_event(event, &ctx.fields, || (ctx.purge_udp)(), &ctx.warnings, |l| (ctx.log)(l));
        }
    }
}

/// SR5 on its own thread (`go` per dispatched hook upstream; see the module's decisions).
pub fn spawn_shared_hook_events<P: SharedRewriteParts + Send + 'static>(
    events: Receiver<SharedHookEvent>,
    owner: SharedRewriteOwner<P>,
    ctx: SharedHookContext,
) -> std::io::Result<std::thread::JoinHandle<()>>
where
    P::Runtime: Send,
{
    std::thread::Builder::new()
        .name("ebpf-shared-hooks".into())
        .spawn(move || run_shared_hook_events(events, owner, ctx))
}

#[cfg(test)]
#[path = "shared_rewrite_tests.rs"]
mod tests;
