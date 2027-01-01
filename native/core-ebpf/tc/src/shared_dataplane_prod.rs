//! The shared packet-rewrite data plane's kernel side in production (B6 B3, part 2):
//! [`SharedRewriteKernel`] over rtnetlink clsact filters ([`ProdReconcileNetlink`]), the TC
//! interface lock and the route_localnet lease of [`crate::localnet_lease`].
//!
//! sing-ebpf @57b271b `runtime/shared_rewrite_dataplane.go::{attachSharedRewriteInterfaceWithOptions
//! (627-729, clsact half), healthCheck's route_localnet read (478-487)}`, `tc_interface_lock.go::
//! acquireTCInterfaceLock`, `sysctl_lease.go::{claimSharedRewriteLocalnet,
//! releaseSharedRewriteLocalnet}`.
//!
//! Behaviour list (one test each, in `shared_dataplane_prod_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | P1 | the filters, link lookup and filter query are the reconcile's netlink ones, unchanged | shared_rewrite_dataplane.go:695-729, 731-753 |
//! | P2 | the interface lock is `acquireTCInterfaceLock(name, index)` (slot keyed by the index, stale filters of the slot reclaimed) | shared_rewrite_dataplane.go:640-645 |
//! | P3 | claim / release are `claimSharedRewriteLocalnet` / `releaseSharedRewriteLocalnet` over the lease system | shared_rewrite_dataplane.go:651, 789 |
//! | P4 | the health check's route_localnet is the file's trimmed text, `None` when the file does not exist, another read error as is | shared_rewrite_dataplane.go:478-487 |
//! | P5 | `NewSharedPacketRewriteRuntime`: priority 0 is `DefaultTCPriority` (1); a new runtime waits with no backend, neither enabled nor closed | api.go:301-309 |
//! | P7 | `SharedPacketRewriteHooks` as a set of optional functions: no PrepareBackend is a missing factory, a missing PurgeUserspaceFlow / Ready / WarnFlowPurge is skipped | api.go:283-294, shared_rewrite_dataplane.go:129-182, 269-275 |
//! | P8 | map capacity: default proxy 32768 / bypass 16384, compact (Android) bypass 8192; without a bypass flow cache (no bypass rule set, source CIDR or MAC policy) bypass is 1 | cgroup_abi.go:22-24, 123-135; sing-box shared_rewrite.go:47-78 |
//! | P6 | `State`: enabled, closed, backend closed (closed or the backend's), rebuild required; `IsClosed`; `Backend` is the current backend | api.go:273-281, 311-318, 332-357 |
//!
//! Divergences (推断):
//! - P4: the text of a read error is Rust's `io::Error` text (`open <path>: <e>`), not Go's
//!   `*PathError` text.

use std::path::PathBuf;

use crate::attach::{FilterSpec, TcLinkOps};
use crate::dataplane_ops_prod::ProdReconcileNetlink;
use crate::dataplane_prod::DEFAULT_TC_PRIORITY;
use crate::dataplane_reconcile::{LinkInfo, TcFilterQuery};
use crate::interface_lock::{acquire_tc_interface_lock, ReclaimNetlink, TcInterfaceLock};
use crate::localnet_lease::{claim_localnet, release_localnet, LocalnetLeaseSys, ProdLocalnetLeaseSys};
use crate::netlink::AttachedFilter;
use crate::shared_dataplane::{
    shared_rewrite_localnet_path, SharedRewriteBackendOps, SharedRewriteDataPlane, SharedRewriteHooks,
    SharedRewriteKernel, SharedRewriteRuntime,
};
use crate::TcError;

/// `PrepareBackend`
pub type PrepareBackendFn<B> = Box<dyn FnMut() -> Result<B, TcError> + Send>;
/// `WarnFlowPurge`
pub type WarnFlowPurgeFn = Box<dyn FnMut(&str, &TcError) + Send>;

/// P7: api.go:289-294 `SharedPacketRewriteHooks`, each hook optional like a nil Go func. The
/// purge / ready / warn hooks run after the plane's own work and may call back into the runtime's
/// owner (not into the plane itself, which the caller holds).
pub struct SharedPacketRewriteHookFns<B> {
    pub prepare_backend: Option<PrepareBackendFn<B>>,
    pub purge_userspace_flow: Option<Box<dyn FnMut() + Send>>,
    pub ready: Option<Box<dyn FnMut(Vec<String>) + Send>>,
    pub warn_flow_purge: Option<WarnFlowPurgeFn>,
}

impl<B> Default for SharedPacketRewriteHookFns<B> {
    fn default() -> Self {
        Self { prepare_backend: None, purge_userspace_flow: None, ready: None, warn_flow_purge: None }
    }
}

impl<B> SharedRewriteHooks<B> for SharedPacketRewriteHookFns<B> {
    fn prepare_backend(&mut self) -> Option<Result<B, TcError>> {
        self.prepare_backend.as_mut().map(|f| f())
    }
    fn purge_userspace_flow(&mut self) {
        if let Some(f) = self.purge_userspace_flow.as_mut() {
            f();
        }
    }
    fn ready(&mut self, attachments: Vec<String>) {
        if let Some(f) = self.ready.as_mut() {
            f(attachments);
        }
    }
    fn warn_flow_purge(&mut self, interface_name: &str, err: &TcError) {
        if let Some(f) = self.warn_flow_purge.as_mut() {
            f(interface_name, err);
        }
    }
}

/// P8: cgroup_abi.go `SharedPacketRewriteMapCapacity`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SharedMapCapacity {
    pub proxy: u32,
    pub bypass: u32,
}

/// cgroup_abi.go:22 `SharedPacketRewriteProxyCapacity`
pub const SHARED_PROXY_CAPACITY: u32 = 32768;
/// cgroup_abi.go:23 `SharedPacketRewriteBypassCapacity`
pub const SHARED_BYPASS_CAPACITY: u32 = 16384;
/// cgroup_abi.go:24 `CompactSharedPacketRewriteBypassCapacity`
pub const COMPACT_SHARED_BYPASS_CAPACITY: u32 = 8192;

/// P8: sing-box shared_rewrite.go:47-78 `newSharedRewrite`'s capacity: the compact one on
/// Android (`DefaultSharedPacketRewriteMapCapacity` / `CompactSharedPacketRewriteMapCapacity`),
/// then `effectiveSharedPacketRewriteMapCapacity`: bypass 1 without a bypass flow cache.
pub fn shared_map_capacity(android: bool, bypass_flow_cache: bool) -> SharedMapCapacity {
    let bypass = if android { COMPACT_SHARED_BYPASS_CAPACITY } else { SHARED_BYPASS_CAPACITY };
    SharedMapCapacity { proxy: SHARED_PROXY_CAPACITY, bypass: if bypass_flow_cache { bypass } else { 1 } }
}

/// api.go:273-281 `SharedPacketRewriteState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SharedPacketRewriteState {
    pub enabled: bool,
    pub closed: bool,
    pub backend_closed: bool,
    pub requires_rebuild: bool,
}

/// P5: api.go:304-309 `NewSharedPacketRewriteRuntime` over `kernel`.
pub fn new_shared_packet_rewrite_runtime<K, B>(
    kernel: K,
    hooks: Box<dyn SharedRewriteHooks<B> + Send>,
    priority: u16,
) -> SharedRewriteRuntime<K, B>
where
    K: SharedRewriteKernel,
    B: SharedRewriteBackendOps,
{
    let priority = if priority == 0 { DEFAULT_TC_PRIORITY } else { priority };
    SharedRewriteRuntime { kernel, plane: SharedRewriteDataPlane::new(hooks, priority) }
}

impl<K: SharedRewriteKernel, B: SharedRewriteBackendOps> SharedRewriteRuntime<K, B> {
    /// P6: api.go:343-357 `State` (named apart from [`crate::interfaces::SharedDataPlaneOps::state`]'s pair).
    pub fn runtime_state(&self) -> SharedPacketRewriteState {
        let (backend_closed, requires_rebuild) = self.plane.backend_state();
        SharedPacketRewriteState {
            enabled: self.plane.enabled,
            closed: self.plane.closed,
            backend_closed: self.plane.closed || backend_closed,
            requires_rebuild,
        }
    }

    /// P6: api.go:332-339 `IsClosed`.
    pub fn is_closed(&self) -> bool {
        self.plane.closed
    }

    /// P6: api.go:311-318 `Backend`.
    pub fn backend(&self) -> Option<&B> {
        self.plane.backend.as_ref()
    }

    /// api.go `Close` (shared_rewrite_dataplane.go:562-609, D20).
    pub fn close(&mut self) -> Result<(), TcError> {
        self.plane.close(&mut self.kernel)
    }
}

/// [`SharedRewriteKernel`] in production: `netlink` for the filters and the lock's reclaim,
/// `lease` for route_localnet, the file read under `root` (`/`).
pub struct ProdSharedRewriteKernel<N = ProdReconcileNetlink, S = ProdLocalnetLeaseSys> {
    pub netlink: N,
    pub lease: S,
    pub root: PathBuf,
}

impl Default for ProdSharedRewriteKernel {
    fn default() -> Self {
        Self { netlink: ProdReconcileNetlink, lease: ProdLocalnetLeaseSys::default(), root: "/".into() }
    }
}

impl<N, S> TcLinkOps for ProdSharedRewriteKernel<N, S>
where
    N: TcFilterQuery<Filter = AttachedFilter>,
{
    type Filter = AttachedFilter;
    fn link_index(&mut self, name: &str) -> Result<i32, TcError> {
        self.netlink.link_index(name)
    }
    fn ensure_clsact(&mut self, ifindex: i32) -> Result<(), TcError> {
        self.netlink.ensure_clsact(ifindex)
    }
    fn attach_filter(&mut self, ifindex: i32, spec: &FilterSpec) -> Result<AttachedFilter, TcError> {
        self.netlink.attach_filter(ifindex, spec)
    }
    fn detach_filter(&mut self, filter: &AttachedFilter) -> Result<(), TcError> {
        self.netlink.detach_filter(filter)
    }
}

impl<N, S> TcFilterQuery for ProdSharedRewriteKernel<N, S>
where
    N: TcFilterQuery<Filter = AttachedFilter>,
{
    fn link_lookup(&mut self, name: &str) -> Result<Option<LinkInfo>, TcError> {
        self.netlink.link_lookup(name)
    }
    fn filter_attached(
        &mut self,
        ifindex: i32,
        parent: u32,
        name: &str,
        handle: u16,
        priority: u16,
    ) -> Result<bool, TcError> {
        self.netlink.filter_attached(ifindex, parent, name, handle, priority)
    }
}

impl<N, S> SharedRewriteKernel for ProdSharedRewriteKernel<N, S>
where
    N: TcFilterQuery<Filter = AttachedFilter> + ReclaimNetlink,
    S: LocalnetLeaseSys,
{
    type Lock = TcInterfaceLock;
    type Lease = S::Lease;
    /// P2
    fn acquire_lock(&mut self, name: &str, index: i32) -> Result<TcInterfaceLock, TcError> {
        acquire_tc_interface_lock(&mut self.netlink, name, index)
    }
    /// P3
    fn claim_localnet(&mut self, name: &str, lease: &mut Option<S::Lease>) -> Result<(), TcError> {
        claim_localnet(&mut self.lease, name, lease)
    }
    /// P3
    fn release_localnet(&mut self, name: &str, lease: &mut Option<S::Lease>) -> Result<(), TcError> {
        release_localnet(&mut self.lease, name, lease)
    }
    /// P4
    fn read_localnet(&mut self, name: &str) -> Result<Option<String>, TcError> {
        let path = shared_rewrite_localnet_path(&self.root, name);
        match std::fs::read_to_string(&path) {
            Ok(v) => Ok(Some(v.trim().to_string())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(TcError::kernel(format!("open {}: {e}", path.display()))),
        }
    }
}

#[cfg(test)]
#[path = "shared_dataplane_prod_tests.rs"]
mod tests;
