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
//!
//! Divergences (推断):
//! - P4: the text of a read error is Rust's `io::Error` text (`open <path>: <e>`), not Go's
//!   `*PathError` text.

use std::path::PathBuf;

use crate::attach::{FilterSpec, TcLinkOps};
use crate::dataplane_ops_prod::ProdReconcileNetlink;
use crate::dataplane_reconcile::{LinkInfo, TcFilterQuery};
use crate::interface_lock::{acquire_tc_interface_lock, ReclaimNetlink, TcInterfaceLock};
use crate::localnet_lease::{claim_localnet, release_localnet, LocalnetLeaseSys, ProdLocalnetLeaseSys};
use crate::netlink::AttachedFilter;
use crate::shared_dataplane::{shared_rewrite_localnet_path, SharedRewriteKernel};
use crate::TcError;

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
