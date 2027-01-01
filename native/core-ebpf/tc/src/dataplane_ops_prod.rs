//! The reconcile's kernel side in production (b.2 B2-R part 3): [`ReconcileOps`] over rtnetlink,
//! the plane's `*TCBackend`, its TC namespace, its source-MAC policy and its filter priority, with
//! the role programs picked per interface framing and read only when their filter is attached.
//!
//! sing-ebpf @57b271b `internal/core/tc.go::{LocalEgressProgramFD, SharedIngressProgramFD}`
//! (1269-1311) and `programFD` (1424-1435); `tc_icmp_echo_reply.go::ICMPEchoReplyEnabled` (19-26);
//! `runtime/tc_dataplane.go::{linkByName (190-195), attachInterface (197-216),
//! attachTCInterfaceWithLock (435-547), updateTCInterfaceAttachment (632-659), resetAttachment
//! (949-958), restoreTCInterfaceAttachment (960-972), closeFilters (1006-1020)}`;
//! `runtime/tc_reconcile.go` (the calls at 96-152, `filtersAttached` 284-378,
//! `clearStaleAttachments` 384-471); `runtime/tc_isolated_delivery.go::{isolatedReplyMTU (26-47),
//! inNamespace (49-54)}`; `runtime/tc_namespace.go::with` (62-72); `tc_interface_lock.go::
//! acquireTCInterfaceLock` via [`crate::interface_lock`].
//!
//! Behaviour list (one test each, in `dataplane_ops_prod_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | O1 | role programs by framing: Ethernet is `TC_LOCAL_ETHERNET` / `TC_SHARED_ETHERNET`, raw IP `TC_LOCAL_RAW_IP` / `TC_SHARED_RAW_IP`; a program the object did not load (or a closed backend) is -1; the ICMP echo-reply filters follow the backend's `ICMPEchoReplyEnabled` and take the responder's program of the framing (-1 without it, not marking the programs exposed); reading a TC fd marks the programs exposed | tc.go:1269-1311, 1424-1435; tc_icmp_echo_reply.go:19-56; tc_dataplane.go:508-542 |
//! | O2 | `linkByName` is netlink `LinkByName` in the caller's namespace: index, encapsulation and hardware address length; a missing link is `None` | tc_dataplane.go:190-195, tc_netlink.go:301-307 |
//! | O3 | `filtersAttached` / `clearStaleAttachments` with the plane's priority and the backend's `ICMPEchoReplyEnabled()` (tc_reconcile.go:298, 395): a non-clsact or renumbered attachment is not attached and is left as it is | tc_reconcile.go:284-378, 384-471 |
//! | O4 | an update / restore attaches the role's filters with the programs of the attachment's framing, the plane's priority and source-MAC policy, and detaches those of a dropped role | tc_dataplane.go:632-659, 661-788, 960-972 |
//! | O5 | reset: every filter detached (shared ICMP, shared, local ICMP, local); the attachment type is cleared only when all detached; the role is kept | tc_dataplane.go:949-958, 1006-1020 |
//! | O6 | the interface lock is `acquireTCInterfaceLock(name, index)`: a held slot keyed by the index, stale filters of the slot reclaimed | tc_reconcile.go:140-146 |
//! | O7 | attach is `attachTCInterfaceWithLock` with the plane's backend programs, policy and priority; a failure hands back what the failed attach still owns, and a lock-owned failure releases the lock | tc_dataplane.go:197-216, 435-547 |
//! | O8 | `inNamespace`: without a namespace the block runs as it is; with one it runs on a fresh thread switched into it (a closed namespace is `file already closed`, a failed switch its errno text, the block not run) | tc_isolated_delivery.go:49-54, tc_namespace.go:62-126 |
//! | O9 | `isolatedReplyMTU` over the link MTU in the caller's namespace (smallest positive, missing links skipped, 1500 when none) | tc_isolated_delivery.go:26-47 |
//! | O10 | descriptors on demand (review §96 / §101②): an update, an attach and the start's `lockAndAttachInterface` read no descriptor up front; each is read only at the step that attaches its filter, so an attach refused before any filter (interface renumbered, MAC policy, missing link) or an update whose filters are all present leaves the programs unexposed, and a local-only attach reads only the local program | tc_dataplane.go:332-351, 455-466, 491-546, 671-680, 711-745; tc.go:1424-1435 |
//!
//! Divergences (推断):
//! - [`ReconcileOps::in_namespace`] takes a `&mut dyn FnMut` (the fakes of the reconcile tests are
//!   `Rc`-based), which is not `Send`; Go runs the block on a fresh OS thread (tc_namespace.go:
//!   76-118), and so does this one, through [`AssertSend`]: the caller blocks on the scoped join, so
//!   the block is never used from two threads at once, and the production plane's closures only
//!   capture its routing, delivery link and plain locals, whose parts are `Send`
//!   (`production_parts_are_send` checks it at compile time).

use std::sync::Arc;

use core_ebpf_config::tc_cleanup::{NetlinkError, TcFilter, TcFilterRole};

use crate::attach::{close_filters, update_interface_attachment, FilterSpec, LinkFraming, ProgramFds, TcLinkOps};
use crate::backend::TcBackend;
use crate::dataplane_attach::{attach_tc_interface_with_lock, AttachmentState, OwnedAttachment};
use crate::dataplane_reconcile::{clear_stale_attachments, filters_attached, LinkInfo, ReconcileOps, TcFilterQuery};
use crate::delivery::isolated_reply_mtu;
use crate::delivery_prod::TcNamespace;
use crate::interface_lock::{acquire_tc_interface_lock, ProdReclaimNetlink, ReclaimNetlink, TcInterfaceLock};
use crate::netlink::{AttachedFilter, NetlinkTcOps};
use crate::prepare::kernel_name;
use crate::{attach::InterfaceRole, TcError};

/// A production interface attachment: clsact filters and the interface lock.
pub type ProdAttachment = OwnedAttachment<AttachedFilter, TcInterfaceLock>;

/// O1: `LocalEgressProgramFD(framing)` / `SharedIngressProgramFD(framing)` (tc.go:1269-1311) with
/// the ICMP echo-reply filters enabled exactly when the backend's `ICMPEchoReplyEnabled()` and
/// their programs `ICMPEcho{Local,Shared}ReplyProgramFD(framing)` (tc_dataplane.go:508-519,
/// 531-542; tc_icmp_echo_reply.go:19-56). Nothing is read
/// when this is built: each descriptor is taken from the backend (`programFD`, tc.go:1424-1435,
/// which marks the programs exposed) only when its filter is attached (O10).
#[derive(Clone, Copy)]
pub struct BackendPrograms<'b> {
    pub backend: &'b TcBackend,
    pub framing: LinkFraming,
}

impl ProgramFds for BackendPrograms<'_> {
    fn icmp_echo_reply_enabled(&self, _role: TcFilterRole) -> bool {
        self.backend.icmp_echo_reply_enabled()
    }
    fn program_fd(&self, role: TcFilterRole) -> i32 {
        let icmp_framing = match self.framing {
            LinkFraming::Ethernet => crate::icmp_echo_reply::LinkFraming::Ethernet,
            LinkFraming::Raw => crate::icmp_echo_reply::LinkFraming::RawIp,
        };
        let name = match (role, self.framing) {
            (TcFilterRole::Local, LinkFraming::Ethernet) => kernel_name::TC_LOCAL_ETHERNET,
            (TcFilterRole::Local, LinkFraming::Raw) => kernel_name::TC_LOCAL_RAW_IP,
            (TcFilterRole::Shared, LinkFraming::Ethernet) => kernel_name::TC_SHARED_ETHERNET,
            (TcFilterRole::Shared, LinkFraming::Raw) => kernel_name::TC_SHARED_RAW_IP,
            (TcFilterRole::LocalIcmp, _) => return self.backend.icmp_echo_local_reply_program_fd(icmp_framing),
            (TcFilterRole::SharedIcmp, _) => return self.backend.icmp_echo_shared_reply_program_fd(icmp_framing),
            // rewrite roles belong to the shared rewrite plane, not this TC backend
            _ => return -1,
        };
        // programFD: -1 for a closed backend or a program the object did not load
        self.backend.program_fd(name).unwrap_or(-1)
    }
}

/// The netlink side of the reconcile: the clsact filters, the interface lock's reclaim and the
/// link MTU, all in the caller's network namespace.
pub trait ReconcileNetlink: TcFilterQuery<Filter = AttachedFilter> + ReclaimNetlink {
    /// `LinkByName(name).Attrs().MTU`, `None` for a missing link (`tcLinkNotFound`).
    fn link_mtu(&mut self, name: &str) -> Result<Option<i32>, TcError>;
}

/// [`ReconcileNetlink`] over rtnetlink ([`NetlinkTcOps`], [`ProdReclaimNetlink`]).
#[derive(Debug, Default, Clone, Copy)]
pub struct ProdReconcileNetlink;

impl TcLinkOps for ProdReconcileNetlink {
    type Filter = AttachedFilter;
    fn link_index(&mut self, name: &str) -> Result<i32, TcError> {
        NetlinkTcOps.link_index(name)
    }
    fn ensure_clsact(&mut self, ifindex: i32) -> Result<(), TcError> {
        NetlinkTcOps.ensure_clsact(ifindex)
    }
    fn attach_filter(&mut self, ifindex: i32, spec: &FilterSpec) -> Result<AttachedFilter, TcError> {
        NetlinkTcOps.attach_filter(ifindex, spec)
    }
    fn detach_filter(&mut self, filter: &AttachedFilter) -> Result<(), TcError> {
        NetlinkTcOps.detach_filter(filter)
    }
}

impl TcFilterQuery for ProdReconcileNetlink {
    fn link_lookup(&mut self, name: &str) -> Result<Option<LinkInfo>, TcError> {
        NetlinkTcOps.link_lookup(name)
    }
    fn filter_attached(
        &mut self,
        ifindex: i32,
        parent: u32,
        name: &str,
        handle: u16,
        priority: u16,
    ) -> Result<bool, TcError> {
        NetlinkTcOps.filter_attached(ifindex, parent, name, handle, priority)
    }
}

impl ReclaimNetlink for ProdReconcileNetlink {
    fn link_exists(&mut self, index: i32) -> Result<bool, NetlinkError> {
        ProdReclaimNetlink.link_exists(index)
    }
    fn filter_list(&mut self, index: i32, parent: u32) -> Result<Vec<TcFilter>, NetlinkError> {
        ProdReclaimNetlink.filter_list(index, parent)
    }
    fn filter_del(&mut self, filter: &TcFilter) -> Result<(), NetlinkError> {
        ProdReclaimNetlink.filter_del(filter)
    }
}

impl ReconcileNetlink for ProdReconcileNetlink {
    fn link_mtu(&mut self, name: &str) -> Result<Option<i32>, TcError> {
        crate::delivery_kernel::delivery_link_by_name(name)
            .map(|l| l.map(|l| l.mtu))
            .map_err(|e| TcError::kernel(e.message))
    }
}

/// The plane's fields the reconcile reads (`d.backend`, `d.namespace`, `d.sharedSourceMACPolicy`,
/// `d.priority`), with the netlink calls injectable.
pub struct ProdReconcileOps<N = ProdReconcileNetlink> {
    pub backend: Arc<TcBackend>,
    pub namespace: Option<Arc<TcNamespace>>,
    pub shared_source_mac_policy: bool,
    pub priority: u16,
    pub netlink: N,
}

impl ProdReconcileOps {
    pub fn new(
        backend: Arc<TcBackend>,
        namespace: Option<Arc<TcNamespace>>,
        shared_source_mac_policy: bool,
        priority: u16,
    ) -> Self {
        ProdReconcileOps { backend, namespace, shared_source_mac_policy, priority, netlink: ProdReconcileNetlink }
    }
}

/// O8: a block handed to a fresh thread while its caller waits (see the divergences).
pub struct AssertSend<'f>(&'f mut dyn FnMut() -> Result<(), TcError>);

// SAFETY: the block runs on a scoped thread while the thread that owns it blocks in the join, so it
// is never used from two threads at once; what the production plane's blocks capture is `Send`
// (`production_parts_are_send`).
unsafe impl Send for AssertSend<'_> {}

impl AssertSend<'_> {
    /// A method, so the closure captures the whole wrapper rather than its non-`Send` field.
    fn call(self) -> Result<(), TcError> {
        (self.0)()
    }
}

/// O8: tc_isolated_delivery.go:49-54 `inNamespace`.
pub fn in_tc_namespace(
    namespace: Option<&TcNamespace>,
    f: &mut dyn FnMut() -> Result<(), TcError>,
) -> Result<(), TcError> {
    match namespace {
        None => f(),
        Some(n) => {
            let block = AssertSend(f);
            n.with(move || block.call())
        }
    }
}

impl<N: ReconcileNetlink> ReconcileOps<ProdAttachment> for ProdReconcileOps<N> {
    type Lock = TcInterfaceLock;

    /// O2
    fn link_by_name(&mut self, name: &str) -> Result<Option<LinkInfo>, TcError> {
        self.netlink.link_lookup(name)
    }

    /// O3
    fn filters_attached(&mut self, a: &ProdAttachment) -> Result<bool, TcError> {
        filters_attached(&mut self.netlink, &a.attachment, self.priority, self.backend.icmp_echo_reply_enabled())
    }

    /// O3
    fn clear_stale_attachments(&mut self, a: &mut ProdAttachment) -> Result<(), TcError> {
        clear_stale_attachments(
            &mut self.netlink,
            &mut a.attachment,
            self.priority,
            self.backend.icmp_echo_reply_enabled(),
        )
    }

    /// O4
    fn update_attachment(&mut self, a: &mut ProdAttachment, role: InterfaceRole) -> Result<(), TcError> {
        let programs = BackendPrograms { backend: &self.backend, framing: a.attachment.framing };
        update_interface_attachment(
            &mut self.netlink,
            &mut a.attachment,
            role,
            &programs,
            self.shared_source_mac_policy,
            self.priority,
        )
    }

    /// O5
    fn reset_attachment(&mut self, a: &mut ProdAttachment) -> Result<(), TcError> {
        // closeFilters leaves the role as it was (tc_dataplane.go:1006-1020)
        let role = a.attachment.role;
        let result = close_filters(&mut self.netlink, &mut a.attachment);
        a.attachment.role = role;
        if result.is_ok() {
            a.attachment.attachment_type = None;
        }
        result
    }

    /// O6
    fn acquire_lock(&mut self, name: &str, index: i32) -> Result<TcInterfaceLock, TcError> {
        acquire_tc_interface_lock(&mut self.netlink, name, index)
    }

    /// O7
    fn attach(
        &mut self,
        name: &str,
        state: AttachmentState,
        lock: TcInterfaceLock,
        lock_owned: bool,
    ) -> Result<ProdAttachment, (Option<ProdAttachment>, TcError)> {
        let programs = BackendPrograms { backend: &self.backend, framing: state.framing };
        let (attachment, result) = attach_tc_interface_with_lock(
            &mut self.netlink,
            name,
            state,
            &programs,
            self.shared_source_mac_policy,
            self.priority,
            Some(lock),
            lock_owned,
        );
        match (attachment, result) {
            (Some(a), Ok(())) => Ok(a),
            (None, Ok(())) => Err((None, TcError::kernel("TC eBPF interface lock is unavailable"))),
            (a, Err(e)) => Err((a, e)),
        }
    }

    /// O8
    fn has_namespace(&self) -> bool {
        self.namespace.is_some()
    }

    /// O9
    fn isolated_reply_mtu(&mut self, local: &str, shared: &[String]) -> Result<i32, TcError> {
        isolated_reply_mtu(local, shared, |name| self.netlink.link_mtu(name))
    }

    /// O8
    fn in_namespace(&mut self, f: &mut dyn FnMut() -> Result<(), TcError>) -> Result<(), TcError> {
        in_tc_namespace(self.namespace.as_deref(), f)
    }
}

#[cfg(test)]
#[path = "dataplane_ops_prod_tests.rs"]
mod tests;
