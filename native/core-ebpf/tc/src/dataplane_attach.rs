//! The TC data plane's interface attachments (b.2 B2c, part 1): attaching one interface under
//! its interface lock, attaching the configured interfaces at start, closing an attachment and
//! the bounded retired queue.
//!
//! sing-ebpf @57b271b `runtime/tc_dataplane.go`: `retainRetiredAttachment` (159-167),
//! `attachTCInterfaces` (280-327), `closeTCInterfaceAttachments` (360-366),
//! `attachTCInterfaceWithLock` (435-547, the clsact path), `hasAttachedResources` /
//! `HasOwnedResources` / `IsClosed` / `Close` (974-1004), `openTCAttachments` (1080-1086);
//! `tc_netlink.go::tcLinkNotFound` (301-307), `tcLockSlot` (42-48).
//!
//! Behaviour list (one test each, in `dataplane_attach_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | T1 | roles: the local interface is local, each shared one shared (both when the same name); attached in sorted name order | tc_dataplane.go:284-303 |
//! | T2 | a shared-only interface that is not found is skipped; any other lookup error stops with `find TC eBPF interface <name>: <e>` | :309-316 |
//! | T3 | an attach error is `attach TC eBPF interface <name>: <e>`; an attachment the failed attach still owns is kept; on failure every attachment so far is closed in reverse order and only those still owning something are returned, with the joined close errors | :304-308, 317-325, 360-366, 1080-1086 |
//! | T4 | attach with lock: the interface index changed is `TC eBPF interface <name> changed while attaching`; shared + MAC policy without Ethernet is refused; a missing lock is `TC eBPF interface lock is unavailable` (nothing to close) | :455-466 |
//! | T5 | clsact: `ensure TC clsact on interface <name>: <e>`; then local egress (+ ICMP reply), shared ingress (+ ICMP reply) filters under the lock's slot; each failure is caused by its step and closes the attachment | :491-546 |
//! | T6 | cleanup: Close detaches the filters (shared ICMP, shared, local ICMP, local); only with none left is the owned lock closed; the attachment is returned while it still owns something | :447-453, 986-1004 |
//! | T7 | the retired queue keeps at most 16, dropping the oldest; a closed attachment is not retained | :159-167, TestRetiredTCCleanupQueuesAreBounded |
//!
//! Divergence (inferred): the clsact steps reuse [`update_interface_attachment`], which rolls back
//! the filters it added before the attachment is closed; Go's cleanup detaches them once in
//! `Close`. With a detach that keeps failing, Go reports that failure once, here the rollback's
//! and the close's both. The interface index is also read twice (attach and update).
//!
//! Not ported here (inferred decisions of the plan): TCX (`tcxSupport`, `attachTCXInterface`) is
//! not done, so every attachment takes the clsact path and records `clsact`, as Go does on a
//! kernel where TCX is unavailable.

use crate::attach::{
    close_filters, update_interface_attachment, AttachmentType, InterfaceAttachment, InterfaceRole, LinkFraming,
    ProgramFds, TcLinkOps,
};
use crate::error::join;
use crate::TcError;

/// tc_dataplane.go:43 `maxRetiredTCResources`
pub const MAX_RETIRED_TC_RESOURCES: usize = 16;

/// The interface lock (`acquireTCInterfaceLock`'s closer).
pub trait InterfaceLock {
    /// `tcLockSlot`: the instance slot keying this runtime's filters.
    fn slot(&self) -> usize;
    fn close(&mut self) -> Result<(), TcError>;
}

/// `tcAttachmentState`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttachmentState {
    pub index: i32,
    pub framing: LinkFraming,
    pub role: InterfaceRole,
}

/// `tcInterfaceAttachment`: the filters and the interface lock.
pub struct OwnedAttachment<F, L> {
    pub attachment: InterfaceAttachment<F>,
    pub lock: Option<L>,
    pub lock_owned: bool,
    pub closing: bool,
}

impl<F, L: InterfaceLock> OwnedAttachment<F, L> {
    /// `HasOwnedResources`
    pub fn has_owned_resources(&self) -> bool {
        self.attachment.has_filters() || (self.lock_owned && self.lock.is_some())
    }

    /// `IsClosed`
    pub fn is_closed(&self) -> bool {
        !self.has_owned_resources()
    }

    /// T6: `Close`.
    pub fn close<O: TcLinkOps<Filter = F> + ?Sized>(&mut self, ops: &mut O) -> Result<(), TcError> {
        self.closing = true;
        let filters = close_filters(ops, &mut self.attachment).err();
        if self.attachment.has_filters() {
            return Err(filters.expect("a filter left means its detach failed"));
        }
        if self.lock_owned {
            if let Some(lock) = self.lock.as_mut() {
                if let Err(e) = lock.close() {
                    return Err(join([filters, Some(e)]).expect("present"));
                }
            }
        }
        self.lock = None;
        self.lock_owned = false;
        self.attachment.attachment_type = None;
        filters.map_or(Ok(()), Err)
    }
}

/// T6: an attach that failed hands its attachment back only while it still owns something.
type Attached<F, L> = (Option<OwnedAttachment<F, L>>, Result<(), TcError>);

fn cleanup<O: TcLinkOps + ?Sized, L: InterfaceLock>(
    ops: &mut O,
    mut a: OwnedAttachment<O::Filter, L>,
    start: TcError,
) -> Attached<O::Filter, L> {
    let close = a.close(ops).err();
    let err = join([Some(start), close]).expect("present");
    if a.is_closed() {
        (None, Err(err))
    } else {
        (Some(a), Err(err))
    }
}

/// T4-T6: `attachTCInterfaceWithLock` (clsact path).
#[allow(clippy::too_many_arguments)]
pub fn attach_tc_interface_with_lock<O: TcLinkOps + ?Sized, L: InterfaceLock, P: ProgramFds + ?Sized>(
    ops: &mut O,
    interface_name: &str,
    state: AttachmentState,
    programs: &P,
    shared_source_mac_policy: bool,
    priority: u16,
    lock: Option<L>,
    lock_owned: bool,
) -> Attached<O::Filter, L> {
    let slot = lock.as_ref().map_or(0, InterfaceLock::slot);
    let mut a = OwnedAttachment {
        attachment: InterfaceAttachment::new(interface_name, state.index, slot, state.framing),
        lock,
        lock_owned,
        closing: false,
    };
    a.attachment.role = state.role;
    let index = match ops.link_index(interface_name) {
        Ok(i) => i,
        Err(e) => return cleanup(ops, a, e),
    };
    if index != state.index {
        let e = TcError::kernel(format!("TC eBPF interface {interface_name} changed while attaching"));
        return cleanup(ops, a, e);
    }
    if state.role.shared && shared_source_mac_policy && state.framing != LinkFraming::Ethernet {
        let e = TcError::invalid(format!(
            "shared source MAC policy requires Ethernet framing on interface {interface_name}"
        ));
        return cleanup(ops, a, e);
    }
    if a.lock.is_none() {
        // tc_dataplane.go:465-466: returned bare, nothing was attached
        return (None, Err(TcError::kernel("TC eBPF interface lock is unavailable")));
    }
    // T5: the same steps as an update from no filters (ensure clsact, local, local ICMP, shared,
    // shared ICMP), with the role recorded up front; a failed step closes the whole attachment.
    a.attachment.role = InterfaceRole::default();
    match update_interface_attachment(ops, &mut a.attachment, state.role, programs, shared_source_mac_policy, priority)
    {
        Ok(()) => {
            a.attachment.attachment_type = Some(AttachmentType::Clsact);
            (Some(a), Ok(()))
        }
        Err(e) => {
            a.attachment.role = state.role;
            cleanup(ops, a, e)
        }
    }
}

/// sagernet/netlink `LinkNotFoundError`'s text (`LinkByName` of a missing link).
pub const LINK_NOT_FOUND: &str = "Link not found";

/// T1: the interfaces to attach with their roles, sorted by name.
pub fn attachment_roles(local: &str, shared: &[String]) -> Vec<(String, InterfaceRole)> {
    let mut roles: std::collections::BTreeMap<String, InterfaceRole> = Default::default();
    if !local.is_empty() {
        roles.entry(local.to_owned()).or_default().local = true;
    }
    for name in shared {
        roles.entry(name.clone()).or_default().shared = true;
    }
    roles.into_iter().collect()
}

/// T3: `closeTCInterfaceAttachments` (reverse order, joined errors).
pub fn close_tc_interface_attachments<O: TcLinkOps + ?Sized, L: InterfaceLock>(
    ops: &mut O,
    attachments: &mut [OwnedAttachment<O::Filter, L>],
) -> Result<(), TcError> {
    let errs: Vec<Option<TcError>> = attachments.iter_mut().rev().map(|a| a.close(ops).err()).collect();
    join(errs).map_or(Ok(()), Err)
}

/// T3: `openTCAttachments`
pub fn open_tc_attachments<F, L: InterfaceLock>(attachments: &mut Vec<OwnedAttachment<F, L>>) {
    attachments.retain(|a| !a.is_closed());
}

/// T1-T3: `attachTCInterfaces`. `find` is `linkByName`: `Ok(None)` for a link that is not
/// there (`tcLinkNotFound`, tc_netlink.go:301-307), as `InterfaceEnv::link_exists`;
/// `lock_and_attach` is `lockAndAttachInterface` and is handed the link `find` returned, as Go
/// hands `link` (tc_dataplane.go:311-319), so the attach never looks the name up a second time.
pub fn attach_tc_interfaces<O: TcLinkOps + ?Sized, L: InterfaceLock, K>(
    ops: &mut O,
    local: &str,
    shared: &[String],
    mut find: impl FnMut(&str) -> Result<Option<K>, TcError>,
    mut lock_and_attach: impl FnMut(&mut O, &str, K, InterfaceRole) -> Attached<O::Filter, L>,
) -> (Vec<OwnedAttachment<O::Filter, L>>, Result<(), TcError>) {
    let mut attachments = Vec::new();
    for (name, role) in attachment_roles(local, shared) {
        let failed = match find(&name) {
            Ok(None) if role.shared && !role.local => continue,
            Ok(None) => TcError::kernel(LINK_NOT_FOUND).cause(format!("find TC eBPF interface {name}")),
            Err(e) => e.cause(format!("find TC eBPF interface {name}")),
            Ok(Some(link)) => {
                let (attachment, result) = lock_and_attach(ops, &name, link, role);
                if let Some(a) = attachment {
                    attachments.push(a);
                }
                match result {
                    Ok(()) => continue,
                    Err(e) => e.cause(format!("attach TC eBPF interface {name}")),
                }
            }
        };
        let close = close_tc_interface_attachments(ops, &mut attachments).err();
        open_tc_attachments(&mut attachments);
        return (attachments, Err(join([Some(failed), close]).expect("present")));
    }
    (attachments, Ok(()))
}

/// T7: `retainRetiredAttachment` / `retainRetiredDelivery`.
pub fn retain_retired<T>(queue: &mut Vec<T>, item: T, is_closed: impl Fn(&T) -> bool) {
    if is_closed(&item) {
        return;
    }
    if queue.len() >= MAX_RETIRED_TC_RESOURCES {
        queue.remove(0);
    }
    queue.push(item);
}

#[cfg(test)]
#[path = "dataplane_attach_tests.rs"]
mod tests;
