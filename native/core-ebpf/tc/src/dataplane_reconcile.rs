//! The TC data plane's reconcile (b.2 B2c, part 4): bringing the interface attachments to the
//! wanted local / shared interfaces as one transaction, the stale-attachment release that has to
//! happen before any interface lock is taken, the clsact health inspection, the host-address
//! update and the infrastructure repair.
//!
//! sing-ebpf @57b271b `runtime/tc_reconcile.go` (all of it), with `tc_topology.go::
//! desiredTCAttachmentState` (47-87), `tc_netlink.go::{tcFilterAttached (221-248),
//! tcLinkFraming (309-322)}` and `tc_dataplane.go::{resetAttachment (949-958),
//! restoreTCInterfaceAttachment (960-972)}`. The tests are `tc_dataplane_lock_test.go` and
//! `tc_reconcile_plan_test.go` re-expressed over fakes (the interface lock is a fake registry
//! here; the real lock and its own test are part 5).
//!
//! Behaviour list (one test each, in `dataplane_reconcile_tests.rs`; line numbers are
//! tc_reconcile.go unless named):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | R1 | a plane without backend or closing: `TC eBPF data plane is closed`, nothing runs | :20-27 |
//! | R2 | the retired attachments / deliveries are closed first; an error returns before the plan | :28-30 |
//! | R3 | wanted state: roles merged by name, a missing link skipped, a lookup error is `find TC eBPF interface <n>: <e>`, an unsupported encapsulation is refused | tc_topology.go:47-87, tc_netlink.go:309-322 |
//! | R4 | attach order: the local interface first, the rest sorted (TestOrderedTCAttachmentNames*) | :214-228, tc_reconcile_plan_test.go |
//! | R5 | with an empty local interface the previous local attachment is retained (at its own index when it has no link), unless another interface reports that index; a resolved one only gains the local role | :242-280, TestRetainLocalAttachmentStates* |
//! | R6 | namespace: the reply MTU is recomputed; a changed delivery MTU is recorded and the peer reconfigured in the namespace; either error returns | :35-47 |
//! | R7 | changed host addresses go to the backend before any attachment change; an error returns | :55-59, 206 |
//! | R8 | stale release before any lock: closing, unwanted, renumbered or reframed attachments are closed (sorted) and leave the list at once; only a closed one is released; a failure stops the reconcile (host addresses restored) and no attach runs | :60-68, 626-661, TestCloseStaleTCAttachments*, TestReconcileOrderReportsReleaseFailure |
//! | R9 | a local attachment at another index stays live while its replacement attaches (unless the replacement needs its index or another interface reports it), and is closed only after the replacement is live; a failed replacement keeps it | :153-169, 663-682, TestReconcileStagesLocalReplacementBeforeClosingPrevious, TestReconcileKeepsLocalAttachmentWhenReplacementFails |
//! | R10 | an unchanged attachment whose filters are all present is kept as it is | :94-104 |
//! | R11 | an unchanged attachment with a missing filter: its stale references are cleared and the update re-adds only what is missing; inspect errors are `inspect TC eBPF interface <n>[ for stale attachments]: <e>` | :96-110, 380-471 |
//! | R12 | a role change at the same index updates in place; a failure resets and restores the previous role and is `update TC eBPF interface <n>: <e>` with the reset / restore errors | :111-139, tc_dataplane.go:949-972 |
//! | R13 | a new interface takes its lock (`lock TC eBPF interface <n>: <e>`) and attaches (`attach TC eBPF interface <n>: <e>`; a partial attachment is still rolled back) | :140-152 |
//! | R14 | rollback: role-changed attachments reset and restored, created ones closed in reverse (an unclosed one retired), host addresses restored; the list keeps the previous attachments | :69-90 |
//! | R15 | commit: attachments in attach order, leftovers closed (an unclosed one retired), local recorded only when set, shared and host recorded, the close errors returned | :161-176 |
//! | R16 | released attachments stay released across a failed round, the next round recovers, Close frees the lock (TestReconcileOrderRecoversAndClosesAfterAttachFailure, …RenumberedInterfaceFreesItsOldIndex, …ReleasesBeforeLockingAReusedIndex, …ReleasesInterfaceThatIsNoLongerWanted, …RetainedLocalDoesNotBlockAReusedIndex) | tc_dataplane_lock_test.go:318-690 |
//! | R17 | clsact health: a missing / renumbered link or a non-clsact attachment is not attached; each role filter (and its ICMP filter when enabled) must be listed; errors name the filter | :284-378, 445-448 |
//! | R18 | clsact stale clear: a recorded filter the kernel no longer lists is forgotten, a listed one kept, nothing recorded needs no query | :384-471 |
//! | R19 | `tcFilterAttached`: ENOENT / ENODEV / ESRCH listing is "not attached"; a match is a direct-action BPF filter with handle, priority and name | tc_netlink.go:221-248 |
//! | R20 | `updateHostAddresses`: unchanged is a no-op; a failed update keeps the old addresses; no backend is errBackendClosed (review §59.2) | :537-548, internal/core/tc.go:1198-1201 |
//! | R21 | repair: closed plane / retired errors return; routing ensured in the namespace; without delivery the routing result; MTU refreshed; delivery repaired or replaced (`restore TC eBPF delivery link` / `remove stale TC eBPF delivery link`, the unclosed one retired; a create with no link leaves none); no routing is `TC eBPF policy routing is unavailable`; routing error joined to each (review §59.2) | :550-604, tc_routing.go:126-129 |
//!
//! Divergences (inferred):
//! - Go walks maps (`desired`, `current`) in random order; here they are `BTreeMap` / `BTreeSet`,
//!   so the first lookup error reported and the order leftover attachments are closed in (and
//!   their errors joined in) are by name. Go's outcome for those cases is not fixed either.
//! - U1 (decided, confirmed by the test `can_stage_does_not_depend_on_which_local_entry_is_first`):
//!   `canStageTCLocalReplacement` (:672-680) looks at whichever local entry Go's map yields first,
//!   but the answer does not depend on it: with E that entry and S the wanted entries at the old
//!   index, E in S gives false, and E not in S gives `S \ {E}` empty, i.e. S empty. So it is
//!   "some local entry is wanted and no wanted entry has the old index", whatever the order; the
//!   first-by-name walk here gives the same answer as every Go order. Decision: keep the walk as
//!   Go writes it (NetProxy runs this sing-box runtime unchanged), no reordering needed.
//! - `E.Errors` flattens nested multi-errors; the errors of one step are collected flat and
//!   joined once, which gives the same text (EJOIN covers [`join`] itself).
//! - TCX is not done (see [`crate::dataplane_attach`]): a `tcx` attachment is never attached.
//! - Go's `invalid TC eBPF interface` (a nil link) has no counterpart: a lookup gives a link or
//!   none.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use core_ebpf_config::kernel_probe::{classify_tc_link_framing, TcLinkFraming};
use core_ebpf_config::tc_cleanup::{tc_slot_filter, TcFilterRole};

use crate::attach::{AttachmentType, InterfaceAttachment, InterfaceRole, LinkFraming, TcLinkOps};
use crate::dataplane_attach::{retain_retired, AttachmentState, OwnedAttachment};
use crate::dataplane_close::{Closable, DataPlaneBackend};
use crate::dataplane_start::StartedPlane;
use crate::error::join;
use crate::{TcError, TcErrorKind};

/// The link attributes the reconcile reads (`LinkByName(name).Attrs()`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkInfo {
    pub index: i32,
    pub encap_type: String,
    pub hardware_addr_len: usize,
}

/// The wanted attachments by interface name (`desiredTCAttachmentState`).
pub type Desired = BTreeMap<String, AttachmentState>;

/// What the reconcile reads of an attachment.
pub trait AttachmentView {
    fn interface_name(&self) -> &str;
    fn interface_index(&self) -> i32;
    fn framing(&self) -> LinkFraming;
    fn role(&self) -> InterfaceRole;
    /// `closing`: a Close was started; a partly closed attachment must finish closing.
    fn closing(&self) -> bool;
}

impl<F, L> AttachmentView for OwnedAttachment<F, L> {
    fn interface_name(&self) -> &str {
        &self.attachment.interface_name
    }
    fn interface_index(&self) -> i32 {
        self.attachment.interface_index
    }
    fn framing(&self) -> LinkFraming {
        self.attachment.framing
    }
    fn role(&self) -> InterfaceRole {
        self.attachment.role
    }
    fn closing(&self) -> bool {
        self.closing
    }
}

/// The backend's host-address update (`TCBackend.UpdateHostAddresses`).
pub trait HostAddressBackend {
    fn update_host_addresses(&mut self, host: &[IpAddr]) -> Result<(), TcError>;
}

/// The isolated delivery link as reconcile / repair use it (`tcDeliveryLink`).
pub trait DeliveryOps {
    /// `replyMTU`
    fn reply_mtu(&self) -> i32;
    fn set_reply_mtu(&mut self, mtu: i32);
    /// `configureIsolatedPeer(true)`; the caller runs it inside the namespace.
    fn configure_isolated_peer(&mut self) -> Result<(), TcError>;
    /// `repair` → `repairIsolated(backend, priority)`: (changed, replace, error).
    fn repair(&mut self) -> (bool, bool, Result<(), TcError>);
}

/// The policy routing as repair uses it (`tcPolicyRouting.ensure`).
pub trait RoutingOps {
    fn ensure(&mut self) -> Result<bool, TcError>;
}

/// The kernel side of one reconcile; its attachments are `A`.
pub trait ReconcileOps<A> {
    type Lock;
    /// `linkByName`: `Ok(None)` for a link that is not there (`tcLinkNotFound`).
    fn link_by_name(&mut self, name: &str) -> Result<Option<LinkInfo>, TcError>;
    /// `filtersAttached(priority, backend)` (R17).
    fn filters_attached(&mut self, attachment: &A) -> Result<bool, TcError>;
    /// `clearStaleAttachments(priority, backend)` (R18).
    fn clear_stale_attachments(&mut self, attachment: &mut A) -> Result<(), TcError>;
    /// `updateTCInterfaceAttachment` / `restoreTCInterfaceAttachment` to `role`.
    fn update_attachment(&mut self, attachment: &mut A, role: InterfaceRole) -> Result<(), TcError>;
    /// `resetAttachment`: every filter detached; the attachment type cleared when that worked.
    fn reset_attachment(&mut self, attachment: &mut A) -> Result<(), TcError>;
    /// `acquireTCInterfaceLock(name, index)`
    fn acquire_lock(&mut self, name: &str, index: i32) -> Result<Self::Lock, TcError>;
    /// `attachInterface(name, state, lock, lockOwned)`: on failure the attachment the failed
    /// attach still owns, if any.
    fn attach(
        &mut self,
        name: &str,
        state: AttachmentState,
        lock: Self::Lock,
        lock_owned: bool,
    ) -> Result<A, (Option<A>, TcError)>;
    /// `namespace != nil`
    fn has_namespace(&self) -> bool;
    /// `isolatedReplyMTU(local, shared)`
    fn isolated_reply_mtu(&mut self, local: &str, shared: &[String]) -> Result<i32, TcError>;
    /// `inNamespace(f)`
    fn in_namespace(&mut self, f: &mut dyn FnMut() -> Result<(), TcError>) -> Result<(), TcError>;
}

/// The extra step repair needs: `createIsolatedTCDeliveryLink` (part 5).
pub trait DeliveryFactory<D> {
    fn create_delivery(&mut self) -> (Option<D>, Result<(), TcError>);
}

fn closed_plane() -> TcError {
    TcError::new(TcErrorKind::Closed, "TC eBPF data plane is closed")
}

/// R3: tc_netlink.go:309-322 `tcLinkFraming`.
pub fn tc_link_framing(name: &str, link: &LinkInfo) -> Result<LinkFraming, TcError> {
    match classify_tc_link_framing(&link.encap_type, link.hardware_addr_len) {
        TcLinkFraming::Ethernet => Ok(LinkFraming::Ethernet),
        TcLinkFraming::RawIp => Ok(LinkFraming::Raw),
        TcLinkFraming::Unsupported => Err(TcError::invalid(format!(
            "TC eBPF interface {name} has unsupported link encapsulation {}",
            link.encap_type
        ))),
    }
}

/// R3: tc_topology.go:47-87 `desiredTCAttachmentState`.
pub fn desired_tc_attachment_state(
    local: &str,
    shared: &[String],
    mut link_by_name: impl FnMut(&str) -> Result<Option<LinkInfo>, TcError>,
) -> Result<Desired, TcError> {
    let mut roles: BTreeMap<String, InterfaceRole> = BTreeMap::new();
    if !local.is_empty() {
        roles.insert(local.to_owned(), InterfaceRole { local: true, shared: false });
    }
    for name in shared {
        roles.entry(name.clone()).or_default().shared = true;
    }
    let mut desired = Desired::new();
    for (name, role) in roles {
        let link = match link_by_name(&name) {
            Ok(Some(link)) => link,
            Ok(None) => continue,
            Err(e) => return Err(e.cause(format!("find TC eBPF interface {name}"))),
        };
        let framing = tc_link_framing(&name, &link)?;
        desired.insert(name, AttachmentState { index: link.index, framing, role });
    }
    Ok(desired)
}

/// R4: `orderedTCAttachmentNames`.
pub fn ordered_tc_attachment_names(local: &str, desired: &Desired) -> Vec<String> {
    let mut names = Vec::with_capacity(desired.len());
    if !local.is_empty() && desired.contains_key(local) {
        names.push(local.to_owned());
    }
    // BTreeMap keys are already sorted
    names.extend(desired.keys().filter(|n| n.as_str() != local).cloned());
    names
}

/// R5: `tcAttachmentIndexClaimed`.
pub fn tc_attachment_index_claimed(desired: &Desired, interface_name: &str, index: i32) -> bool {
    desired.iter().any(|(name, state)| name != interface_name && state.index == index)
}

/// R5: `retainLocalAttachmentStates`.
pub fn retain_local_attachment_states<A: AttachmentView>(local: &str, desired: &mut Desired, attachments: &[A]) {
    if !local.is_empty() {
        return;
    }
    for a in attachments {
        if !a.role().local {
            continue;
        }
        let mut state = match desired.get(a.interface_name()) {
            Some(state) => *state,
            None => {
                if tc_attachment_index_claimed(desired, a.interface_name(), a.interface_index()) {
                    continue;
                }
                AttachmentState { index: a.interface_index(), framing: a.framing(), role: a.role() }
            }
        };
        state.role.local = true;
        desired.insert(a.interface_name().to_owned(), state);
    }
}

/// R9: `canStageTCLocalReplacement` (the first local wanted entry decides; any order gives the
/// same answer, see U1 above).
pub fn can_stage_tc_local_replacement<A: AttachmentView>(attachment: &A, desired: &Desired) -> bool {
    if attachment.closing() || !attachment.role().local {
        return false;
    }
    for (name, state) in desired {
        if !state.role.local {
            continue;
        }
        if state.index == attachment.interface_index() {
            return false;
        }
        return !tc_attachment_index_claimed(desired, name, attachment.interface_index());
    }
    false
}

fn position<A: AttachmentView>(attachments: &[A], name: &str) -> Option<usize> {
    attachments.iter().position(|a| a.interface_name() == name)
}

/// R8: `closeStaleTCAttachmentsLocked`. `current` names the attachments still in play; the
/// released ones leave both `current` and `attachments` straight away.
pub fn close_stale_tc_attachments<A: AttachmentView + Closable>(
    attachments: &mut Vec<A>,
    current: &mut BTreeSet<String>,
    desired: &Desired,
) -> Result<(), TcError> {
    let stale: Vec<String> = current
        .iter()
        .filter(|name| {
            let Some(i) = position(attachments, name) else { return false };
            let a = &attachments[i];
            let moved = match desired.get(name.as_str()) {
                None => true,
                Some(state) => state.index != a.interface_index() || state.framing != a.framing(),
            };
            a.closing() || (moved && !can_stage_tc_local_replacement(a, desired))
        })
        .cloned()
        .collect(); // BTreeSet order is the sorted order of :642
    let mut errs = Vec::new();
    for name in stale {
        let i = position(attachments, &name).expect("current names an attachment");
        errs.push(attachments[i].close().err());
        if attachments[i].is_closed() {
            attachments.remove(i);
            current.remove(&name);
        }
    }
    join(errs).map_or(Ok(()), Err)
}

/// R7/R20 restore helper: `backend.UpdateHostAddresses(d.hostAddresses)` after a failed change.
fn restore_host<B: HostAddressBackend>(
    backend: &mut Option<B>,
    host_changed: bool,
    host: &[IpAddr],
) -> Option<TcError> {
    if !host_changed {
        return None;
    }
    backend.as_mut().and_then(|b| b.update_host_addresses(host).err())
}

enum Picked {
    Existing(String),
    Created(usize),
}

/// R14: the `rollback` closure of `reconcile`.
fn rollback<B, R, D, A, O>(
    plane: &mut StartedPlane<B, R, D, A>,
    ops: &mut O,
    previous_roles: &BTreeMap<String, InterfaceRole>,
    created: Vec<A>,
    host_changed: bool,
    err: TcError,
) -> TcError
where
    B: HostAddressBackend,
    A: AttachmentView + Closable,
    O: ReconcileOps<A>,
{
    let mut errs = vec![Some(err)];
    for a in plane.parts.attachments.iter_mut() {
        let name = a.interface_name().to_owned();
        let Some(role) = previous_roles.get(&name).copied() else { continue };
        if a.role() == role {
            continue;
        }
        if let Err(e) = ops.reset_attachment(a) {
            errs.push(Some(e.cause(format!("reset TC eBPF interface {name}"))));
        }
        if let Err(e) = ops.update_attachment(a, role) {
            errs.push(Some(e.cause(format!("rollback TC eBPF interface {name}"))));
        }
    }
    for mut a in created.into_iter().rev() {
        errs.push(a.close().err());
        retain_retired(&mut plane.parts.retired_attachments, a, |a| a.is_closed());
    }
    errs.push(restore_host(&mut plane.parts.backend, host_changed, &plane.host_addresses));
    join(errs).expect("the cause is present")
}

/// R1-R16: `tcDataPlane.reconcile`.
pub fn reconcile<B, R, D, A, O>(
    plane: &mut StartedPlane<B, R, D, A>,
    ops: &mut O,
    local: &str,
    shared: &[String],
    host: &[IpAddr],
) -> Result<(), TcError>
where
    B: DataPlaneBackend + HostAddressBackend,
    R: Closable,
    D: Closable + DeliveryOps,
    A: AttachmentView + Closable,
    O: ReconcileOps<A>,
{
    if plane.parts.backend.is_none() || plane.parts.closing {
        return Err(closed_plane());
    }
    plane.parts.close_retired_result()?;
    // prepareTCReconcilePlan (:190-208)
    let mut desired = desired_tc_attachment_state(local, shared, |n| ops.link_by_name(n))?;
    retain_local_attachment_states(local, &mut desired, &plane.parts.attachments);
    let mut current: BTreeSet<String> = plane.parts.attachments.iter().map(|a| a.interface_name().to_owned()).collect();
    let previous_roles: BTreeMap<String, InterfaceRole> =
        plane.parts.attachments.iter().map(|a| (a.interface_name().to_owned(), a.role())).collect();
    let names = ordered_tc_attachment_names(local, &desired);
    let host_changed = plane.host_addresses != host;

    if ops.has_namespace() {
        let mtu = ops.isolated_reply_mtu(local, shared)?;
        if let Some(d) = plane.parts.delivery.as_mut() {
            if d.reply_mtu() != mtu {
                d.set_reply_mtu(mtu);
                ops.in_namespace(&mut || d.configure_isolated_peer())?;
            }
        }
        plane.reply_mtu = mtu;
    }
    if host_changed {
        plane.parts.backend.as_mut().expect("checked above").update_host_addresses(host)?;
    }
    if let Err(e) = close_stale_tc_attachments(&mut plane.parts.attachments, &mut current, &desired) {
        let restore = restore_host(&mut plane.parts.backend, host_changed, &plane.host_addresses);
        return Err(join([Some(e), restore]).expect("present"));
    }

    let mut picked: Vec<Picked> = Vec::with_capacity(names.len());
    let mut created: Vec<A> = Vec::new();
    for name in &names {
        let state = desired[name];
        let previous = if current.contains(name) { position(&plane.parts.attachments, name) } else { None };
        if let Some(i) = previous {
            let a = &plane.parts.attachments[i];
            if a.interface_index() == state.index && a.framing() == state.framing && a.role() == state.role {
                match ops.filters_attached(&plane.parts.attachments[i]) {
                    Err(e) => {
                        let e = e.cause(format!("inspect TC eBPF interface {name}"));
                        return Err(rollback(plane, ops, &previous_roles, created, host_changed, e));
                    }
                    Ok(true) => {
                        picked.push(Picked::Existing(name.clone()));
                        current.remove(name);
                        continue;
                    }
                    Ok(false) => {}
                }
                if let Err(e) = ops.clear_stale_attachments(&mut plane.parts.attachments[i]) {
                    let e = e.cause(format!("inspect TC eBPF interface {name} for stale attachments"));
                    return Err(rollback(plane, ops, &previous_roles, created, host_changed, e));
                }
            }
            let a = &plane.parts.attachments[i];
            if a.interface_index() == state.index && a.framing() == state.framing {
                let a = &mut plane.parts.attachments[i];
                if let Err(e) = ops.update_attachment(a, state.role) {
                    let mut errs = vec![Some(e)];
                    if let Err(e) = ops.reset_attachment(a) {
                        errs.push(Some(e.cause(format!("reset TC eBPF interface {name}"))));
                    }
                    let role = previous_roles.get(name).copied().unwrap_or_default();
                    if let Err(e) = ops.update_attachment(a, role) {
                        errs.push(Some(e.cause(format!("restore TC eBPF interface {name}"))));
                    }
                    let e = join(errs).expect("present").cause(format!("update TC eBPF interface {name}"));
                    return Err(rollback(plane, ops, &previous_roles, created, host_changed, e));
                }
                picked.push(Picked::Existing(name.clone()));
                current.remove(name);
                continue;
            }
        }
        let lock = match ops.acquire_lock(name, state.index) {
            Ok(lock) => lock,
            Err(e) => {
                let e = e.cause(format!("lock TC eBPF interface {name}"));
                return Err(rollback(plane, ops, &previous_roles, created, host_changed, e));
            }
        };
        match ops.attach(name, state, lock, true) {
            Ok(a) => {
                created.push(a);
                picked.push(Picked::Created(created.len() - 1));
                // a staged previous local attachment stays in `current` for the commit below
                if previous.is_none() {
                    current.remove(name);
                }
            }
            Err((partial, e)) => {
                created.extend(partial);
                let e = e.cause(format!("attach TC eBPF interface {name}"));
                return Err(rollback(plane, ops, &previous_roles, created, host_changed, e));
            }
        }
    }

    // commit (:161-176)
    let mut old: Vec<Option<A>> = std::mem::take(&mut plane.parts.attachments).into_iter().map(Some).collect();
    let take_old = |old: &mut Vec<Option<A>>, name: &str| {
        old.iter_mut().find(|a| a.as_ref().is_some_and(|a| a.interface_name() == name)).and_then(Option::take)
    };
    let mut errs = Vec::new();
    for name in &current {
        if let Some(mut a) = take_old(&mut old, name) {
            errs.push(a.close().err());
            retain_retired(&mut plane.parts.retired_attachments, a, |a| a.is_closed());
        }
    }
    let mut created: Vec<Option<A>> = created.into_iter().map(Some).collect();
    for p in picked {
        let a = match p {
            Picked::Existing(name) => take_old(&mut old, &name),
            Picked::Created(i) => created[i].take(),
        };
        plane.parts.attachments.extend(a);
    }
    debug_assert!(old.iter().all(Option::is_none), "every attachment was picked or closed");
    if !local.is_empty() {
        plane.local_interface = local.to_owned();
    }
    plane.shared_interfaces = shared.to_vec();
    plane.host_addresses = host.to_vec();
    join(errs).map_or(Ok(()), Err)
}

/// R20: `updateHostAddresses`.
pub fn update_host_addresses<B, R, D, A>(plane: &mut StartedPlane<B, R, D, A>, host: &[IpAddr]) -> Result<(), TcError>
where
    B: HostAddressBackend,
{
    if plane.host_addresses == host {
        return Ok(());
    }
    // a nil *TCBackend answers errBackendClosed (internal/core/tc.go:1198-1201, review §59.2)
    match plane.parts.backend.as_mut() {
        Some(b) => b.update_host_addresses(host)?,
        None => return Err(TcError::closed()),
    }
    plane.host_addresses = host.to_vec();
    Ok(())
}

/// R21: `repairInfrastructure`: whether anything changed, and the joined errors.
pub fn repair_infrastructure<B, R, D, A, O>(
    plane: &mut StartedPlane<B, R, D, A>,
    ops: &mut O,
) -> (bool, Result<(), TcError>)
where
    B: DataPlaneBackend,
    R: Closable + RoutingOps,
    D: Closable + DeliveryOps,
    A: Closable,
    O: ReconcileOps<A> + DeliveryFactory<D>,
{
    if plane.parts.backend.is_none() || plane.parts.closing {
        return (false, Err(closed_plane()));
    }
    if let Err(e) = plane.parts.close_retired_result() {
        return (false, Err(e));
    }
    let mut routing_changed = false;
    let routing = &mut plane.parts.routing;
    let routing_err = ops
        .in_namespace(&mut || {
            // a nil *tcPolicyRouting answers this (tc_routing.go:126-129, review §59.2)
            match routing.as_mut() {
                Some(r) => {
                    routing_changed = r.ensure()?;
                    Ok(())
                }
                None => Err(TcError::kernel("TC eBPF policy routing is unavailable")),
            }
        })
        .err();
    let with = |e: Option<TcError>| join([routing_err.clone(), e]).map_or(Ok(()), Err);
    if plane.parts.delivery.is_none() {
        return (routing_changed, with(None));
    }
    if ops.has_namespace() {
        let (local, shared) = (plane.local_interface.clone(), plane.shared_interfaces.clone());
        match ops.isolated_reply_mtu(&local, &shared) {
            Ok(mtu) => {
                plane.reply_mtu = mtu;
                plane.parts.delivery.as_mut().expect("checked").set_reply_mtu(mtu);
            }
            Err(e) => return (routing_changed, with(Some(e))),
        }
    }
    let (delivery_changed, replace, result) = plane.parts.delivery.as_mut().expect("checked").repair();
    let changed = routing_changed || delivery_changed;
    if let Err(e) = result {
        return (changed, with(Some(e)));
    }
    if !replace {
        return (changed, with(None));
    }
    let (delivery, result) = ops.create_delivery();
    if let Err(e) = result {
        if let Some(d) = delivery {
            retain_retired(&mut plane.parts.retired_deliveries, d, |d| d.is_closed());
        }
        return (changed, with(Some(e.cause("restore TC eBPF delivery link"))));
    }
    // Go assigns whatever came back, nil included, and closes the previous link (:588-596,
    // review §59.2); a created link always comes back with success
    let mut previous = std::mem::replace(&mut plane.parts.delivery, delivery).expect("checked");
    if let Err(e) = previous.close() {
        retain_retired(&mut plane.parts.retired_deliveries, previous, |d| d.is_closed());
        return (true, with(Some(e.cause("remove stale TC eBPF delivery link"))));
    }
    (true, with(None))
}

/// The kernel queries of the clsact health check, beside [`TcLinkOps`].
pub trait TcFilterQuery: TcLinkOps {
    /// `netlink.LinkByName`: `Ok(None)` for "link not found".
    fn link_lookup(&mut self, name: &str) -> Result<Option<LinkInfo>, TcError>;
    /// R19: `tcFilterAttached(link, parent, name, handle, priority)`.
    fn filter_attached(
        &mut self,
        ifindex: i32,
        parent: u32,
        name: &str,
        handle: u16,
        priority: u16,
    ) -> Result<bool, TcError>;
}

fn role_filters(role: InterfaceRole, icmp: bool) -> Vec<(TcFilterRole, &'static str)> {
    let mut v = Vec::new();
    if role.local {
        v.push((TcFilterRole::Local, "inspect TC local egress filter on interface"));
        if icmp {
            v.push((TcFilterRole::LocalIcmp, "inspect icmp_echo_reply local egress filter on interface"));
        }
    }
    if role.shared {
        v.push((TcFilterRole::Shared, "inspect TC shared ingress filter on interface"));
        if icmp {
            v.push((TcFilterRole::SharedIcmp, "inspect icmp_echo_reply shared ingress filter on interface"));
        }
    }
    v
}

/// R17/R18: the live link at the attachment's index, `None` when gone or renumbered.
fn live_index<O: TcFilterQuery + ?Sized, F>(ops: &mut O, a: &InterfaceAttachment<F>) -> Result<Option<i32>, TcError> {
    Ok(ops.link_lookup(&a.interface_name)?.map(|l| l.index).filter(|&i| i == a.interface_index))
}

/// R17: `filtersAttached` for a clsact attachment; `icmp` is `backend.ICMPEchoReplyEnabled()`.
pub fn filters_attached<O: TcFilterQuery + ?Sized, F>(
    ops: &mut O,
    a: &InterfaceAttachment<F>,
    priority: u16,
    icmp: bool,
) -> Result<bool, TcError> {
    let Some(index) = live_index(ops, a)? else { return Ok(false) };
    if a.attachment_type != Some(AttachmentType::Clsact) {
        return Ok(false);
    }
    for (role, what) in role_filters(a.role, icmp) {
        let id = tc_slot_filter(a.slot, 0, role);
        let attached = ops
            .filter_attached(index, id.parent, &id.name, id.handle, priority)
            .map_err(|e| e.cause(format!("{what} {}", a.interface_name)))?;
        if !attached {
            return Ok(false);
        }
    }
    Ok(true)
}

/// R18: `clearStaleAttachments` for a clsact attachment.
pub fn clear_stale_attachments<O: TcFilterQuery + ?Sized>(
    ops: &mut O,
    a: &mut InterfaceAttachment<O::Filter>,
    priority: u16,
    icmp: bool,
) -> Result<(), TcError> {
    let Some(index) = live_index(ops, a)? else { return Ok(()) };
    if a.attachment_type != Some(AttachmentType::Clsact) {
        return Ok(());
    }
    for (role, what) in role_filters(a.role, icmp) {
        let slot = match role {
            TcFilterRole::Local => &mut a.local,
            TcFilterRole::LocalIcmp => &mut a.local_icmp,
            TcFilterRole::Shared => &mut a.shared,
            _ => &mut a.shared_icmp,
        };
        if slot.is_none() {
            continue;
        }
        let id = tc_slot_filter(a.slot, 0, role);
        let attached = ops
            .filter_attached(index, id.parent, &id.name, id.handle, priority)
            .map_err(|e| e.cause(format!("{what} {}", a.interface_name)))?;
        if !attached {
            *slot = None;
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "dataplane_reconcile_tests.rs"]
mod tests;
