//! The shared packet-rewrite data plane (B6 B3, part 1): the interface attachments of the shared
//! rewrite programs, their reconcile, read-only health check, close, diagnostics and the
//! route_localnet setting they need.
//!
//! sing-ebpf @57b271b `runtime/shared_rewrite_dataplane.go` (852 lines). The kernel side (link
//! lookup, clsact filters, interface lock, route_localnet lease) is behind
//! [`SharedRewriteKernel`] and the loaded backend behind [`SharedRewriteBackendOps`]; the
//! production implementations and the start wiring (K2/K3/K10) follow in later parts.
//!
//! Behaviour list (one test each, in `shared_dataplane_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | D1 | the interface lock is shared by holders: share adds one, only the last holder's Close closes the slot, a failed slot close keeps the holder; Index of no lock is 0 | shared_rewrite_dataplane.go:45-82 |
//! | D2 | a replacement takes the lowest of 16 filter generations that neither the previous attachment nor an open retired one of the same index and slot uses; none free is `every filter generation of interface <n> is held by an attachment that could not detach` | :85-102 |
//! | D3 | the retired queue keeps at most 16, dropping the oldest; a closed attachment is not retained | :117-127 |
//! | D4 | callbacks are queued under the lock and dispatched after it, in order; a missing hook is skipped | :129-182, :229-234 |
//! | D5 | reconcile of a closed runtime is `shared packet-rewrite runtime is closed` and dispatches nothing | :235-237 |
//! | D6 | desired interfaces: a missing link is skipped, another lookup error is `find shared packet-rewrite interface <n>: <e>`, the framing error is returned as is, a non-Ethernet link is `shared packet-rewrite interface <n> must use Ethernet framing` | :251-267 |
//! | D7 | the backend is prepared only when an interface is wanted and none exists: no factory is `shared packet-rewrite backend factory is unavailable`, a failure `initialize shared packet-rewrite backend: <e>` | :269-282 |
//! | D8 | changed host addresses are pushed to the backend: `update shared packet-rewrite host addresses: <e>`, joined with the close of a backend made in this call | :283-294 |
//! | D9 | an attachment on the same index keeps its place after route_localnet is repaired (`repair route_localnet for <n>: <e>`) and its filters are found (`inspect shared packet-rewrite attachment on <n>: <e>`) | :325-339 |
//! | D10 | otherwise a new attachment: on the same index under the previous lock with a free generation (`replace shared packet-rewrite interface <n>: <e>`), an attach error is `attach shared packet-rewrite interface <n>: <e>` | :340-358 |
//! | D11 | enable / disable when "any interface attached" changes; the error goes to the rollback as is | :364-376 |
//! | D12 | rollback: created attachments closed newest first (open ones retained), host addresses restored (`rollback shared packet-rewrite host addresses: <e>`), a new backend closed unless a retired attachment still uses it, then kept | :303-323 |
//! | D13 | the replaced and removed attachments are detached after the commit point: a replacement on the same index takes over the route_localnet lease; a detach error is `detach shared packet-rewrite interface <n>: <e>`, the attachment retained, the reconcile still commits | :378-405 |
//! | D14 | commit: backend, attachments, host addresses, enabled; the first enabled commit queues Ready with the sorted `name(type)` descriptions; any change queues PurgeUserspaceFlow on every return after it; retired attachments are retried last and their errors joined | :238-249, :407-416 |
//! | D15 | detach: the backend's flows on the interface index are purged (proxy capacity as limit), a failure is queued as WarnFlowPurge, then the attachment is closed | :496-503 |
//! | D16 | healthCheck: closed or retired work is unhealthy; lookup and framing errors as reconcile but a non-Ethernet link is just unhealthy; enabled / count / backend usable / host addresses / index / route_localnet "1" (missing is unhealthy) / filters | :436-494 |
//! | D17 | an attachment is healthy when its ingress and egress filters, and the ICMP filter only while ICMP echo reply is enabled, are attached | :731-753 |
//! | D18 | attach (clsact): the lock is shared from the replaced attachment or acquired (its error as is); filter names / handles from the slot and generation (rewrite roles); route_localnet claimed; clsact ensured; egress, ingress, then ICMP (when enabled) filters; selection verified `clsact` at `attach`; any failure closes the attachment and is joined with that close | :627-729 |
//! | D19 | attachment Close: links / filters detached; while any is left the error is returned and nothing else released; then the route_localnet lease, then the lock; IsClosed when nothing is held | :754-798 |
//! | D20 | Close: disable if enabled, detach every attachment (closed ones dropped), retry retired; with anything left the runtime stays open; otherwise the backend closes and the runtime is closed once the backend is | :562-609 |
//! | D21 | attachment descriptions `name(type)` sorted; diagnostics sorted by name: role shared, framing ethernet, the attachment and framing selections, ICMP echo reply when an ICMP filter exists, slot | :505-560 |
//! | D22 | route_localnet: ensure reads, writes 1 over 0 (changed), keeps 1, refuses other values; restore writes 0 over 1, ignores a missing file | :800-845 |
//! | D23 | backend state: none built yet is neither closed nor rebuild-required | :847-852 |
//!
//! Divergences (推断):
//! - TCX is not done (decision of the plan, "TCX 不做"): the TCX branch (:657-693) is never taken,
//!   so every attachment is clsact, as on a kernel where TCX is known unavailable; no
//!   `tcx_attach_unavailable` fallback attempt is recorded.
//! - D22: an OS error's text is Rust's `io::Error` text, not Go's `*PathError` text.
//! - The callbacks are dispatched before the method returns, after the plane's own work, which is
//!   when Go dispatches them (after `Unlock`); the plane itself is `&mut self` here.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use core_ebpf_config::runtime_diagnostics::{EbpfAttachmentDiagnostics, EbpfBackendSelection};
use core_ebpf_config::tc_cleanup::{tc_slot_filter, TcFilterIdentity, TcFilterRole};

use crate::attach::{FilterSpec, LinkFraming};
use crate::dataplane_attach::InterfaceLock;
use crate::dataplane_reconcile::{tc_link_framing, TcFilterQuery};
use crate::error::join;
use crate::interface_lock::{HANDLE_MIN_EGRESS, HANDLE_MIN_INGRESS};
use crate::interfaces::SharedDataPlaneOps;
use crate::{TcError, TcErrorKind};

/// tc_netlink.go:89 `tcFilterGenerations`
pub const TC_FILTER_GENERATIONS: usize = 16;
/// :117 `maxRetiredSharedRewriteAttachments`
pub const MAX_RETIRED_SHARED_REWRITE_ATTACHMENTS: usize = 16;

/// The loaded shared backend as the data plane uses it (`*core.SharedPacketRewriteBackend`).
pub trait SharedRewriteBackendOps {
    fn update_host_addresses(&mut self, host: &[IpAddr]) -> Result<(), TcError>;
    fn enable(&mut self) -> Result<(), TcError>;
    fn disable(&mut self) -> Result<(), TcError>;
    fn close(&mut self) -> Result<(), TcError>;
    fn is_closed(&self) -> bool;
    fn requires_rebuild(&self) -> bool;
    fn icmp_echo_reply_enabled(&self) -> bool;
    /// `PurgeInterfaceFlows(ifindex, limit)` (its counts are not used here).
    fn purge_interface_flows(&mut self, ifindex: u32, limit: u32) -> Result<(), TcError>;
    /// `MapCapacity().Proxy`
    fn proxy_capacity(&self) -> u32;
    fn ingress_program_fd(&self) -> i32;
    fn egress_program_fd(&self) -> i32;
    /// `ICMPEchoSharedReplyProgramFD(Ethernet)`
    fn icmp_program_fd(&self) -> i32;
    /// The backend as the shared listeners use it (`*SharedPacketRewriteBackend`'s LookupFlow /
    /// ReleaseFlow); `None` for a backend the listeners cannot reach.
    fn flow_backend(&self) -> Option<std::sync::Arc<dyn crate::shared_backend_ops::SharedFlowBackend>> {
        None
    }
    /// SH1 ([`crate::owner_resources`]): runtime_resources.go:111-122 `RuntimeResources`; a
    /// backend without kernel objects to report (the test doubles) reports nothing.
    fn runtime_resources(&self) -> crate::runtime_resources::RuntimeResources {
        Default::default()
    }
}

/// `SharedPacketRewriteHooks` (api.go:289-294). `prepare_backend` returning `None` is a missing
/// factory; the other hooks default to nothing, like a nil hook.
pub trait SharedRewriteHooks<B> {
    fn prepare_backend(&mut self) -> Option<Result<B, TcError>>;
    fn purge_userspace_flow(&mut self) {}
    fn ready(&mut self, _attachments: Vec<String>) {}
    fn warn_flow_purge(&mut self, _interface_name: &str, _err: &TcError) {}
}

/// The kernel side of the shared attachments, beside the clsact filter queries.
pub trait SharedRewriteKernel: TcFilterQuery {
    type Lock: InterfaceLock;
    /// The route_localnet lease (`*ownership.InstanceLease`).
    type Lease;
    /// `acquireTCInterfaceLock(name, index)`
    fn acquire_lock(&mut self, name: &str, index: i32) -> Result<Self::Lock, TcError>;
    /// sysctl_lease.go:102 `claimSharedRewriteLocalnet`
    fn claim_localnet(&mut self, name: &str, lease: &mut Option<Self::Lease>) -> Result<(), TcError>;
    /// sysctl_lease.go:153 `releaseSharedRewriteLocalnet`: the lease is `None` afterwards on success.
    fn release_localnet(&mut self, name: &str, lease: &mut Option<Self::Lease>) -> Result<(), TcError>;
    /// The interface's route_localnet, trimmed; `Ok(None)` when the file does not exist.
    fn read_localnet(&mut self, name: &str) -> Result<Option<String>, TcError>;
}

struct Holders<L> {
    lock: L,
    count: usize,
}

/// D1: `sharedTCInterfaceLock`.
pub struct SharedSlotLock<L> {
    holders: Option<Arc<Mutex<Holders<L>>>>,
    slot: usize,
}

impl<L: InterfaceLock> SharedSlotLock<L> {
    pub fn new(lock: L) -> Self {
        let slot = lock.slot();
        Self { holders: Some(Arc::new(Mutex::new(Holders { lock, count: 1 }))), slot }
    }

    /// `share`
    pub fn share(&self) -> Self {
        let holders = self.holders.as_ref().map(|h| {
            h.lock().expect("lock holders").count += 1;
            h.clone()
        });
        Self { holders, slot: self.slot }
    }

    /// `Index`
    pub fn index(&self) -> usize {
        if self.holders.is_none() {
            0
        } else {
            self.slot
        }
    }

    pub fn is_held(&self) -> bool {
        self.holders.is_some()
    }

    /// `Close`
    pub fn close(&mut self) -> Result<(), TcError> {
        let Some(h) = self.holders.as_ref() else {
            return Ok(());
        };
        {
            let mut holders = h.lock().expect("lock holders");
            if holders.count == 1 {
                holders.lock.close()?;
            }
            holders.count -= 1;
        }
        self.holders = None;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn holder_count(&self) -> usize {
        self.holders.as_ref().map_or(0, |h| h.lock().expect("lock holders").count)
    }
}

/// `sharedRewriteAttachment` (clsact only).
pub struct SharedRewriteAttachment<F, L, Le> {
    pub selection: EbpfBackendSelection,
    pub interface_name: String,
    pub interface_index: i32,
    pub slot: usize,
    pub generation: usize,
    pub lock: Option<SharedSlotLock<L>>,
    pub ingress: TcFilterIdentity,
    pub egress: TcFilterIdentity,
    pub icmp: TcFilterIdentity,
    pub ingress_filter: Option<F>,
    pub egress_filter: Option<F>,
    pub icmp_filter: Option<F>,
    pub localnet: Option<Le>,
    pub attachment_type: String,
}

impl<F, L: InterfaceLock, Le> SharedRewriteAttachment<F, L, Le> {
    fn new(interface_name: &str, interface_index: i32) -> Self {
        let empty = TcFilterIdentity { parent: 0, name: String::new(), handle: 0 };
        Self {
            selection: EbpfBackendSelection {
                requested: "tcx".into(),
                probed: "unknown".into(),
                stage: "attach".into(),
                ..Default::default()
            },
            interface_name: interface_name.to_string(),
            interface_index,
            slot: 0,
            generation: 0,
            lock: None,
            ingress: empty.clone(),
            egress: empty.clone(),
            icmp: empty,
            ingress_filter: None,
            egress_filter: None,
            icmp_filter: None,
            localnet: None,
            attachment_type: String::new(),
        }
    }

    /// D19: `IsClosed`.
    pub fn is_closed(&self) -> bool {
        self.ingress_filter.is_none()
            && self.egress_filter.is_none()
            && self.icmp_filter.is_none()
            && self.localnet.is_none()
            && self.lock.is_none()
    }

    /// D19: `Close`.
    pub fn close<K>(&mut self, k: &mut K) -> Result<(), TcError>
    where
        K: SharedRewriteKernel<Filter = F, Lock = L, Lease = Le> + ?Sized,
    {
        let mut errs = Vec::new();
        for slot in [&mut self.ingress_filter, &mut self.egress_filter, &mut self.icmp_filter] {
            if let Some(f) = slot.as_ref() {
                match k.detach_filter(f) {
                    Ok(()) => *slot = None,
                    Err(e) => errs.push(Some(e)),
                }
            }
        }
        let filters = join(errs);
        if self.ingress_filter.is_some() || self.egress_filter.is_some() || self.icmp_filter.is_some() {
            return filters.map_or(Ok(()), Err);
        }
        if let Err(e) = k.release_localnet(&self.interface_name, &mut self.localnet) {
            return Err(join([filters, Some(e)]).expect("present"));
        }
        let mut lock_err = None;
        if let Some(lock) = self.lock.as_mut() {
            match lock.close() {
                Ok(()) => self.lock = None,
                Err(e) => lock_err = Some(e),
            }
        }
        join([filters, lock_err]).map_or(Ok(()), Err)
    }

    /// D17: `healthy` (clsact half).
    pub fn healthy<K>(&self, k: &mut K, priority: u16, icmp_echo_reply_enabled: bool) -> Result<bool, TcError>
    where
        K: SharedRewriteKernel<Filter = F, Lock = L, Lease = Le> + ?Sized,
    {
        let i = self.interface_index;
        if !k.filter_attached(i, HANDLE_MIN_INGRESS, &self.ingress.name, self.ingress.handle, priority)? {
            return Ok(false);
        }
        let egress = k.filter_attached(i, HANDLE_MIN_EGRESS, &self.egress.name, self.egress.handle, priority)?;
        if !egress || !icmp_echo_reply_enabled {
            return Ok(egress);
        }
        k.filter_attached(i, HANDLE_MIN_INGRESS, &self.icmp.name, self.icmp.handle, priority)
    }
}

/// D18: `sharedRewriteAttachmentOptions`.
pub struct AttachOptions<'a, L> {
    pub lock: Option<&'a SharedSlotLock<L>>,
    pub generation: usize,
}

type Attachment<K> = SharedRewriteAttachment<
    <K as crate::attach::TcLinkOps>::Filter,
    <K as SharedRewriteKernel>::Lock,
    <K as SharedRewriteKernel>::Lease,
>;

/// D18: `attachSharedRewriteInterfaceWithOptions` (clsact path).
pub fn attach_shared_rewrite_interface<K, B>(
    k: &mut K,
    name: &str,
    index: i32,
    backend: &B,
    priority: u16,
    options: AttachOptions<'_, K::Lock>,
) -> Result<Attachment<K>, TcError>
where
    K: SharedRewriteKernel + ?Sized,
    B: SharedRewriteBackendOps + ?Sized,
{
    let mut a: Attachment<K> = SharedRewriteAttachment::new(name, index);
    let lock = match options.lock {
        Some(l) => {
            a.generation = options.generation;
            l.share()
        }
        None => SharedSlotLock::new(k.acquire_lock(name, index)?),
    };
    a.slot = lock.index();
    a.lock = Some(lock);
    a.ingress = tc_slot_filter(a.slot, a.generation, TcFilterRole::RewriteIngress);
    a.egress = tc_slot_filter(a.slot, a.generation, TcFilterRole::RewriteEgress);
    a.icmp = tc_slot_filter(a.slot, a.generation, TcFilterRole::RewriteIcmp);
    let r = (|| {
        k.claim_localnet(name, &mut a.localnet)?;
        k.ensure_clsact(index)?;
        let spec = |id: &TcFilterIdentity, parent: u32, fd: i32| FilterSpec {
            parent,
            name: id.name.clone(),
            handle: id.handle,
            priority,
            program_fd: fd,
        };
        a.egress_filter =
            Some(k.attach_filter(index, &spec(&a.egress, HANDLE_MIN_EGRESS, backend.egress_program_fd()))?);
        a.ingress_filter =
            Some(k.attach_filter(index, &spec(&a.ingress, HANDLE_MIN_INGRESS, backend.ingress_program_fd()))?);
        if backend.icmp_echo_reply_enabled() {
            a.icmp_filter =
                Some(k.attach_filter(index, &spec(&a.icmp, HANDLE_MIN_INGRESS, backend.icmp_program_fd()))?);
        }
        Ok::<(), TcError>(())
    })();
    if let Err(e) = r {
        let close = a.close(k).err();
        return Err(join([Some(e), close]).expect("present"));
    }
    a.attachment_type = "clsact".into();
    a.selection.selected = "clsact".into();
    a.selection.stage = "attach".into();
    a.selection.verified = true;
    Ok(a)
}

#[derive(Debug, Clone, PartialEq)]
enum Event {
    Purge,
    Ready(Vec<String>),
    WarnFlowPurge(String, TcError),
}

/// D4: `sharedRewriteCallbackEvents.dispatch`.
fn dispatch<B>(events: Vec<Event>, hooks: &mut dyn SharedRewriteHooks<B>) {
    for e in events {
        match e {
            Event::Purge => hooks.purge_userspace_flow(),
            Event::Ready(a) => hooks.ready(a),
            Event::WarnFlowPurge(n, err) => hooks.warn_flow_purge(&n, &err),
        }
    }
}

/// `sharedRewriteDataPlane`.
pub struct SharedRewriteDataPlane<B, F, L, Le> {
    pub hooks: Box<dyn SharedRewriteHooks<B> + Send>,
    pub backend: Option<B>,
    pub attachments: BTreeMap<String, SharedRewriteAttachment<F, L, Le>>,
    pub retired: Vec<SharedRewriteAttachment<F, L, Le>>,
    pub host_addresses: Vec<IpAddr>,
    pub priority: u16,
    pub enabled: bool,
    pub ready: bool,
    pub closed: bool,
}

fn rewrite_closed() -> TcError {
    TcError::new(TcErrorKind::Closed, "shared packet-rewrite runtime is closed")
}

impl<B: SharedRewriteBackendOps, F, L: InterfaceLock, Le> SharedRewriteDataPlane<B, F, L, Le> {
    /// `newSharedRewriteDataPlane`
    pub fn new(hooks: Box<dyn SharedRewriteHooks<B> + Send>, priority: u16) -> Self {
        Self {
            hooks,
            backend: None,
            attachments: BTreeMap::new(),
            retired: Vec::new(),
            host_addresses: Vec::new(),
            priority,
            enabled: false,
            ready: false,
            closed: false,
        }
    }

    /// D3: `retainRetiredAttachment`.
    pub fn retain_retired(&mut self, a: SharedRewriteAttachment<F, L, Le>) {
        if a.is_closed() {
            return;
        }
        if self.retired.len() >= MAX_RETIRED_SHARED_REWRITE_ATTACHMENTS {
            self.retired.remove(0);
        }
        self.retired.push(a);
    }

    /// D2: `replacementGenerationLocked`.
    pub fn replacement_generation(&self, previous: &SharedRewriteAttachment<F, L, Le>) -> Result<usize, TcError> {
        let mut used = [false; TC_FILTER_GENERATIONS];
        used[previous.generation] = true;
        for r in &self.retired {
            if r.interface_index == previous.interface_index && r.slot == previous.slot && !r.is_closed() {
                used[r.generation] = true;
            }
        }
        used.iter().position(|u| !u).ok_or_else(|| {
            TcError::invalid(format!(
                "every filter generation of interface {} is held by an attachment that could not detach",
                previous.interface_name
            ))
        })
    }

    /// D15: `detachLocked`.
    fn detach<K>(
        backend: Option<&mut B>,
        k: &mut K,
        a: &mut SharedRewriteAttachment<F, L, Le>,
        events: &mut Vec<Event>,
    ) -> Result<(), TcError>
    where
        K: SharedRewriteKernel<Filter = F, Lock = L, Lease = Le> + ?Sized,
    {
        if let Some(b) = backend {
            let cap = b.proxy_capacity();
            if let Err(e) = b.purge_interface_flows(a.interface_index as u32, cap) {
                events.push(Event::WarnFlowPurge(a.interface_name.clone(), e));
            }
        }
        a.close(k)
    }

    /// D14: `closeRetiredLocked` + `openSharedRewriteAttachments`.
    fn close_retired<K>(&mut self, k: &mut K, events: &mut Vec<Event>) -> Option<TcError>
    where
        K: SharedRewriteKernel<Filter = F, Lock = L, Lease = Le> + ?Sized,
    {
        let mut errs = Vec::new();
        let mut retired = std::mem::take(&mut self.retired);
        for a in retired.iter_mut() {
            errs.push(Self::detach(self.backend.as_mut(), k, a, events).err());
        }
        retired.retain(|a| !a.is_closed());
        self.retired = retired;
        join(errs)
    }

    /// D21: `attachmentDescriptionsLocked`.
    pub fn attachment_descriptions(&self) -> Vec<String> {
        let mut d: Vec<String> =
            self.attachments.values().map(|a| format!("{}({})", a.interface_name, a.attachment_type)).collect();
        d.sort();
        d
    }

    /// D21: `attachmentDiagnostics`.
    pub fn attachment_diagnostics(&self) -> Vec<EbpfAttachmentDiagnostics> {
        let mut out: Vec<EbpfAttachmentDiagnostics> = self
            .attachments
            .values()
            .map(|a| {
                let mut selections = BTreeMap::new();
                selections.insert("attachment".to_string(), a.selection.clone());
                selections.insert(
                    "framing".to_string(),
                    EbpfBackendSelection {
                        requested: "ethernet".into(),
                        probed: "unknown".into(),
                        verified: true,
                        selected: "ethernet".into(),
                        stage: "interface_classification".into(),
                        ..Default::default()
                    },
                );
                EbpfAttachmentDiagnostics {
                    selections,
                    interface_name: a.interface_name.clone(),
                    interface_index: i64::from(a.interface_index),
                    role: "shared".into(),
                    framing: "ethernet".into(),
                    mechanism: a.attachment_type.clone(),
                    icmp_echo_reply: a.icmp_filter.is_some(),
                    slot: a.slot as i64,
                }
            })
            .collect();
        out.sort_by(|a, b| a.interface_name.cmp(&b.interface_name));
        out
    }

    /// `isEnabled`
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// D23: `backendStateLocked`: `(closed, requires_rebuild)`.
    pub fn backend_state(&self) -> (bool, bool) {
        match &self.backend {
            None => (false, false),
            Some(b) => (b.is_closed(), b.requires_rebuild()),
        }
    }

    /// D5-D14: `reconcile`.
    pub fn reconcile<K>(&mut self, k: &mut K, names: &[String], host: &[IpAddr]) -> Result<(), TcError>
    where
        K: SharedRewriteKernel<Filter = F, Lock = L, Lease = Le> + ?Sized,
    {
        if self.closed {
            return Err(rewrite_closed());
        }
        let mut events = Vec::new();
        let mut changed = false;
        let r = self.reconcile_body(k, names, host, &mut events, &mut changed);
        if changed {
            events.push(Event::Purge);
        }
        let retired = self.close_retired(k, &mut events);
        let r = join([r.err(), retired]);
        dispatch(events, self.hooks.as_mut());
        r.map_or(Ok(()), Err)
    }

    fn reconcile_body<K>(
        &mut self,
        k: &mut K,
        names: &[String],
        host: &[IpAddr],
        events: &mut Vec<Event>,
        changed: &mut bool,
    ) -> Result<(), TcError>
    where
        K: SharedRewriteKernel<Filter = F, Lock = L, Lease = Le> + ?Sized,
    {
        // D6
        let mut desired: BTreeMap<String, i32> = BTreeMap::new();
        for name in names {
            let link = match k.link_lookup(name) {
                Ok(None) => continue,
                Ok(Some(l)) => l,
                Err(e) => return Err(e.cause(format!("find shared packet-rewrite interface {name}"))),
            };
            if tc_link_framing(name, &link)? != LinkFraming::Ethernet {
                return Err(TcError::invalid(format!(
                    "shared packet-rewrite interface {name} must use Ethernet framing"
                )));
            }
            desired.insert(name.clone(), link.index);
        }
        // D7
        let mut new_backend = false;
        if !desired.is_empty() && self.backend.is_none() {
            match self.hooks.prepare_backend() {
                None => return Err(TcError::invalid("shared packet-rewrite backend factory is unavailable")),
                Some(Err(e)) => return Err(e.cause("initialize shared packet-rewrite backend")),
                Some(Ok(b)) => self.backend = Some(b),
            }
            new_backend = true;
        }
        // D8
        let host_changed = self.backend.is_some() && self.host_addresses != host;
        if host_changed {
            let b = self.backend.as_mut().expect("backend");
            if let Err(e) = b.update_host_addresses(host) {
                let e = e.cause("update shared packet-rewrite host addresses");
                if new_backend {
                    let close = b.close().err();
                    self.backend = None;
                    return Err(join([Some(e), close]).expect("present"));
                }
                return Err(e);
            }
        }
        let mut current = std::mem::take(&mut self.attachments);
        let mut candidate: BTreeMap<String, SharedRewriteAttachment<F, L, Le>> = BTreeMap::new();
        let mut created: Vec<String> = Vec::new();
        let mut retired: Vec<SharedRewriteAttachment<F, L, Le>> = Vec::new();
        *changed = host_changed;

        // D12: `cleanupCandidates`. `current` holds the untouched committed attachments and the
        // healthy ones kept so far are moved back from `candidate`; `retired` ones not yet
        // detached go back too, so the committed state is what it was.
        macro_rules! rollback {
            ($cause:expr) => {{
                let mut cause = Some($cause);
                for name in created.iter().rev() {
                    let mut a = candidate.remove(name).expect("created");
                    cause = join([cause, a.close(k).err()]);
                    if !a.is_closed() {
                        self.retain_retired(a);
                    }
                }
                for (n, a) in std::mem::take(&mut candidate) {
                    current.insert(n, a);
                }
                for a in retired.drain(..) {
                    current.insert(a.interface_name.clone(), a);
                }
                self.attachments = std::mem::take(&mut current);
                if host_changed {
                    let previous = self.host_addresses.clone();
                    if let Err(e) = self.backend.as_mut().expect("backend").update_host_addresses(&previous) {
                        cause = join([cause, Some(e.cause("rollback shared packet-rewrite host addresses"))]);
                    }
                }
                if new_backend && self.retired.is_empty() {
                    let mut b = self.backend.take().expect("backend");
                    cause = join([cause, b.close().err()]);
                }
                return Err(cause.expect("present"));
            }};
        }

        for (name, &index) in &desired {
            let previous = current.remove(name);
            if let Some(mut p) = previous {
                if index == p.interface_index {
                    if let Err(e) = k.claim_localnet(name, &mut p.localnet) {
                        current.insert(name.clone(), p);
                        rollback!(e.cause(format!("repair route_localnet for {name}")));
                    }
                    let icmp = self.backend.as_ref().expect("backend").icmp_echo_reply_enabled();
                    match p.healthy(k, self.priority, icmp) {
                        Err(e) => {
                            current.insert(name.clone(), p);
                            rollback!(e.cause(format!("inspect shared packet-rewrite attachment on {name}")));
                        }
                        Ok(true) => {
                            candidate.insert(name.clone(), p);
                            continue;
                        }
                        Ok(false) => {}
                    }
                }
                retired.push(p);
            }
            let previous = retired.last().filter(|p| p.interface_name == *name);
            let mut options = AttachOptions { lock: None, generation: 0 };
            if let Some(p) = previous {
                if index == p.interface_index {
                    if let Some(lock) = p.lock.as_ref().filter(|l| l.is_held()) {
                        match self.replacement_generation(p) {
                            Ok(g) => options = AttachOptions { lock: Some(lock), generation: g },
                            Err(e) => rollback!(e.cause(format!("replace shared packet-rewrite interface {name}"))),
                        }
                    }
                }
            }
            let backend = self.backend.as_ref().expect("backend");
            match attach_shared_rewrite_interface(k, name, index, backend, self.priority, options) {
                Ok(a) => {
                    candidate.insert(name.clone(), a);
                    created.push(name.clone());
                    *changed = true;
                }
                Err(e) => rollback!(e.cause(format!("attach shared packet-rewrite interface {name}"))),
            }
        }
        for (_, p) in std::mem::take(&mut current) {
            retired.push(p);
            *changed = true;
        }
        // D11
        let want_enabled = !candidate.is_empty();
        if want_enabled != self.enabled {
            let r = if want_enabled {
                self.backend.as_mut().expect("backend").enable()
            } else if let Some(b) = self.backend.as_mut() {
                b.disable()
            } else {
                Ok(())
            };
            if let Err(e) = r {
                rollback!(e);
            }
            *changed = true;
        }
        // D13
        let mut close_errs = Vec::new();
        for mut p in retired {
            if let Some(r) = candidate.get_mut(&p.interface_name) {
                if r.interface_index == p.interface_index && r.localnet.is_none() {
                    r.localnet = p.localnet.take();
                }
            }
            if let Err(e) = Self::detach(self.backend.as_mut(), k, &mut p, events) {
                close_errs.push(Some(e.cause(format!("detach shared packet-rewrite interface {}", p.interface_name))));
                *changed = true;
                self.retain_retired(p);
            }
        }
        // D14
        self.attachments = candidate;
        self.host_addresses = host.to_vec();
        self.enabled = want_enabled;
        if want_enabled && !self.ready {
            self.ready = true;
            events.push(Event::Ready(self.attachment_descriptions()));
        }
        join(close_errs).map_or(Ok(()), Err)
    }

    /// D16: `healthCheck`.
    pub fn health_check<K>(&mut self, k: &mut K, names: &[String], host: &[IpAddr]) -> Result<bool, TcError>
    where
        K: SharedRewriteKernel<Filter = F, Lock = L, Lease = Le> + ?Sized,
    {
        if self.closed || !self.retired.is_empty() {
            return Ok(false);
        }
        let mut desired: BTreeMap<String, i32> = BTreeMap::new();
        for name in names {
            let Some(link) = k.link_lookup(name)? else {
                continue;
            };
            if tc_link_framing(name, &link)? != LinkFraming::Ethernet {
                return Ok(false);
            }
            desired.insert(name.clone(), link.index);
        }
        let want_enabled = !desired.is_empty();
        if self.enabled != want_enabled || self.attachments.len() != desired.len() {
            return Ok(false);
        }
        if want_enabled {
            match &self.backend {
                Some(b) if !b.is_closed() && !b.requires_rebuild() && self.host_addresses == host => {}
                _ => return Ok(false),
            }
        }
        for (name, index) in &desired {
            let Some(a) = self.attachments.get(name) else {
                return Ok(false);
            };
            if a.interface_index != *index {
                return Ok(false);
            }
            match k.read_localnet(name)? {
                Some(v) if v == "1" => {}
                _ => return Ok(false),
            }
            let icmp = self.backend.as_ref().expect("backend").icmp_echo_reply_enabled();
            if !a.healthy(k, self.priority, icmp)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// D20: `Close`.
    pub fn close<K>(&mut self, k: &mut K) -> Result<(), TcError>
    where
        K: SharedRewriteKernel<Filter = F, Lock = L, Lease = Le> + ?Sized,
    {
        if self.closed {
            return Ok(());
        }
        let mut events = Vec::new();
        let mut errs = Vec::new();
        if self.enabled {
            if let Some(b) = self.backend.as_mut() {
                errs.push(b.disable().err());
                self.enabled = false;
            }
        }
        let names: Vec<String> = self.attachments.keys().cloned().collect();
        for name in names {
            let mut a = self.attachments.remove(&name).expect("attachment");
            errs.push(Self::detach(self.backend.as_mut(), k, &mut a, &mut events).err());
            if !a.is_closed() {
                self.attachments.insert(name, a);
            }
        }
        errs.push(self.close_retired(k, &mut events));
        if self.attachments.is_empty() && self.retired.is_empty() {
            if let Some(b) = self.backend.as_mut() {
                errs.push(b.close().err());
                if b.is_closed() {
                    self.backend = None;
                }
            }
            if self.backend.is_none() {
                self.closed = true;
            }
        }
        dispatch(events, self.hooks.as_mut());
        join(errs).map_or(Ok(()), Err)
    }
}

/// The data plane with its kernel, as the interface loop calls it ([`SharedDataPlaneOps`]).
pub struct SharedRewriteRuntime<K: SharedRewriteKernel, B> {
    pub kernel: K,
    pub plane: SharedRewriteDataPlane<B, K::Filter, K::Lock, K::Lease>,
}

impl<K: SharedRewriteKernel, B: SharedRewriteBackendOps> SharedDataPlaneOps for SharedRewriteRuntime<K, B> {
    fn health_check(&mut self, shared: &[String], host: &[IpAddr]) -> Result<bool, TcError> {
        self.plane.health_check(&mut self.kernel, shared, host)
    }
    fn reconcile(&mut self, shared: &[String], host: &[IpAddr]) -> Result<(), TcError> {
        self.plane.reconcile(&mut self.kernel, shared, host)
    }
    fn attachment_diagnostics(&self) -> Option<Vec<EbpfAttachmentDiagnostics>> {
        Some(self.plane.attachment_diagnostics())
    }
    fn state(&self) -> (bool, bool) {
        self.plane.backend_state()
    }
}

/// D22: `sharedRewriteLocalnetPath`, under `root` (`/` in production).
pub fn shared_rewrite_localnet_path(root: &Path, interface_name: &str) -> PathBuf {
    root.join(format!("proc/sys/net/ipv4/conf/{interface_name}/route_localnet"))
}

/// D22: `ensureSharedRewriteLocalnet`: whether it changed 0 to 1.
pub fn ensure_shared_rewrite_localnet(root: &Path, interface_name: &str) -> Result<bool, TcError> {
    let path = shared_rewrite_localnet_path(root, interface_name);
    let value = std::fs::read_to_string(&path)
        .map_err(|e| TcError::kernel(format!("read route_localnet for {interface_name}: {e}")))?;
    match value.trim() {
        "1" => Ok(false),
        "0" => {
            std::fs::write(&path, "1")
                .map_err(|e| TcError::kernel(format!("enable route_localnet for {interface_name}: {e}")))?;
            Ok(true)
        }
        _ => Err(TcError::invalid(format!("unexpected route_localnet value for {interface_name}"))),
    }
}

/// D22: `restoreSharedRewriteLocalnet`.
pub fn restore_shared_rewrite_localnet(root: &Path, interface_name: &str) -> Result<(), TcError> {
    let path = shared_rewrite_localnet_path(root, interface_name);
    let value = match std::fs::read_to_string(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(TcError::kernel(format!("read route_localnet for {interface_name}: {e}"))),
        Ok(v) => v,
    };
    if value.trim() != "1" {
        return Ok(());
    }
    std::fs::write(&path, "0").map_err(|e| TcError::kernel(format!("restore route_localnet for {interface_name}: {e}")))
}

#[cfg(test)]
#[path = "shared_dataplane_tests.rs"]
mod tests;
