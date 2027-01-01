//! The TC data plane in production (b.2 B2-R part 5): `NewTCRuntime` / `startTCDataPlane` over
//! the production steps, and the plane as the interface loop's [`TcDataPlaneOps`] — the reconcile,
//! health, repair, host-address and network-generation calls over [`ProdReconcileOps`], the
//! plane's routing ([`TcPolicyRouting`] over rtnetlink), its delivery link
//! ([`create_isolated_tc_delivery_link`] over [`ProdDeliveryHandles`]) and its clsact attachments.
//!
//! sing-ebpf @57b271b `runtime/api.go::{DefaultTCPriority (14-19), SetNetworkGeneration (73-90),
//! TCRuntimeConfig / NewTCRuntime (92-127), Reconcile … UpdateHostAddresses (233-255)}`;
//! `runtime/tc_dataplane.go::{startTCDataPlane (218-278), attachTCInterfaces (280-327),
//! lockAndAttachInterface (332-351), attachmentDiagnostics (369-404), IsClosed (1098-1106), Close
//! (1108-1140)}`; `internal/core/tc.go::SetRoutingMark` (601-617); `tc_health.go::healthy`
//! (69-90); `internal/core/link.go::TCLinkFraming.String` (30-39).
//!
//! Behaviour list (one test each, in `dataplane_prod_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | S1 | start: priority 0 is `DefaultTCPriority` (1); without a namespace `socket assignment requires a private listener namespace` and the backend is closed with the plane, nothing returned | api.go:14-19, 106-108; tc_dataplane.go:225-235 |
//! | S2 | start steps in production: reply MTU over the host links, policy routing started inside the namespace (a namespace that cannot be entered fails there and the plane closes), routing mark set on the backend (0 is `invalid TC eBPF routing mark`), the delivery link, the interfaces, the host addresses | tc_dataplane.go:236-276, tc.go:601-617 |
//! | S3 | attaching the configured interfaces: a shared-only interface that is gone is skipped, the framing from the link, the interface lock taken, the attach with the backend's programs for that framing (lock owned) | tc_dataplane.go:280-351 |
//! | S4 | the runtime calls: health / repair / state-changed / reconcile / host addresses run the ported plane functions over the production ops; repair keeps its changed flag only with success; the delivery link a repair creates uses the reply MTU the repair just measured | api.go:233-255, tc_isolated_delivery.go:90-211 |
//! | S5 | `SetNetworkGeneration`: a closed (or closing) plane is `TC eBPF data plane is closed`; the backend's error is returned; a repair runs only when a private lookup is attached at another generation | api.go:73-90 |
//! | S6 | attachment diagnostics: per attachment its name, index, role (`local`, `shared`, `local+shared`), framing (`l2` / `l3`), mechanism, ICMP echo-reply filters, slot and the framing selection, sorted by name | tc_dataplane.go:369-404, link.go:30-39 |
//! | S6a (D12) | a shared attachment's `shared_redirect` selection while the plane has a delivery link: the link's `sharedRedirect` (a snapshot) on an Ethernet attachment, `ordinaryRedirect("interface_classification")` on a raw one; none without a delivery link or for a local-only attachment | tc_dataplane.go:391-397; tc_redirect_peer_probe.go:21-24 |
//! | S7 | `IsClosed` / `Close`: closed only with every part gone; Close disables the backend, closes the attachments, the routing inside the namespace, the delivery link, then the backend | tc_dataplane.go:1098-1140 |
//! | S8 | the plane is `Send`: the interface loop holds it as `Box<dyn TcDataPlaneOps + Send>` | (ext `TcPlane`) |
//!
//! Decision (A5, review §101 non-blocking: `lock_and_attach` looked the link up a second time):
//! `attach_tc_interfaces` now hands the link its `find` returned to `lock_and_attach`, as Go hands
//! `link` from `linkByName` to `lockAndAttachInterface` (tc_dataplane.go:311-319, 332-351). The
//! second lookup opened a window Go does not have: a link gone between the two lookups failed with
//! a bare `Link not found` (Go: the attach goes on with the found link and its own index check
//! under the lock, tc_dataplane.go:455-466, refuses a renamed or renumbered interface), and a
//! shared-only link that vanished there failed the start instead of reaching that check. The
//! remaining window (link changes after the lookup) is Go's own and is closed by that same check.
//! S2-S4 success paths over the real kernel: `privileged_paths` in the tests (`#[ignore]`).
//!
//! Divergences / not yet ported (推断):
//! - S6: Go's per-attachment `attachment` selection (TCX tried and rejected, clsact verified) is
//!   not carried: this port records no attach selection (TCX is not done). `framing` is reported,
//!   and (D12) a shared attachment's `shared_redirect` while the plane has a delivery link.
//! - S4: Go reads `d.replyMTU` when a repair creates a new delivery link; here the reconcile
//!   functions own the plane while the ops run, so the ops keep the MTU they last measured for
//!   that call (the value the repair just stored in the plane), starting from the plane's.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

use core_ebpf_config::runtime_diagnostics::{
    EbpfAttachmentDiagnostics, EbpfBackendSelection, EbpfSelfBypassFallbackAttempt,
};
use core_ebpf_selfbypass::selection::BackendSelection;

use crate::attach::{InterfaceRole, LinkFraming};
use crate::backend::TcBackend;
use crate::dataplane_attach::{attach_tc_interface_with_lock, attach_tc_interfaces, AttachmentState};
use crate::dataplane_health::{health_check, role_string, DeliveryHealth};
use crate::dataplane_ops_prod::{
    in_tc_namespace, BackendPrograms, ProdAttachment, ProdReconcileNetlink, ProdReconcileOps, ReconcileNetlink,
};
use crate::dataplane_reconcile::{
    reconcile, repair_infrastructure, tc_link_framing, update_host_addresses, AttachmentView, DeliveryFactory,
    LinkInfo, ReconcileOps, TcFilterQuery,
};
use crate::dataplane_start::{start_tc_data_plane, StartSteps, StartedPlane};
use crate::delivery::{create_isolated_tc_delivery_link, OwnedDeliveryOf};
use crate::delivery_handles_prod::{ProdDeliveryHandles, SharedTcBackend};
use crate::delivery_hooks::ordinary_redirect;
use crate::delivery_prod::TcNamespace;
use crate::interface_lock::{acquire_tc_interface_lock, TcInterfaceLock};
use crate::interfaces::TcDataPlaneOps;
use crate::routing::{start_tc_policy_routing, TcPolicyRouting};
use crate::routing_netlink::NetlinkRouting;
use crate::TcError;

/// api.go:18 `DefaultTCPriority`
pub const DEFAULT_TC_PRIORITY: u16 = 1;

pub type ProdRouting = TcPolicyRouting<NetlinkRouting>;
pub type ProdDelivery = OwnedDeliveryOf<ProdDeliveryHandles>;
pub type ProdPlane = StartedPlane<SharedTcBackend, ProdRouting, ProdDelivery, ProdAttachment>;

/// api.go:92-104 `TCRuntimeConfig`. The namespace stays the caller's; the plane holds a share.
pub struct TcRuntimeConfig {
    pub namespace: Option<Arc<TcNamespace>>,
    pub backend: Arc<TcBackend>,
    pub ipv6_enabled: bool,
    pub local_interface: String,
    pub shared_interfaces: Vec<String>,
    pub host_addresses: Vec<IpAddr>,
    pub shared_source_mac_policy: bool,
    pub priority: u16,
}

fn handles(ops: &ProdReconcileOps, enable_ipv6: bool, reply_mtu: i32) -> ProdDeliveryHandles {
    ProdDeliveryHandles {
        namespace: ops.namespace.clone(),
        backend: ops.backend.clone(),
        enable_ipv6,
        reply_mtu,
        priority: ops.priority,
    }
}

/// The production ops of one runtime call, with the reply MTU the call last measured (S4).
pub struct PlaneOps<'o> {
    pub ops: &'o mut ProdReconcileOps,
    pub enable_ipv6: bool,
    pub reply_mtu: i32,
}

impl ReconcileOps<ProdAttachment> for PlaneOps<'_> {
    type Lock = TcInterfaceLock;
    fn link_by_name(&mut self, name: &str) -> Result<Option<LinkInfo>, TcError> {
        self.ops.link_by_name(name)
    }
    fn filters_attached(&mut self, a: &ProdAttachment) -> Result<bool, TcError> {
        self.ops.filters_attached(a)
    }
    fn clear_stale_attachments(&mut self, a: &mut ProdAttachment) -> Result<(), TcError> {
        self.ops.clear_stale_attachments(a)
    }
    fn update_attachment(&mut self, a: &mut ProdAttachment, role: InterfaceRole) -> Result<(), TcError> {
        self.ops.update_attachment(a, role)
    }
    fn reset_attachment(&mut self, a: &mut ProdAttachment) -> Result<(), TcError> {
        self.ops.reset_attachment(a)
    }
    fn acquire_lock(&mut self, name: &str, index: i32) -> Result<TcInterfaceLock, TcError> {
        self.ops.acquire_lock(name, index)
    }
    fn attach(
        &mut self,
        name: &str,
        state: AttachmentState,
        lock: TcInterfaceLock,
        lock_owned: bool,
    ) -> Result<ProdAttachment, (Option<ProdAttachment>, TcError)> {
        self.ops.attach(name, state, lock, lock_owned)
    }
    fn has_namespace(&self) -> bool {
        self.ops.has_namespace()
    }
    fn isolated_reply_mtu(&mut self, local: &str, shared: &[String]) -> Result<i32, TcError> {
        let mtu = self.ops.isolated_reply_mtu(local, shared)?;
        self.reply_mtu = mtu;
        Ok(mtu)
    }
    fn in_namespace(&mut self, f: &mut dyn FnMut() -> Result<(), TcError>) -> Result<(), TcError> {
        self.ops.in_namespace(f)
    }
}

impl DeliveryFactory<ProdDelivery> for PlaneOps<'_> {
    fn create_delivery(&mut self) -> (Option<ProdDelivery>, Result<(), TcError>) {
        create_isolated_tc_delivery_link(&mut handles(self.ops, self.enable_ipv6, self.reply_mtu))
    }
}

/// S2-S3: `startTCDataPlane`'s steps in production.
pub struct ProdStartSteps<'o> {
    pub ops: &'o mut ProdReconcileOps,
    pub enable_ipv6: bool,
    pub reply_mtu: i32,
}

/// S3: `lockAndAttachInterface` (tc_dataplane.go:332-351). No program descriptor is read here:
/// the attach takes each one when it attaches that filter (O10, review §96 / §101②).
///
/// The link is the one `attachTCInterfaces` found (tc_dataplane.go:311-319); it is not looked up
/// again (review §101 non-blocking: a second lookup opened a window in which the name could be
/// gone or point at another index than the one just found, which Go does not have; A5).
pub(crate) fn lock_and_attach<N: ReconcileNetlink>(
    nl: &mut N,
    backend: &TcBackend,
    shared_source_mac_policy: bool,
    priority: u16,
    name: &str,
    link: &LinkInfo,
    role: InterfaceRole,
) -> (Option<ProdAttachment>, Result<(), TcError>) {
    let framing = match tc_link_framing(name, link) {
        Ok(f) => f,
        Err(e) => return (None, Err(e)),
    };
    let lock = match acquire_tc_interface_lock(nl, name, link.index) {
        Ok(l) => l,
        Err(e) => return (None, Err(e)),
    };
    let state = AttachmentState { index: link.index, framing, role };
    let programs = BackendPrograms { backend, framing };
    attach_tc_interface_with_lock(nl, name, state, &programs, shared_source_mac_policy, priority, Some(lock), true)
}

impl StartSteps<ProdRouting, ProdDelivery, ProdAttachment> for ProdStartSteps<'_> {
    fn reply_mtu(&mut self, local: &str, shared: &[String]) -> Result<i32, TcError> {
        let mtu = self.ops.isolated_reply_mtu(local, shared)?;
        self.reply_mtu = mtu;
        Ok(mtu)
    }
    fn start_routing_in_namespace(&mut self) -> (Option<ProdRouting>, Result<(), TcError>) {
        let enable_ipv6 = self.enable_ipv6;
        let mut started: Option<(Option<ProdRouting>, Result<(), TcError>)> = None;
        let entered = in_tc_namespace(self.ops.namespace.as_deref(), &mut || {
            started = Some(start_tc_policy_routing(NetlinkRouting, enable_ipv6));
            Ok(())
        });
        match (entered, started) {
            (Err(e), _) => (None, Err(e)),
            (Ok(()), Some(s)) => s,
            (Ok(()), None) => (None, Err(TcError::kernel("TC eBPF policy routing is unavailable"))),
        }
    }
    fn routing_mark(&self, routing: &ProdRouting) -> u32 {
        routing.ids.mark
    }
    fn set_routing_mark(&mut self, mark: u32) -> Result<(), TcError> {
        self.ops.backend.set_routing_mark(mark)
    }
    fn create_delivery(&mut self) -> (Option<ProdDelivery>, Result<(), TcError>) {
        create_isolated_tc_delivery_link(&mut handles(self.ops, self.enable_ipv6, self.reply_mtu))
    }
    fn attach_interfaces(&mut self, local: &str, shared: &[String]) -> (Vec<ProdAttachment>, Result<(), TcError>) {
        let backend = self.ops.backend.clone();
        let (policy, priority) = (self.ops.shared_source_mac_policy, self.ops.priority);
        let mut finder = ProdReconcileNetlink;
        attach_tc_interfaces(
            &mut self.ops.netlink,
            local,
            shared,
            |name| finder.link_lookup(name),
            |nl, name, link, role| lock_and_attach(nl, &backend, policy, priority, name, &link, role),
        )
    }
    fn update_host_addresses(&mut self, host: &[IpAddr]) -> Result<(), TcError> {
        self.ops.backend.update_host_addresses(host)
    }
    fn in_namespace(&mut self, f: &mut dyn FnMut() -> Result<(), TcError>) -> Result<(), TcError> {
        in_tc_namespace(self.ops.namespace.as_deref(), f)
    }
}

/// The TC data plane (`tcDataPlane`).
pub struct ProdTcDataPlane {
    pub plane: ProdPlane,
    pub ops: ProdReconcileOps,
    pub enable_ipv6: bool,
}

impl ProdTcDataPlane {
    /// S1-S3: api.go:106-127 `NewTCRuntime`. On a failed start whose cleanup also failed, the
    /// plane is returned so the caller can retry Close.
    pub fn start(config: TcRuntimeConfig) -> (Option<Self>, Result<(), TcError>) {
        let priority = if config.priority == 0 { DEFAULT_TC_PRIORITY } else { config.priority };
        let mut ops = ProdReconcileOps::new(
            config.backend.clone(),
            config.namespace.clone(),
            config.shared_source_mac_policy,
            priority,
        );
        let has_namespace = config.namespace.is_some();
        let mut steps = ProdStartSteps { ops: &mut ops, enable_ipv6: config.ipv6_enabled, reply_mtu: 0 };
        let (plane, result) = start_tc_data_plane(
            &mut steps,
            SharedTcBackend(config.backend),
            has_namespace,
            &config.local_interface,
            &config.shared_interfaces,
            &config.host_addresses,
        );
        (plane.map(|plane| ProdTcDataPlane { plane, ops, enable_ipv6: config.ipv6_enabled }), result)
    }

    /// The plane's priority (`d.priority`).
    pub fn priority(&self) -> u16 {
        self.ops.priority
    }

    /// api.go:143-230 `TCDiagnostics`: what the plane recorded, read without a map or netlink
    /// scan (tc_diagnostics.rs T2-T9).
    pub fn tc_diagnostics(&self) -> crate::tc_diagnostics::TcDiagnostics {
        use crate::tc_diagnostics::{
            tc_diagnostics, AttachmentView, BackendSnapshot, DeliveryView, RoutingView, TcDiagnosticsInput,
        };
        let parts = &self.plane.parts;
        tc_diagnostics(TcDiagnosticsInput {
            namespace_path: self.ops.namespace.as_ref().map(|n| n.path()).unwrap_or_default(),
            delivery: parts.delivery.as_ref().map(|d| DeliveryView {
                delivery_name: d.link.pair.delivery_name.clone(),
                delivery_index: d.link.pair.delivery.as_ref().map(|l| l.index),
                udp_lookup_mode: d.link.udp_lookup.mode.clone(),
                udp_lookup_fallback: d.link.udp_lookup.fallback.clone(),
                udp_lookup_selection: d.link.udp_lookup.selection.clone(),
                delivery_selection: d.link.delivery_selection.clone(),
                hook_selection: d.link.hooks.hook_selection.clone(),
                shared_redirect: d.link.hooks.shared_redirect.clone(),
            }),
            routing: parts.routing.as_ref().map(|r| RoutingView {
                mark: r.ids.mark,
                table: i64::from(r.ids.table),
                priority: i64::from(r.ids.priority),
                slot: r.slot as i64,
            }),
            attachments: parts
                .attachments
                .iter()
                .map(|a| AttachmentView {
                    attachment_type: a.attachment.attachment_type,
                    shared: a.attachment.role.shared,
                    framing: a.attachment.framing,
                })
                .collect(),
            retired_attachments: parts.retired_attachments.len(),
            retired_deliveries: parts.retired_deliveries.len(),
            priority: self.ops.priority,
            backend: parts.backend.as_ref().map(|b| BackendSnapshot::of(&b.0)),
        })
    }

    fn plane_ops(&mut self) -> (&mut ProdPlane, PlaneOps<'_>) {
        let reply_mtu = self.plane.reply_mtu;
        (&mut self.plane, PlaneOps { ops: &mut self.ops, enable_ipv6: self.enable_ipv6, reply_mtu })
    }

    /// S7: tc_dataplane.go:1108-1140 `Close`.
    pub fn close(&mut self) -> Result<(), TcError> {
        let namespace = self.ops.namespace.clone();
        self.plane.parts.close(|f| in_tc_namespace(namespace.as_deref(), f))
    }
}

/// S6: link.go:30-39 `TCLinkFraming.String`.
pub fn framing_string(framing: LinkFraming) -> &'static str {
    match framing {
        LinkFraming::Ethernet => "l2",
        LinkFraming::Raw => "l3",
    }
}

/// `selection.BackendSelection` as the diagnostics model carries it (adapter/ebpf.go
/// `EBPFBackendSelection`; `Snapshot` copies the attempts).
pub fn ebpf_backend_selection(s: &BackendSelection) -> EbpfBackendSelection {
    EbpfBackendSelection {
        requested: s.requested.clone(),
        probed: s.probed.clone(),
        verified: s.verified,
        selected: s.selected.clone(),
        stage: s.stage.clone(),
        fallback_reason: s.fallback_reason.clone(),
        fallback_attempts: s
            .fallback_attempts
            .iter()
            .map(|a| EbpfSelfBypassFallbackAttempt {
                candidate: a.candidate.clone(),
                stage: a.stage.clone(),
                reason: a.reason.clone(),
                detail: a.detail.clone(),
            })
            .collect(),
    }
}

/// S6: tc_dataplane.go:369-404 `attachmentDiagnostics` (see the divergences). `delivery_redirect`
/// is the delivery link's `sharedRedirect` when the plane has one (`d.delivery != nil`): D12,
/// tc_dataplane.go:391-397, a shared attachment gets `shared_redirect` = that selection on an
/// Ethernet link, `ordinaryRedirect("interface_classification")` otherwise; without a delivery
/// link no `shared_redirect` is reported.
pub fn attachment_diagnostics(
    attachments: &[ProdAttachment],
    delivery_redirect: Option<&BackendSelection>,
) -> Vec<EbpfAttachmentDiagnostics> {
    let mut out: Vec<EbpfAttachmentDiagnostics> = attachments
        .iter()
        .map(|a| {
            let i = &a.attachment;
            let framing = framing_string(i.framing);
            let mut selections = BTreeMap::new();
            selections.insert(
                "framing".to_string(),
                EbpfBackendSelection {
                    requested: "auto".into(),
                    probed: "unknown".into(),
                    verified: true,
                    selected: framing.into(),
                    stage: "interface_classification".into(),
                    ..Default::default()
                },
            );
            if let (true, Some(redirect)) = (a.role().shared, delivery_redirect) {
                let redirect = if i.framing == LinkFraming::Ethernet {
                    ebpf_backend_selection(redirect)
                } else {
                    ebpf_backend_selection(&ordinary_redirect("interface_classification"))
                };
                selections.insert("shared_redirect".to_string(), redirect);
            }
            EbpfAttachmentDiagnostics {
                selections,
                interface_name: i.interface_name.clone(),
                interface_index: i64::from(i.interface_index),
                role: role_string(a.role()).into(),
                framing: framing.into(),
                mechanism: match i.attachment_type {
                    Some(crate::attach::AttachmentType::Clsact) => "clsact".into(),
                    Some(crate::attach::AttachmentType::Tcx) => "tcx".into(),
                    None => String::new(),
                },
                icmp_echo_reply: i.local_icmp.is_some() || i.shared_icmp.is_some(),
                slot: i.slot as i64,
            }
        })
        .collect();
    out.sort_by(|a, b| a.interface_name.cmp(&b.interface_name));
    out
}

impl TcDataPlaneOps for ProdTcDataPlane {
    /// S7
    fn is_closed(&self) -> bool {
        self.plane.parts.is_closed()
    }
    /// S4
    fn health_check(&mut self, local: &str, shared: &[String], host: &[IpAddr]) -> Result<bool, TcError> {
        let (plane, mut ops) = self.plane_ops();
        health_check(plane, &mut ops, local, shared, host)
    }
    /// S4
    fn repair_infrastructure(&mut self) -> Result<bool, TcError> {
        let (plane, mut ops) = self.plane_ops();
        let (changed, result) = repair_infrastructure(plane, &mut ops);
        result.map(|()| changed)
    }
    /// S4
    fn attachment_state_changed(&mut self, local: &str, shared: &[String]) -> Result<bool, TcError> {
        let (plane, mut ops) = self.plane_ops();
        crate::dataplane_health::attachment_state_changed(plane, &mut ops, local, shared)
    }
    /// S6
    fn attachment_diagnostics(&self) -> Option<Vec<EbpfAttachmentDiagnostics>> {
        let redirect = self.plane.parts.delivery.as_ref().map(|d| &d.link.hooks.shared_redirect);
        Some(attachment_diagnostics(&self.plane.parts.attachments, redirect))
    }
    /// S4
    fn reconcile(&mut self, local: &str, shared: &[String], host: &[IpAddr]) -> Result<(), TcError> {
        let (plane, mut ops) = self.plane_ops();
        reconcile(plane, &mut ops, local, shared, host)
    }
    /// S4
    fn update_host_addresses(&mut self, host: &[IpAddr]) -> Result<(), TcError> {
        update_host_addresses(&mut self.plane, host)
    }
    /// S5: api.go:73-90
    fn set_network_generation(&mut self, generation: u32) -> Result<(), TcError> {
        let backend = match self.plane.parts.backend.as_ref() {
            Some(b) if !self.plane.parts.closing => b.0.clone(),
            _ => return Err(TcError::kernel("TC eBPF data plane is closed")),
        };
        backend.set_network_generation(generation)?;
        let current = backend.network_generation();
        let rebuild = self
            .plane
            .parts
            .delivery
            .as_ref()
            .and_then(DeliveryHealth::private_generation)
            .is_some_and(|g| g != current);
        if !rebuild {
            return Ok(());
        }
        self.repair_infrastructure().map(|_| ())
    }
}

#[cfg(test)]
#[path = "dataplane_prod_tests.rs"]
mod tests;
