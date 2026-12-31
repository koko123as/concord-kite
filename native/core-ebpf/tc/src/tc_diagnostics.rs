//! `TCRuntime.TCDiagnostics` (sing-ebpf @57b271b `runtime/api.go:143-230`): a value-only snapshot
//! of the effective TC runtime (`internal/core/diagnostics.go:29-59` `TCNetworkInfo`,
//! `TCDiagnostics`). No map or netlink scan is made; the plane's recorded state is read.
//!
//! The derivation takes plain values ([`TcDiagnosticsInput`]) so it is tested without a kernel;
//! [`crate::dataplane_prod::ProdTcDataPlane`] and the unstarted runtime fill them in
//! (`tc_start.rs`).
//!
//! Behaviour list (api.go unless named; each has a test in `tc_diagnostics_tests.rs`):
//! | id | behaviour | upstream |
//! |----|-----------|----------|
//! | T1 | no runtime (`d == nil`): the zero snapshot | api.go:147-149 |
//! | T2 | the network info: the namespace path (empty without one), the delivery peer's name and index (index 0 without the peer's attributes), the routing mark / table / priority / slot | api.go:153-168; tc_namespace.go:50-59 |
//! | T3 | attachment mode: attachments without a type are skipped, one type is that type, two different types are `mixed`, none is empty | api.go:169-178 |
//! | T4 | the backend's snapshot (selections, TCP lookup mode, UDP lookup mode, rebuild required); a closed backend (`runtime == nil`) gives empty selections, empty modes and no rebuild | api.go:183-189; internal/core/selection.go:150-160 |
//! | T5 | with a delivery link the UDP lookup mode and fallback are the link's (even when empty), and `delivery_link` / `delivery_hook` are the link's selections | api.go:190-194 |
//! | T6 | `shared_redirect`: the delivery's redirect selection when any shared attachment is on an Ethernet link (the loop breaks only there), otherwise `ordinaryRedirect("interface_classification")` when a shared attachment exists; none without one | api.go:195-204 |
//! | T7 | `udp_delivery` when the UDP lookup mode is set: the link's UDP lookup selection when it has one, otherwise `udp_sk_lookup` verified with the mode at `attach` and its fallback reason set to the link's fallback | api.go:205-212 |
//! | T8 | `udp_sk_lookup` is always dropped from the result | api.go:213-216 |
//! | T9 | counts of attachments, retired attachments and retired deliveries, and the plane's priority | api.go:218-229 |
//!
//! Not ported (registered): the backend's derived selection entries `selectionsLocked` adds on
//! top of the load's record (`tcp_assignment_consume`, the registration activation of
//! `tcp_listener` / `udp_listener`, `udp_sk_lookup` from the loaded program, `self_visibility`,
//! `assignment_batch` and the policy batch entries; internal/core/selection.go:71-127). T4 reads
//! [`TcBackend::selections`], the load's record with the listener's rejections, and the
//! backend's own lookup modes.

use core_ebpf_selfbypass::selection::{BackendSelection, BackendSelections};

use crate::attach::{AttachmentType, LinkFraming};
use crate::backend::TcBackend;
use crate::delivery_hooks::ordinary_redirect;

/// internal/core/diagnostics.go:29-41 `TCNetworkInfo`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TcNetworkInfo {
    pub namespace: String,
    pub delivery_interface: String,
    pub delivery_interface_index: i32,
    pub routing_mark: u32,
    pub routing_table: i64,
    pub routing_priority: i64,
    pub routing_slot: i64,
}

/// internal/core/diagnostics.go:43-59 `TCDiagnostics`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TcDiagnostics {
    pub selections: BackendSelections,
    pub network_info: TcNetworkInfo,
    pub listener_lookup_mode: String,
    pub udp_listener_lookup_mode: String,
    pub udp_listener_lookup_fallback: String,
    pub attachment_mode: String,
    pub attachment_count: usize,
    pub retired_attachment_count: usize,
    pub retired_delivery_count: usize,
    pub priority: u16,
    pub requires_rebuild: bool,
}

/// `TCBackend.SelectionSnapshot()` (internal/core/selection.go:150-160).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BackendSnapshot {
    pub selections: BackendSelections,
    pub tcp_listener_lookup_mode: String,
    pub udp_listener_lookup_mode: String,
    pub requires_rebuild: bool,
}

impl BackendSnapshot {
    /// T4: a closed backend (`b.runtime == nil`) answers nothing.
    pub fn of(backend: &TcBackend) -> Self {
        if backend.is_closed() {
            return BackendSnapshot::default();
        }
        BackendSnapshot {
            selections: backend.selections(),
            tcp_listener_lookup_mode: backend.tcp_listener_lookup_mode(),
            udp_listener_lookup_mode: backend.udp_listener_lookup_mode(),
            requires_rebuild: backend.requires_rebuild(),
        }
    }
}

/// What the delivery link (`d.delivery`) contributes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeliveryView {
    /// `deliveryName`
    pub delivery_name: String,
    /// `delivery.Attrs().Index`; `None` without the peer's attributes.
    pub delivery_index: Option<i32>,
    /// `udpLookupMode`, `udpLookupFallback`, `udpLookupSelection`
    pub udp_lookup_mode: String,
    pub udp_lookup_fallback: String,
    pub udp_lookup_selection: Option<BackendSelection>,
    /// `deliverySelection`, `hookSelection`, `sharedRedirect`
    pub delivery_selection: BackendSelection,
    pub hook_selection: BackendSelection,
    pub shared_redirect: BackendSelection,
}

/// What one attachment contributes (`attachmentType`, `role.shared`, `framing`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttachmentView {
    pub attachment_type: Option<AttachmentType>,
    pub shared: bool,
    pub framing: LinkFraming,
}

/// `routing.{mark, table, priority, slot}`
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RoutingView {
    pub mark: u32,
    pub table: i64,
    pub priority: i64,
    pub slot: i64,
}

/// Everything `TCDiagnostics` reads under `d.access`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TcDiagnosticsInput {
    /// `d.namespace.Path()`; empty without a namespace or once it is closed.
    pub namespace_path: String,
    pub delivery: Option<DeliveryView>,
    pub routing: Option<RoutingView>,
    pub attachments: Vec<AttachmentView>,
    pub retired_attachments: usize,
    pub retired_deliveries: usize,
    pub priority: u16,
    /// `d.backend != nil` and its `SelectionSnapshot()`
    pub backend: Option<BackendSnapshot>,
}

/// `attachmentType` as upstream spells it.
pub fn attachment_type_str(t: AttachmentType) -> &'static str {
    match t {
        AttachmentType::Clsact => "clsact",
        AttachmentType::Tcx => "tcx",
    }
}

/// T2-T9: api.go:150-229 for a runtime that exists (T1 is the caller's `None`).
pub fn tc_diagnostics(input: TcDiagnosticsInput) -> TcDiagnostics {
    let mut info = TcNetworkInfo { namespace: input.namespace_path, ..Default::default() };
    if let Some(d) = &input.delivery {
        info.delivery_interface = d.delivery_name.clone();
        if let Some(index) = d.delivery_index {
            info.delivery_interface_index = index;
        }
    }
    if let Some(r) = input.routing {
        info.routing_mark = r.mark;
        info.routing_table = r.table;
        info.routing_priority = r.priority;
        info.routing_slot = r.slot;
    }
    let mut mode = String::new();
    for a in &input.attachments {
        let Some(t) = a.attachment_type else { continue };
        let t = attachment_type_str(t);
        if mode.is_empty() {
            mode = t.to_string();
        } else if mode != t {
            mode = "mixed".to_string();
        }
    }
    let mut listener_lookup_mode = String::new();
    let mut udp_mode = String::new();
    let mut udp_fallback = String::new();
    let mut requires_rebuild = false;
    let mut selections = BackendSelections::new();
    if let Some(b) = input.backend {
        selections = b.selections;
        listener_lookup_mode = b.tcp_listener_lookup_mode;
        udp_mode = b.udp_listener_lookup_mode;
        requires_rebuild = b.requires_rebuild;
    }
    if let Some(d) = input.delivery {
        udp_mode = d.udp_lookup_mode.clone();
        udp_fallback = d.udp_lookup_fallback.clone();
        selections.insert("delivery_link".into(), d.delivery_selection.clone());
        selections.insert("delivery_hook".into(), d.hook_selection.clone());
        // the loop breaks only on an Ethernet shared attachment: any of them wins over the
        // ordinary redirect a non-Ethernet shared attachment set before it
        for a in input.attachments.iter().filter(|a| a.shared) {
            if a.framing == LinkFraming::Ethernet {
                selections.insert("shared_redirect".into(), d.shared_redirect.clone());
                break;
            }
            selections.insert("shared_redirect".into(), ordinary_redirect("interface_classification"));
        }
        if !udp_mode.is_empty() {
            let mut selection = selections.get("udp_sk_lookup").cloned().unwrap_or_default();
            selection.verify(&udp_mode, "attach");
            selection.fallback_reason = udp_fallback.clone();
            if let Some(s) = &d.udp_lookup_selection {
                selection = s.clone();
            }
            selections.insert("udp_delivery".into(), selection);
        }
    }
    selections.remove("udp_sk_lookup");
    TcDiagnostics {
        selections,
        network_info: info,
        listener_lookup_mode,
        udp_listener_lookup_mode: udp_mode,
        udp_listener_lookup_fallback: udp_fallback,
        attachment_mode: mode,
        attachment_count: input.attachments.len(),
        retired_attachment_count: input.retired_attachments,
        retired_delivery_count: input.retired_deliveries,
        priority: input.priority,
        requires_rebuild,
    }
}

#[cfg(test)]
#[path = "tc_diagnostics_tests.rs"]
mod tests;
