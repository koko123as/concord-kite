//! The TC data plane's read-only health check and attachment drift check (b.2 B2c-2): the first
//! stage of the low-frequency watchdog, which only inspects what the runtime owns; the mutating
//! [`crate::dataplane_reconcile::reconcile`] / `repair_infrastructure` run only after it reports
//! drift.
//!
//! sing-ebpf @57b271b `runtime/tc_health.go::healthCheck` (12-67) and `runtime/tc_topology.go::
//! {attachmentStateChanged (11-35), tcAttachmentTopologyChanged (89-97)}`.
//!
//! Behaviour list (one test each, below):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | H1 | no backend, a closed or rebuild-required backend, or a closing plane is unhealthy (no error) | tc_health.go:26-28 |
//! | H2 | retired attachments / deliveries left, or other host addresses, are unhealthy | :29-32 |
//! | H3 | the wanted state (with the local retention) is looked up; its error is returned; another topology (count, index, framing, role) is unhealthy | :33-39, tc_topology.go:89-97 |
//! | H4 | every attachment's filters must be attached; an inspect error is returned | :40-45 |
//! | H5 | the policy routing must be healthy, checked inside the namespace; its error is returned | :46-50 |
//! | H6 | delivery: a private lookup of another network generation, another reply MTU (namespace) or an unhealthy delivery link are unhealthy; their errors returned | :51-65 |
//! | H7 | `attachmentStateChanged`: a lookup error is returned; another topology is a change; with no local interface a retained local attachment whose link is gone is skipped; a missing filter is a change | tc_topology.go:11-35 |

use std::net::IpAddr;

use crate::attach::InterfaceRole;
use crate::dataplane_reconcile::{
    desired_tc_attachment_state, retain_local_attachment_states, AttachmentView, Desired, ReconcileOps,
};
use crate::dataplane_start::StartedPlane;
use crate::TcError;

/// The backend state the health check reads (`IsClosed`, `RequiresRebuild`, `NetworkGeneration`).
pub trait BackendHealth {
    fn is_closed(&self) -> bool;
    fn requires_rebuild(&self) -> bool;
    fn network_generation(&self) -> u32;
}

/// The policy routing's read-only check (`tcPolicyRouting.healthy`).
pub trait RoutingHealth {
    fn healthy(&mut self) -> Result<bool, TcError>;
}

/// The delivery link's read-only checks.
pub trait DeliveryHealth {
    /// `privateGeneration` while a private lookup is attached (`privateLookup != nil`).
    fn private_generation(&self) -> Option<u32>;
    fn reply_mtu(&self) -> i32;
    /// `healthy(priority)` → `healthyIsolated`
    fn healthy(&mut self) -> Result<bool, TcError>;
}

/// H3: `tcAttachmentTopologyChanged`.
pub fn tc_attachment_topology_changed<A: AttachmentView>(attachments: &[A], desired: &Desired) -> bool {
    if attachments.len() != desired.len() {
        return true;
    }
    attachments.iter().any(|a| match desired.get(a.interface_name()) {
        None => true,
        Some(s) => s.index != a.interface_index() || s.framing != a.framing() || s.role != a.role(),
    })
}

/// `desiredAttachmentState`: the looked-up state with the local retention.
pub fn desired_attachment_state<A: AttachmentView, O: ReconcileOps<A>>(
    ops: &mut O,
    attachments: &[A],
    local: &str,
    shared: &[String],
) -> Result<Desired, TcError> {
    let mut desired = desired_tc_attachment_state(local, shared, |n| ops.link_by_name(n))?;
    retain_local_attachment_states(local, &mut desired, attachments);
    Ok(desired)
}

/// H1-H6: `healthCheck`.
pub fn health_check<B, R, D, A, O>(
    plane: &mut StartedPlane<B, R, D, A>,
    ops: &mut O,
    local: &str,
    shared: &[String],
    host: &[IpAddr],
) -> Result<bool, TcError>
where
    B: BackendHealth,
    R: RoutingHealth,
    D: DeliveryHealth,
    A: AttachmentView,
    O: ReconcileOps<A>,
{
    let generation = match plane.parts.backend.as_ref() {
        Some(b) if !b.is_closed() && !b.requires_rebuild() && !plane.parts.closing => b.network_generation(),
        _ => return Ok(false),
    };
    if !plane.parts.retired_attachments.is_empty()
        || !plane.parts.retired_deliveries.is_empty()
        || plane.host_addresses != host
    {
        return Ok(false);
    }
    let desired = desired_attachment_state(ops, &plane.parts.attachments, local, shared)?;
    if tc_attachment_topology_changed(&plane.parts.attachments, &desired) {
        return Ok(false);
    }
    for a in &plane.parts.attachments {
        if !ops.filters_attached(a)? {
            return Ok(false);
        }
    }
    let mut routing_healthy = false;
    let routing = &mut plane.parts.routing;
    ops.in_namespace(&mut || {
        // a nil routing is unhealthy (tc_health.go:70-72)
        routing_healthy = match routing.as_mut() {
            Some(r) => r.healthy()?,
            None => false,
        };
        Ok(())
    })?;
    if !routing_healthy {
        return Ok(false);
    }
    if let Some(d) = plane.parts.delivery.as_mut() {
        if d.private_generation().is_some_and(|g| g != generation) {
            return Ok(false);
        }
        if ops.has_namespace() && ops.isolated_reply_mtu(local, shared)? != d.reply_mtu() {
            return Ok(false);
        }
        if !d.healthy()? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// H7: `attachmentStateChanged`.
pub fn attachment_state_changed<B, R, D, A, O>(
    plane: &StartedPlane<B, R, D, A>,
    ops: &mut O,
    local: &str,
    shared: &[String],
) -> Result<bool, TcError>
where
    A: AttachmentView,
    O: ReconcileOps<A>,
{
    let desired = desired_attachment_state(ops, &plane.parts.attachments, local, shared)?;
    if tc_attachment_topology_changed(&plane.parts.attachments, &desired) {
        return Ok(true);
    }
    for a in &plane.parts.attachments {
        if local.is_empty() && a.role().local && ops.link_by_name(a.interface_name())?.is_none() {
            continue;
        }
        if !ops.filters_attached(a)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// `tcInterfaceRole.String()` (tc_dataplane.go:50-58), used by the attachment descriptions: a
/// role that is neither reads `local`, as in Go.
pub fn role_string(role: InterfaceRole) -> &'static str {
    match (role.local, role.shared) {
        (true, true) => "local+shared",
        (false, true) => "shared",
        _ => "local",
    }
}

// tests: `dataplane_health_tests.rs`, a child of the reconcile tests (it shares their fakes)
