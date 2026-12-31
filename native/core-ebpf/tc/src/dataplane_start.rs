//! The TC data plane's start sequence (b.2 B2c, part 3): `startTCDataPlane`'s steps, what each
//! failure is worded as, and how a failed start hands back what it could not close.
//!
//! sing-ebpf @57b271b `runtime/tc_dataplane.go::startTCDataPlane` (218-278).
//!
//! Behaviour list (one test each, in `dataplane_start_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | P1 | no private namespace: `socket assignment requires a private listener namespace`, nothing else runs | :233-235 |
//! | P2 | order: reply MTU, policy routing (inside the namespace), routing mark, delivery link, interfaces, host addresses | :236-276 |
//! | P3 | the routing mark error is `set TC eBPF routing mark: <e>`; the other steps' errors are returned as they are | :251-253 |
//! | P4 | a routing / delivery link / attachments a failed step still created are kept in the plane, so the cleanup closes them (the routing per review §57: `dataPlane.routing` is assigned also when `startTCPolicyRouting` fails, tc_routing.go:64-70) | :247-266 |
//! | P5 | a failed start closes the plane (`Close`): when it closed, nothing is returned; otherwise the plane is returned for a later close; the error joins the start error and the close error | :225-231 |
//! | P6 | the local / shared names are recorded after the interfaces attached, the host addresses after the backend took them | :267-276 |

use std::net::IpAddr;

use crate::dataplane_close::{Closable, DataPlaneBackend, DataPlaneParts};
use crate::error::join;
use crate::TcError;

/// The steps `startTCDataPlane` calls.
pub trait StartSteps<R, D, A> {
    /// `isolatedReplyMTU(localInterface, sharedInterfaces)`
    fn reply_mtu(&mut self, local: &str, shared: &[String]) -> Result<i32, TcError>;
    /// `inNamespace(startTCPolicyRouting(enableIPv6))`: the implementation enters the namespace.
    /// On failure the routing `startTCPolicyRouting` could not close is handed back too
    /// (tc_routing.go:64-70); the plane keeps it so the cleanup closes it (tc_dataplane.go:247-251).
    fn start_routing_in_namespace(&mut self) -> (Option<R>, Result<(), TcError>);
    /// The routing mark of a started routing (`routing.mark`).
    fn routing_mark(&self, routing: &R) -> u32;
    /// `backend.SetRoutingMark`
    fn set_routing_mark(&mut self, mark: u32) -> Result<(), TcError>;
    /// `createIsolatedTCDeliveryLink`: the link (also on error, when one is left to close).
    fn create_delivery(&mut self) -> (Option<D>, Result<(), TcError>);
    /// `attachTCInterfaces`: the attachments still owning something, also on error.
    fn attach_interfaces(&mut self, local: &str, shared: &[String]) -> (Vec<A>, Result<(), TcError>);
    /// `backend.UpdateHostAddresses`
    fn update_host_addresses(&mut self, host: &[IpAddr]) -> Result<(), TcError>;
    /// `inNamespace` for the close of a failed start.
    fn in_namespace(&mut self, f: &mut dyn FnMut() -> Result<(), TcError>) -> Result<(), TcError>;
}

/// A started (or not fully closed) plane with what start recorded.
pub struct StartedPlane<B, R, D, A> {
    pub parts: DataPlaneParts<B, R, D, A>,
    pub reply_mtu: i32,
    pub local_interface: String,
    pub shared_interfaces: Vec<String>,
    pub host_addresses: Vec<IpAddr>,
}

/// P1-P6: `startTCDataPlane`. `has_namespace` is `namespace != nil`.
pub fn start_tc_data_plane<B, R, D, A, S>(
    steps: &mut S,
    backend: B,
    has_namespace: bool,
    local: &str,
    shared: &[String],
    host: &[IpAddr],
) -> (Option<StartedPlane<B, R, D, A>>, Result<(), TcError>)
where
    B: DataPlaneBackend,
    R: Closable,
    D: Closable,
    A: Closable,
    S: StartSteps<R, D, A>,
{
    let mut plane = StartedPlane {
        parts: DataPlaneParts { backend: Some(backend), ..Default::default() },
        reply_mtu: 0,
        local_interface: String::new(),
        shared_interfaces: Vec::new(),
        host_addresses: Vec::new(),
    };
    match start_steps(steps, &mut plane, has_namespace, local, shared, host) {
        Ok(()) => (Some(plane), Ok(())),
        Err(start) => {
            // P5: cleanup := dataPlane.Close(); a plane that did not close is handed back
            let close = plane.parts.close(|f| steps.in_namespace(f)).err();
            let err = join([Some(start), close]).expect("present");
            if plane.parts.is_closed() {
                (None, Err(err))
            } else {
                (Some(plane), Err(err))
            }
        }
    }
}

fn start_steps<B, R, D, A, S>(
    steps: &mut S,
    plane: &mut StartedPlane<B, R, D, A>,
    has_namespace: bool,
    local: &str,
    shared: &[String],
    host: &[IpAddr],
) -> Result<(), TcError>
where
    B: DataPlaneBackend,
    R: Closable,
    D: Closable,
    A: Closable,
    S: StartSteps<R, D, A>,
{
    if !has_namespace {
        return Err(TcError::invalid("socket assignment requires a private listener namespace"));
    }
    plane.reply_mtu = steps.reply_mtu(local, shared)?;
    let (routing, result) = steps.start_routing_in_namespace();
    plane.parts.routing = routing;
    result?;
    let Some(routing) = plane.parts.routing.as_ref() else {
        // a started routing is always handed back with success
        return Err(TcError::kernel("TC eBPF policy routing is unavailable"));
    };
    let mark = steps.routing_mark(routing);
    steps.set_routing_mark(mark).map_err(|e| e.cause("set TC eBPF routing mark"))?;
    let (delivery, result) = steps.create_delivery();
    plane.parts.delivery = delivery;
    result?;
    let (attachments, result) = steps.attach_interfaces(local, shared);
    plane.parts.attachments = attachments;
    result?;
    plane.local_interface = local.to_owned();
    plane.shared_interfaces = shared.to_vec();
    steps.update_host_addresses(host)?;
    plane.host_addresses = host.to_vec();
    Ok(())
}

#[cfg(test)]
#[path = "dataplane_start_tests.rs"]
mod tests;
