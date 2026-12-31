//! The delivery link's handles in production (b.2 B2-R part 1): what
//! `tcDataPlane.createIsolatedTCDeliveryLink` reads off the data plane — its TC namespace, its
//! `TCBackend`, `enableIPv6`, `replyMTU` and `priority` — as a [`DeliveryHandles`], so
//! [`create_isolated_tc_delivery_link`](crate::delivery::create_isolated_tc_delivery_link) and the
//! reconcile's [`IsolatedDeliveryFactory`](crate::delivery::IsolatedDeliveryFactory) run over
//! [`ProdDeliveryKernel`], [`IsolatedHooks`] and the shared backend.
//!
//! sing-ebpf @57b271b `runtime/tc_isolated_delivery.go:56-58` (`createIsolatedTCDeliveryLink`),
//! 90-211 (the candidate reads `d.namespace`, `d.backend`, `d.enableIPv6`, `d.replyMTU`;
//! `d.priority` at 196 and 199), `tc_dataplane.go:150-152, 228` (the plane's fields).
//!
//! Behaviour list (tests in `delivery_handles_prod_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | R1 | the handles: a kernel over the plane's namespace (none without one), the plane's backend shared (`*TCBackend`, every accessor through it), a fresh hook half with the plane's priority per candidate, the candidate configuration as the plane has it now | tc_isolated_delivery.go:56-58, 90-211; tc_dataplane.go:150-152, 228 |
//! | R3 | the plane's backend as health and Close see it: `IsClosed`, `RequiresRebuild`, `NetworkGeneration`; `Disable`, `Close` (a second Close nil) | tc.go:651-673, 714-727, 1368-1372, 1450-1482 |
//! | R4 | an interface attachment is the plane's `Closable` over rtnetlink in the caller's namespace: `Close` detaches its filters (gone filter / qdisc / link is not an error) and then its owned lock; `IsClosed` is `!HasOwnedResources` | tc_dataplane.go:984-1010 (`tcInterfaceAttachment.IsClosed` / `Close`), tc_netlink.go:249-275 |
//! | R2 | over a real namespace with a backend whose object has no isolated return program: every candidate fails, the veth one with `TC eBPF program is unavailable`, nothing is returned and no `sbt…` / `sbd…` link is left in either namespace (privileged) | tc_isolated_delivery.go:59-86, tc_delivery_hooks.go:59-62 |

use std::sync::Arc;

use core_ebpf_selfbypass::selection::BackendSelection;

use crate::backend::TcBackend;
use crate::dataplane_attach::{InterfaceLock, OwnedAttachment};
use crate::dataplane_close::Closable;
use crate::delivery::{CandidateConfig, DeliveryBackend, DeliveryHandles};
use crate::delivery_hooks::{HookBackend, HookProgram, IsolatedHooks, Owned};
use crate::delivery_prod::{ProdDeliveryKernel, TcNamespace};
use crate::netlink::{AttachedFilter, NetlinkTcOps};
use crate::TcError;

/// The plane's `*TCBackend`, shared with the delivery link.
#[derive(Clone)]
pub struct SharedTcBackend(pub Arc<TcBackend>);

impl DeliveryBackend for SharedTcBackend {
    fn isolated_return_program_available(&self) -> bool {
        DeliveryBackend::isolated_return_program_available(&*self.0)
    }
    fn udp_enabled(&self) -> bool {
        self.0.udp_enabled()
    }
    fn udp_sk_lookup_program_available(&self) -> bool {
        DeliveryBackend::udp_sk_lookup_program_available(&*self.0)
    }
    fn udp_sk_lookup_ready(&self) -> bool {
        self.0.udp_sk_lookup_ready()
    }
    fn udp_listener_lookup_mode(&self) -> String {
        self.0.udp_listener_lookup_mode()
    }
    fn network_generation(&self) -> u32 {
        self.0.network_generation()
    }
    fn set_delivery_target(
        &mut self,
        interface_index: u32,
        mac: [u8; 6],
        peer: bool,
        private_lookup: bool,
    ) -> Result<(), TcError> {
        self.0.set_delivery_target(interface_index, mac, peer, private_lookup)
    }
}

impl HookBackend for SharedTcBackend {
    fn program_fd(&self, program: HookProgram) -> Option<i32> {
        HookBackend::program_fd(&*self.0, program)
    }
    fn private_lookup_ready(&self) -> bool {
        self.0.private_lookup_ready()
    }
    fn load_private_lookup(&mut self, peer_index: u32, generation: u32) -> Result<Owned, TcError> {
        self.0.load_private_lookup(peer_index, generation)
    }
    fn load_netkit_delivery_programs(&mut self, peer: bool, reserved: bool) -> Result<Vec<Owned>, TcError> {
        self.0.load_netkit_delivery_programs(peer, reserved)
    }
    fn shared_redirect_candidate(&self) -> (BackendSelection, bool) {
        self.0.shared_redirect_candidate()
    }
}

impl crate::dataplane_health::BackendHealth for SharedTcBackend {
    fn is_closed(&self) -> bool {
        self.0.is_closed()
    }
    fn requires_rebuild(&self) -> bool {
        self.0.requires_rebuild()
    }
    fn network_generation(&self) -> u32 {
        self.0.network_generation()
    }
}

/// HA5: the reconcile's `backend.UpdateHostAddresses` (tc_reconcile.go:537-548).
impl crate::dataplane_reconcile::HostAddressBackend for SharedTcBackend {
    fn update_host_addresses(&mut self, host: &[std::net::IpAddr]) -> Result<(), TcError> {
        self.0.update_host_addresses(host)
    }
}

impl crate::dataplane_close::DataPlaneBackend for SharedTcBackend {
    fn disable(&mut self) -> Result<(), TcError> {
        self.0.disable()
    }
    fn close(&mut self) -> Result<(), TcError> {
        self.0.close()
    }
}

/// R4: `tcInterfaceAttachment` in production: clsact filters over [`NetlinkTcOps`].
impl<L: InterfaceLock> Closable for OwnedAttachment<AttachedFilter, L> {
    fn close(&mut self) -> Result<(), TcError> {
        OwnedAttachment::close(self, &mut NetlinkTcOps)
    }
    fn is_closed(&self) -> bool {
        OwnedAttachment::is_closed(self)
    }
}

/// R1: the plane's fields `createIsolatedTCDeliveryCandidate` reads.
pub struct ProdDeliveryHandles<'a> {
    pub namespace: Option<&'a TcNamespace>,
    pub backend: Arc<TcBackend>,
    pub enable_ipv6: bool,
    pub reply_mtu: i32,
    pub priority: u16,
}

impl<'a> DeliveryHandles for ProdDeliveryHandles<'a> {
    type Kernel = ProdDeliveryKernel<'a>;
    type Backend = SharedTcBackend;
    type Hooks = IsolatedHooks;
    fn candidate_config(&self) -> CandidateConfig {
        CandidateConfig { enable_ipv6: self.enable_ipv6, reply_mtu: self.reply_mtu }
    }
    fn handles(&mut self) -> Result<(Self::Kernel, Self::Backend), TcError> {
        Ok((ProdDeliveryKernel::new(self.namespace), SharedTcBackend(self.backend.clone())))
    }
    fn new_hooks(&mut self) -> IsolatedHooks {
        IsolatedHooks::new(self.priority)
    }
}

#[cfg(test)]
#[path = "delivery_handles_prod_tests.rs"]
mod tests;
