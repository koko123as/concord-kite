//! The delivery link's backend in production (b.2 B2-H part 3): [`DeliveryBackend`] and
//! [`HookBackend`] on [`TcBackend`] — the accessors `rawTCBackend(backend)` gives the delivery
//! link in sing-ebpf.
//!
//! sing-ebpf @57b271b `internal/core/tc.go`: `IsolatedReturnProgramFD` (1320),
//! `DeliveryIngressProgram(skLookup)` (1413-1418), `UDPSKLookupProgram` (1317-1319),
//! `programFD` / `program` (1424-1448), `NetworkGeneration` (1368-1372), `SetDeliveryTarget`
//! (734-761), `UDPEnabled` (945-952), `UDPSKLookupReady` (928-940), `UDPListenerLookupMode`
//! (885-926), `PrivateLookupReady` (1351-1366); `tc_redirect.go:28-57` (`SharedRedirectCandidate`
//! over the load's `sharedRedirect`).
//!
//! Behaviour list (one test each, in `delivery_backend_prod_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | PB1 | program descriptors by kernel name (`sb_tc_return`, `sb_tc_deliver` / `sb_tc_sklup` by `skLookup`, `sb_udp_lookup`); none once closed or not loaded; handing one out marks the programs exposed | tc.go:1313-1320, 1413-1448 |
//! | PB2 | `SetDeliveryTarget` publishes index / MAC / private-lookup flag (UDP only), a peer target needs the peer program (`TC peer redirection is unavailable`); `NetworkGeneration` is the control's | tc.go:734-761, 1368-1372 |
//! | PB3 | UDP: `UDPEnabled` is the config's; the sk_lookup program availability, readiness and lookup mode follow the listener state | tc.go:885-952 |
//! | PB4 | `SharedRedirectCandidate`: the load's selection (`bpf_redirect_peer` requested, `pass` / `fail`, the peer-load rejection) and `peerProgramLoaded`; the zero selection when the object has no shared Ethernet program | tc_redirect.go:28-57 |
//! | PB5 | `PrivateLookupReady` follows the listener state and the control's TCP / UDP flags | tc.go:1351-1366 |
//! | PB6 | native netkit programs and the private lookup gate are not loaded by this port yet: `LoadNetkitDeliveryPrograms` / `LoadPrivateLookup` fail with `native netkit delivery is not available in this port`, which `attachNativeDelivery` turns into `netkit_hook_unavailable` and the clsact path (interim, B2-H part 4) | tc.go:1325-1349, 1376-1411 |
//!
//! Decision (B6, until B7 ports `LoadPrivateLookup` / `LoadNetkitDeliveryPrograms`):
//! `PrivateLookupReady` is not held false. It stays Go's (tc.go:1351-1366), so with the B6 listener
//! registration it turns true once every enabled family is in the SOCKMAP. Reference: sing-ebpf
//! 57b271b `runtime/tc_delivery_hooks.go:38-57` (`attachIsolatedHooks` rejects a failed
//! `attachNativeDelivery` as `netkit_hook_unavailable`, closes the hooks and goes on to TCX /
//! clsact on the same netkit pair) and :103-112 (`attachNativeDelivery` sets the private generation
//! and then fails at `LoadPrivateLookup`); NetProxy dfa0788 has no logic of its own here (it runs
//! the `socket_assign` plane of that sing-ebpf). Reason: the PB6 interim error is handled exactly
//! like the not-ready error: the netkit candidate is not failed (no veth fallback forced), no
//! private lookup, generation or private UDP lookup is left (`private_generation()` is `None`
//! without a lookup), only the rejection's detail reads `native netkit delivery is not available in
//! this port` instead of `native netkit requires registered SOCKMAP listeners`. Holding it false
//! would add a special case Go does not have, for no behavioural gain (its only reader, upstream
//! and here, is `attachNativeDelivery`, tc_delivery_hooks.go:109). Tests:
//! `delivery_hooks_tests::b6_private_lookup_ready_without_loader_falls_back_like_not_ready`,
//! `listener_prod_tests::b6_private_lookup_ready_with_interim_native_loads`.

use core_ebpf_selfbypass::selection::BackendSelection;

use crate::backend::TcBackend;
use crate::delivery::DeliveryBackend;
use crate::delivery_hooks::{HookBackend, HookProgram, Owned};
use crate::prepare::kernel_name;
use crate::TcError;

/// PB6: the interim error of the native netkit loads.
pub const NATIVE_NETKIT_UNAVAILABLE: &str = "native netkit delivery is not available in this port";

impl TcBackend {
    /// PB6 (interim): tc.go:1376-1411 `LoadPrivateLookup`.
    pub fn load_private_lookup(&self, _peer_index: u32, _generation: u32) -> Result<Owned, TcError> {
        Err(TcError::kernel(NATIVE_NETKIT_UNAVAILABLE))
    }

    /// PB6 (interim): tc.go:1325-1349 `LoadNetkitDeliveryPrograms`.
    pub fn load_netkit_delivery_programs(&self, _peer: bool, _reserved: bool) -> Result<Vec<Owned>, TcError> {
        Err(TcError::kernel(NATIVE_NETKIT_UNAVAILABLE))
    }
}

impl DeliveryBackend for TcBackend {
    fn isolated_return_program_available(&self) -> bool {
        self.program_fd(kernel_name::TC_RETURN).is_some()
    }
    fn udp_enabled(&self) -> bool {
        TcBackend::udp_enabled(self)
    }
    fn udp_sk_lookup_program_available(&self) -> bool {
        self.program_fd(kernel_name::UDP_SK_LOOKUP).is_some()
    }
    fn udp_sk_lookup_ready(&self) -> bool {
        TcBackend::udp_sk_lookup_ready(self)
    }
    fn udp_listener_lookup_mode(&self) -> String {
        TcBackend::udp_listener_lookup_mode(self)
    }
    fn network_generation(&self) -> u32 {
        TcBackend::network_generation(self)
    }
    fn set_delivery_target(
        &mut self,
        interface_index: u32,
        mac: [u8; 6],
        peer: bool,
        private_lookup: bool,
    ) -> Result<(), TcError> {
        TcBackend::set_delivery_target(self, interface_index, mac, peer, private_lookup)
    }
}

impl HookBackend for TcBackend {
    fn program_fd(&self, program: HookProgram) -> Option<i32> {
        let name = match program {
            HookProgram::IsolatedReturn => kernel_name::TC_RETURN,
            HookProgram::DeliveryIngress { sk_lookup: true } => kernel_name::TC_DELIVERY_SK_LOOKUP,
            HookProgram::DeliveryIngress { sk_lookup: false } => kernel_name::TC_DELIVERY,
            HookProgram::UdpSkLookup => kernel_name::UDP_SK_LOOKUP,
        };
        TcBackend::program_fd(self, name)
    }
    fn private_lookup_ready(&self) -> bool {
        TcBackend::private_lookup_ready(self)
    }
    fn load_private_lookup(&mut self, peer_index: u32, generation: u32) -> Result<Owned, TcError> {
        TcBackend::load_private_lookup(self, peer_index, generation)
    }
    fn load_netkit_delivery_programs(&mut self, peer: bool, reserved: bool) -> Result<Vec<Owned>, TcError> {
        TcBackend::load_netkit_delivery_programs(self, peer, reserved)
    }
    fn shared_redirect_candidate(&self) -> (BackendSelection, bool) {
        TcBackend::shared_redirect_candidate(self)
    }
}

#[cfg(test)]
#[path = "delivery_backend_prod_tests.rs"]
pub(crate) mod tests;
