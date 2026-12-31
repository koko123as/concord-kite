//! The native netkit loads of `TCBackend` (b.2 B7): `LoadPrivateLookup`, the caller-owned frozen
//! entry gate over the runtime's `tc_control` / `tc_listener_sockets`, and
//! `LoadNetkitDeliveryPrograms`, the netkit delivery / return programs over the runtime's maps.
//!
//! sing-ebpf @57b271b `internal/core/tc.go::{LoadNetkitDeliveryPrograms (1322-1349),
//! LoadPrivateLookup (1374-1411)}`, `loader.go::loadObjectPrograms` (380-386). The decisions (the
//! checks under the backend's lock, the program selection, the gate written then frozen, the
//! collection closed on a failed gate) are here and in [`crate::backend::TcBackend`]; the object
//! load over the kernel is the loaded object's ([`crate::backend::TcObjects`]).
//!
//! Behaviour list (one test each, in `native_load_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | NL1 | `LoadPrivateLookup`: an unusable backend (closed, rebuild required) is its error; index 0 or a generation other than the control's is `stale private delivery entry`, both before anything is loaded | tc.go:1379-1384 |
//! | NL2 | `LoadPrivateLookup`: the gate object loads over the runtime maps; its gate gets key 0 = `[ifindex, generation]` and is then frozen; a failed put or freeze closes the collection and returns that error (nothing returned) | tc.go:1385-1411 |
//! | NL3 | `LoadNetkitDeliveryPrograms`: an unusable backend is its error; the object is the storage one exactly when self-storage is active; delivery `classifier/isolated_netkit_delivery` as `sb_nk_deliver` attached netkit-primary (TCX ingress for private ingress), return `classifier/isolated_return` (`classifier/netkit_reserved_return` with reserved headroom) as `sb_nk_return` attached netkit-peer, in that order | tc.go:1325-1349 |
//! | NL4 | the loaded object of this port does not load either yet: both are `native netkit delivery is not available in this port`, which the delivery hooks fall back from (B6 decision) | (port) |
//!
//! Not yet ported (推断, registered in native/concordd/tests/MIGRATION.md): the aya side of both
//! loads ([`crate::aya_load::AyaTcObjects`] keeps the default, NL4). It needs the
//! `private_lookup` object and the TC object bytes at runtime (the production object load is
//! B2d's `StartTcDataPlane` / `EnableTcBackend`), the map replacements over a bpffs pin as the
//! object load does (`core_ebpf_loader::load` with `plan::private_lookup`,
//! `PRIVATE_LOOKUP_REPLACEMENTS`), BPF_MAP_FREEZE on the gate, and one owned resource per netkit
//! program; its kernel half can only be checked by the privileged CI job.

use crate::delivery_hooks::Owned;
use crate::TcError;

/// tc.go:1381 `E.New("stale private delivery entry")`
pub const STALE_PRIVATE_ENTRY: &str = "stale private delivery entry";

/// What `BPFGen.LoadPrivateLookup` + `NewCollectionWithOptions` hand back before the gate is
/// written (tc.go:1385-1403): the collection with its own `private_entry_map`.
pub trait PrivateLookupCollection: Send {
    /// `gate.Put(uint32(0), [2]uint32{ifindex, generation})`
    fn put_gate(&mut self, ifindex: u32, generation: u32) -> Result<(), TcError>;
    /// `gate.Freeze()`
    fn freeze_gate(&mut self) -> Result<(), TcError>;
    /// `objects.Close()` (reports nothing)
    fn close(&mut self);
    /// The collection as the delivery hooks hold it; its descriptor is `sing_ebpf_private_lookup`'s
    /// (`sb_private_lkup`, the program `attachPrivateLookup` attaches).
    fn into_owned(self: Box<Self>) -> Owned;
}

/// The attach type a netkit program is loaded for (`programSelection.attachType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeAttach {
    NetkitPrimary,
    NetkitPeer,
    TcxIngress,
}

/// tc.go `programSelection` of the netkit loads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NativeProgramSelection {
    pub section: &'static str,
    pub kernel_name: &'static str,
    pub attach: NativeAttach,
}

/// NL3: tc.go:1335-1348.
pub fn netkit_delivery_selections(private_ingress: bool, reserved_headroom: bool) -> [NativeProgramSelection; 2] {
    let delivery_attach = if private_ingress { NativeAttach::TcxIngress } else { NativeAttach::NetkitPrimary };
    let reply = if reserved_headroom { "classifier/netkit_reserved_return" } else { "classifier/isolated_return" };
    [
        NativeProgramSelection {
            section: "classifier/isolated_netkit_delivery",
            kernel_name: "sb_nk_deliver",
            attach: delivery_attach,
        },
        NativeProgramSelection { section: reply, kernel_name: "sb_nk_return", attach: NativeAttach::NetkitPeer },
    ]
}

/// NL2: tc.go:1402-1410 over a loaded collection.
pub fn freeze_private_entry(
    mut collection: Box<dyn PrivateLookupCollection>,
    ifindex: u32,
    generation: u32,
) -> Result<Owned, TcError> {
    let gate = collection.put_gate(ifindex, generation).and_then(|()| collection.freeze_gate());
    if let Err(e) = gate {
        collection.close();
        return Err(e);
    }
    Ok(collection.into_owned())
}

#[cfg(test)]
#[path = "native_load_tests.rs"]
mod tests;
