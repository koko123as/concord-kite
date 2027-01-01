//! The shared packet-rewrite runtime and backend factory in production (B6 K2/K3): the
//! `newSharedKernelRuntime(s.kernelRuntimeHooks(), s.tcPriority)` the inbound's Start creates and
//! the `prepareBackend` it hands the runtime, over the clsact kernel side
//! ([`ProdSharedRewriteKernel`]) and the aya-loaded shared-network backend shared with the listeners
//! ([`SharedBackendRef`]).
//!
//! sing-box reF1nd @e04d310 `protocol/ebpf/shared_runtime.go:12-28`, `shared_rewrite.go:98-127`.
//!
//! Behaviour list (one test each, in `shared_rewrite_prod_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | PR1 | prepareBackend: PrepareSharedPacketRewrite over the built-in object (its checks first, a missing object refused), then the starting policy through UpdateDestinationDecisions with the process LPM gate; a starting-policy or update error is joined with closing the backend; the prepared backend is the one the plane and the listeners share | shared_rewrite.go:98-127 |
//! | PR2 | the runtime: the production kernel, the inbound's hooks (prepareBackend as the factory, the other three queue an event), the inbound's TC priority (0 is the default) | shared_runtime.go:12-28 |

use std::sync::mpsc::Sender;

use core_ebpf_config::policy::CidrDecision;

use crate::shared_backend_ops::SharedBackendRef;
use crate::shared_backend_prod::{prepare_shared_packet_rewrite_prod, AyaSharedRuntime, SharedRewriteConfig};
use crate::shared_dataplane::{SharedRewriteBackendOps, SharedRewriteRuntime};
use crate::shared_dataplane_prod::{new_shared_packet_rewrite_runtime, PrepareBackendFn, ProdSharedRewriteKernel};
use crate::shared_rewrite::{kernel_runtime_hooks, prepare_shared_backend, SharedHookEvent};
use crate::TcError;

/// The production backend, shared by the plane and the listeners (BO9).
pub type ProdSharedBackend = SharedBackendRef<AyaSharedRuntime>;
/// The production `sharedKernelRuntime`.
pub type ProdSharedRuntime = SharedRewriteRuntime<ProdSharedRewriteKernel, ProdSharedBackend>;

/// PR1: shared_rewrite.go:98-127 `prepareBackend`; `object` is the built-in shared-network object
/// (`None` without one), `starting` the inbound's `sharedStartingPolicy`.
pub fn prepare_prod_shared_backend(
    config: &SharedRewriteConfig,
    object: Option<&[u8]>,
    starting: impl FnOnce() -> Result<Vec<CidrDecision>, TcError>,
) -> Result<ProdSharedBackend, TcError> {
    let lpm = crate::process_lpm_check;
    prepare_shared_backend(
        config,
        |c| prepare_shared_packet_rewrite_prod(c, object, &lpm, &crate::pin_dir::ReplacementPinDir::create),
        starting,
        |b, policy| b.update_destination_decisions(policy, &lpm),
        |b| SharedRewriteBackendOps::close(b),
    )
    .map(SharedBackendRef::new)
}

/// PR2: shared_runtime.go:12-28 `newSharedKernelRuntime(s.kernelRuntimeHooks(), priority)`.
pub fn new_prod_shared_runtime(
    prepare: PrepareBackendFn<ProdSharedBackend>,
    events: Sender<SharedHookEvent>,
    priority: u16,
) -> ProdSharedRuntime {
    new_shared_packet_rewrite_runtime(
        ProdSharedRewriteKernel::default(),
        Box::new(kernel_runtime_hooks(prepare, events)),
        priority,
    )
}

#[cfg(test)]
#[path = "shared_rewrite_prod_tests.rs"]
mod tests;
