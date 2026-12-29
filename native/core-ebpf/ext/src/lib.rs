//! The extensions `bins/desktop` installs with feature `ebpf`
//! (`concord_common::ext::install(concord_core_ebpf_ext::extensions())`, native/core-patches 0005).
//!
//! Stub: nothing is registered yet, so the core behaves as upstream's. The listener factory
//! (`type: ebpf`), the socket hook, the `concord tools ebpf` command and the exit hook come from the
//! B1 crates of native/core-ebpf when they are wired in; their types are the ones of
//! `concord_common::ext` (native/core-patches 0001; docs/engine-hooks.rs follows it).

// linked so the dependency graph is the one the wired-in version has
use concord_core_ebpf as _;

/// Everything this crate registers with the core; installed once per process before the engine
/// starts.
pub fn extensions() -> concord_common::ext::Extensions {
    concord_common::ext::Extensions::default()
}
