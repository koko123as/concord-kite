//! The extensions `bins/desktop` installs with feature `ebpf`
//! (`concord_common::ext::install(concord_core_ebpf_ext::extensions())`, native/core-patches 0005).
//! Their types are the ones of `concord_common::ext` (native/core-patches 0001; docs/engine-hooks.rs
//! follows it). The B1 crates stay independent of the core; the adapters live here
//! (docs/integration-ext-plan.md §2, docs/next-gaps/03-b1bcd-wiring-checklist.md §0).
//!
//! Registered so far: `concord tools ebpf` ([`EbpfTool`], sing-box `cmd/sing-box/cmd_tools_ebpf.go`)
//! and the exit hook ([`retry_retained_on_exit`], sing-box `box_ebpf_cleanup.go`). The `type: ebpf`
//! listener factory and the socket hook follow (checklist 0.2–0.5).

use std::ffi::OsString;
use std::sync::Arc;

use concord_common::ext::{Extensions, ToolCommand};

/// `concord tools ebpf ...` (sing-box `cmd/sing-box/cmd_tools_ebpf.go::commandEBPF`).
pub struct EbpfTool;

impl ToolCommand for EbpfTool {
    fn name(&self) -> &'static str {
        core_ebpf_tools::TOOL_NAME
    }

    fn run(&self, args: Vec<OsString>) -> i32 {
        core_ebpf_tools::run(args)
    }
}

/// sing-box `box_ebpf_cleanup.go::retryRetainedEBPFResourcesOnClose`, run after `concord run`
/// stops: cleanups a closed inbound could not finish are retried on the process-wide registry.
pub fn retry_retained_on_exit() {
    let registry = core_ebpf_runtime_core::cleanup::global();
    if let Err(e) = core_ebpf_runtime_core::cleanup::retry_retained_ebpf_resources_on_close(registry) {
        log::error!("{e}");
    }
}

/// Everything this crate registers with the core; installed once per process before the engine
/// starts.
pub fn extensions() -> Extensions {
    Extensions {
        tools: vec![Arc::new(EbpfTool)],
        on_exit: vec![Box::new(retry_retained_on_exit)],
        ..Extensions::default()
    }
}
