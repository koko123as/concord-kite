//! The extensions `bins/desktop` installs with feature `ebpf`
//! (`concord_common::ext::install(concord_core_ebpf_ext::extensions())`, native/core-patches 0005).
//! Their types are the ones of `concord_common::ext` (native/core-patches 0001; docs/engine-hooks.rs
//! follows it). The B1 crates stay independent of the core; the adapters live here
//! (docs/integration-ext-plan.md §2, docs/next-gaps/03-b1bcd-wiring-checklist.md §0).
//!
//! Registered: the `type: ebpf` listener factory ([`factory::EbpfFactory`], sing-box
//! `include/ebpf.go::registerEBPFInbound`), the socket hook ([`socket_hook::SocketHookAdapter`],
//! sing-box `route/network_ebpf.go` + `common/dialer/ebpf_self_bypass_linux.go`), `concord tools
//! ebpf` ([`EbpfTool`], sing-box `cmd/sing-box/cmd_tools_ebpf.go`), the controller's `GET /ebpf`
//! ([`diagnostics::EbpfDiagnosticsHook`], sing-box `daemon/started_service_ebpf.go`) and the exit
//! hook ([`retry_retained_on_exit`], sing-box `box_ebpf_cleanup.go`).

pub mod android;
pub mod cgroup_dataplane;
pub mod cgroup_udp;
pub mod cgroup_udp_packet;
pub mod diagnostics;
pub mod diagnostics_counters;
pub mod diagnostics_snapshot;
pub mod diagnostics_tc_extra;
pub mod executor;
pub mod factory;
pub mod fake6;
pub mod fakeip_icmp_route;
pub mod interfaces;
pub mod listener;
pub mod local_udp_nat;
pub mod network_reset;
pub mod process_owner;
pub mod shared_rewrite;
pub mod shared_rewrite_prod;
pub mod shared_udp;
pub mod socket_hook;
pub mod tc_conn;
pub mod tc_dataplane;
pub mod tc_maintenance;
pub mod tc_udp;
pub mod udp_nat;

#[cfg(test)]
mod dp1_bus_tests;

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
        tracing::error!("{e}");
    }
}

/// Everything this crate registers with the core; installed once per process before the engine
/// starts.
pub fn extensions() -> Extensions {
    Extensions {
        listeners: vec![Arc::new(factory::EbpfFactory)],
        socket_hook: Some(Arc::new(socket_hook::SocketHookAdapter)),
        diagnostics: vec![Arc::new(diagnostics::EbpfDiagnosticsHook)],
        tools: vec![Arc::new(EbpfTool)],
        on_exit: vec![Box::new(retry_retained_on_exit)],
        ..Extensions::default()
    }
}
