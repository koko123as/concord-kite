//! core-ebpf-tc: the user-space TC runtime of kite-ebpf (B1b).
//!
//! Ported from reF1nd/sing-ebpf @ c897f17c110c (`internal/core/tc.go`, `tc_netlink.go`,
//! `runtime/tc_dataplane.go`) and the sing-box `protocol/ebpf` glue (`tc_maintenance.go`,
//! `interface_retry.go`, `inbound_policy.go`) that NetProxy-Magisk ships: NetProxy itself only
//! writes the listener options (`src/defaults/inbound/*.json`: `tc_priority: 1`, local and shared
//! `data_plane: socket_assign`) and runs sing-box's TC runtime, so the behaviour here is that
//! runtime's, re-expressed in Rust rather than translated line by line.
//!
//! - [`assignment`]: the assignment map's key, record identity and reclaim rule (b.1, first part).
//! - [`assignment_store`]: the assignment store and its lookup / conditional release
//!   (`LookupAssignment`, `RemoveAssignmentIfMatch`); [`release_queue`] is the released-record queue.
//! - [`sweep_result`]: `TCFlowSweepResult`, what one bounded flow sweep reports; `SweepFlows` is
//!   [`assignment_store::TcAssignmentStore::sweep_flows`], its return-route half behind
//!   [`assignment_store::ReturnRouteSweep`].
//! - [`outcome_history`]: the interface loop's health / reconcile / outcome history for diagnostics.
//! - [`sweep_diagnostics`]: the sweep counters of the listener's diagnostics (`recordTCAssignmentSweep`).
//! - [`config`]: `prepareTC`'s validation, the LPM gate before the first LPM write and the
//!   initial `tc_control` value.
//! - [`prepare`]: `prepareTC`'s object-load decisions — program selection per attempt, the
//!   storage / legacy-TCP / SOCKMAP retry order and the `bpf_redirect_peer` retry (sing-ebpf @57b271b).
//! - [`backend`]: `TCBackend` over a loaded object — the first control write, the policy write and
//!   `Close` with the flow store reset (b.2).
//! - [`control`]: the `tc_control` / `tc_bypass_marks` state with per-operation rollback and the
//!   rebuild-required invalidation (`TCBackend.{Enable, Disable, Set*, invalidateLocked}`).
//! - [`policy`]: destination CIDR policy updates and the dynamic control flags of a runtime policy
//!   update, each behind `kernel_compat::check_lpm_trie_policy_compatibility`.
//! - [`policy_update`]: `TCBackend.UpdatePolicy` (every mutable policy map, LIFO rollback).
//! - [`attach`]: clsact filter attach / detach per interface role with rollback
//!   (`updateTCInterfaceAttachmentWithOps`); [`netlink`] is the rtnetlink implementation.
//! - [`janitor`]: the assignment janitor (`tc_maintenance.go`).
//! - [`interfaces`]: the interface monitor state, the network generation, the coordinated network
//!   change and one `updateTCInterfaces` / health-check pass over the data-plane traits (b.8).
//! - [`rtnl_monitor`]: the listener's own rtnetlink network-update and default-interface monitors
//!   (sing-tun `monitor_linux.go`, `monitor_shared.go`).
//! - [`monitor`]: the interface-monitor loop wiring and the bypass rule-set retry bridge.
//! - [`flow`]: the original-destination record ext turns into concord's `FlowMeta`.
//! - [`sys`]: the `tc_control` map writer over raw bpf(2).
//! - [`aya_load`]: the [`load::TcObjectLoader`] over aya and the object rewriter (b.2).
//! - [`aya_later`]: the later loads over a runtime's maps over aya (B7 kernel side: private lookup,
//!   netkit programs, direct-listener reload).

pub mod assignment;
pub mod assignment_store;
pub mod attach;
pub mod aya_later;
pub mod aya_load;
pub mod backend;
pub mod bpf_permission;
pub mod bypass_host;
pub mod cgroup_attach;
pub mod cgroup_attach_prod;
pub mod cgroup_aya;
pub mod cgroup_diagnostics;
pub mod cgroup_lifecycle;
pub mod cgroup_maps;
pub mod cgroup_netd;
pub mod cgroup_ownership;
pub mod cgroup_prepare;
pub mod cgroup_prepare_open;
pub mod cgroup_prepare_prod;
pub mod cgroup_program;
pub mod cgroup_runtime_prod;
pub mod cgroup_socket;
#[cfg(test)]
#[path = "cgroup_udp_e2e_tests.rs"]
mod cgroup_udp_e2e_tests;
pub mod cgroup_udp_prod;
pub mod cgroup_udp_reclaim;
pub mod config;
pub mod control;
pub mod dataplane_attach;
pub mod dataplane_close;
pub mod dataplane_health;
pub mod dataplane_ops_prod;
pub mod dataplane_prod;
pub mod dataplane_reconcile;
pub mod dataplane_start;
pub mod delivery;
pub mod delivery_backend_prod;
pub mod delivery_handles_prod;
pub mod delivery_hook_prod;
pub mod delivery_hooks;
pub mod delivery_kernel;
pub mod delivery_netlink;
pub mod delivery_prod;
pub mod destination_backend;
pub mod error;
pub mod flow;
pub mod host_policy;
pub mod interface_lock;
pub mod interfaces;
pub mod janitor;
pub mod listener;
pub mod listener_prod;
pub mod load;
pub mod localnet_lease;
pub mod monitor;
pub mod native_load;
pub mod netlink;
pub mod outcome_history;
pub mod owner_resources;
pub mod pin_dir;
pub mod policy;
pub mod policy_update;
pub mod populate;
pub mod populate_sys;
pub mod prepare;
pub mod prepare_prod;
pub mod redirect_route;
pub mod redirect_route_interface;
pub mod redirect_route_netlink;
pub mod redirect_route_set;
pub mod redirect_route_setup;
pub mod release_queue;
pub mod routing;
pub mod routing_netlink;
pub mod rtnl_monitor;
pub mod runtime_resources;
pub mod runtime_resources_prod;
pub mod selection_registry;
pub mod shared_backend;
pub mod shared_backend_ops;
pub mod shared_backend_prod;
pub mod shared_dataplane;
pub mod shared_dataplane_prod;
pub mod shared_destination_backend;
pub mod shared_flow;
pub mod shared_flow_janitor;
pub mod shared_flow_release;
pub mod shared_flow_sweep;
#[cfg(test)]
#[path = "shared_netns_e2e_tests.rs"]
mod shared_netns_e2e_tests;
pub mod shared_network;
pub mod shared_network_policy;
pub mod shared_rewrite;
pub mod shared_rewrite_prod;
#[cfg(test)]
#[path = "shared_udp_e2e_tests.rs"]
mod shared_udp_e2e_tests;
pub mod socket_destroy;
pub mod sweep_diagnostics;
pub mod sweep_result;
pub mod sys;
pub mod tc_conn;
pub mod tc_diagnostics;
pub mod tc_listeners;
pub mod tc_start;
pub mod tc_stats;
pub mod tc_udp_loop;
pub mod tracker_resources;
pub mod udp_oob_batch;
pub mod udp_reply_socket;
pub mod udp_send;

pub use error::{TcError, TcErrorKind};

/// The LPM gate a writer calls before putting `entries` keys into an LPM trie map, injected so
/// the decisions are testable; production passes [`process_lpm_check`].
pub type LpmCheck<'a> = &'a dyn Fn(&str, usize) -> Result<(), String>;

/// kernel_compat.go::checkLPMTriePolicyCompatibility, the process-wide instance.
pub fn process_lpm_check(scope: &str, entries: usize) -> Result<(), String> {
    core_ebpf_probe::kernel_compat::check_lpm_trie_policy_compatibility(scope, entries)
}
