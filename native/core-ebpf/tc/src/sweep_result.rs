//! The result of one bounded flow sweep (`TCBackend.SweepFlows`).
//!
//! sing-ebpf @c897f17 `internal/core/tc_assignment.go:89-124` (`TCFlowSweepResult`, the
//! `TCFlowSweepFailure*` texts) and `tc_release_queue.go:100` (`recordReleased`). The janitor reads
//! the subset in [`crate::janitor::TcFlowSweep`].

use std::time::Duration;

use core_ebpf_config::maintenance::MapUsage;

use crate::release_queue::record_released;

/// tc_assignment.go:119 `TCFlowSweepFailureClosed`
pub const FAILURE_CLOSED: &str = "closed";
/// tc_assignment.go:120 `TCFlowSweepFailureScan`
pub const FAILURE_SCAN: &str = "scan";
/// tc_assignment.go:121 `TCFlowSweepFailureLookup`
pub const FAILURE_LOOKUP: &str = "lookup";
/// tc_assignment.go:122 `TCFlowSweepFailureDelete`
pub const FAILURE_DELETE: &str = "delete";
/// tc_assignment.go:123 `TCFlowSweepFailureRetirement`
pub const FAILURE_RETIREMENT: &str = "retirement_failed";

/// tc_assignment.go:93 `TCFlowSweepResult`: one bounded cleanup pass. `failure` / `failure_map`
/// are Go's strings, empty for none.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TcFlowSweepResult {
    pub return_usage: MapUsage,
    pub return_usage_known: bool,
    pub return_scanned: u32,
    pub return_removed: u32,
    pub usage: MapUsage,
    pub scanned: u32,
    pub removed: u32,
    pub complete: bool,
    pub usage_known: bool,
    pub pressure: bool,
    pub failure: &'static str,
    pub failure_map: &'static str,
    pub missing: u32,
    pub superseded: u32,
    pub in_flight: u32,
    /// The assignments or the return routes, whichever are more, whose consumers are gone and that
    /// wait for the release grace.
    pub released_pending: u32,
    /// How long until the oldest of either can be reclaimed; zero with pending records means now.
    pub released_due: Duration,
}

impl TcFlowSweepResult {
    /// tc_release_queue.go:100 `recordReleased`
    pub fn record_released(&mut self, pending: usize, due: Duration) {
        record_released(&mut self.released_pending, &mut self.released_due, pending, due);
    }
}
