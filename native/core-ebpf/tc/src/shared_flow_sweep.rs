//! The shared packet-rewrite backend's flow sweeps (B1b b.6, fifth part): the orphaned-flow sweep
//! of the janitor, the purge of a detaching interface's flows and the per-CPU statistics.
//!
//! sing-ebpf @57b271b `internal/core/shared_network_flow.go::{SweepOrphanedFlows (327-419),
//! PurgeInterfaceFlows (421-470), removeOrphanedFlowCandidate (472-499), sharedStat (544-566)}`
//! and the stat indices (512-519). The scan is [`core_ebpf_maps::MapScanScratch`] (map.go
//! `mapScanScratch`); the maps are [`crate::shared_flow::SharedFlowMaps`] plus a
//! [`ScanSource`] over `shared_flow_by_original`. The backend's locks and nil / closed checks
//! wrap these calls there.
//!
//! Behaviour list (one test each, in `shared_flow_sweep_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | W1 | sweep: a non-positive max idle or a zero budget is EINVAL with an empty result | shared_network_flow.go:334-336 |
//! | W2 | sweep: while the clock is not past max idle, nothing is scanned: usage {0, capacity}, complete, known | :343-350 |
//! | W3 | sweep: candidates are entries seen (last_seen ≠ 0) at or before now − max idle | :363-370 |
//! | W4 | sweep: a scan error is the `scan` failure with the error | :373-375 |
//! | W5 | sweep: a candidate userspace still references is retained, not deleted | :479-481, 386-388 |
//! | W6 | sweep: a candidate that is gone (ENOENT) or changed since the scan is skipped; else its generation is deleted and counted when removed | :482-498, 389-398 |
//! | W7 | sweep: a delete error other than ENOENT is the `delete` failure, errors joined flat and de-duplicated over the pass (`(a | b | c)`, W-2), the rest still processed; a candidate whose delete removed the original entry but failed on the token entry is not counted | :389-396, sing multi.go:23-49 |
//! | W8 | sweep: removals accumulate across partial passes (reset when the scan restarted); a complete pass reports entries − removed (floored at 0), resets the count and is known | :382-384, 400-411 |
//! | W9 | purge: interface 0 or budget 0 is EINVAL; a new interface resets the purge scan | :425-440 |
//! | W10 | purge: every entry of the interface has its generation deleted; a scan error returns 0 with the scan's completeness; the first delete error stops with the count so far | :441-469 |
//! | W11 | stats: the sum over CPUs (wrapping like Go's uint64); the four indices of `SB_SHARED_STAT_*` | :512-519, 544-566 |

use core_ebpf_abi::shared_network::{stat, SharedTokenValue};
use core_ebpf_config::maintenance::MapUsage;
use core_ebpf_maps::{MapScanScratch, ScanSource};

use crate::error::KernelError;
use crate::shared_flow::{delete_flow_generation, SharedFlowMaps};
use crate::shared_flow_release::FlowBook;
use crate::shared_network::{sweep_failure, FlowHandle, OriginalKey};

/// shared_network_flow.go:512-519: the per-CPU `shared_stats` indices.
pub const STAT_TOKEN_RESERVATION_FAILURE: u32 = stat::TOKEN_RESERVATION_FAILURE;
pub const STAT_REWRITE_FAILURE: u32 = stat::REWRITE_FAILURE;
pub const STAT_INGRESS_FRAGMENT_PASS: u32 = stat::INGRESS_FRAGMENT_PASS;
pub const STAT_EGRESS_FRAGMENT_PASS: u32 = stat::EGRESS_FRAGMENT_PASS;

/// shared_network_abi.go:133-148 `SharedPacketRewriteSweepResult`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SweepResult {
    pub scanned: u32,
    pub removed: u32,
    pub retained: u32,
    pub usage: MapUsage,
    pub complete: bool,
    pub usage_known: bool,
    /// One of [`sweep_failure`], empty for none.
    pub failure: &'static str,
}

/// The sweep fields of `SharedPacketRewriteBackend` (`flowSweepScratch`, `flowSweepRemoved`,
/// `flowSweepCandidates`, `purgeSweepScratch`, `purgeInterfaceIndex`).
pub struct FlowSweeps {
    scratch: MapScanScratch<OriginalKey, SharedTokenValue>,
    removed: u32,
    candidates: Vec<(OriginalKey, SharedTokenValue)>,
    purge_scratch: MapScanScratch<OriginalKey, SharedTokenValue>,
    purge_interface_index: u32,
}

impl Default for FlowSweeps {
    fn default() -> Self {
        FlowSweeps {
            scratch: MapScanScratch::new(),
            removed: 0,
            candidates: Vec::new(),
            purge_scratch: MapScanScratch::new(),
            purge_interface_index: 0,
        }
    }
}

fn errno(e: core_ebpf_maps::Errno) -> KernelError {
    KernelError::errno(e.0)
}

/// sing `E.Errors(sweepErr, removeErr)` folded over a pass (W-2, review §159.2): the members are
/// kept flat (`ExpandAll` of the multi-error built so far) and de-duplicated by text over the
/// whole set, so three different errors read `(a | b | c)` (sing common/exceptions/multi.go:23-49).
#[derive(Default)]
struct Errors(Vec<KernelError>);

impl Errors {
    fn push(&mut self, e: KernelError) {
        if !self.0.iter().any(|x| x.message == e.message) {
            self.0.push(e);
        }
    }

    fn finish(mut self) -> Option<KernelError> {
        match self.0.len() {
            0 => None,
            1 => self.0.pop(),
            _ => {
                let text: Vec<&str> = self.0.iter().map(|e| e.message.as_str()).collect();
                Some(KernelError { errno: None, message: format!("({})", text.join(" | ")) })
            }
        }
    }
}

impl FlowSweeps {
    /// W1-W8: shared_network_flow.go:327-419 `SweepOrphanedFlows` past the backend checks.
    /// `now_ns` is CLOCK_MONOTONIC, `max_idle_ns` a Go `time.Duration`, `capacity`
    /// `mapCapacity.Proxy`.
    #[allow(clippy::too_many_arguments)]
    pub fn sweep_orphaned<M>(
        &mut self,
        maps: &mut M,
        book: &FlowBook,
        listener_port: u16,
        capacity: u32,
        now_ns: u64,
        max_idle_ns: i64,
        fallback_budget: u32,
    ) -> (SweepResult, Option<KernelError>)
    where
        M: SharedFlowMaps + ScanSource<OriginalKey, SharedTokenValue>,
    {
        if max_idle_ns <= 0 || fallback_budget == 0 {
            return (SweepResult::default(), Some(KernelError::errno(libc::EINVAL)));
        }
        let max_idle = max_idle_ns as u64;
        if now_ns <= max_idle {
            let usage = MapUsage { entries: 0, capacity };
            return (SweepResult { usage, complete: true, usage_known: true, ..Default::default() }, None);
        }
        let stale_before = now_ns - max_idle;
        self.candidates.clear();
        let candidates = &mut self.candidates;
        let scan = self.scratch.scan_source(
            Some(&*maps as &dyn ScanSource<OriginalKey, SharedTokenValue>),
            capacity,
            fallback_budget,
            |key, value| {
                if value.last_seen_ns != 0 && value.last_seen_ns <= stale_before {
                    candidates.push((key, value));
                }
            },
        );
        let scan = match scan {
            Ok(scan) => scan,
            Err((_, e)) => {
                return (SweepResult { failure: sweep_failure::SCAN, ..Default::default() }, Some(errno(e)));
            }
        };
        let mut result = SweepResult {
            scanned: scan.scanned,
            usage: MapUsage { entries: 0, capacity },
            complete: scan.complete,
            usage_known: scan.complete,
            ..Default::default()
        };
        let mut sweep_err = Errors::default();
        if scan.restarted {
            self.removed = 0;
        }
        for (key, value) in std::mem::take(&mut self.candidates) {
            let flow = FlowHandle::from_original(key, value.token_addr, listener_port, value.generation);
            match remove_orphaned_candidate(maps, book, &flow, &value) {
                Candidate::Retained => result.retained += 1,
                Candidate::Done(removed) => result.removed += removed as u32,
                Candidate::Failed(e) if e.errno == Some(libc::ENOENT) => {}
                Candidate::Failed(e) => {
                    result.failure = sweep_failure::DELETE;
                    sweep_err.push(e);
                }
            }
        }
        self.removed += result.removed;
        if result.complete {
            result.usage.entries = scan.entries.saturating_sub(self.removed);
            self.removed = 0;
            result.usage_known = true;
        }
        (result, sweep_err.finish())
    }

    /// W9/W10: shared_network_flow.go:421-470 `PurgeInterfaceFlows` past the backend checks:
    /// (removed, scan complete, error).
    pub fn purge_interface_flows<M>(
        &mut self,
        maps: &mut M,
        listener_port: u16,
        capacity: u32,
        interface_index: u32,
        budget: u32,
    ) -> (u32, bool, Option<KernelError>)
    where
        M: SharedFlowMaps + ScanSource<OriginalKey, SharedTokenValue>,
    {
        if interface_index == 0 || budget == 0 {
            return (0, false, Some(KernelError::errno(libc::EINVAL)));
        }
        self.candidates.clear();
        if self.purge_interface_index != interface_index {
            self.purge_scratch = MapScanScratch::new();
            self.purge_interface_index = interface_index;
        }
        let candidates = &mut self.candidates;
        let scan = self.purge_scratch.scan_source(
            Some(&*maps as &dyn ScanSource<OriginalKey, SharedTokenValue>),
            capacity,
            budget,
            |key, value| {
                if key.ifindex == interface_index {
                    candidates.push((key, value));
                }
            },
        );
        let scan = match scan {
            Ok(scan) => scan,
            Err((scan, e)) => return (0, scan.complete, Some(errno(e))),
        };
        let mut removed = 0;
        for (key, value) in std::mem::take(&mut self.candidates) {
            let flow = FlowHandle::from_original(key, value.token_addr, listener_port, value.generation);
            // shared_network_flow.go:462 takes only the error
            if let (_, Some(e)) = delete_flow_generation(maps, &flow) {
                return (removed, scan.complete, Some(e));
            }
            removed += 1;
        }
        (removed, scan.complete, None)
    }
}

enum Candidate {
    Retained,
    Done(bool),
    Failed(KernelError),
}

/// W5/W6: shared_network_flow.go:472-499 `removeOrphanedFlowCandidate`.
fn remove_orphaned_candidate(
    maps: &mut impl SharedFlowMaps,
    book: &FlowBook,
    flow: &FlowHandle,
    seen: &SharedTokenValue,
) -> Candidate {
    if book.state(flow).is_some_and(|s| s.references > 0) {
        return Candidate::Retained;
    }
    match maps.lookup_original(&flow.original_key) {
        Err(e) if e.errno == Some(libc::ENOENT) => Candidate::Done(false),
        Err(e) => Candidate::Failed(e),
        Ok(current) if current != *seen => Candidate::Done(false),
        // :389-398: with an error the candidate is not counted, removed or not
        Ok(_) => match delete_flow_generation(maps, flow) {
            (removed, None) => Candidate::Done(removed),
            (_, Some(e)) => Candidate::Failed(e),
        },
    }
}

/// W11: shared_network_flow.go:556-565: the per-CPU values summed (Go uint64 wraps).
pub fn stat_total(per_cpu: &[u64]) -> u64 {
    per_cpu.iter().fold(0u64, |total, v| total.wrapping_add(*v))
}

#[cfg(test)]
#[path = "shared_flow_sweep_tests.rs"]
mod tests;
