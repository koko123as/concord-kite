//! The assignment-sweep counters of one listener's diagnostics (M4): sing-box
//! `protocol/ebpf/tc_maintenance.go:191-228 recordTCAssignmentSweep`, the pressure flag the janitor
//! stores (:163 `tcAssignmentSweepPressure.Store(active)`), and how `diagnostics_snapshot.go:221-251`
//! reads them into `EBPFTCStatus.Assignment` / `.Returns`.
//!
//! Each value is its own atomic, as upstream (`atomic.Uint64` / `atomic.Bool` / `atomic.Value`), so
//! a snapshot taken during a record may mix two passes exactly as Go's may; the strings sit behind
//! one small lock each (`atomic.Value` of a string).

use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use core_ebpf_config::runtime_diagnostics::{EbpfTcAssignmentStatus, EbpfTcReturnStatus, Timestamp};

use crate::janitor::TcFlowSweep;

#[derive(Debug, Default)]
pub struct TcSweepDiagnostics {
    return_scanned: AtomicU64,
    return_removed: AtomicU64,
    usage_known: AtomicBool,
    return_usage_known: AtomicBool,
    failure_map: Mutex<&'static str>,
    entries: AtomicU64,
    sampled_peak: AtomicU64,
    capacity: AtomicU64,
    return_entries: AtomicU64,
    return_sampled_peak: AtomicU64,
    return_capacity: AtomicU64,
    scanned: AtomicU64,
    removed: AtomicU64,
    missing: AtomicU64,
    superseded: AtomicU64,
    in_flight: AtomicU64,
    runs: AtomicU64,
    failure: Mutex<&'static str>,
    complete: AtomicBool,
    /// UnixNano, 0 for none
    last_at: AtomicI64,
    partial: AtomicU64,
    partial_at: AtomicI64,
    pressure: AtomicBool,
}

fn unix_nanos(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
}

fn timestamp(nanos: i64) -> Option<Timestamp> {
    (nanos != 0).then(|| Timestamp::from_unix(nanos.div_euclid(1_000_000_000), nanos.rem_euclid(1_000_000_000) as u32))
}

impl TcSweepDiagnostics {
    pub fn new() -> Self {
        Self::default()
    }

    /// tc_maintenance.go:191 `recordTCAssignmentSweep`, at `now` (`time.Now()`): counters add, the
    /// usage of a map is stored (and its sampled peak raised) only when it was read, the failure map
    /// and failure replace the last ones, and a pass that is not complete or failed counts as
    /// partial, stamping when the current run of partial passes began (cleared by a complete,
    /// clean pass).
    pub fn record(&self, result: &TcFlowSweep, now: SystemTime) {
        self.return_scanned.fetch_add(u64::from(result.return_scanned), Ordering::Relaxed);
        self.return_removed.fetch_add(u64::from(result.return_removed), Ordering::Relaxed);
        self.usage_known.store(result.usage_known, Ordering::Relaxed);
        self.return_usage_known.store(result.return_usage_known, Ordering::Relaxed);
        *self.failure_map.lock().unwrap_or_else(|e| e.into_inner()) = result.failure_map;
        if result.usage_known {
            let entries = u64::from(result.usage.entries);
            self.entries.store(entries, Ordering::Relaxed);
            if entries > self.sampled_peak.load(Ordering::Relaxed) {
                self.sampled_peak.store(entries, Ordering::Relaxed);
            }
            self.capacity.store(u64::from(result.usage.capacity), Ordering::Relaxed);
        }
        if result.return_usage_known {
            let entries = u64::from(result.return_usage.entries);
            self.return_entries.store(entries, Ordering::Relaxed);
            if entries > self.return_sampled_peak.load(Ordering::Relaxed) {
                self.return_sampled_peak.store(entries, Ordering::Relaxed);
            }
            self.return_capacity.store(u64::from(result.return_usage.capacity), Ordering::Relaxed);
        }
        self.scanned.fetch_add(u64::from(result.scanned), Ordering::Relaxed);
        self.removed.fetch_add(u64::from(result.removed), Ordering::Relaxed);
        self.missing.fetch_add(u64::from(result.missing), Ordering::Relaxed);
        self.superseded.fetch_add(u64::from(result.superseded), Ordering::Relaxed);
        self.in_flight.fetch_add(u64::from(result.in_flight), Ordering::Relaxed);
        self.runs.fetch_add(1, Ordering::Relaxed);
        *self.failure.lock().unwrap_or_else(|e| e.into_inner()) = result.failure;
        self.complete.store(result.complete, Ordering::Relaxed);
        let now = unix_nanos(now);
        self.last_at.store(now, Ordering::Relaxed);
        if result.complete && result.failure.is_empty() {
            self.partial_at.store(0, Ordering::Relaxed);
        } else {
            self.partial.fetch_add(1, Ordering::Relaxed);
            if self.partial_at.load(Ordering::Relaxed) == 0 {
                self.partial_at.store(now, Ordering::Relaxed);
            }
        }
    }

    /// tc_maintenance.go:163 `tcAssignmentSweepPressure.Store(active)`
    pub fn set_pressure(&self, active: bool) {
        self.pressure.store(active, Ordering::Relaxed);
    }

    /// diagnostics_snapshot.go:221-251: the assignment and return-route status from the counters.
    pub fn fill(&self, assignment: &mut EbpfTcAssignmentStatus, returns: &mut EbpfTcReturnStatus) {
        assignment.scanned = self.scanned.load(Ordering::Relaxed);
        assignment.removed = self.removed.load(Ordering::Relaxed);
        assignment.missing = self.missing.load(Ordering::Relaxed);
        assignment.superseded = self.superseded.load(Ordering::Relaxed);
        assignment.in_flight = self.in_flight.load(Ordering::Relaxed);
        assignment.complete = self.complete.load(Ordering::Relaxed);
        assignment.entries = self.entries.load(Ordering::Relaxed);
        returns.entries = self.return_entries.load(Ordering::Relaxed);
        assignment.sampled_peak = self.sampled_peak.load(Ordering::Relaxed);
        returns.sampled_peak = self.return_sampled_peak.load(Ordering::Relaxed);
        returns.capacity = self.return_capacity.load(Ordering::Relaxed);
        returns.scanned = self.return_scanned.load(Ordering::Relaxed);
        returns.removed = self.return_removed.load(Ordering::Relaxed);
        assignment.usage_known = self.usage_known.load(Ordering::Relaxed);
        returns.usage_known = self.return_usage_known.load(Ordering::Relaxed);
        assignment.failure_map = (*self.failure_map.lock().unwrap_or_else(|e| e.into_inner())).to_string();
        assignment.capacity = self.capacity.load(Ordering::Relaxed);
        assignment.pressure = self.pressure.load(Ordering::Relaxed);
        assignment.runs = self.runs.load(Ordering::Relaxed);
        assignment.partial = self.partial.load(Ordering::Relaxed);
        assignment.failure = (*self.failure.lock().unwrap_or_else(|e| e.into_inner())).to_string();
        assignment.last_at = timestamp(self.last_at.load(Ordering::Relaxed));
        assignment.partial_at = timestamp(self.partial_at.load(Ordering::Relaxed));
    }
}

#[cfg(test)]
mod tests {
    //! | # | behaviour | Go source | test |
    //! |---|---|---|---|
    //! | M4a | counters add per pass; runs counts passes | tc_maintenance.go:192-193, 211-216 | `counters_accumulate` |
    //! | M4b | usage stored and peak raised only when known; an unknown pass keeps the last usage | tc_maintenance.go:194-210 | `usage_only_when_known` |
    //! | M4c | partial: not complete or failed adds one and stamps the start of the run; a clean complete pass clears the stamp but not the count | tc_maintenance.go:217-227 | `partial_runs` |
    //! | M4d | failure / failure map replace; pressure is the janitor's flag | tc_maintenance.go:196, 217, 163 | `strings_and_pressure` |
    //! | M4e | a pass whose return scan failed keeps the assignment map's usage valid and reports the return usage as not current | maintenance_test.go:93-99; tc_maintenance.go:194-195 | `tc_sweep_reports_independent_map_validity` |
    //! | M4f | per-map snapshots stay apart: the assignment entries follow the new pass, the return entries keep the last known value | maintenance_test.go:100-102; tc_maintenance.go:197-210 | `tc_sweep_reports_independent_map_validity` |
    //! | M4g | the failing map's name is reported | maintenance_test.go:103-105; tc_maintenance.go:196 | `tc_sweep_reports_independent_map_validity` |
    //! | M4h | a failed scan leaves the last known return peak alone | maintenance_test.go:106-108; tc_maintenance.go:204-210 | `tc_sweep_reports_independent_map_validity` |
    //! | M4i | a later pass with lower occupancy keeps both lifetime sampled peaks | maintenance_test.go:109-115; tc_maintenance.go:199-201, 206-208 | `tc_sweep_reports_independent_map_validity` |
    use super::*;
    use core_ebpf_config::maintenance::MapUsage;
    use std::time::Duration;

    fn t(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn snapshot(d: &TcSweepDiagnostics) -> (EbpfTcAssignmentStatus, EbpfTcReturnStatus) {
        let (mut a, mut r) = Default::default();
        d.fill(&mut a, &mut r);
        (a, r)
    }

    #[test]
    fn counters_accumulate() {
        let d = TcSweepDiagnostics::new();
        let pass = TcFlowSweep {
            scanned: 3,
            removed: 2,
            missing: 1,
            superseded: 4,
            in_flight: 5,
            return_scanned: 6,
            return_removed: 7,
            complete: true,
            ..Default::default()
        };
        d.record(&pass, t(10));
        d.record(&pass, t(11));
        let (a, r) = snapshot(&d);
        assert_eq!((a.scanned, a.removed, a.missing, a.superseded, a.in_flight, a.runs), (6, 4, 2, 8, 10, 2));
        assert_eq!((r.scanned, r.removed), (12, 14));
        assert_eq!(a.last_at, Some(Timestamp::from_unix(11, 0)));
    }

    #[test]
    fn usage_only_when_known() {
        let d = TcSweepDiagnostics::new();
        let known = |entries, ret| TcFlowSweep {
            usage_known: true,
            usage: MapUsage { entries, capacity: 100 },
            return_usage_known: true,
            return_usage: MapUsage { entries: ret, capacity: 50 },
            complete: true,
            ..Default::default()
        };
        d.record(&known(40, 9), t(1));
        d.record(&known(20, 3), t(2));
        d.record(&TcFlowSweep::default(), t(3));
        let (a, r) = snapshot(&d);
        assert_eq!((a.entries, a.sampled_peak, a.capacity, a.usage_known), (20, 40, 100, false));
        assert_eq!((r.entries, r.sampled_peak, r.capacity, r.usage_known), (3, 9, 50, false));
    }

    #[test]
    fn partial_runs() {
        let d = TcSweepDiagnostics::new();
        d.record(&TcFlowSweep { complete: false, ..Default::default() }, t(5));
        d.record(&TcFlowSweep { complete: true, failure: "scan", ..Default::default() }, t(6));
        let (a, _) = snapshot(&d);
        assert_eq!((a.partial, a.partial_at.clone()), (2, Some(Timestamp::from_unix(5, 0))));
        d.record(&TcFlowSweep { complete: true, ..Default::default() }, t(7));
        let (a, _) = snapshot(&d);
        assert_eq!((a.partial, a.partial_at), (2, None));
    }

    #[test]
    fn strings_and_pressure() {
        let d = TcSweepDiagnostics::new();
        d.record(&TcFlowSweep { failure: "lookup", failure_map: "sb_tc_assign", ..Default::default() }, t(1));
        d.set_pressure(true);
        let (a, _) = snapshot(&d);
        assert_eq!((a.failure.as_str(), a.failure_map.as_str(), a.pressure), ("lookup", "sb_tc_assign", true));
        d.record(&TcFlowSweep::default(), t(2));
        d.set_pressure(false);
        let (a, _) = snapshot(&d);
        assert_eq!((a.failure.as_str(), a.failure_map.as_str(), a.pressure), ("", "", false));
    }

    /// sing-box e04d310 `protocol/ebpf/maintenance_test.go:87-116` `TestTCSweepReportsIndependentMapValidity`
    /// (M4e–M4i): the same three passes and the same six checks, read through `fill` as
    /// `diagnostics_snapshot.go` reads the atomics.
    #[test]
    fn tc_sweep_reports_independent_map_validity() {
        let d = TcSweepDiagnostics::new();
        // maintenance_test.go:89-92
        d.record(
            &TcFlowSweep {
                usage: MapUsage { entries: 7, capacity: 64 },
                usage_known: true,
                return_usage: MapUsage { entries: 40, capacity: 64 },
                return_usage_known: true,
                complete: true,
                ..Default::default()
            },
            t(1),
        );
        // maintenance_test.go:93-96
        d.record(
            &TcFlowSweep {
                usage: MapUsage { entries: 8, capacity: 64 },
                usage_known: true,
                failure_map: "sb_tc_return",
                failure: "scan",
                ..Default::default()
            },
            t(2),
        );
        let (a, r) = snapshot(&d);
        // :97-99
        assert!(
            a.usage_known && !r.usage_known,
            "return failure erased assignment validity or reported stale return usage as current"
        );
        // :100-102
        assert!(a.entries == 8 && r.entries == 40, "per-map snapshots were mixed");
        // :103-105
        assert_eq!(a.failure_map, "sb_tc_return", "failure map");
        // :106-108
        assert!(a.sampled_peak == 8 && r.sampled_peak == 40, "failed scan changed the last known peak");
        // :109-112
        d.record(
            &TcFlowSweep {
                usage: MapUsage { entries: 1, capacity: 64 },
                usage_known: true,
                return_usage: MapUsage { entries: 2, capacity: 64 },
                return_usage_known: true,
                complete: true,
                ..Default::default()
            },
            t(3),
        );
        let (a, r) = snapshot(&d);
        // :113-115
        assert!(a.sampled_peak == 8 && r.sampled_peak == 40, "lower occupancy erased lifetime sampled peaks");
    }
}
