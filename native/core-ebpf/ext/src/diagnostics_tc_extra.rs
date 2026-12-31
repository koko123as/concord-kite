//! The TC parts of GET /ebpf that S14 left unset (review §135 "not wired yet"): sing-box e04d310
//! `protocol/ebpf/diagnostics_snapshot.go::diagnosticsLocked` — the `tc.` backend selections
//! (:127), the TC health-check / reconcile times with their `degraded` / `recovering` /
//! `needs_reconcile` adjustments of `health_status` and the recovery block (:205-219, :257-281),
//! the network generation (:220) and the assignment / return-route sweep counters (:221-251).
//!
//! The stores already run: the interface loop records into [`TcOutcomeHistory`] (`i.diagnostics`,
//! `core_ebpf_tc::outcome_history`), the janitor into [`TcSweepDiagnostics`] (tc_maintenance M4)
//! and the monitor state keeps the generation ([`core_ebpf_tc::interfaces::NetworkGeneration`]);
//! this file only reads them into the snapshot, the listener hands them in through
//! [`crate::diagnostics_snapshot::ListenerRuntime`].
//!
//! Behaviour list (diagnostics_snapshot.go unless named; each has a test below):
//! - X1 with a TC data plane its `TCDiagnostics().Selections` are added to `selections` under the
//!   `tc.` prefix (:126-127); without one nothing is added (:123-124).
//! - X2 each selection keeps requested / probed / verified / selected / stage / fallback reason and
//!   every fallback attempt in order (`appendBackendSelections`, :472-484).
//! - X3 the last health-check time is reported once a check was recorded, and an unhealthy last
//!   check turns `attached` (only) into `degraded` (:209-215, diagnostics_state.go:28-33).
//! - X4 the last reconcile time is reported once one was recorded (:216-219).
//! - X5 `tc.network_generation` is the inbound's current generation, read whether or not a TC data
//!   plane runs (:220, :33 `currentNetworkGeneration`, interface_events.go:140-145).
//! - X6 `tc.assignment` / `tc.returns` are the sweep counters, read whether or not a TC data plane
//!   runs (:221-251); the pressure flag and failure then reach the current issue (:525-528).
//! - X7 a Recoverable / Unrecoverable component of the last update outcome sets `recovery.pending` /
//!   `unrecoverable`, which turn a non-empty health status into `recovering` / `needs_reconcile`
//!   (:257-272) and then decide `state` (:449); the last recovery and next retry times (:273-280)
//!   and the recovery counters (counters.go:50-52) come from the same history.
//! - X8 the order of :123-272: the TC status of S14 first, then the history's adjustments (so a
//!   rebuild-free unhealthy check reads `degraded`, and a pending outcome overrides it).
//!
//! Not ported (registered): `recovery.cgroup_queue_overflow*` (:252-256), whose cgroup recovery
//! queue is not in this build (the cgroup start stage refuses).

use std::sync::Arc;

use core_ebpf_config::runtime_diagnostics::{
    EbpfBackendSelection, EbpfRuntimeDiagnostics, EbpfSelfBypassFallbackAttempt,
};
use core_ebpf_selfbypass::selection::{BackendSelection, BackendSelections};
use core_ebpf_tc::outcome_history::TcOutcomeHistory;
use core_ebpf_tc::sweep_diagnostics::TcSweepDiagnostics;
use core_ebpf_tc::tc_diagnostics::TcDiagnostics;

/// What the listener reads for X3–X7 at snapshot time. The default (nothing started) reads as
/// Go's zero state: no times, generation 0, zero counters.
#[derive(Debug, Clone, Default)]
pub struct TcExtraView {
    /// `i.diagnostics` of the interface loop (None: the loop's state never existed).
    pub history: Option<Arc<TcOutcomeHistory>>,
    /// the janitor's sweep counters (None: no start state).
    pub sweep: Option<Arc<TcSweepDiagnostics>>,
    /// `runtime.networkGeneration`
    pub network_generation: u64,
}

/// X2: `appendBackendSelections`' conversion of one selection.
pub fn backend_selection(s: &BackendSelection) -> EbpfBackendSelection {
    EbpfBackendSelection {
        requested: s.requested.clone(),
        probed: s.probed.clone(),
        verified: s.verified,
        selected: s.selected.clone(),
        stage: s.stage.clone(),
        fallback_reason: s.fallback_reason.clone(),
        fallback_attempts: s
            .fallback_attempts
            .iter()
            .map(|a| EbpfSelfBypassFallbackAttempt {
                candidate: a.candidate.clone(),
                stage: a.stage.clone(),
                reason: a.reason.clone(),
                detail: a.detail.clone(),
            })
            .collect(),
    }
}

/// X1, X2: diagnostics_snapshot.go:127 with :472-484.
pub fn append_tc_selections(d: &mut EbpfRuntimeDiagnostics, states: &BackendSelections) {
    for (name, state) in states {
        d.selections.insert(format!("tc.{name}"), backend_selection(state));
    }
}

/// X1–X8: what diagnosticsLocked adds after the TC status of S14 and before `state` is derived.
pub fn apply(d: &mut EbpfRuntimeDiagnostics, tc: Option<&TcDiagnostics>, view: &TcExtraView) {
    if let Some(tc) = tc {
        append_tc_selections(d, &tc.selections);
    }
    if let Some(history) = &view.history {
        history.fill(&mut d.tc, &mut d.recovery, &mut d.counters);
    }
    d.tc.network_generation = view.network_generation;
    if let Some(sweep) = &view.sweep {
        sweep.fill(&mut d.tc.assignment, &mut d.tc.returns);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use core_ebpf_config::config::DataPlaneKind;
    use core_ebpf_config::runtime_diagnostics::{
        EbpfAttachmentDiagnostics, Timestamp, STATE_NEEDS_ATTENTION, STATE_NORMAL, STATE_RECOVERING,
    };
    use core_ebpf_runtime_core::retry::{ComponentOutcome, TcUpdateOutcome};
    use core_ebpf_selfbypass::selection::FallbackAttempt;
    use core_ebpf_tc::janitor::TcFlowSweep;

    use crate::diagnostics_snapshot::{build_snapshot, RuntimeView, SnapshotSpec};

    fn t(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }
    fn spec() -> SnapshotSpec {
        SnapshotSpec {
            tag: "kite-ebpf".into(),
            local: DataPlaneKind::SocketAssign,
            shared: DataPlaneKind::Disabled,
            ..Default::default()
        }
    }
    fn attached_tc() -> TcDiagnostics {
        TcDiagnostics { attachment_count: 1, ..Default::default() }
    }
    fn view(tc: Option<TcDiagnostics>, extra: TcExtraView) -> RuntimeView {
        RuntimeView {
            attachments: vec![EbpfAttachmentDiagnostics {
                interface_name: "eth0".into(),
                role: "local".into(),
                ..Default::default()
            }],
            tc,
            tc_extra: extra,
            ..Default::default()
        }
    }
    fn with_history(h: &Arc<TcOutcomeHistory>) -> TcExtraView {
        TcExtraView { history: Some(h.clone()), ..Default::default() }
    }
    fn outcome(general: ComponentOutcome) -> TcUpdateOutcome {
        TcUpdateOutcome { general, ..Default::default() }
    }

    /// X1 — diagnostics_snapshot.go:123-127
    #[test]
    fn x1_tc_selections_are_prefixed_only_with_a_tc_data_plane() {
        let mut tc = attached_tc();
        tc.selections
            .insert("delivery_link".into(), BackendSelection { selected: "netkit".into(), ..Default::default() });
        tc.selections
            .insert("listener_lookup".into(), BackendSelection { selected: "sockmap".into(), ..Default::default() });
        let d = build_snapshot(&spec(), "", view(Some(tc), TcExtraView::default()));
        assert_eq!(d.selections.keys().collect::<Vec<_>>(), ["tc.delivery_link", "tc.listener_lookup"]);
        assert_eq!(d.selections["tc.delivery_link"].selected, "netkit");
        let d = build_snapshot(&spec(), "", view(None, TcExtraView::default()));
        assert!(d.selections.is_empty());
    }

    /// X2 — diagnostics_snapshot.go:472-484
    #[test]
    fn x2_selection_fields_and_attempts_are_kept() {
        let attempt = |c: &str| FallbackAttempt {
            candidate: c.into(),
            stage: "attach".into(),
            reason: "unsupported".into(),
            detail: format!("{c} refused"),
        };
        let s = BackendSelection {
            requested: "auto".into(),
            probed: "netkit".into(),
            verified: true,
            selected: "clsact".into(),
            stage: "attach".into(),
            fallback_reason: "netkit_unsupported".into(),
            fallback_attempts: vec![attempt("netkit"), attempt("tcx")],
        };
        let e = backend_selection(&s);
        assert_eq!(
            (e.requested.as_str(), e.probed.as_str(), e.verified, e.selected.as_str(), e.stage.as_str()),
            ("auto", "netkit", true, "clsact", "attach")
        );
        assert_eq!(e.fallback_reason, "netkit_unsupported");
        let names: Vec<_> = e.fallback_attempts.iter().map(|a| a.candidate.as_str()).collect();
        assert_eq!(names, ["netkit", "tcx"]);
        assert_eq!(
            (e.fallback_attempts[1].stage.as_str(), e.fallback_attempts[1].reason.as_str()),
            ("attach", "unsupported")
        );
        assert_eq!(e.fallback_attempts[1].detail, "tcx refused");
    }

    /// X3 — diagnostics_snapshot.go:209-215, diagnostics_state.go:28-33
    #[test]
    fn x3_health_check_time_and_degraded() {
        let h = Arc::new(TcOutcomeHistory::new());
        // no check recorded: no time, attached stays attached
        let d = build_snapshot(&spec(), "", view(Some(attached_tc()), with_history(&h)));
        assert!(d.tc.last_health_check_at.is_none());
        assert_eq!((d.tc.health_status.as_str(), d.state.as_str()), ("attached", STATE_NORMAL));
        h.record_health_check(true, t(100));
        let d = build_snapshot(&spec(), "", view(Some(attached_tc()), with_history(&h)));
        assert_eq!(d.tc.last_health_check_at, Some(Timestamp::from_unix(100, 0)));
        assert_eq!(d.tc.health_status, "attached");
        h.record_health_check(false, t(101));
        let d = build_snapshot(&spec(), "", view(Some(attached_tc()), with_history(&h)));
        assert_eq!(d.tc.last_health_check_at, Some(Timestamp::from_unix(101, 0)));
        assert_eq!(d.tc.health_status, "degraded");
        assert_eq!(d.recovery.current_issue, "tc_attachment_degraded");
        // only "attached" degrades
        let d = build_snapshot(&spec(), "", view(Some(TcDiagnostics::default()), with_history(&h)));
        assert_eq!(d.tc.health_status, "waiting_for_interface");
        // without a TC data plane the time is still reported, the status stays empty
        let d = build_snapshot(&spec(), "", view(None, with_history(&h)));
        assert_eq!((d.tc.last_health_check_at.is_some(), d.tc.health_status.as_str()), (true, ""));
    }

    /// X4 — diagnostics_snapshot.go:216-219
    #[test]
    fn x4_reconcile_time() {
        let h = Arc::new(TcOutcomeHistory::new());
        let d = build_snapshot(&spec(), "", view(Some(attached_tc()), with_history(&h)));
        assert!(d.tc.last_reconcile_at.is_none());
        h.record_reconcile(t(200));
        let d = build_snapshot(&spec(), "", view(Some(attached_tc()), with_history(&h)));
        assert_eq!(d.tc.last_reconcile_at, Some(Timestamp::from_unix(200, 0)));
        assert_eq!(d.tc.health_status, "attached");
    }

    /// X5 — diagnostics_snapshot.go:220, :33; interface_events.go:140-145
    #[test]
    fn x5_network_generation_with_or_without_tc() {
        let extra = TcExtraView { network_generation: 7, ..Default::default() };
        let d = build_snapshot(&spec(), "", view(Some(attached_tc()), extra.clone()));
        assert_eq!(d.tc.network_generation, 7);
        let d = build_snapshot(&spec(), "", view(None, extra));
        assert_eq!(d.tc.network_generation, 7);
        let d = build_snapshot(&spec(), "", view(None, TcExtraView::default()));
        assert_eq!(d.tc.network_generation, 0);
    }

    /// X6 — diagnostics_snapshot.go:221-251, :527-528
    #[test]
    fn x6_sweep_counters_with_or_without_tc() {
        let sweep = Arc::new(TcSweepDiagnostics::new());
        sweep.record(
            &TcFlowSweep {
                scanned: 3,
                removed: 2,
                missing: 1,
                superseded: 4,
                in_flight: 5,
                return_scanned: 6,
                return_removed: 7,
                complete: true,
                ..Default::default()
            },
            t(300),
        );
        sweep.set_pressure(true);
        let extra = TcExtraView { sweep: Some(sweep), ..Default::default() };
        for tc in [Some(attached_tc()), None] {
            let d = build_snapshot(&spec(), "", view(tc, extra.clone()));
            let (a, r) = (&d.tc.assignment, &d.tc.returns);
            assert_eq!((a.scanned, a.removed, a.missing, a.superseded, a.in_flight, a.runs), (3, 2, 1, 4, 5, 1));
            assert_eq!((r.scanned, r.removed), (6, 7));
            assert!(a.complete && a.pressure);
            assert_eq!(a.last_at, Some(Timestamp::from_unix(300, 0)));
            // the pressure flag now reaches deriveCurrentIssue (:527-528)
            assert_eq!(d.recovery.current_issue, "map_pressure");
        }
        let d = build_snapshot(&spec(), "", view(None, TcExtraView::default()));
        assert_eq!(d.tc, Default::default());
    }

    /// X7 — diagnostics_snapshot.go:257-281, :449; counters.go:50-52
    #[test]
    fn x7_outcome_drives_recovery_health_and_state() {
        let h = Arc::new(TcOutcomeHistory::new());
        h.record_update_outcome(outcome(ComponentOutcome::Recoverable), t(10));
        h.record_next_retry_deadline(Some(t(15)));
        let d = build_snapshot(&spec(), "", view(Some(attached_tc()), with_history(&h)));
        assert!(d.recovery.pending && !d.recovery.unrecoverable);
        assert_eq!((d.tc.health_status.as_str(), d.state.as_str()), ("recovering", STATE_RECOVERING));
        assert_eq!(d.recovery.next_retry_at, Some(Timestamp::from_unix(15, 0)));
        assert_eq!(d.counters.recovery_attempts, 1);
        // Recoverable → Settled: one success, the recovery time stamped
        h.record_update_outcome(outcome(ComponentOutcome::Settled), t(20));
        h.record_next_retry_deadline(None);
        let d = build_snapshot(&spec(), "", view(Some(attached_tc()), with_history(&h)));
        assert!(!d.recovery.pending);
        assert_eq!((d.tc.health_status.as_str(), d.state.as_str()), ("attached", STATE_NORMAL));
        assert_eq!(d.recovery.last_recovery_at, Some(Timestamp::from_unix(20, 0)));
        assert!(d.recovery.next_retry_at.is_none());
        assert_eq!((d.counters.recovery_attempts, d.counters.recovery_successes), (1, 1));
        // Unrecoverable: needs_reconcile and needs attention
        h.record_update_outcome(outcome(ComponentOutcome::Unrecoverable), t(30));
        let d = build_snapshot(&spec(), "", view(Some(attached_tc()), with_history(&h)));
        assert!(d.recovery.unrecoverable);
        assert_eq!((d.tc.health_status.as_str(), d.state.as_str()), ("needs_reconcile", STATE_NEEDS_ATTENTION));
        assert_eq!(d.counters.recovery_failures, 1);
        // an empty health status (no TC data plane) is left empty
        let d = build_snapshot(&spec(), "", view(None, with_history(&h)));
        assert_eq!(d.tc.health_status, "");
    }

    /// X8 — diagnostics_snapshot.go:141-150 then :209-272
    #[test]
    fn x8_history_adjusts_the_s14_status() {
        let h = Arc::new(TcOutcomeHistory::new());
        h.record_health_check(false, t(1));
        // a required rebuild is needs_reconcile before the history; an unhealthy check leaves it
        let rebuild = TcDiagnostics { requires_rebuild: true, ..attached_tc() };
        let d = build_snapshot(&spec(), "", view(Some(rebuild), with_history(&h)));
        assert_eq!(d.tc.health_status, "needs_reconcile");
        // a pending outcome overrides "degraded"
        h.record_update_outcome(outcome(ComponentOutcome::Recoverable), t(2));
        let d = build_snapshot(&spec(), "", view(Some(attached_tc()), with_history(&h)));
        assert_eq!(d.tc.health_status, "recovering");
    }
}
