//! The TC assignment janitor of one listener (B1b b.9): sing-box `protocol/ebpf/tc_maintenance.go::
//! {startTCAssignmentJanitor, stopTCAssignmentJanitor, requestTCAssignmentMaintenance,
//! runTCAssignmentJanitor, maintainTCAssignments}` on `core_ebpf_tc::janitor` (schedule, pressure
//! hysteresis and sweep rounds, ported and tested there).
//!
//! What stays here: the start gate (a TC backend and no shared packet-rewrite, `startInbound` /
//! runtime-core `StartTcAssignmentJanitor`), the event sink (the `tc_map_pressure` /
//! `tc_map_pressure_cleared` lines and the sweep warning on the interface monitor's `reconcile`
//! limiter, as upstream shares `interfaceWarnings.reconcile`), and the wake the interface loop
//! sends (`sweepTCAssignments`). The sweep itself is the backend's `SweepFlows` (b.1), passed in as
//! a [`TcFlowSweeper`].

use std::sync::Arc;

use core_ebpf_config::events::EventLevel;
use core_ebpf_tc::janitor::{JanitorEvent, JanitorHandle, TcFlowSweeper};

use core_ebpf_tc::interfaces::InterfaceWarnings;
use core_ebpf_tc::sweep_diagnostics::TcSweepDiagnostics;

/// The running janitor (`tcAssignmentJanitorCancel` / `tcAssignmentJanitorDone`).
pub struct TcAssignmentJanitorHandle {
    handle: Arc<JanitorHandle>,
}

impl TcAssignmentJanitorHandle {
    /// requestTCAssignmentMaintenance
    pub fn request(&self) {
        self.handle.request();
    }

    /// The wake the interface loop sends (`Interfaces::maintenance`); a no-op once stopped.
    pub fn requester(&self) -> Arc<dyn Fn() + Send + Sync> {
        let weak = Arc::downgrade(&self.handle);
        Arc::new(move || {
            if let Some(h) = weak.upgrade() {
                h.request();
            }
        })
    }

    /// stopTCAssignmentJanitor: cancel and wait for the thread. A requester holds the handle only
    /// for the length of one wake, so the wait below is bounded by that call.
    pub fn stop(self) {
        let mut handle = self.handle;
        loop {
            match Arc::try_unwrap(handle) {
                Ok(h) => return h.stop(),
                Err(shared) => {
                    handle = shared;
                    std::thread::yield_now();
                }
            }
        }
    }
}

/// Where a janitor event goes: `logger.Warn/Info("eBPF ", event)` and the rate-limited sweep warning.
pub fn janitor_event_line(event: &JanitorEvent) -> Option<(EventLevel, String)> {
    match event {
        JanitorEvent::Pressure(level, line) => Some((*level, format!("eBPF {line}"))),
        JanitorEvent::SweepFailed(line) => Some((EventLevel::Warn, line.clone())),
        // recordTCAssignmentSweep / the pressure flag: diagnostics counters, no line
        JanitorEvent::Swept(_) | JanitorEvent::PressureState(_) => None,
    }
}

/// startTCAssignmentJanitor (tc_maintenance.go:64): none without a TC backend; the caller runs it
/// only when runtime-core selects the stage (TC backend and no shared packet-rewrite).
///
/// `diagnostics` keeps the sweep counters the listener's diagnostics read (M4).
/// `warnings` is the interface monitor's limiter set (`state.warnings`, cloned by the caller): the
/// sweep warning goes to its `reconcile` limiter without the interface lock, as Go's limiter has
/// its own lock (M2: `stop()` joins this thread, so it must never wait on a lock its caller holds).
pub fn start_tc_assignment_janitor<S>(
    has_backend: bool,
    sweeper: S,
    warnings: Arc<InterfaceWarnings>,
    diagnostics: Arc<TcSweepDiagnostics>,
) -> std::io::Result<Option<TcAssignmentJanitorHandle>>
where
    S: TcFlowSweeper + Send + 'static,
{
    if !has_backend {
        return Ok(None);
    }
    let events = move |event: JanitorEvent| {
        match event {
            // tc_maintenance.go:140 recordTCAssignmentSweep (M4)
            JanitorEvent::Swept(result) => diagnostics.record(&result, std::time::SystemTime::now()),
            JanitorEvent::PressureState(active) => diagnostics.set_pressure(active),
            _ => {}
        }
        let Some((level, line)) = janitor_event_line(&event) else { return };
        if matches!(event, JanitorEvent::SweepFailed(_)) {
            warnings.reconcile.warn(&line, |l| tracing::warn!("{l}"));
            return;
        }
        match level {
            EventLevel::Debug => tracing::debug!("{line}"),
            EventLevel::Info => tracing::info!("{line}"),
            EventLevel::Warn => tracing::warn!("{line}"),
        }
    };
    let handle = JanitorHandle::start(sweeper, events)?;
    Ok(Some(TcAssignmentJanitorHandle { handle: Arc::new(handle) }))
}
