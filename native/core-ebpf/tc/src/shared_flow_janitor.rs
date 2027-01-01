//! The shared packet-rewrite flow janitor (B6 J): the backend calls it makes (`FlowWake`,
//! `NextFlowReleaseDelay`, `FlushReleasedFlows`, `SweepOrphanedFlows`, `KnownFlowUsage`,
//! `TokenReservationFailures`), one round of its loop after a wake, and the thread that runs it
//! between `startFlowJanitor` and `stopFlowJanitor`.
//!
//! sing-box reF1nd @e04d310 `protocol/ebpf/shared_rewrite_maintenance.go:13-230`,
//! `shared_rewrite.go:18-26 (the constants)`; sing-ebpf @v0.1.0-beta.8
//! `internal/core/shared_network_flow.go:327-419, 521-566`, `shared_network_backend.go:484-494`,
//! `shared_network_flow_release.go:241-314`. The pure rules (pressure hysteresis, wake state, max
//! idle, events) are `core_ebpf_config::maintenance`.
//!
//! Behaviour list (one test each, in `shared_flow_janitor_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | JB1 | FlushReleasedFlows: budget 0 is EINVAL, a closed backend EBADF, else the due releases flushed (deleteReleasedFlowLocked) | shared_network_flow_release.go:271-314 |
//! | JB2 | SweepOrphanedFlows: max idle ≤ 0 or budget 0 is EINVAL; while the clock is not past max idle an empty known usage; a closed backend is the `closed` failure with EBADF; else the sweep over the flow maps with the control's listener port and the proxy capacity | shared_network_flow.go:327-419 |
//! | JB3 | KnownFlowUsage is the tracked flows over the proxy capacity; NextFlowReleaseDelay the book's; FlowWake the backend's one-slot signal | shared_network_backend.go:484-494; shared_network_flow_release.go:241-269 |
//! | JB4 | TokenReservationFailures: the `shared_stats` token-reservation-failure counter summed over CPUs; a closed backend EBADF | shared_network_flow.go:521-566 |
//! | J1 | a flow wake re-reads the known usage: without pressure (known, map or a scan in progress) nothing else runs this round | shared_rewrite_maintenance.go:101-111, 205-219 |
//! | J2 | a round that does not sweep flushes up to 4096 due releases (`flush released shared-network flows: <e>` through the janitor limiter) | :122, 138-145; shared_rewrite.go:25 |
//! | J3 | a requested sweep waits for the flow job's deadline (`Ready`); until then the round flushes | :135-137 |
//! | J4 | with the plane gone or not enabled the pressure state resets and nothing is swept | :146-153 |
//! | J5 | reservation pressure is a rise of the token reservation failures (a read error is `read shared-network token reservation failures: <e>`); max idle is 15 s under map or reservation pressure, else 5 min; the fallback budget 1024 | :154-166; shared_rewrite.go:19-24 |
//! | J6 | an incomplete sweep keeps a scan in progress and arms the continuation | :173-177 |
//! | J7 | a complete sweep steps the hysteresis (70 % in, 50 % out, 3 rounds), held on by reservation pressure; entering logs `shared_map_pressure` (Warn), leaving `shared_map_pressure_cleared` (Info) | :178-199, 221-230 |
//! | J8 | a sweep error is `sweep orphaned shared-network flows: <e>`; reservation pressure turns map pressure on; the job records the failure | :166-172, 201 |
//! | J9 | the watchdog tick (60 s) requests a sweep only while the flow job is not armed | :43, 114-118 |
//! | J10 | start runs one janitor at a time; stop ends it and waits for it | :13-39 |
//!
//! Divergences (推断):
//! - The TC half of the loop (`maintainTCAssignments` on the TC wake, tick and job, :93-130) is not
//!   here: the listener runs the TC assignment janitor on its own thread next to this one when a TC
//!   backend exists (Go's comment :45: the jobs share scheduling semantics, never state).
//! - JB1: the flush holds the backend's one lock for the pass; Go takes the flow lock per release.
//! - J10: the thread waits on the backend's wake in slices of at most [`JANITOR_STOP_SLICE`] so a
//!   stop is seen within that slice, where Go's `ctx.Done()` is immediate.
//! - The select order: a flow wake first, then the flow job, the release timer, the tick (Go
//!   picks among ready cases at random).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use core_ebpf_config::events::EventLevel;
use core_ebpf_config::maintenance::{
    hold_shared_reservation_pressure, pressure_transition_event, shared_flow_max_idle,
    shared_map_pressure_cleared_event, shared_map_pressure_event, update_shared_flow_pressure,
    update_shared_flow_wake_state, MaintenanceJob, MapUsage, DATA_PLANE_MAINTENANCE_SCHEDULE,
};
use core_ebpf_config::warning_limiter::WarningLimiter;

use crate::error::KernelError;
use crate::shared_backend_ops::{flow_error, SharedFlowBackend, SharedFlowRuntime};
use crate::shared_backend_prod::{SharedLoadedRuntime, SharedRewriteBackend};
use crate::shared_flow_sweep::{SweepResult, STAT_TOKEN_RESERVATION_FAILURE};
use crate::shared_network::sweep_failure;
use crate::TcError;

/// shared_rewrite.go:24 `sharedFlowFallbackScanBudget`
pub const SHARED_FLOW_FALLBACK_SCAN_BUDGET: u32 = 1024;
/// shared_rewrite.go:25 `sharedFlowReleaseFlushBudget`
pub const SHARED_FLOW_RELEASE_FLUSH_BUDGET: u32 = 4096;
/// J10 divergence: the longest wait between two looks at the stop flag.
pub const JANITOR_STOP_SLICE: Duration = Duration::from_millis(200);

fn closed() -> TcError {
    TcError::closed().with_errno(Some(libc::EBADF))
}

fn einval() -> TcError {
    flow_error(KernelError::errno(libc::EINVAL))
}

/// JB1: shared_network_flow_release.go:271-314 `FlushReleasedFlows` (`now_ns` CLOCK_MONOTONIC).
pub fn flush_released_flows<R>(
    backend: &mut SharedRewriteBackend<R>,
    now_ns: u64,
    budget: u32,
) -> (u32, Option<TcError>)
where
    R: SharedLoadedRuntime + SharedFlowRuntime,
{
    if budget == 0 {
        return (0, Some(einval()));
    }
    let Some(runtime) = backend.runtime.as_mut() else { return (0, Some(closed())) };
    let maps = runtime.flow_maps();
    backend.book.flush_released(now_ns, budget, |flow, released_ns| {
        let (removed, err) = crate::shared_flow::delete_released(&mut *maps, flow, released_ns);
        (removed, err.map(flow_error))
    })
}

/// JB2: shared_network_flow.go:327-419 `SweepOrphanedFlows` (`now_ns` CLOCK_MONOTONIC).
pub fn sweep_orphaned_flows<R>(
    backend: &mut SharedRewriteBackend<R>,
    now_ns: u64,
    max_idle: Duration,
    budget: u32,
) -> (SweepResult, Option<TcError>)
where
    R: SharedLoadedRuntime + SharedFlowRuntime,
{
    let max_idle_ns = max_idle.as_nanos().min(i64::MAX as u128) as i64;
    if max_idle_ns <= 0 || budget == 0 {
        return (SweepResult::default(), Some(einval()));
    }
    let capacity = backend.map_capacity.proxy;
    if now_ns <= max_idle_ns as u64 {
        let usage = MapUsage { entries: 0, capacity };
        return (SweepResult { usage, complete: true, usage_known: true, ..Default::default() }, None);
    }
    let port = backend.state.control().listener_port;
    let Some(runtime) = backend.runtime.as_mut() else {
        return (SweepResult { failure: sweep_failure::CLOSED, ..Default::default() }, Some(closed()));
    };
    let (result, err) =
        backend.sweeps.sweep_orphaned(runtime.flow_maps(), &backend.book, port, capacity, now_ns, max_idle_ns, budget);
    (result, err.map(flow_error))
}

/// JB3: shared_network_backend.go:484-494 `KnownFlowUsage`.
pub fn known_flow_usage<R>(backend: &SharedRewriteBackend<R>) -> MapUsage {
    backend.state.known_flow_usage(backend.book.len())
}

/// JB4: shared_network_flow.go:521-566 `TokenReservationFailures`.
pub fn token_reservation_failures<R>(backend: &mut SharedRewriteBackend<R>) -> Result<u64, TcError>
where
    R: SharedLoadedRuntime + SharedFlowRuntime,
{
    shared_stat(backend, STAT_TOKEN_RESERVATION_FAILURE)
}

/// JB5: shared_network_flow.go:544-566 `sharedStat(index)`, the reader behind
/// `TokenReservationFailures` / `RewriteFailures` / `IngressFragmentPasses` /
/// `EgressFragmentPasses` (:521-542): a closed backend (no runtime) is EBADF, otherwise the
/// runtime's per-CPU sum of `shared_stats[index]`.
pub fn shared_stat<R>(backend: &mut SharedRewriteBackend<R>, index: u32) -> Result<u64, TcError>
where
    R: SharedLoadedRuntime + SharedFlowRuntime,
{
    match backend.runtime.as_mut() {
        None => Err(closed()),
        Some(runtime) => runtime.shared_stat(index),
    }
}

/// What woke one round (the select's case, shared_rewrite_maintenance.go:98-126).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JanitorWake {
    /// `<-flowWake`
    Flow,
    /// `<-tcTicker.C` (the watchdog)
    Watchdog,
    /// `<-releaseTimerChannel`
    ReleaseTimer,
    /// `<-flowJob.Channel()`
    FlowJob,
}

/// The loop's state (`pressure`, `knownPressure`, `belowExitRounds`, `lastReservationFailures`,
/// `scanInProgress`, `flowJob`).
pub struct SharedFlowJanitor {
    pub pressure: bool,
    pub known_pressure: bool,
    pub below_exit_rounds: u32,
    pub last_reservation_failures: u64,
    pub scan_in_progress: bool,
    pub flow_job: MaintenanceJob,
}

impl Default for SharedFlowJanitor {
    fn default() -> Self {
        Self {
            pressure: false,
            known_pressure: false,
            below_exit_rounds: 0,
            last_reservation_failures: 0,
            scan_in_progress: false,
            flow_job: MaintenanceJob::new(DATA_PLANE_MAINTENANCE_SCHEDULE),
        }
    }
}

/// Where one round's lines go: the janitor limiter's warnings and the pressure events.
pub trait JanitorLog {
    /// `s.janitorWarnings.warn(...)`
    fn warn(&mut self, line: String);
    /// `logger.Warn` / `logger.Info` of `eBPF <event>`
    fn event(&mut self, level: EventLevel, line: String);
}

impl SharedFlowJanitor {
    /// J1–J9: one round after `wake` (shared_rewrite_maintenance.go:101-201). `enabled` is
    /// `dataPlane != nil && dataPlane.State().Enabled`.
    pub fn round(
        &mut self,
        wake: JanitorWake,
        backend: Option<&dyn SharedFlowBackend>,
        enabled: impl FnOnce() -> bool,
        now: Instant,
        log: &mut dyn JanitorLog,
    ) {
        let mut sweep_requested = false;
        match wake {
            JanitorWake::Flow => {
                let Some(backend) = backend else { return };
                let (known, requested) = update_shared_flow_wake_state(
                    self.pressure,
                    self.known_pressure,
                    self.scan_in_progress,
                    backend.known_flow_usage(),
                );
                self.known_pressure = known;
                if !requested {
                    return;
                }
                sweep_requested = true;
            }
            JanitorWake::Watchdog => sweep_requested = self.flow_job.armed().is_none(),
            JanitorWake::ReleaseTimer => {}
            JanitorWake::FlowJob => {
                self.flow_job.acknowledge();
                sweep_requested = true;
            }
        }
        let Some(backend) = backend else { return };
        if sweep_requested && !self.flow_job.ready(now) {
            sweep_requested = false;
        }
        if !sweep_requested {
            if let (_, Some(e)) = backend.flush_released_flows(SHARED_FLOW_RELEASE_FLUSH_BUDGET) {
                log.warn(format!("flush released shared-network flows: {e}"));
            }
            return;
        }
        if !enabled() {
            self.pressure = false;
            self.known_pressure = false;
            self.below_exit_rounds = 0;
            self.scan_in_progress = false;
            return;
        }
        let mut reservation_pressure = false;
        match backend.token_reservation_failures() {
            Err(e) => log.warn(format!("read shared-network token reservation failures: {e}")),
            Ok(failures) => {
                reservation_pressure = failures > self.last_reservation_failures;
                self.last_reservation_failures = failures;
            }
        }
        let max_idle = shared_flow_max_idle(self.pressure, reservation_pressure);
        let (result, err) = backend.sweep_orphaned_flows(max_idle, SHARED_FLOW_FALLBACK_SCAN_BUDGET);
        match &err {
            Some(e) => {
                if reservation_pressure {
                    self.pressure = true;
                }
                log.warn(format!("sweep orphaned shared-network flows: {e}"));
            }
            None => {
                self.scan_in_progress = !result.complete;
                if !result.complete {
                    self.flow_job.finish(Instant::now(), false, self.pressure, false);
                    return;
                }
                let step = hold_shared_reservation_pressure(
                    update_shared_flow_pressure(self.pressure, self.below_exit_rounds, result.usage),
                    reservation_pressure,
                );
                self.pressure = step.active;
                self.below_exit_rounds = step.below_exit_rounds;
                if let Some((level, line)) = pressure_transition_event(
                    step,
                    result.usage,
                    shared_map_pressure_event,
                    shared_map_pressure_cleared_event,
                ) {
                    log.event(level, format!("eBPF {line}"));
                }
            }
        }
        self.flow_job.finish(Instant::now(), result.complete, self.pressure, err.is_some());
    }

    /// The earliest deadline among the armed flow job, the release timer and the tick.
    fn next_wake(&self, release: Option<Instant>, tick: Instant) -> (Instant, JanitorWake) {
        let mut best = (tick, JanitorWake::Watchdog);
        if let Some(at) = release {
            if at <= best.0 {
                best = (at, JanitorWake::ReleaseTimer);
            }
        }
        if let (Some(_), Some(at)) = (self.flow_job.armed(), self.flow_job.next()) {
            if at <= best.0 {
                best = (at, JanitorWake::FlowJob);
            }
        }
        best
    }
}

/// `sharedBackendInstance()` as the janitor reads it each round.
pub type JanitorBackendSource = Arc<dyn Fn() -> Option<Arc<dyn SharedFlowBackend>> + Send + Sync>;
/// `dataPlane != nil && dataPlane.State().Enabled`.
pub type JanitorEnabled = Arc<dyn Fn() -> bool + Send + Sync>;

/// The production [`JanitorLog`]: the warnings through the janitor limiter, the events as is.
pub struct LimitedJanitorLog {
    pub warnings: Arc<WarningLimiter>,
    pub warn_line: Arc<dyn Fn(String) + Send + Sync>,
    pub event_line: Arc<dyn Fn(EventLevel, String) + Send + Sync>,
}

impl JanitorLog for LimitedJanitorLog {
    fn warn(&mut self, line: String) {
        let sink = self.warn_line.clone();
        self.warnings.warn(&line, |l| sink(l));
    }
    fn event(&mut self, level: EventLevel, line: String) {
        (self.event_line)(level, line)
    }
}

/// J10: the running janitor (`janitorCancel` / `janitorDone`).
pub struct SharedJanitorHandle {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl SharedJanitorHandle {
    /// J10: shared_rewrite_maintenance.go:26-39 `stopFlowJanitor`: cancel, then wait for the loop.
    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// J10: `janitorAccess` + the handle: start once, stop and wait.
#[derive(Default)]
pub struct SharedJanitorSlot(Mutex<Option<SharedJanitorHandle>>);

impl SharedJanitorSlot {
    /// shared_rewrite_maintenance.go:13-24 `startFlowJanitor`: nothing while one runs.
    pub fn start(&self, spawn: impl FnOnce() -> std::io::Result<SharedJanitorHandle>) -> std::io::Result<()> {
        let mut slot = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if slot.is_none() {
            *slot = Some(spawn()?);
        }
        Ok(())
    }

    /// shared_rewrite_maintenance.go:26-39 `stopFlowJanitor` (the wait outside the lock).
    pub fn stop(&self) {
        let handle = self.0.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(h) = handle {
            h.stop();
        }
    }

    pub fn running(&self) -> bool {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).is_some()
    }
}

/// J10: shared_rewrite_maintenance.go:41-203 `runFlowJanitor` on its own thread.
pub fn spawn_shared_flow_janitor(
    source: JanitorBackendSource,
    enabled: JanitorEnabled,
    mut log: Box<dyn JanitorLog + Send>,
) -> std::io::Result<SharedJanitorHandle> {
    let stop = Arc::new(AtomicBool::new(false));
    let stopped = stop.clone();
    let thread = std::thread::Builder::new().name("ebpf-shared-janitor".into()).spawn(move || {
        let mut janitor = SharedFlowJanitor::default();
        let mut tick = Instant::now() + DATA_PLANE_MAINTENANCE_SCHEDULE.watchdog;
        while !stopped.load(Ordering::SeqCst) {
            let backend = source();
            let release = backend.as_ref().and_then(|b| b.next_flow_release_delay()).map(|d| Instant::now() + d);
            let (deadline, timed) = janitor.next_wake(release, tick);
            let wait = deadline.saturating_duration_since(Instant::now()).min(JANITOR_STOP_SLICE);
            let woke = match backend.as_ref().and_then(|b| b.flow_wake()) {
                Some(wake) => wake.wait(wait),
                None => {
                    std::thread::sleep(wait);
                    false
                }
            };
            if stopped.load(Ordering::SeqCst) {
                return;
            }
            let now = Instant::now();
            let wake = if woke {
                JanitorWake::Flow
            } else if now >= deadline {
                if timed == JanitorWake::Watchdog {
                    tick = now + DATA_PLANE_MAINTENANCE_SCHEDULE.watchdog;
                }
                timed
            } else {
                continue;
            };
            janitor.round(wake, backend.as_deref(), || enabled(), now, &mut *log);
        }
    })?;
    Ok(SharedJanitorHandle { stop, thread: Some(thread) })
}

#[cfg(test)]
#[path = "shared_flow_janitor_tests.rs"]
mod tests;
