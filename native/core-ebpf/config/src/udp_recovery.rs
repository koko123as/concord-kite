//! The cgroup backend's UDP recovery scheduler: release-event buffering, deadline cleanup and
//! bounded loss recovery. Ring-buffer release events are an acceleration path; the recovery map
//! stays the source of truth after an observed loss or a reader failure.
//!
//! sing-ebpf @57b271b `runtime/udp_recovery.go` (`UDPRecoveryBackend` 17-23,
//! `udpReleasedSocketReclaimer` 25-27, `UDPRecoverySchedule` 31-45, `UDPRecoveryHooks` 49-52,
//! `UDPRecoveryScheduler` 57-106, `UDPRecoveryDiagnostics` 110-142, `Diagnostics` 144-169, `sweep`
//! 171-180, `reclaim` 182-221, `updateReclaimPressure` 223-246, `leaveReclaimPressure` 248-253,
//! `udpReclaimPressure` 255, defaults 257-265, `NewUDPRecoveryScheduler` 267-295, `Start` 300-331,
//! `Stop` 333-351, `Enqueue` 356-384, `RequestSweep` 386, `ReaderFailed` 388-394,
//! `RequestExpirySweep` 398-413, `wake` / `coalescedWake` 415-432, the deadline heap 434-452,
//! `debug` 454-458, `run` 460-472, `runFallback` 474-537, `maintenanceJob` 539-543,
//! `runEventDriven` 545-711), `runtime/udp_destroy.go` (`udpDestroyBackend` 15-18,
//! `openDestroySource` 28-82) and sing-box @e04d310 `protocol/ebpf/cgroup_recovery.go:12-47`
//! (`cgroupRecoveryMaxIdle`, the schedule `startCgroupRecoveryScheduler` builds).
//!
//! The Go select loop is one worker thread waiting on a condition variable with the nearest
//! deadline as its timeout; its state machines ([`EventDrivenLoop`], [`FallbackLoop`]) take the
//! time as an argument, so the tests drive them without sleeping. [`MaintenanceJob`] is the
//! ported runtime/maintenance.go job; [`TimedJob`] turns its "armed with this delay" into a due
//! instant.
//!
//! Behaviour list (one test each, in `udp_recovery_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | UR1 | defaults: max idle 30 s, budget 1024, queue 1024, continuation 100 ms, fallback / watchdog 10 s, pressure 1 s, destroy watchdog 30 s; only zero / negative values are replaced; the cgroup schedule is max idle 30 s with destroy notifications on | udp_recovery.go:257-295, cgroup_recovery.go:12-24 |
//! | UR2 | diagnostics: the JSON names of `UDPRecoveryDiagnostics`, the skip reason / backend / fallback reason left out when empty; a fresh scheduler reports the kernel drop counter as unknown | :110-169 |
//! | UR3 | sweep accounting: every sweep counts, a failure counts as a failure, an incomplete success as partial | :171-180 |
//! | UR4 | reclaim: inside the retry window no backend call, a complete result with the stored skip reason; liveness work and scanned entries are always added; a failure counts; `not_required` clears the backoff and leaves pressure; another skip counts, stores its reason, backs off `min(max(fallback, 2·delay), max(fallback, 5 min))` and restarts the traversal; a scan clears the backoff and counts reclaimed / duplicates | :182-221, 248-253 |
//! | UR5 | reclaim pressure: unknown capacity only adds the reclaims; otherwise the usage is projected with the reclaim rate over the reconcile interval (fallback when unset), capped at capacity, and run through the 70 / 50 / 3-round hysteresis; an entry counts | :223-246, 255 |
//! | UR6 | start once: event-driven selects `cgroup_release`, the watchdog interval and the queue, and turns a pending expiry into a wake; otherwise `socket_diag`, the fallback interval and the pending expiry dropped; a second start or a start after stop fails | :300-331 |
//! | UR7 | enqueue: false once stopped or without a queue (fallback, not started); a full queue counts a userspace overflow, calls the overflow hook with the time and requests a sweep | :356-384 |
//! | UR8 | wakes coalesce; the sweep / reader wakes exist only while event-driven; a reader failure always counts; an expiry request before start (or in fallback mode) is kept as pending, and is dropped once stopped | :386-432 |
//! | UR9 | stop: joins the worker, clears the queue and the wakes and the pending expiry, and the reconcile interval reads 0 once the worker returned; stop before start only marks stopped | :333-351, 460-472 |
//! | UR10 | event-driven: a release event is kept until max idle and then deleted (with its listener, cookie, generation and release time); a delete failure on an open backend is logged and schedules a continuation | :545-711 (events, timer) |
//! | UR11 | event-driven: a deadline backlog at the queue size counts an overflow, schedules a loss follow-up and sweeps | :652-658 |
//! | UR12 | event-driven: the sweep wake schedules a loss follow-up and sweeps; an incomplete sweep continues after the continuation; a failed sweep on an open backend is logged and retried after the cooldown, on a closed backend the pass is dropped | :597-634, 662-668 |
//! | UR13 | event-driven: the watchdog reads the kernel drop counter; a read failure marks it unknown (logged while open); a changed counter schedules a follow-up and sweeps; an unchanged one does nothing | :690-708 |
//! | UR14 | event-driven: the loss follow-up runs a sweep max idle after the loss; one due while a pass runs waits for the pass to complete and then runs at once; an expiry request only schedules the follow-up | :565-586, 664-679 |
//! | UR15 | event-driven: a reader failure starts a fallback ticker (once) and sweeps; each fallback tick sweeps | :680-689 |
//! | UR16 | fallback: the watchdog runs the maintenance job: a sweep, then (backend with a reclaimer, sweep ok) a reclaim; complete is both complete; pressure only when reclaim pressure is on and the reclaim not skipped; the job's cooldown / continuation / pressure / failure backoff decide the next pass | :474-543 |
//! | UR17 | fallback with destroy notifications: off or a backend without them keeps the scan (the reason stored); an opened reader sets `sock_diag_destroy` and the destroy watchdog; a cookie counts, reclaims (counted) and skips maintenance unless it failed; a reader failure stops it, stores the reason and returns to `socket_diag` and the fallback interval; ENOBUFS / EMSGSIZE count a loss and wake maintenance; a full cookie queue counts an overflow | udp_destroy.go:28-82, udp_recovery.go:482-519 |
//! | UR18 | the event-driven path never reclaims released sockets | :545-711 |
//! | UR19 | the listener's hooks: a debug line `<operation>: <err>`; a queue overflow counts and keeps its time (nanoseconds, the latest wins); the snapshot reports the count and, once there was one, the time | sing-box cgroup_recovery.go:25-31, diagnostics_snapshot.go:252-256 |
//! | UR20 | a worker thread that cannot be spawned fails the start with `start eBPF UDP recovery scheduler: <err>` and leaves a stopped scheduler (推断: a goroutine cannot fail) | udp_recovery.go:327 |
//! | UR21 | a destroy reader thread that cannot be spawned closes the reader and keeps the scan with the reason `start UDP destroy reader: <err>` (推断) | udp_destroy.go:37-40, :55 |
//! | UR22 | `GET /ebpf` from the running scheduler: every reclaim field under its adapter name (duplicates, losses, overflows and reader failures renamed), the ring-buffer drops with their known flag, deadline overflows, reader failures and the three sweep counters | sing-box diagnostics_snapshot.go:336-363 |
//! | UR23 | `GET /ebpf` with a cgroup backend: the six admission-failure fields of `udp.nat` from the backend's per-CPU stats (TCP + UDP redirect summed); a stat that cannot be read counts 0 and its error joins the sample error | sing-box diagnostics_snapshot.go:364-374 |
//!
//! Divergences (推断):
//! - The Go select picks a random ready case; here the ready inputs are taken in a fixed order
//!   (events, sweep wake, expiry wake, continuation, loss follow-up, reader failure, fallback tick,
//!   deadline timer, watchdog) — review §170 定案「遍历顺序固定」.
//! - A Go ticker keeps its phase; here the next tick is the handled tick plus the interval.

use std::collections::{BinaryHeap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

use serde::Serialize;

use crate::cgroup_network::ExpirySweeper;
use crate::maintenance::{update_map_pressure, MaintenanceJob, MaintenanceSchedule, MapPressureHysteresis, MapUsage};

/// core cgroup_runtime.go:21-26 `UDPReleaseEvent`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdpReleaseEvent {
    pub socket_cookie: u64,
    pub listener: SocketAddr,
    pub network_generation: u32,
    pub released_at_ns: u64,
}

/// core cgroup_socket.go:403-408 `UDPRecoverySweepResult`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UdpRecoverySweepResult {
    pub usage: MapUsage,
    pub scanned: u32,
    pub removed: u32,
    pub complete: bool,
}

/// core socket_diag.go:33-39 `UDPSocketLivenessWork`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UdpSocketLivenessWork {
    pub namespace_checks: u32,
    pub dumps: u32,
    pub cookies: u32,
    pub namespace_time: Duration,
    pub dump_time: Duration,
}

/// core cgroup_udp_reclaim.go:20-28 `UDPSocketReclaimResult`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UdpSocketReclaimResult {
    pub scanned: u32,
    pub reclaimed: u32,
    pub duplicates: u32,
    pub complete: bool,
    pub skipped: String,
    pub usage: MapUsage,
    pub liveness: UdpSocketLivenessWork,
}

/// core cgroup_udp_reclaim.go:15-17.
pub const UDP_SOCKET_RECLAIM_NOT_REQUIRED: &str = "not_required";
pub const UDP_SOCKET_RECLAIM_FOREIGN_NAMESPACE: &str = "foreign_network_namespace";
pub const UDP_SOCKET_RECLAIM_DIAG_UNAVAILABLE: &str = "socket_diag_unavailable";

/// A failed read of the destroy reader: the errno when there is one, and its text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadError {
    pub errno: Option<i32>,
    pub text: String,
}

/// core socket_destroy.go:28-31 `UDPDestroyReader`. `close` must make a blocked `read` return.
pub trait UdpDestroyReader: Send + Sync {
    fn read(&self) -> Result<u64, ReadError>;
    fn close(&self);
}

/// udp_recovery.go:17-27 `UDPRecoveryBackend` with the optional `udpReleasedSocketReclaimer` and
/// udp_destroy.go:15-18 `udpDestroyBackend` (a backend without them answers `None`).
pub trait UdpRecoveryBackend: Send + Sync {
    fn sweep_udp_recovery(&self, max_idle: Duration, budget: u32) -> (UdpRecoverySweepResult, Result<(), String>);
    fn delete_udp_recovery(
        &self,
        listener: SocketAddr,
        socket_cookie: u64,
        network_generation: u32,
        released_at_ns: u64,
    ) -> Result<bool, String>;
    fn udp_release_notification_drops(&self) -> Result<u64, String>;
    fn is_closed(&self) -> bool;
    /// `ReclaimReleasedUDPSockets`: the partial result is kept with the error.
    fn reclaim_released_udp_sockets(&self, _budget: u32) -> Option<(UdpSocketReclaimResult, Result<(), String>)> {
        None
    }
    /// `OpenUDPDestroyReader`.
    fn open_udp_destroy_reader(&self) -> Option<Result<Arc<dyn UdpDestroyReader>, String>> {
        None
    }
    /// `ReclaimDestroyedUDPSocket`.
    fn reclaim_destroyed_udp_socket(&self, _cookie: u64) -> Result<bool, String> {
        Ok(false)
    }
}

/// UR1: udp_recovery.go:31-45 `UDPRecoverySchedule` (zero selects the default).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UdpRecoverySchedule {
    pub max_idle: Duration,
    pub sweep_budget: u32,
    pub queue_size: usize,
    pub continuation: Duration,
    pub fallback_interval: Duration,
    pub watchdog_interval: Duration,
    pub pressure_interval: Duration,
    pub enable_destroy_notifications: bool,
    pub destroy_watchdog_interval: Duration,
}

pub const DEFAULT_MAX_IDLE: Duration = Duration::from_secs(30);
pub const DEFAULT_SWEEP_BUDGET: u32 = 1024;
pub const DEFAULT_QUEUE_SIZE: usize = 1024;
pub const DEFAULT_CONTINUATION: Duration = Duration::from_millis(100);
pub const DEFAULT_FALLBACK_INTERVAL: Duration = Duration::from_secs(10);
pub const DEFAULT_WATCHDOG_INTERVAL: Duration = Duration::from_secs(10);
pub const DEFAULT_PRESSURE_INTERVAL: Duration = Duration::from_secs(1);
pub const DEFAULT_DESTROY_WATCHDOG_INTERVAL: Duration = Duration::from_secs(30);
/// cgroup_recovery.go:12 `cgroupRecoveryMaxIdle`.
pub const CGROUP_RECOVERY_MAX_IDLE: Duration = Duration::from_secs(30);
/// udp_recovery.go:209-210: the longest reclaim backoff.
pub const MAX_RECLAIM_BACKOFF: Duration = Duration::from_secs(300);
/// udp_recovery.go:255 `udpReclaimPressure`.
pub const UDP_RECLAIM_PRESSURE: MapPressureHysteresis =
    MapPressureHysteresis { enter_percent: 70, exit_percent: 50, exit_rounds: 3 };

impl UdpRecoverySchedule {
    /// UR1: udp_recovery.go:267-294.
    pub fn normalized(mut self) -> Self {
        let or = |d: Duration, default: Duration| if d.is_zero() { default } else { d };
        self.max_idle = or(self.max_idle, DEFAULT_MAX_IDLE);
        if self.sweep_budget == 0 {
            self.sweep_budget = DEFAULT_SWEEP_BUDGET;
        }
        if self.queue_size == 0 {
            self.queue_size = DEFAULT_QUEUE_SIZE;
        }
        self.continuation = or(self.continuation, DEFAULT_CONTINUATION);
        self.fallback_interval = or(self.fallback_interval, DEFAULT_FALLBACK_INTERVAL);
        self.watchdog_interval = or(self.watchdog_interval, DEFAULT_WATCHDOG_INTERVAL);
        self.pressure_interval = or(self.pressure_interval, DEFAULT_PRESSURE_INTERVAL);
        self.destroy_watchdog_interval = or(self.destroy_watchdog_interval, DEFAULT_DESTROY_WATCHDOG_INTERVAL);
        self
    }

    /// UR1: cgroup_recovery.go:18-24, the schedule `startCgroupRecoveryScheduler` builds.
    pub fn cgroup() -> Self {
        UdpRecoverySchedule {
            max_idle: CGROUP_RECOVERY_MAX_IDLE,
            enable_destroy_notifications: true,
            ..Default::default()
        }
    }

    /// udp_recovery.go:539-543 `maintenanceJob`.
    fn maintenance(&self) -> MaintenanceSchedule {
        MaintenanceSchedule {
            watchdog: self.fallback_interval,
            continuation: self.continuation,
            cooldown: self.continuation,
            pressure: self.pressure_interval,
            max_failures: 5,
        }
    }
}

type DebugHook = Arc<dyn Fn(&str, &str) + Send + Sync>;
type OverflowHook = Arc<dyn Fn(SystemTime) + Send + Sync>;

/// udp_recovery.go:49-52 `UDPRecoveryHooks`.
#[derive(Clone, Default)]
pub struct UdpRecoveryHooks {
    /// `Debug(operation, err)`.
    pub debug: Option<DebugHook>,
    /// `QueueOverflow(at)`.
    pub queue_overflow: Option<OverflowHook>,
}

/// UR2: udp_recovery.go:110-142 `UDPRecoveryDiagnostics`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct UdpRecoveryDiagnostics {
    pub kernel_event_drops_known: bool,
    pub kernel_event_drops: u64,
    pub userspace_queue_overflows: u64,
    pub deadline_overflows: u64,
    pub reader_failures: u64,
    pub sweeps: u64,
    pub partial_sweeps: u64,
    pub sweep_failures: u64,
    pub released_socket_scans: u64,
    pub released_socket_entries_scanned: u64,
    pub released_sockets_reclaimed: u64,
    #[serde(rename = "released_socket_candidate_duplicates")]
    pub released_socket_duplicates: u64,
    pub released_socket_scan_skips: u64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub released_socket_skip_reason: String,
    pub released_socket_scan_failures: u64,
    pub released_socket_pressure: bool,
    pub released_socket_pressures: u64,
    pub liveness_namespace_checks: u64,
    pub liveness_dumps: u64,
    pub liveness_cookies: u64,
    pub liveness_namespace_time_ns: u64,
    pub liveness_dump_time_ns: u64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub reclaim_backend: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub destroy_fallback_reason: String,
    pub reconcile_interval_ns: i64,
    pub destroy_events: u64,
    pub destroy_reclaimed: u64,
    #[serde(rename = "destroy_loss_incidents")]
    pub destroy_losses: u64,
    #[serde(rename = "destroy_queue_overflows")]
    pub destroy_overflows: u64,
    #[serde(rename = "destroy_reader_failures")]
    pub destroy_failures: u64,
}

/// The counters `Diagnostics` reads without touching the backend (udp_recovery.go:66-100).
#[derive(Default)]
pub struct Counters {
    kernel_drops: AtomicU64,
    kernel_drops_known: AtomicBool,
    queue_overflows: AtomicU64,
    deadline_overflows: AtomicU64,
    reader_failures: AtomicU64,
    sweeps: AtomicU64,
    partial_sweeps: AtomicU64,
    sweep_failures: AtomicU64,
    reclaim_scans: AtomicU64,
    reclaim_scanned: AtomicU64,
    reclaimed_sockets: AtomicU64,
    reclaim_duplicates: AtomicU64,
    reclaim_skips: AtomicU64,
    reclaim_skip_reason: Mutex<String>,
    reclaim_failures: AtomicU64,
    reclaim_pressure: AtomicBool,
    pressure_entries: AtomicU64,
    namespace_checks: AtomicU64,
    liveness_dumps: AtomicU64,
    liveness_cookies: AtomicU64,
    namespace_time_ns: AtomicU64,
    dump_time_ns: AtomicU64,
    reclaim_backend: Mutex<String>,
    destroy_fallback: Mutex<String>,
    watchdog_ns: AtomicI64,
    destroy_events: AtomicU64,
    destroy_reclaimed: AtomicU64,
    destroy_losses: AtomicU64,
    destroy_overflows: AtomicU64,
    destroy_failures: AtomicU64,
}

fn add(counter: &AtomicU64, n: u64) {
    counter.fetch_add(n, Ordering::Relaxed);
}

fn load(counter: &AtomicU64) -> u64 {
    counter.load(Ordering::Relaxed)
}

fn store_text(slot: &Mutex<String>, text: &str) {
    *slot.lock().unwrap_or_else(|e| e.into_inner()) = text.to_string();
}

fn text(slot: &Mutex<String>) -> String {
    slot.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

impl Counters {
    /// UR2: udp_recovery.go:144-169 `Diagnostics`.
    pub fn diagnostics(&self) -> UdpRecoveryDiagnostics {
        UdpRecoveryDiagnostics {
            kernel_event_drops_known: self.kernel_drops_known.load(Ordering::Relaxed),
            kernel_event_drops: load(&self.kernel_drops),
            userspace_queue_overflows: load(&self.queue_overflows),
            deadline_overflows: load(&self.deadline_overflows),
            reader_failures: load(&self.reader_failures),
            sweeps: load(&self.sweeps),
            partial_sweeps: load(&self.partial_sweeps),
            sweep_failures: load(&self.sweep_failures),
            released_socket_scans: load(&self.reclaim_scans),
            released_socket_entries_scanned: load(&self.reclaim_scanned),
            released_sockets_reclaimed: load(&self.reclaimed_sockets),
            released_socket_duplicates: load(&self.reclaim_duplicates),
            released_socket_scan_skips: load(&self.reclaim_skips),
            released_socket_skip_reason: text(&self.reclaim_skip_reason),
            released_socket_scan_failures: load(&self.reclaim_failures),
            released_socket_pressure: self.reclaim_pressure.load(Ordering::Relaxed),
            released_socket_pressures: load(&self.pressure_entries),
            liveness_namespace_checks: load(&self.namespace_checks),
            liveness_dumps: load(&self.liveness_dumps),
            liveness_cookies: load(&self.liveness_cookies),
            liveness_namespace_time_ns: load(&self.namespace_time_ns),
            liveness_dump_time_ns: load(&self.dump_time_ns),
            reclaim_backend: text(&self.reclaim_backend),
            destroy_fallback_reason: text(&self.destroy_fallback),
            reconcile_interval_ns: self.watchdog_ns.load(Ordering::Relaxed),
            destroy_events: load(&self.destroy_events),
            destroy_reclaimed: load(&self.destroy_reclaimed),
            destroy_losses: load(&self.destroy_losses),
            destroy_overflows: load(&self.destroy_overflows),
            destroy_failures: load(&self.destroy_failures),
        }
    }

    fn set_watchdog(&self, interval: Duration) {
        self.watchdog_ns.store(interval.as_nanos().min(i64::MAX as u128) as i64, Ordering::Relaxed);
    }
}

/// What the worker shares with the scheduler's callers.
pub struct Shared {
    pub backend: Arc<dyn UdpRecoveryBackend>,
    pub config: UdpRecoverySchedule,
    pub hooks: UdpRecoveryHooks,
    pub counters: Counters,
}

impl Shared {
    fn debug(&self, operation: &str, err: &str) {
        if let Some(debug) = &self.hooks.debug {
            debug(operation, err);
        }
    }

    /// UR3: udp_recovery.go:171-180 `sweep`.
    pub fn sweep(&self) -> (UdpRecoverySweepResult, Result<(), String>) {
        add(&self.counters.sweeps, 1);
        let (result, err) = self.backend.sweep_udp_recovery(self.config.max_idle, self.config.sweep_budget);
        if err.is_err() {
            add(&self.counters.sweep_failures, 1);
        } else if !result.complete {
            add(&self.counters.partial_sweeps, 1);
        }
        (result, err)
    }
}

/// The reclaim backoff and pressure state only the worker touches (udp_recovery.go:101-105).
#[derive(Debug, Clone)]
pub struct ReclaimState {
    pub pressure_rounds: u32,
    pub traversal_started: Instant,
    pub traversal_reclaims: u64,
    pub retry_at: Option<Instant>,
    pub retry_delay: Duration,
}

impl ReclaimState {
    pub fn new(now: Instant) -> Self {
        ReclaimState {
            pressure_rounds: 0,
            traversal_started: now,
            traversal_reclaims: 0,
            retry_at: None,
            retry_delay: Duration::ZERO,
        }
    }
}

/// UR4: udp_recovery.go:182-221 `reclaim`; `None` when the backend has no reclaimer.
pub fn reclaim(
    shared: &Shared,
    state: &mut ReclaimState,
    now: Instant,
) -> Option<(UdpSocketReclaimResult, Result<(), String>)> {
    let c = &shared.counters;
    if state.retry_at.is_some_and(|at| now < at) {
        let skipped = text(&c.reclaim_skip_reason);
        return Some((UdpSocketReclaimResult { complete: true, skipped, ..Default::default() }, Ok(())));
    }
    let (result, err) = shared.backend.reclaim_released_udp_sockets(shared.config.sweep_budget)?;
    add(&c.namespace_checks, u64::from(result.liveness.namespace_checks));
    add(&c.liveness_dumps, u64::from(result.liveness.dumps));
    add(&c.liveness_cookies, u64::from(result.liveness.cookies));
    add(&c.namespace_time_ns, result.liveness.namespace_time.as_nanos() as u64);
    add(&c.dump_time_ns, result.liveness.dump_time.as_nanos() as u64);
    add(&c.reclaim_scanned, u64::from(result.scanned));
    if err.is_err() {
        add(&c.reclaim_failures, 1);
    } else if result.skipped == UDP_SOCKET_RECLAIM_NOT_REQUIRED {
        state.retry_at = None;
        state.retry_delay = Duration::ZERO;
        leave_reclaim_pressure(shared, state, now);
    } else if !result.skipped.is_empty() {
        add(&c.reclaim_skips, 1);
        store_text(&c.reclaim_skip_reason, &result.skipped);
        let fallback = shared.config.fallback_interval;
        state.retry_delay = fallback.max(2 * state.retry_delay).min(fallback.max(MAX_RECLAIM_BACKOFF));
        state.retry_at = Some(now + state.retry_delay);
        state.traversal_started = now;
        state.traversal_reclaims = 0;
    } else {
        state.retry_at = None;
        state.retry_delay = Duration::ZERO;
        add(&c.reclaim_scans, 1);
        add(&c.reclaimed_sockets, u64::from(result.reclaimed));
        add(&c.reclaim_duplicates, u64::from(result.duplicates));
        update_reclaim_pressure(shared, state, &result, now);
    }
    Some((result, err))
}

/// UR5: udp_recovery.go:223-246 `updateReclaimPressure`.
pub fn update_reclaim_pressure(
    shared: &Shared,
    state: &mut ReclaimState,
    result: &UdpSocketReclaimResult,
    now: Instant,
) {
    let c = &shared.counters;
    state.traversal_reclaims += u64::from(result.reclaimed);
    if result.usage.capacity == 0 {
        return;
    }
    let elapsed = now.saturating_duration_since(state.traversal_started);
    let mut projected = u64::from(result.usage.entries);
    if !elapsed.is_zero() {
        let watchdog = c.watchdog_ns.load(Ordering::Relaxed);
        let interval = if watchdog <= 0 { shared.config.fallback_interval.as_nanos() as u64 } else { watchdog as u64 };
        projected = projected
            .saturating_add((u128::from(state.traversal_reclaims) * u128::from(interval) / elapsed.as_nanos()) as u64);
    }
    state.traversal_started = now;
    state.traversal_reclaims = 0;
    let usage =
        MapUsage { entries: projected.min(u64::from(result.usage.capacity)) as u32, capacity: result.usage.capacity };
    let step = update_map_pressure(
        c.reclaim_pressure.load(Ordering::Relaxed),
        state.pressure_rounds,
        usage,
        UDP_RECLAIM_PRESSURE,
    );
    c.reclaim_pressure.store(step.active, Ordering::Relaxed);
    state.pressure_rounds = step.below_exit_rounds;
    if step.entered {
        add(&c.pressure_entries, 1);
    }
}

/// UR4: udp_recovery.go:248-253 `leaveReclaimPressure`.
fn leave_reclaim_pressure(shared: &Shared, state: &mut ReclaimState, now: Instant) {
    shared.counters.reclaim_pressure.store(false, Ordering::Relaxed);
    state.pressure_rounds = 0;
    state.traversal_started = now;
    state.traversal_reclaims = 0;
}

/// [`MaintenanceJob`] with its timer as a due instant (Go's `job.Channel()`).
#[derive(Debug, Clone)]
pub struct TimedJob {
    pub job: MaintenanceJob,
    pub due: Option<Instant>,
}

impl TimedJob {
    pub fn new(schedule: MaintenanceSchedule) -> Self {
        TimedJob { job: MaintenanceJob::new(schedule), due: None }
    }
    pub fn ready(&mut self, now: Instant) -> bool {
        let was_armed = self.job.armed().is_some();
        let ready = self.job.ready(now);
        if !was_armed {
            self.due = self.job.armed().map(|d| now + d);
        }
        ready
    }
    pub fn finish(&mut self, now: Instant, complete: bool, pressure: bool, failed: bool) {
        self.job.finish(now, complete, pressure, failed);
        self.due = self.job.armed().map(|d| now + d);
    }
    pub fn schedule(&mut self, now: Instant, deadline: Instant) {
        let before = (self.job.armed(), self.job.next());
        self.job.schedule(now, deadline);
        if (self.job.armed(), self.job.next()) != before || self.due.is_none() {
            self.due = Some(deadline);
        }
    }
    pub fn stop(&mut self) {
        self.job.stop();
        self.due = None;
    }
    pub fn acknowledge(&mut self) {
        self.job.acknowledge();
        self.due = None;
    }
}

/// The inputs one worker pass takes (the Go channels that were ready).
#[derive(Debug, Default)]
pub struct Inputs {
    pub events: Vec<UdpReleaseEvent>,
    pub sweep_wake: bool,
    pub expiry_wake: bool,
    pub reader_error: bool,
}

#[derive(Debug, PartialEq, Eq)]
struct Deadline {
    deadline: Instant,
    seq: u64,
    event: UdpReleaseEvent,
}

impl Ord for Deadline {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        // a min-heap on the deadline, first pushed first among equals
        other.deadline.cmp(&self.deadline).then(other.seq.cmp(&self.seq))
    }
}

impl PartialOrd for Deadline {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// UR10–UR15, UR18: udp_recovery.go:545-711 `runEventDriven`'s state.
pub struct EventDrivenLoop {
    shared: Arc<Shared>,
    deadlines: BinaryHeap<Deadline>,
    seq: u64,
    pub job: TimedJob,
    watchdog_next: Instant,
    loss_followup: Option<Instant>,
    fallback_next: Option<Instant>,
    latest_followup_due: Option<Instant>,
    pass_started_at: Option<Instant>,
    followup_pending: bool,
    last_kernel_drops: u64,
}

fn after(now: Instant, delay: Duration) -> Instant {
    now + delay.max(Duration::from_millis(1))
}

impl EventDrivenLoop {
    pub fn new(shared: Arc<Shared>, now: Instant) -> Self {
        let watchdog_next = now + shared.config.watchdog_interval;
        let job = TimedJob::new(shared.config.maintenance());
        EventDrivenLoop {
            shared,
            deadlines: BinaryHeap::new(),
            seq: 0,
            job,
            watchdog_next,
            loss_followup: None,
            fallback_next: None,
            latest_followup_due: None,
            pass_started_at: None,
            followup_pending: false,
            last_kernel_drops: 0,
        }
    }

    /// The nearest instant the loop has to wake at.
    pub fn next_wake(&self) -> Instant {
        [
            Some(self.watchdog_next),
            self.deadlines.peek().map(|d| d.deadline),
            self.job.due,
            self.loss_followup,
            self.fallback_next,
        ]
        .into_iter()
        .flatten()
        .min()
        .unwrap_or(self.watchdog_next)
    }

    pub fn pending_deadlines(&self) -> usize {
        self.deadlines.len()
    }

    pub fn loss_followup(&self) -> Option<Instant> {
        self.loss_followup
    }

    fn arm_loss_followup(&mut self, now: Instant, delay: Duration) {
        self.loss_followup = Some(after(now, delay));
    }

    /// udp_recovery.go:571-585 `scheduleLossFollowup`.
    fn schedule_loss_followup(&mut self, now: Instant) {
        let due = now + self.shared.config.max_idle;
        let mut arm_due = due;
        if let Some(latest) = self.latest_followup_due {
            if latest < arm_due && self.pass_started_at.is_none_or(|p| latest > p) {
                arm_due = latest;
            }
        }
        if self.latest_followup_due.is_none_or(|latest| due > latest) {
            self.latest_followup_due = Some(due);
        }
        if self.loss_followup.is_none() {
            self.arm_loss_followup(now, arm_due.saturating_duration_since(now));
        }
    }

    /// udp_recovery.go:592-634 `runSweep`.
    fn run_sweep(&mut self, reason: &str, now: Instant) {
        if !self.job.ready(now) {
            return;
        }
        if self.pass_started_at.is_none() {
            self.pass_started_at = Some(now);
        }
        let (result, err) = self.shared.sweep();
        self.job.finish(now, result.complete, false, err.is_err());
        if let Err(e) = err {
            if !self.shared.backend.is_closed() {
                self.shared.debug(&format!("sweep UDP recovery after {reason}"), &e);
            } else {
                self.job.stop();
                self.pass_started_at = None;
                self.latest_followup_due = None;
                self.followup_pending = false;
                self.loss_followup = None;
            }
            return;
        }
        if !result.complete {
            return;
        }
        self.job.stop();
        let completed = self.pass_started_at.take();
        if let Some(latest) = self.latest_followup_due {
            if completed.is_none_or(|c| latest > c) {
                if self.followup_pending {
                    self.followup_pending = false;
                    self.arm_loss_followup(now, Duration::from_millis(1));
                } else if self.loss_followup.is_none() {
                    self.arm_loss_followup(now, latest.saturating_duration_since(now));
                }
                return;
            }
        }
        self.followup_pending = false;
        self.latest_followup_due = None;
        self.loss_followup = None;
    }

    /// One worker pass at `now` over the ready inputs and the due timers.
    pub fn step(&mut self, now: Instant, inputs: Inputs) {
        let queue_size = self.shared.config.queue_size;
        for event in inputs.events {
            if self.deadlines.len() >= queue_size {
                add(&self.shared.counters.deadline_overflows, 1);
                self.schedule_loss_followup(now);
                self.run_sweep("release deadline backlog overflow", now);
                continue;
            }
            self.seq += 1;
            self.deadlines.push(Deadline { deadline: now + self.shared.config.max_idle, seq: self.seq, event });
        }
        if inputs.sweep_wake {
            self.schedule_loss_followup(now);
            self.run_sweep("userspace release queue overflow", now);
        }
        if inputs.expiry_wake {
            self.schedule_loss_followup(now);
        }
        if self.job.due.is_some_and(|due| due <= now) {
            self.job.acknowledge();
            self.run_sweep("partial scan continuation", now);
        }
        if self.loss_followup.is_some_and(|due| due <= now) {
            self.loss_followup = None;
            if self.pass_started_at.is_none() {
                self.run_sweep("UDP recovery deadline", now);
            } else {
                self.followup_pending = true;
            }
        }
        if inputs.reader_error {
            if self.fallback_next.is_none() {
                self.fallback_next = Some(now + self.shared.config.fallback_interval);
            }
            self.run_sweep("release event reader failure", now);
        } else if self.fallback_next.is_some_and(|due| due <= now) {
            self.fallback_next = Some(now + self.shared.config.fallback_interval);
            self.run_sweep("release event reader fallback", now);
        }
        if self.deadlines.peek().is_some_and(|d| d.deadline <= now) {
            while self.deadlines.peek().is_some_and(|d| d.deadline <= now) {
                let entry = self.deadlines.pop().expect("peeked");
                let e = entry.event;
                let deleted = self.shared.backend.delete_udp_recovery(
                    e.listener,
                    e.socket_cookie,
                    e.network_generation,
                    e.released_at_ns,
                );
                if let Err(err) = deleted {
                    if !self.shared.backend.is_closed() {
                        self.shared.debug("delete expired UDP recovery entry", &err);
                        let continuation = self.shared.config.continuation;
                        self.job.schedule(now, now + continuation);
                    }
                }
            }
        }
        if self.watchdog_next <= now {
            self.watchdog_next = now + self.shared.config.watchdog_interval;
            let c = &self.shared.counters;
            match self.shared.backend.udp_release_notification_drops() {
                Err(e) => {
                    c.kernel_drops_known.store(false, Ordering::Relaxed);
                    if !self.shared.backend.is_closed() {
                        self.shared.debug("read UDP release drop counter", &e);
                    }
                }
                Ok(drops) => {
                    c.kernel_drops.store(drops, Ordering::Relaxed);
                    c.kernel_drops_known.store(true, Ordering::Relaxed);
                    if drops != self.last_kernel_drops {
                        self.last_kernel_drops = drops;
                        self.schedule_loss_followup(now);
                        self.run_sweep("kernel release notification loss", now);
                    }
                }
            }
        }
    }
}

/// What the destroy reader thread hands the fallback loop (udp_destroy.go:20-26).
#[derive(Debug, Default)]
pub struct DestroyInputs {
    pub cookies: VecDeque<u64>,
    pub loss: bool,
    pub failed: Option<String>,
}

/// UR16 / UR17: udp_recovery.go:474-537 `runFallback`'s state.
pub struct FallbackLoop {
    shared: Arc<Shared>,
    pub reclaim: ReclaimState,
    pub job: TimedJob,
    watchdog_next: Instant,
    watchdog_interval: Duration,
    /// Whether the destroy source is open.
    pub destroy: bool,
}

impl FallbackLoop {
    /// `destroy` is whether `openDestroySource` opened a reader (udp_recovery.go:482-492).
    pub fn new(shared: Arc<Shared>, now: Instant, destroy: bool) -> Self {
        let mut watchdog_interval = shared.config.fallback_interval;
        if destroy {
            watchdog_interval = shared.config.destroy_watchdog_interval;
            store_text(&shared.counters.reclaim_backend, "sock_diag_destroy");
            shared.counters.set_watchdog(watchdog_interval);
        }
        let job = TimedJob::new(shared.config.maintenance());
        FallbackLoop {
            reclaim: ReclaimState::new(now),
            job,
            watchdog_next: now + watchdog_interval,
            watchdog_interval,
            shared,
            destroy,
        }
    }

    pub fn next_wake(&self) -> Instant {
        self.job.due.map_or(self.watchdog_next, |due| due.min(self.watchdog_next))
    }

    /// udp_recovery.go:520-536: the maintenance after a select case.
    fn maintain(&mut self, now: Instant) {
        if !self.job.ready(now) {
            return;
        }
        let shared = self.shared.clone();
        let (result, mut err) = shared.sweep();
        if let Err(e) = &err {
            if !shared.backend.is_closed() {
                shared.debug("sweep stale UDP recovery entries", e);
            }
        }
        let mut complete = result.complete;
        let mut pressure = false;
        if err.is_ok() {
            if let Some((reclaimed, reclaim_err)) = reclaim(&shared, &mut self.reclaim, now) {
                if let Err(e) = &reclaim_err {
                    if !shared.backend.is_closed() {
                        shared.debug("reclaim released UDP socket state", e);
                    }
                }
                complete = complete && reclaimed.complete;
                pressure = shared.counters.reclaim_pressure.load(Ordering::Relaxed) && reclaimed.skipped.is_empty();
                err = reclaim_err;
            }
        }
        self.job.finish(now, complete, pressure, err.is_err());
    }

    /// One worker pass at `now`: each ready case, each followed by the maintenance check as one
    /// Go select iteration is.
    pub fn step(&mut self, now: Instant, destroy: &mut DestroyInputs) -> bool {
        let mut stop_source = false;
        while let Some(cookie) = destroy.cookies.pop_front() {
            add(&self.shared.counters.destroy_events, 1);
            let reclaimed = self.shared.backend.reclaim_destroyed_udp_socket(cookie);
            if matches!(reclaimed, Ok(true)) {
                add(&self.shared.counters.destroy_reclaimed, 1);
            }
            match reclaimed {
                Ok(_) => continue,
                Err(e) => self.shared.debug("reclaim destroyed UDP socket", &e),
            }
            self.maintain(now);
        }
        if std::mem::take(&mut destroy.loss) {
            self.maintain(now);
        }
        if let Some(reason) = destroy.failed.take() {
            stop_source = true;
            self.destroy = false;
            store_text(&self.shared.counters.destroy_fallback, &reason);
            store_text(&self.shared.counters.reclaim_backend, "socket_diag");
            self.watchdog_interval = self.shared.config.fallback_interval;
            self.shared.counters.set_watchdog(self.watchdog_interval);
            self.watchdog_next = now + self.watchdog_interval;
            self.maintain(now);
        }
        if self.job.due.is_some_and(|due| due <= now) {
            self.job.acknowledge();
            self.maintain(now);
        }
        if self.watchdog_next <= now {
            self.watchdog_next = now + self.watchdog_interval;
            self.maintain(now);
        }
        stop_source
    }
}

/// The callers' side of the Go channels (`events`, the wakes, `pendingExpiry`, `stopped`).
#[derive(Default)]
struct Front {
    started: bool,
    stopped: bool,
    cancelled: bool,
    /// `s.events` etc. are non-nil: event-driven and not yet stopped.
    channels: bool,
    events: VecDeque<UdpReleaseEvent>,
    sweep_wake: bool,
    expiry_wake: bool,
    reader_error: bool,
    pending_expiry: bool,
    destroy: DestroyInputs,
    /// The worker returned (`done` closed).
    finished: bool,
}

struct Inner {
    shared: Arc<Shared>,
    front: Mutex<Front>,
    wake: Condvar,
    worker: Mutex<Option<JoinHandle<()>>>,
}

/// udp_recovery.go:57-106 `UDPRecoveryScheduler`.
#[derive(Clone)]
pub struct UdpRecoveryScheduler(Arc<Inner>);

impl UdpRecoveryScheduler {
    /// UR1: udp_recovery.go:267-295 `NewUDPRecoveryScheduler`.
    pub fn new(backend: Arc<dyn UdpRecoveryBackend>, config: UdpRecoverySchedule, hooks: UdpRecoveryHooks) -> Self {
        let shared = Arc::new(Shared { backend, config: config.normalized(), hooks, counters: Counters::default() });
        UdpRecoveryScheduler(Arc::new(Inner {
            shared,
            front: Mutex::new(Front::default()),
            wake: Condvar::new(),
            worker: Mutex::new(None),
        }))
    }

    fn front(&self) -> MutexGuard<'_, Front> {
        self.0.front.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn config(&self) -> &UdpRecoverySchedule {
        &self.0.shared.config
    }

    /// UR2
    pub fn diagnostics(&self) -> UdpRecoveryDiagnostics {
        self.0.shared.counters.diagnostics()
    }

    /// UR6: udp_recovery.go:300-331 `Start`. `Ok(false)` when it already started or stopped.
    ///
    /// UR20 (review 定案, 推断): a goroutine cannot fail to start, a thread can; then the
    /// scheduler is left as a stopped one (no worker to join, no channels, the watchdog interval
    /// 0) and the error is `start eBPF UDP recovery scheduler: <err>`.
    pub fn start(&self, event_driven: bool) -> Result<bool, String> {
        self.start_with(event_driven, |work| std::thread::Builder::new().name("ebpf-udp-recovery".into()).spawn(work))
    }

    fn start_with(
        &self,
        event_driven: bool,
        spawn: impl FnOnce(Box<dyn FnOnce() + Send>) -> std::io::Result<JoinHandle<()>>,
    ) -> Result<bool, String> {
        let mut front = self.front();
        if front.started || front.stopped {
            return Ok(false);
        }
        front.started = true;
        let counters = &self.0.shared.counters;
        if event_driven {
            store_text(&counters.reclaim_backend, "cgroup_release");
            counters.set_watchdog(self.0.shared.config.watchdog_interval);
            front.channels = true;
            if std::mem::take(&mut front.pending_expiry) {
                front.expiry_wake = true;
            }
        } else {
            store_text(&counters.reclaim_backend, "socket_diag");
            counters.set_watchdog(self.0.shared.config.fallback_interval);
            front.pending_expiry = false;
        }
        drop(front);
        let inner = self.0.clone();
        match spawn(Box::new(move || run(inner, event_driven))) {
            Ok(handle) => {
                *self.0.worker.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
                Ok(true)
            }
            Err(e) => {
                counters.watchdog_ns.store(0, Ordering::Relaxed);
                let mut front = self.front();
                front.stopped = true;
                front.finished = true;
                front.channels = false;
                front.events.clear();
                front.sweep_wake = false;
                front.expiry_wake = false;
                front.reader_error = false;
                front.pending_expiry = false;
                Err(format!("start eBPF UDP recovery scheduler: {e}"))
            }
        }
    }

    /// UR9: udp_recovery.go:333-351 `Stop`.
    pub fn stop(&self) {
        let mut front = self.front();
        front.stopped = true;
        if !front.started {
            front.pending_expiry = false;
            return;
        }
        front.cancelled = true;
        drop(front);
        self.0.wake.notify_all();
        let handle = self.0.worker.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(handle) = handle {
            let _ = handle.join();
        }
        let mut front = self.front();
        // a concurrent Stop waits on the same `done` (udp_recovery.go:345)
        while !front.finished {
            front = self.0.wake.wait(front).unwrap_or_else(|e| e.into_inner());
        }
        front.channels = false;
        front.events.clear();
        front.sweep_wake = false;
        front.expiry_wake = false;
        front.reader_error = false;
        front.pending_expiry = false;
    }

    /// UR7: udp_recovery.go:356-384 `Enqueue`.
    pub fn enqueue(&self, event: UdpReleaseEvent) -> bool {
        let mut front = self.front();
        if front.stopped || !front.channels {
            return false;
        }
        if front.events.len() < self.0.shared.config.queue_size {
            front.events.push_back(event);
            drop(front);
            self.0.wake.notify_all();
            return true;
        }
        drop(front);
        add(&self.0.shared.counters.queue_overflows, 1);
        if let Some(hook) = &self.0.shared.hooks.queue_overflow {
            hook(SystemTime::now());
        }
        self.request_sweep();
        false
    }

    fn wake_flag(&self, flag: impl FnOnce(&mut Front) -> &mut bool) {
        let mut front = self.front();
        if !front.channels {
            return;
        }
        *flag(&mut front) = true;
        drop(front);
        self.0.wake.notify_all();
    }

    /// UR8: udp_recovery.go:386 `RequestSweep`.
    pub fn request_sweep(&self) {
        self.wake_flag(|f| &mut f.sweep_wake);
    }

    /// UR8: udp_recovery.go:388-394 `ReaderFailed`.
    pub fn reader_failed(&self) {
        add(&self.0.shared.counters.reader_failures, 1);
        self.wake_flag(|f| &mut f.reader_error);
    }

    /// UR8: udp_recovery.go:398-413 `RequestExpirySweep`.
    pub fn request_expiry_sweep(&self) {
        let mut front = self.front();
        if front.stopped {
            return;
        }
        if !front.channels {
            front.pending_expiry = true;
            return;
        }
        front.expiry_wake = true;
        drop(front);
        self.0.wake.notify_all();
    }

    /// Whether an expiry request waits for an event-driven start.
    pub fn expiry_pending(&self) -> bool {
        self.front().pending_expiry
    }
}

impl ExpirySweeper for UdpRecoveryScheduler {
    fn request_expiry_sweep(&self) {
        UdpRecoveryScheduler::request_expiry_sweep(self);
    }
    fn stop(&self) {
        UdpRecoveryScheduler::stop(self);
    }
    fn enqueue(&self, event: UdpReleaseEvent) -> bool {
        UdpRecoveryScheduler::enqueue(self, event)
    }
    fn request_sweep(&self) {
        UdpRecoveryScheduler::request_sweep(self);
    }
    fn reader_failed(&self) {
        UdpRecoveryScheduler::reader_failed(self);
    }
    fn diagnostics(&self) -> Option<UdpRecoveryDiagnostics> {
        Some(UdpRecoveryScheduler::diagnostics(self))
    }
}

/// udp_recovery.go:460-472 `run`.
fn run(inner: Arc<Inner>, event_driven: bool) {
    if event_driven {
        run_event_driven(&inner);
    } else {
        run_fallback(&inner);
    }
    inner.shared.counters.watchdog_ns.store(0, Ordering::Relaxed);
    inner.front.lock().unwrap_or_else(|e| e.into_inner()).finished = true;
    inner.wake.notify_all();
}

fn wait_until<'a>(inner: &'a Inner, front: MutexGuard<'a, Front>, until: Instant) -> MutexGuard<'a, Front> {
    let timeout = until.saturating_duration_since(Instant::now());
    if timeout.is_zero() {
        return front;
    }
    inner.wake.wait_timeout(front, timeout).unwrap_or_else(|e| e.into_inner()).0
}

fn run_event_driven(inner: &Arc<Inner>) {
    let mut state = EventDrivenLoop::new(inner.shared.clone(), Instant::now());
    loop {
        let inputs = {
            let mut front = inner.front.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                if front.cancelled {
                    return;
                }
                let ready = !front.events.is_empty() || front.sweep_wake || front.expiry_wake || front.reader_error;
                if ready || state.next_wake() <= Instant::now() {
                    break;
                }
                front = wait_until(inner, front, state.next_wake());
            }
            Inputs {
                events: front.events.drain(..).collect(),
                sweep_wake: std::mem::take(&mut front.sweep_wake),
                expiry_wake: std::mem::take(&mut front.expiry_wake),
                reader_error: std::mem::take(&mut front.reader_error),
            }
        };
        state.step(Instant::now(), inputs);
    }
}

/// udp_destroy.go:28-82 `openDestroySource`: the reader and its thread, or the reason it is off.
fn open_destroy_source(inner: &Arc<Inner>) -> Option<(Arc<dyn UdpDestroyReader>, JoinHandle<()>)> {
    let shared = &inner.shared;
    if !shared.config.enable_destroy_notifications {
        return None;
    }
    let reader = match shared.backend.open_udp_destroy_reader() {
        None => {
            store_text(&shared.counters.destroy_fallback, "backend does not support UDP destroy notifications");
            return None;
        }
        Some(Err(e)) => {
            store_text(&shared.counters.destroy_fallback, &e);
            return None;
        }
        Some(Ok(reader)) => reader,
    };
    let thread_reader = reader.clone();
    let thread_inner = inner.clone();
    spawn_destroy_reader(
        inner,
        reader,
        move |work| std::thread::Builder::new().name("ebpf-udp-destroy".into()).spawn(work),
        move || read_destroy_events(&thread_inner, thread_reader.as_ref()),
    )
}

/// UR21 (推断: a goroutine cannot fail to start): a destroy reader thread that cannot be spawned
/// closes the reader and keeps the scan, the reason `start UDP destroy reader: <err>` stored as
/// the destroy fallback reason (as an open failure is, udp_destroy.go:37-40; the goroutine :55).
fn spawn_destroy_reader(
    inner: &Arc<Inner>,
    reader: Arc<dyn UdpDestroyReader>,
    spawn: impl FnOnce(Box<dyn FnOnce() + Send>) -> std::io::Result<JoinHandle<()>>,
    work: impl FnOnce() + Send + 'static,
) -> Option<(Arc<dyn UdpDestroyReader>, JoinHandle<()>)> {
    match spawn(Box::new(work)) {
        Ok(handle) => Some((reader, handle)),
        Err(e) => {
            reader.close();
            store_text(&inner.shared.counters.destroy_fallback, &format!("start UDP destroy reader: {e}"));
            None
        }
    }
}

/// UR17: udp_destroy.go:55-80, the reader goroutine.
fn read_destroy_events(inner: &Inner, reader: &dyn UdpDestroyReader) {
    let shared = &inner.shared;
    loop {
        let read = reader.read();
        let mut front = inner.front.lock().unwrap_or_else(|e| e.into_inner());
        if front.cancelled {
            return;
        }
        match read {
            Err(e) if e.errno == Some(ENOBUFS) || e.errno == Some(EMSGSIZE) => {
                add(&shared.counters.destroy_losses, 1);
                front.destroy.loss = true;
            }
            Err(e) => {
                add(&shared.counters.destroy_failures, 1);
                front.destroy.failed = Some(e.text);
                drop(front);
                inner.wake.notify_all();
                return;
            }
            Ok(cookie) => {
                if front.destroy.cookies.len() < shared.config.queue_size {
                    front.destroy.cookies.push_back(cookie);
                } else {
                    add(&shared.counters.destroy_overflows, 1);
                    front.destroy.loss = true;
                }
            }
        }
        drop(front);
        inner.wake.notify_all();
    }
}

/// Linux ENOBUFS / EMSGSIZE.
pub const ENOBUFS: i32 = 105;
pub const EMSGSIZE: i32 = 90;

fn run_fallback(inner: &Arc<Inner>) {
    let mut source = open_destroy_source(inner);
    let mut state = FallbackLoop::new(inner.shared.clone(), Instant::now(), source.is_some());
    let stop_source = |source: &mut Option<(Arc<dyn UdpDestroyReader>, JoinHandle<()>)>| {
        if let Some((reader, handle)) = source.take() {
            reader.close();
            let _ = handle.join();
        }
    };
    loop {
        let mut destroy = {
            let mut front = inner.front.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                if front.cancelled {
                    drop(front);
                    stop_source(&mut source);
                    return;
                }
                let d = &front.destroy;
                let ready = !d.cookies.is_empty() || d.loss || d.failed.is_some();
                if ready || state.next_wake() <= Instant::now() {
                    break;
                }
                front = wait_until(inner, front, state.next_wake());
            }
            std::mem::take(&mut front.destroy)
        };
        if state.step(Instant::now(), &mut destroy) {
            stop_source(&mut source);
        }
    }
}

/// UR19: the listener's `cgroupRecoveryQueueOverflows` / `cgroupRecoveryQueueOverflowAt`
/// (sing-box inbound.go, written by cgroup_recovery.go:28-31).
#[derive(Debug, Default)]
pub struct CgroupRecoveryOverflow {
    count: AtomicU64,
    at_ns: AtomicI64,
}

impl CgroupRecoveryOverflow {
    /// cgroup_recovery.go:28-31 `QueueOverflow`.
    pub fn record(&self, at: SystemTime) {
        add(&self.count, 1);
        let ns = at.duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_nanos().min(i64::MAX as u128) as i64);
        self.at_ns.store(ns, Ordering::Relaxed);
    }

    /// diagnostics_snapshot.go:252-256.
    pub fn apply(&self, recovery: &mut crate::runtime_diagnostics::EbpfRecoveryStatus) {
        recovery.cgroup_queue_overflows = load(&self.count);
        let at = self.at_ns.load(Ordering::Relaxed);
        if at != 0 {
            recovery.cgroup_queue_overflow_at = Some(crate::runtime_diagnostics::Timestamp::from_unix(
                at.div_euclid(1_000_000_000),
                at.rem_euclid(1_000_000_000) as u32,
            ));
        }
    }
}

/// UR22: diagnostics_snapshot.go:336-363, the running cgroup recovery scheduler's part of
/// `GET /ebpf`: the released-socket reclaim block and the cgroup ring-buffer / deadline / reader /
/// sweep counters. The caller reads it only with a cgroup backend and a running scheduler (:334-336).
pub fn apply_cgroup_recovery_diagnostics(
    recovery: &mut crate::runtime_diagnostics::EbpfRecoveryStatus,
    state: &UdpRecoveryDiagnostics,
) {
    recovery.cgroup_reclaim = Some(crate::runtime_diagnostics::EbpfCgroupReclaimDiagnostics {
        scans: state.released_socket_scans,
        scanned_entries: state.released_socket_entries_scanned,
        candidate_duplicates: state.released_socket_duplicates,
        reclaimed_sockets: state.released_sockets_reclaimed,
        skipped_scans: state.released_socket_scan_skips,
        last_skip_reason: state.released_socket_skip_reason.clone(),
        failures: state.released_socket_scan_failures,
        pressure: state.released_socket_pressure,
        pressure_activations: state.released_socket_pressures,
        namespace_checks: state.liveness_namespace_checks,
        socket_dumps: state.liveness_dumps,
        dump_cookies: state.liveness_cookies,
        namespace_time_ns: state.liveness_namespace_time_ns,
        dump_time_ns: state.liveness_dump_time_ns,
        backend: state.reclaim_backend.clone(),
        fallback_reason: state.destroy_fallback_reason.clone(),
        reconcile_interval_ns: state.reconcile_interval_ns,
        destroy_events: state.destroy_events,
        destroy_reclaimed: state.destroy_reclaimed,
        destroy_loss_incidents: state.destroy_losses,
        destroy_queue_overflows: state.destroy_overflows,
        destroy_reader_failures: state.destroy_failures,
    });
    recovery.cgroup_ringbuf_drops_known = state.kernel_event_drops_known;
    recovery.cgroup_ringbuf_drops = state.kernel_event_drops;
    recovery.cgroup_deadline_overflows = state.deadline_overflows;
    recovery.cgroup_reader_failures = state.reader_failures;
    recovery.cgroup_sweeps = state.sweeps;
    recovery.cgroup_partial_sweeps = state.partial_sweeps;
    recovery.cgroup_sweep_failures = state.sweep_failures;
}

/// UR19: cgroup_recovery.go:24-32, the hooks `startCgroupRecoveryScheduler` passes: `debug` gets
/// `<operation>: <err>` (`i.logger.Debug(operation, ": ", err)`).
pub fn cgroup_recovery_hooks(
    overflow: Arc<CgroupRecoveryOverflow>,
    debug: Arc<dyn Fn(String) + Send + Sync>,
) -> UdpRecoveryHooks {
    UdpRecoveryHooks {
        debug: Some(Arc::new(move |operation: &str, err: &str| debug(format!("{operation}: {err}")))),
        queue_overflow: Some(Arc::new(move |at| overflow.record(at))),
    }
}

#[cfg(test)]
#[path = "udp_recovery_tests.rs"]
mod tests;

/// UR23: diagnostics_snapshot.go:364-374, the cgroup admission counters in `udp.nat` read with
/// `backend.UDPReleaseStat(stat)` (`read`, by the stat index of `CgroupUDPStat`: 1 TCP redirect,
/// 2 UDP redirect, 3 UDP token, 4 UDP token reverse, 5 UDP peer, 6 TCP peer, 7 UDP recovery). A
/// failed read counts 0; the failures are joined (`errors.Join`, one per line) into the sample
/// error the caller hands to `recordCounterSample` (:375).
pub fn apply_cgroup_admission_stats(
    nat: &mut crate::runtime_diagnostics::EbpfUdpNatDiagnostics,
    mut read: impl FnMut(u32) -> Result<u64, String>,
) -> Option<String> {
    let mut errors: Vec<String> = Vec::new();
    let mut stat = |index: u32| match read(index) {
        Ok(v) => v,
        Err(e) => {
            errors.push(e);
            0
        }
    };
    nat.redirect_admission_failures = stat(1).wrapping_add(stat(2));
    nat.udp_token_admission_failures = stat(3);
    nat.udp_token_reverse_failures = stat(4);
    nat.udp_peer_admission_failures = stat(5);
    nat.tcp_peer_admission_failures = stat(6);
    nat.udp_recovery_admission_failures = stat(7);
    (!errors.is_empty()).then(|| errors.join("\n"))
}
