//! UR1-UR18 of [`super`], sing-ebpf @57b271b `runtime/udp_recovery.go`, `runtime/udp_destroy.go`.

use std::sync::atomic::AtomicUsize;

use super::*;

#[derive(Default)]
struct Fake {
    results: Mutex<VecDeque<(UdpRecoverySweepResult, Result<(), String>)>>,
    sweeps: AtomicUsize,
    deletes: Mutex<Vec<UdpReleaseEvent>>,
    delete_err: Mutex<Option<String>>,
    drops: Mutex<Option<Result<u64, String>>>,
    closed: AtomicBool,
    reclaims: Mutex<Option<VecDeque<(UdpSocketReclaimResult, Result<(), String>)>>>,
    reclaim_calls: AtomicUsize,
    destroy: Mutex<Option<Result<Arc<dyn UdpDestroyReader>, String>>>,
    destroyed: Mutex<Vec<u64>>,
    destroy_err: Mutex<Option<String>>,
}

impl Fake {
    fn with_reclaimer() -> Self {
        let f = Fake::default();
        *f.reclaims.lock().unwrap() = Some(VecDeque::new());
        f
    }
    fn push_sweep(&self, complete: bool, err: Option<&str>) {
        let result = UdpRecoverySweepResult { complete, ..Default::default() };
        self.results.lock().unwrap().push_back((result, err.map_or(Ok(()), |e| Err(e.to_string()))));
    }
    fn push_reclaim(&self, result: UdpSocketReclaimResult, err: Option<&str>) {
        self.reclaims.lock().unwrap().as_mut().unwrap().push_back((result, err.map_or(Ok(()), |e| Err(e.into()))));
    }
    fn sweeps(&self) -> usize {
        self.sweeps.load(Ordering::SeqCst)
    }
}

impl UdpRecoveryBackend for Fake {
    fn sweep_udp_recovery(&self, _max_idle: Duration, _budget: u32) -> (UdpRecoverySweepResult, Result<(), String>) {
        self.sweeps.fetch_add(1, Ordering::SeqCst);
        self.results
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or((UdpRecoverySweepResult { complete: true, ..Default::default() }, Ok(())))
    }
    fn delete_udp_recovery(
        &self,
        listener: SocketAddr,
        cookie: u64,
        generation: u32,
        released: u64,
    ) -> Result<bool, String> {
        self.deletes.lock().unwrap().push(UdpReleaseEvent {
            socket_cookie: cookie,
            listener,
            network_generation: generation,
            released_at_ns: released,
        });
        match self.delete_err.lock().unwrap().clone() {
            Some(e) => Err(e),
            None => Ok(true),
        }
    }
    fn udp_release_notification_drops(&self) -> Result<u64, String> {
        self.drops.lock().unwrap().clone().unwrap_or(Ok(0))
    }
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }
    fn reclaim_released_udp_sockets(&self, _budget: u32) -> Option<(UdpSocketReclaimResult, Result<(), String>)> {
        let mut reclaims = self.reclaims.lock().unwrap();
        let queue = reclaims.as_mut()?;
        self.reclaim_calls.fetch_add(1, Ordering::SeqCst);
        Some(queue.pop_front().unwrap_or((UdpSocketReclaimResult { complete: true, ..Default::default() }, Ok(()))))
    }
    fn open_udp_destroy_reader(&self) -> Option<Result<Arc<dyn UdpDestroyReader>, String>> {
        self.destroy.lock().unwrap().take()
    }
    fn reclaim_destroyed_udp_socket(&self, cookie: u64) -> Result<bool, String> {
        self.destroyed.lock().unwrap().push(cookie);
        match self.destroy_err.lock().unwrap().clone() {
            Some(e) => Err(e),
            None => Ok(true),
        }
    }
}

fn schedule() -> UdpRecoverySchedule {
    UdpRecoverySchedule {
        max_idle: Duration::from_millis(50),
        sweep_budget: 8,
        queue_size: 4,
        continuation: Duration::from_millis(5),
        fallback_interval: Duration::from_millis(20),
        watchdog_interval: Duration::from_millis(10),
        pressure_interval: Duration::from_millis(7),
        enable_destroy_notifications: false,
        destroy_watchdog_interval: Duration::from_millis(30),
    }
}

type Log = Arc<Mutex<Vec<String>>>;

fn shared_with(fake: Arc<Fake>, config: UdpRecoverySchedule) -> (Arc<Shared>, Log) {
    let log: Log = Arc::default();
    let debug_log = log.clone();
    let hooks = UdpRecoveryHooks {
        debug: Some(Arc::new(move |op: &str, err: &str| debug_log.lock().unwrap().push(format!("{op}: {err}")))),
        queue_overflow: None,
    };
    (Arc::new(Shared { backend: fake, config: config.normalized(), hooks, counters: Counters::default() }), log)
}

fn event(cookie: u64) -> UdpReleaseEvent {
    UdpReleaseEvent {
        socket_cookie: cookie,
        listener: "127.64.0.1:1080".parse().unwrap(),
        network_generation: 3,
        released_at_ns: 1000 + cookie,
    }
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(ms(1));
    }
}

/// UR1 — udp_recovery.go:257-295, cgroup_recovery.go:12-24
#[test]
fn ur1_defaults() {
    let d = UdpRecoverySchedule::default().normalized();
    assert_eq!(
        d,
        UdpRecoverySchedule {
            max_idle: ms(30_000),
            sweep_budget: 1024,
            queue_size: 1024,
            continuation: ms(100),
            fallback_interval: ms(10_000),
            watchdog_interval: ms(10_000),
            pressure_interval: ms(1000),
            enable_destroy_notifications: false,
            destroy_watchdog_interval: ms(30_000),
        }
    );
    assert_eq!(schedule().normalized(), schedule(), "set values stay");
    let c = UdpRecoverySchedule::cgroup();
    assert!(c.enable_destroy_notifications);
    assert_eq!(c.normalized().max_idle, ms(30_000));
    let m = d.maintenance();
    assert_eq!(
        (m.watchdog, m.continuation, m.cooldown, m.pressure, m.max_failures),
        (ms(10_000), ms(100), ms(100), ms(1000), 5)
    );
}

/// UR2 — udp_recovery.go:110-169
#[test]
fn ur2_diagnostics_json() {
    let s = UdpRecoveryScheduler::new(Arc::new(Fake::default()), schedule(), UdpRecoveryHooks::default());
    let d = s.diagnostics();
    assert!(!d.kernel_event_drops_known, "an unsampled counter is not a measured zero");
    let json = serde_json::to_value(&d).unwrap();
    let keys: Vec<&str> = json.as_object().unwrap().keys().map(String::as_str).collect();
    for key in [
        "kernel_event_drops_known",
        "kernel_event_drops",
        "userspace_queue_overflows",
        "deadline_overflows",
        "reader_failures",
        "sweeps",
        "partial_sweeps",
        "sweep_failures",
        "released_socket_scans",
        "released_socket_entries_scanned",
        "released_sockets_reclaimed",
        "released_socket_candidate_duplicates",
        "released_socket_scan_skips",
        "released_socket_scan_failures",
        "released_socket_pressure",
        "released_socket_pressures",
        "liveness_namespace_checks",
        "liveness_dumps",
        "liveness_cookies",
        "liveness_namespace_time_ns",
        "liveness_dump_time_ns",
        "reconcile_interval_ns",
        "destroy_events",
        "destroy_reclaimed",
        "destroy_loss_incidents",
        "destroy_queue_overflows",
        "destroy_reader_failures",
    ] {
        assert!(keys.contains(&key), "{key} missing from {keys:?}");
    }
    assert_eq!(keys.len(), 27, "the three strings are omitted when empty");
    store_text(&s.0.shared.counters.reclaim_backend, "socket_diag");
    let json = serde_json::to_value(s.diagnostics()).unwrap();
    assert_eq!(json["reclaim_backend"], "socket_diag");
}

/// UR3 — udp_recovery.go:171-180
#[test]
fn ur3_sweep_accounting() {
    let fake = Arc::new(Fake::default());
    let (shared, _) = shared_with(fake.clone(), schedule());
    fake.push_sweep(true, None);
    fake.push_sweep(false, None);
    fake.push_sweep(false, Some("map busy"));
    for _ in 0..3 {
        let _ = shared.sweep();
    }
    let d = shared.counters.diagnostics();
    assert_eq!((d.sweeps, d.partial_sweeps, d.sweep_failures), (3, 1, 1));
}

/// UR4 — udp_recovery.go:182-221, 248-253
#[test]
fn ur4_reclaim_backoff_and_accounting() {
    let fake = Arc::new(Fake::with_reclaimer());
    let (shared, _) = shared_with(fake.clone(), schedule());
    let t0 = Instant::now();
    let mut st = ReclaimState::new(t0);
    let liveness =
        UdpSocketLivenessWork { namespace_checks: 1, dumps: 2, cookies: 3, namespace_time: ms(1), dump_time: ms(2) };
    // a skip: counted, reason stored, backoff = fallback (20 ms), traversal restarted
    fake.push_reclaim(
        UdpSocketReclaimResult {
            skipped: UDP_SOCKET_RECLAIM_DIAG_UNAVAILABLE.into(),
            scanned: 4,
            liveness,
            ..Default::default()
        },
        None,
    );
    let (r, e) = reclaim(&shared, &mut st, t0).unwrap();
    assert!(e.is_ok() && r.skipped == UDP_SOCKET_RECLAIM_DIAG_UNAVAILABLE);
    assert_eq!((st.retry_delay, st.retry_at), (ms(20), Some(t0 + ms(20))));
    // inside the window: no backend call, complete with the stored reason
    let (r, _) = reclaim(&shared, &mut st, t0 + ms(10)).unwrap();
    assert!(r.complete && r.skipped == UDP_SOCKET_RECLAIM_DIAG_UNAVAILABLE);
    assert_eq!(fake.reclaim_calls.load(Ordering::SeqCst), 1);
    // the next skip doubles, capped at max(fallback, 5 min)
    fake.push_reclaim(
        UdpSocketReclaimResult { skipped: UDP_SOCKET_RECLAIM_FOREIGN_NAMESPACE.into(), ..Default::default() },
        None,
    );
    let _ = reclaim(&shared, &mut st, t0 + ms(20)).unwrap();
    assert_eq!(st.retry_delay, ms(40));
    st.retry_delay = ms(200_000);
    fake.push_reclaim(UdpSocketReclaimResult { skipped: "x".into(), ..Default::default() }, None);
    let _ = reclaim(&shared, &mut st, t0 + ms(100)).unwrap();
    assert_eq!(st.retry_delay, MAX_RECLAIM_BACKOFF);
    // a failure counts and keeps the partial work
    st.retry_at = None;
    fake.push_reclaim(UdpSocketReclaimResult { scanned: 5, liveness, ..Default::default() }, Some("dump failed"));
    let (_, e) = reclaim(&shared, &mut st, t0 + ms(400_000)).unwrap();
    assert_eq!(e, Err("dump failed".into()));
    // not_required clears the backoff and leaves pressure
    shared.counters.reclaim_pressure.store(true, Ordering::Relaxed);
    st.pressure_rounds = 2;
    fake.push_reclaim(
        UdpSocketReclaimResult { skipped: UDP_SOCKET_RECLAIM_NOT_REQUIRED.into(), ..Default::default() },
        None,
    );
    let _ = reclaim(&shared, &mut st, t0 + ms(400_001)).unwrap();
    assert_eq!((st.retry_at, st.retry_delay, st.pressure_rounds), (None, Duration::ZERO, 0));
    // a scan counts reclaimed and duplicates
    fake.push_reclaim(
        UdpSocketReclaimResult { reclaimed: 6, duplicates: 2, complete: true, ..Default::default() },
        None,
    );
    let _ = reclaim(&shared, &mut st, t0 + ms(400_002)).unwrap();
    let d = shared.counters.diagnostics();
    assert_eq!(d.released_socket_scan_skips, 3);
    assert_eq!(d.released_socket_skip_reason, "x");
    assert_eq!(d.released_socket_scan_failures, 1);
    assert_eq!(d.released_socket_scans, 1);
    assert_eq!((d.released_sockets_reclaimed, d.released_socket_duplicates), (6, 2));
    assert_eq!(d.released_socket_entries_scanned, 9);
    assert_eq!((d.liveness_namespace_checks, d.liveness_dumps, d.liveness_cookies), (2, 4, 6));
    assert_eq!((d.liveness_namespace_time_ns, d.liveness_dump_time_ns), (2_000_000, 4_000_000));
    assert!(!d.released_socket_pressure);
    // a backend without a reclaimer has none
    let (plain, _) = shared_with(Arc::new(Fake::default()), schedule());
    assert!(reclaim(&plain, &mut ReclaimState::new(t0), t0).is_none());
}

/// UR5 — udp_recovery.go:223-246, 255
#[test]
fn ur5_reclaim_pressure_projection() {
    let (shared, _) = shared_with(Arc::new(Fake::with_reclaimer()), schedule());
    let t0 = Instant::now();
    let mut st = ReclaimState::new(t0);
    // unknown capacity only adds the reclaims
    let unknown = UdpSocketReclaimResult { reclaimed: 3, ..Default::default() };
    update_reclaim_pressure(&shared, &mut st, &unknown, t0 + ms(10));
    assert_eq!((st.traversal_reclaims, st.traversal_started), (3, t0));
    // 50 / 100 entries plus (3 + 7) reclaims over 20 ms projected onto the 20 ms fallback interval
    // (no watchdog set) = 60 → below 70
    let r =
        UdpSocketReclaimResult { reclaimed: 7, usage: MapUsage { entries: 50, capacity: 100 }, ..Default::default() };
    update_reclaim_pressure(&shared, &mut st, &r, t0 + ms(20));
    assert!(!shared.counters.reclaim_pressure.load(Ordering::Relaxed));
    assert_eq!((st.traversal_reclaims, st.traversal_started), (0, t0 + ms(20)));
    // 60 entries + 20 reclaims over 10 ms onto 20 ms = 100 → capped at 100 ≥ 70: entered
    let r =
        UdpSocketReclaimResult { reclaimed: 20, usage: MapUsage { entries: 60, capacity: 100 }, ..Default::default() };
    update_reclaim_pressure(&shared, &mut st, &r, t0 + ms(30));
    assert!(shared.counters.reclaim_pressure.load(Ordering::Relaxed));
    assert_eq!(shared.counters.diagnostics().released_socket_pressures, 1);
    // the watchdog interval, when set, is the projection's interval; exit after 3 rounds ≤ 50
    shared.counters.set_watchdog(ms(10));
    let low = UdpSocketReclaimResult { usage: MapUsage { entries: 10, capacity: 100 }, ..Default::default() };
    for (i, active) in [(1, true), (2, true), (3, false)] {
        update_reclaim_pressure(&shared, &mut st, &low, t0 + ms(30 + i * 10));
        assert_eq!(shared.counters.reclaim_pressure.load(Ordering::Relaxed), active, "round {i}");
    }
}

/// UR6 — udp_recovery.go:300-331
#[test]
fn ur6_start_once() {
    let fake = Arc::new(Fake::default());
    let s = UdpRecoveryScheduler::new(fake.clone(), schedule(), UdpRecoveryHooks::default());
    s.request_expiry_sweep();
    assert!(s.expiry_pending());
    assert_eq!(s.start(true), Ok(true));
    assert_eq!((s.start(true), s.start(false)), (Ok(false), Ok(false)), "starts once");
    let d = s.diagnostics();
    assert_eq!((d.reclaim_backend.as_str(), d.reconcile_interval_ns), ("cgroup_release", 10_000_000));
    assert!(!s.expiry_pending(), "the pending expiry became a wake");
    s.stop();
    assert_eq!(s.start(true), Ok(false), "no restart after stop");
    let f = UdpRecoveryScheduler::new(fake, schedule(), UdpRecoveryHooks::default());
    f.request_expiry_sweep();
    assert_eq!(f.start(false), Ok(true));
    let d = f.diagnostics();
    assert_eq!((d.reclaim_backend.as_str(), d.reconcile_interval_ns), ("socket_diag", 20_000_000));
    assert!(!f.expiry_pending(), "the fallback drops a pending expiry");
    f.stop();
}

/// UR7 — udp_recovery.go:356-384
#[test]
fn ur7_enqueue_overflow() {
    let fake = Arc::new(Fake::default());
    let overflows: Arc<Mutex<Vec<SystemTime>>> = Arc::default();
    let seen = overflows.clone();
    let hooks =
        UdpRecoveryHooks { debug: None, queue_overflow: Some(Arc::new(move |at| seen.lock().unwrap().push(at))) };
    let s = UdpRecoveryScheduler::new(fake.clone(), schedule(), hooks);
    assert!(!s.enqueue(event(1)), "not started: no queue");
    // fill the queue without a worker draining it
    s.front().started = true;
    s.front().channels = true;
    for i in 0..4 {
        assert!(s.enqueue(event(i)));
    }
    let before = SystemTime::now();
    assert!(!s.enqueue(event(9)));
    assert_eq!(s.diagnostics().userspace_queue_overflows, 1);
    assert!(overflows.lock().unwrap()[0] >= before);
    assert!(s.front().sweep_wake, "a sweep is requested");
    s.front().stopped = true;
    assert!(!s.enqueue(event(10)), "stopped");
    assert_eq!(s.diagnostics().userspace_queue_overflows, 1, "a stopped queue is no overflow");
    let fallback = UdpRecoveryScheduler::new(fake, schedule(), UdpRecoveryHooks::default());
    fallback.start(false).unwrap();
    assert!(!fallback.enqueue(event(1)), "the fallback has no queue");
    fallback.stop();
}

/// UR8 — udp_recovery.go:386-432
#[test]
fn ur8_wakes() {
    let s = UdpRecoveryScheduler::new(Arc::new(Fake::default()), schedule(), UdpRecoveryHooks::default());
    s.request_sweep();
    s.reader_failed();
    assert!(!s.front().sweep_wake && !s.front().reader_error, "no wakes before an event-driven start");
    assert_eq!(s.diagnostics().reader_failures, 1, "a reader failure always counts");
    s.front().channels = true;
    s.request_sweep();
    s.request_sweep();
    s.request_expiry_sweep();
    {
        let f = s.front();
        assert!(f.sweep_wake && f.expiry_wake && !f.pending_expiry, "coalesced");
    }
    s.front().channels = false;
    s.request_expiry_sweep();
    assert!(s.expiry_pending(), "kept until an event-driven start");
    s.stop();
    assert!(!s.expiry_pending());
    s.request_expiry_sweep();
    assert!(!s.expiry_pending(), "dropped once stopped");
}

/// UR9 — udp_recovery.go:333-351, 460-472
#[test]
fn ur9_stop_joins_and_clears() {
    let fake = Arc::new(Fake::default());
    let s = UdpRecoveryScheduler::new(fake, schedule(), UdpRecoveryHooks::default());
    assert_eq!(s.start(true), Ok(true));
    assert!(s.enqueue(event(1)));
    let stopper = s.clone();
    let other = std::thread::spawn(move || stopper.stop());
    s.stop();
    other.join().unwrap();
    assert!(s.0.worker.lock().unwrap().is_none(), "joined");
    let f = s.front();
    assert!(!f.channels && f.events.is_empty() && !f.sweep_wake && !f.expiry_wake && !f.pending_expiry);
    drop(f);
    assert_eq!(s.diagnostics().reconcile_interval_ns, 0, "the worker returned");
    let never = UdpRecoveryScheduler::new(Arc::new(Fake::default()), schedule(), UdpRecoveryHooks::default());
    never.request_expiry_sweep();
    never.stop();
    assert!(!never.expiry_pending());
    assert_eq!(never.start(true), Ok(false));
}

fn event_loop(fake: &Arc<Fake>) -> (EventDrivenLoop, Log, Instant) {
    let (shared, log) = shared_with(fake.clone(), schedule());
    let t0 = Instant::now();
    (EventDrivenLoop::new(shared, t0), log, t0)
}

fn drops(fake: &Fake, value: Result<u64, &str>) {
    *fake.drops.lock().unwrap() = Some(value.map_err(String::from));
}

/// UR10 — udp_recovery.go:652-660, 680-689 (timer)
#[test]
fn ur10_release_deadline_deletes() {
    let fake = Arc::new(Fake::default());
    let (mut l, log, t0) = event_loop(&fake);
    l.step(t0, Inputs { events: vec![event(1)], ..Default::default() });
    l.step(t0 + ms(1), Inputs { events: vec![event(2)], ..Default::default() });
    assert_eq!(l.next_wake(), t0 + ms(10), "the watchdog is nearer than the 50 ms deadline");
    drops(&fake, Ok(0));
    l.step(t0 + ms(49), Inputs::default());
    assert!(fake.deletes.lock().unwrap().is_empty());
    l.step(t0 + ms(50), Inputs::default());
    assert_eq!(*fake.deletes.lock().unwrap(), vec![event(1)], "with its listener, cookie, generation, release time");
    *fake.delete_err.lock().unwrap() = Some("busy".into());
    l.step(t0 + ms(51), Inputs::default());
    assert_eq!(fake.deletes.lock().unwrap().len(), 2);
    assert_eq!(log.lock().unwrap().as_slice(), ["delete expired UDP recovery entry: busy"]);
    assert_eq!(l.job.due, Some(t0 + ms(56)), "a continuation is scheduled");
    assert_eq!(fake.sweeps(), 0);
    l.step(t0 + ms(56), Inputs::default());
    assert_eq!(fake.sweeps(), 1, "the continuation sweeps");
}

/// UR11 — udp_recovery.go:652-658
#[test]
fn ur11_deadline_backlog_overflow() {
    let fake = Arc::new(Fake::default());
    let (mut l, _, t0) = event_loop(&fake);
    l.step(t0, Inputs { events: (0..5).map(event).collect(), ..Default::default() });
    assert_eq!(l.pending_deadlines(), 4);
    let d = l.shared.counters.diagnostics();
    assert_eq!(d.deadline_overflows, 1);
    assert_eq!(fake.sweeps(), 1);
    // the complete sweep keeps the follow-up for the loss, max idle later
    assert_eq!(l.loss_followup(), Some(t0 + ms(50)));
}

/// UR12 — udp_recovery.go:597-634, 662-668
#[test]
fn ur12_sweep_wake_continuation_and_failures() {
    let fake = Arc::new(Fake::default());
    let (mut l, log, t0) = event_loop(&fake);
    fake.push_sweep(false, None);
    l.step(t0, Inputs { sweep_wake: true, ..Default::default() });
    assert_eq!(fake.sweeps(), 1);
    assert_eq!(l.job.due, Some(t0 + ms(5)), "an incomplete sweep continues");
    l.step(t0 + ms(5), Inputs::default());
    assert_eq!(fake.sweeps(), 2);
    assert_eq!(l.job.due, None, "the pass completed");
    // a failure on an open backend is logged and retried after the cooldown
    // inside the cooldown a wake only arms the job (MaintenanceJob.Ready)
    fake.push_sweep(false, Some("map busy"));
    l.step(t0 + ms(6), Inputs { sweep_wake: true, ..Default::default() });
    assert_eq!((fake.sweeps(), l.job.due), (2, Some(t0 + ms(10))));
    l.step(t0 + ms(10), Inputs::default());
    assert_eq!(log.lock().unwrap().as_slice(), ["sweep UDP recovery after partial scan continuation: map busy"]);
    assert_eq!(l.job.due, Some(t0 + ms(15)), "retried after the cooldown");
    // on a closed backend the pass is dropped
    fake.closed.store(true, Ordering::SeqCst);
    fake.push_sweep(false, Some("closed"));
    l.step(t0 + ms(15), Inputs::default());
    assert_eq!(log.lock().unwrap().len(), 1, "not logged");
    assert_eq!((l.job.due, l.loss_followup()), (None, None));
}

/// UR13 — udp_recovery.go:690-708
#[test]
fn ur13_kernel_drop_watchdog() {
    let fake = Arc::new(Fake::default());
    let (mut l, log, t0) = event_loop(&fake);
    drops(&fake, Err("drop counter unavailable"));
    l.step(t0 + ms(10), Inputs::default());
    let d = l.shared.counters.diagnostics();
    assert!(!d.kernel_event_drops_known);
    assert_eq!(log.lock().unwrap().as_slice(), ["read UDP release drop counter: drop counter unavailable"]);
    drops(&fake, Ok(0));
    l.step(t0 + ms(20), Inputs::default());
    assert!(l.shared.counters.diagnostics().kernel_event_drops_known);
    assert_eq!(fake.sweeps(), 0, "an unchanged counter does nothing");
    drops(&fake, Ok(3));
    l.step(t0 + ms(30), Inputs::default());
    assert_eq!(l.shared.counters.diagnostics().kernel_event_drops, 3);
    assert_eq!(fake.sweeps(), 1, "a startup loss is swept");
    assert_eq!(l.loss_followup(), Some(t0 + ms(80)));
    fake.closed.store(true, Ordering::SeqCst);
    drops(&fake, Err("closed"));
    l.step(t0 + ms(40), Inputs::default());
    assert_eq!(log.lock().unwrap().len(), 1, "not logged once closed");
}

/// UR14 — udp_recovery.go:565-586, 664-679
#[test]
fn ur14_loss_followup() {
    let fake = Arc::new(Fake::default());
    let (mut l, _, t0) = event_loop(&fake);
    drops(&fake, Ok(0));
    // an expiry request only schedules the follow-up
    l.step(t0, Inputs { expiry_wake: true, ..Default::default() });
    assert_eq!((fake.sweeps(), l.loss_followup()), (0, Some(t0 + ms(50))));
    l.step(t0 + ms(50), Inputs::default());
    assert_eq!(fake.sweeps(), 1, "swept max idle after the request");
    assert_eq!(l.loss_followup(), None, "the completed pass covers it");
    // a follow-up due while a paginated pass runs waits for it, then runs at once
    fake.push_sweep(false, None);
    l.step(t0 + ms(60), Inputs { sweep_wake: true, ..Default::default() });
    let due = l.loss_followup().unwrap();
    assert_eq!(due, t0 + ms(110));
    fake.push_sweep(false, None);
    for at in [65, 70, 75, 80, 85, 90, 95, 100, 105] {
        fake.push_sweep(false, None);
        l.step(t0 + ms(at), Inputs::default());
    }
    *fake.results.lock().unwrap() = VecDeque::new();
    fake.push_sweep(false, None);
    l.step(t0 + ms(110), Inputs::default());
    let sweeps = fake.sweeps();
    assert_eq!(l.loss_followup(), None, "pending until the pass completes");
    fake.push_sweep(true, None);
    l.step(t0 + ms(115), Inputs::default());
    assert_eq!(fake.sweeps(), sweeps + 1);
    assert_eq!(l.loss_followup(), Some(t0 + ms(116)), "the waiting follow-up runs at once");
    l.step(t0 + ms(116), Inputs::default());
    assert_eq!(l.job.due, Some(t0 + ms(120)), "inside the cooldown it waits for the job");
    l.step(t0 + ms(120), Inputs::default());
    assert_eq!(fake.sweeps(), sweeps + 2, "a full pass after the loss");
    assert_eq!(l.loss_followup(), None);
}

/// UR15 — udp_recovery.go:680-689
#[test]
fn ur15_reader_failure_fallback() {
    let fake = Arc::new(Fake::default());
    let (mut l, _, t0) = event_loop(&fake);
    drops(&fake, Ok(0));
    l.step(t0, Inputs { reader_error: true, ..Default::default() });
    assert_eq!(fake.sweeps(), 1);
    assert!(l.next_wake() <= t0 + ms(20));
    l.step(t0 + ms(20), Inputs::default());
    assert_eq!(fake.sweeps(), 2, "the fallback ticker sweeps");
    l.step(t0 + ms(21), Inputs { reader_error: true, ..Default::default() });
    assert_eq!(fake.sweeps(), 2, "inside the cooldown");
    l.step(t0 + ms(25), Inputs::default());
    l.step(t0 + ms(40), Inputs::default());
    assert_eq!(fake.sweeps(), 4, "one ticker, every 20 ms");
}

/// UR16 — udp_recovery.go:474-543
#[test]
fn ur16_fallback_maintenance() {
    let fake = Arc::new(Fake::with_reclaimer());
    let (shared, log) = shared_with(fake.clone(), schedule());
    let t0 = Instant::now();
    let mut l = FallbackLoop::new(shared.clone(), t0, false);
    assert_eq!(l.next_wake(), t0 + ms(20));
    let mut none = DestroyInputs::default();
    l.step(t0 + ms(19), &mut none);
    assert_eq!(fake.sweeps(), 0);
    // the watchdog: a sweep, then a reclaim; both complete → cooldown, no timer
    l.step(t0 + ms(20), &mut none);
    assert_eq!((fake.sweeps(), fake.reclaim_calls.load(Ordering::SeqCst)), (1, 1));
    assert_eq!(l.job.due, None);
    // incomplete reclaim → continuation
    fake.push_reclaim(UdpSocketReclaimResult { complete: false, ..Default::default() }, None);
    l.step(t0 + ms(40), &mut none);
    assert_eq!(l.job.due, Some(t0 + ms(45)));
    l.step(t0 + ms(45), &mut none);
    assert_eq!(fake.sweeps(), 3);
    // a failed sweep skips the reclaim, is logged and backs off
    fake.push_sweep(true, Some("map busy"));
    l.step(t0 + ms(60), &mut none);
    assert_eq!(fake.reclaim_calls.load(Ordering::SeqCst), 3);
    assert_eq!(log.lock().unwrap().as_slice(), ["sweep stale UDP recovery entries: map busy"]);
    assert_eq!(l.job.due, Some(t0 + ms(65)));
    // reclaim pressure on and a scan (not skipped) → pressure interval
    shared.counters.reclaim_pressure.store(true, Ordering::Relaxed);
    fake.push_reclaim(UdpSocketReclaimResult { complete: true, ..Default::default() }, None);
    l.step(t0 + ms(65), &mut none);
    assert_eq!(l.job.due, Some(t0 + ms(72)), "pressure interval 7 ms");
    // a failed reclaim is logged
    fake.push_reclaim(UdpSocketReclaimResult::default(), Some("netlink"));
    l.step(t0 + ms(72), &mut none);
    assert!(log.lock().unwrap().iter().any(|l| l == "reclaim released UDP socket state: netlink"));
}

struct Reader {
    reads: Mutex<VecDeque<Result<u64, ReadError>>>,
    closed: AtomicBool,
}

impl UdpDestroyReader for Reader {
    fn read(&self) -> Result<u64, ReadError> {
        loop {
            if let Some(r) = self.reads.lock().unwrap().pop_front() {
                return r;
            }
            if self.closed.load(Ordering::SeqCst) {
                return Err(ReadError { errno: Some(9), text: "closed".into() });
            }
            std::thread::sleep(ms(1));
        }
    }
    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }
}

/// UR17 — udp_destroy.go:28-82, udp_recovery.go:482-519
#[test]
fn ur17_destroy_notifications() {
    // off, or a backend without them: the scan, the reason stored
    let fake = Arc::new(Fake::default());
    let s = UdpRecoveryScheduler::new(
        fake.clone(),
        UdpRecoverySchedule { enable_destroy_notifications: true, ..schedule() },
        UdpRecoveryHooks::default(),
    );
    s.start(false).unwrap();
    wait_for("the fallback reason", || !s.diagnostics().destroy_fallback_reason.is_empty());
    assert_eq!(s.diagnostics().destroy_fallback_reason, "backend does not support UDP destroy notifications");
    s.stop();
    // the loop: a cookie counts, reclaims and skips maintenance; a failed reclaim maintains
    let (shared, log) = shared_with(fake.clone(), schedule());
    let t0 = Instant::now();
    let mut l = FallbackLoop::new(shared.clone(), t0, true);
    let d = shared.counters.diagnostics();
    assert_eq!((d.reclaim_backend.as_str(), d.reconcile_interval_ns), ("sock_diag_destroy", 30_000_000));
    let mut inputs = DestroyInputs { cookies: VecDeque::from([7, 8]), ..Default::default() };
    assert!(!l.step(t0 + ms(1), &mut inputs));
    assert_eq!(*fake.destroyed.lock().unwrap(), vec![7, 8]);
    assert_eq!(fake.sweeps(), 0, "no maintenance after a reclaimed cookie");
    *fake.destroy_err.lock().unwrap() = Some("map busy".into());
    let mut inputs = DestroyInputs { cookies: VecDeque::from([9]), ..Default::default() };
    l.step(t0 + ms(2), &mut inputs);
    assert_eq!(fake.sweeps(), 1);
    assert!(log.lock().unwrap().contains(&"reclaim destroyed UDP socket: map busy".to_string()));
    let d = shared.counters.diagnostics();
    assert_eq!((d.destroy_events, d.destroy_reclaimed), (3, 2));
    // a reader failure: back to the scan at the fallback interval
    let mut inputs = DestroyInputs { failed: Some("recvmsg: EBADF".into()), ..Default::default() };
    assert!(l.step(t0 + ms(3), &mut inputs), "the source is stopped");
    let d = shared.counters.diagnostics();
    assert_eq!(d.destroy_fallback_reason, "recvmsg: EBADF");
    assert_eq!((d.reclaim_backend.as_str(), d.reconcile_interval_ns), ("socket_diag", 20_000_000));
    assert!(l.next_wake() <= t0 + ms(23));
    // the reader thread: losses and overflows wake maintenance, a failure ends it
    let reader = Arc::new(Reader {
        reads: Mutex::new(VecDeque::from([
            Ok(1),
            Err(ReadError { errno: Some(ENOBUFS), text: "no buffer space available".into() }),
            Ok(2),
            Ok(3),
            Ok(4),
            Ok(5),
            Ok(6),
            Err(ReadError { errno: Some(1), text: "operation not permitted".into() }),
        ])),
        closed: AtomicBool::new(false),
    });
    let fake = Arc::new(Fake::default());
    *fake.destroy.lock().unwrap() = Some(Ok(reader.clone()));
    let s = UdpRecoveryScheduler::new(
        fake.clone(),
        UdpRecoverySchedule { enable_destroy_notifications: true, queue_size: 4, ..schedule() },
        UdpRecoveryHooks::default(),
    );
    // read the reader's effects without a worker consuming them
    read_destroy_events(&s.0, reader.as_ref());
    let d = s.diagnostics();
    assert_eq!((d.destroy_losses, d.destroy_overflows, d.destroy_failures), (1, 2, 1));
    let f = s.front();
    assert_eq!(f.destroy.cookies, VecDeque::from([1, 2, 3, 4]));
    assert!(f.destroy.loss);
    assert_eq!(f.destroy.failed.as_deref(), Some("operation not permitted"));
}

/// UR18 — udp_recovery.go:545-711: the event-driven loop never reclaims released sockets
#[test]
fn ur18_event_driven_does_not_reclaim() {
    let fake = Arc::new(Fake::with_reclaimer());
    let (mut l, _, t0) = event_loop(&fake);
    drops(&fake, Ok(1));
    l.step(t0, Inputs { sweep_wake: true, reader_error: true, expiry_wake: true, events: vec![event(1)] });
    l.step(t0 + ms(10), Inputs::default());
    l.step(t0 + ms(60), Inputs::default());
    assert!(fake.sweeps() > 0);
    assert_eq!(fake.reclaim_calls.load(Ordering::SeqCst), 0);
}

/// UR9 / UR10 with the worker: an enqueued release is deleted max idle later, and the scheduler
/// serves the cgroup slot as its ExpirySweeper.
#[test]
fn ur10_worker_deletes_and_serves_the_slot() {
    let fake = Arc::new(Fake::default());
    drops(&fake, Ok(0));
    let s = UdpRecoveryScheduler::new(fake.clone(), schedule(), UdpRecoveryHooks::default());
    let slot = crate::cgroup_network::CgroupRecoverySlot::default();
    slot.request_expiry_sweep();
    let started = s.clone();
    assert!(slot.start(Arc::new(s.clone()), move || {
        started.start(true).unwrap();
    }));
    assert!(s.enqueue(event(5)));
    wait_for("the delete", || !fake.deletes.lock().unwrap().is_empty());
    assert_eq!(fake.deletes.lock().unwrap()[0], event(5));
    wait_for("the expiry follow-up sweep", || fake.sweeps() > 0);
    assert!(slot.stop_scheduler());
    assert_eq!(s.diagnostics().reconcile_interval_ns, 0);
}

/// UR19 — sing-box cgroup_recovery.go:28-31, diagnostics_snapshot.go:252-256
#[test]
fn ur19_cgroup_queue_overflow_diagnostics() {
    let overflow = Arc::new(CgroupRecoveryOverflow::default());
    let mut recovery = crate::runtime_diagnostics::EbpfRecoveryStatus::default();
    overflow.apply(&mut recovery);
    assert_eq!(
        (recovery.cgroup_queue_overflows, recovery.cgroup_queue_overflow_at.clone()),
        (0, None),
        "never overflowed"
    );
    let logged: Log = Arc::default();
    let seen = logged.clone();
    let hooks = cgroup_recovery_hooks(overflow.clone(), Arc::new(move |line: String| seen.lock().unwrap().push(line)));
    let at = SystemTime::UNIX_EPOCH + Duration::from_nanos(1_700_000_000_123_456_789);
    (hooks.queue_overflow.as_ref().unwrap())(at);
    (hooks.queue_overflow.as_ref().unwrap())(at + ms(1));
    (hooks.debug.as_ref().unwrap())("sweep UDP recovery after x", "map busy");
    overflow.apply(&mut recovery);
    assert_eq!(recovery.cgroup_queue_overflows, 2);
    assert_eq!(
        recovery.cgroup_queue_overflow_at,
        Some(crate::runtime_diagnostics::Timestamp::from_system_time(at + ms(1))),
        "the latest overflow"
    );
    assert_eq!(logged.lock().unwrap().as_slice(), ["sweep UDP recovery after x: map busy"]);
    // the scheduler's own overflow reaches the counters through the hook
    let s = UdpRecoveryScheduler::new(
        Arc::new(Fake::default()),
        UdpRecoverySchedule { queue_size: 1, ..schedule() },
        cgroup_recovery_hooks(overflow.clone(), Arc::new(|_| {})),
    );
    s.front().started = true;
    s.front().channels = true;
    assert!(s.enqueue(event(1)));
    assert!(!s.enqueue(event(2)));
    overflow.apply(&mut recovery);
    assert_eq!(recovery.cgroup_queue_overflows, 3);
}

/// UR20 — udp_recovery.go:327 `go s.run` (推断: a goroutine cannot fail to start): a worker that
/// cannot be spawned fails the start with the error, and the scheduler is left stopped: nothing
/// queued, no wake, the watchdog interval 0, a stop that returns at once and no restart.
#[test]
fn ur20_a_worker_not_spawned_fails_the_start() {
    let fake = Arc::new(Fake::default());
    let s = UdpRecoveryScheduler::new(fake.clone(), schedule(), UdpRecoveryHooks::default());
    s.request_expiry_sweep();
    let err = s.start_with(true, |_| Err(std::io::Error::from_raw_os_error(11))).unwrap_err();
    assert!(err.starts_with("start eBPF UDP recovery scheduler: "), "{err}");
    assert!(err.contains("os error 11"), "{err}");
    assert_eq!(s.diagnostics().reconcile_interval_ns, 0);
    assert!(!s.enqueue(event(1)), "no queue");
    s.request_sweep();
    s.request_expiry_sweep();
    let f = s.front();
    assert!(!f.channels && f.events.is_empty() && !f.sweep_wake && !f.expiry_wake && !f.pending_expiry);
    drop(f);
    s.stop();
    assert_eq!(s.start(true), Ok(false), "no restart");
    assert_eq!(fake.sweeps(), 0);
}

/// UR21 — udp_destroy.go:37-40, :55 (推断: a goroutine cannot fail to start): a destroy reader
/// thread that cannot be spawned closes the reader, keeps the scan and stores the reason.
#[test]
fn ur21_a_destroy_reader_not_spawned_keeps_the_scan() {
    let fake = Arc::new(Fake::default());
    let s = UdpRecoveryScheduler::new(fake, schedule(), UdpRecoveryHooks::default());
    let reader = Arc::new(Reader { reads: Mutex::default(), closed: AtomicBool::new(false) });
    let dyn_reader: Arc<dyn UdpDestroyReader> = reader.clone();
    let opened = spawn_destroy_reader(&s.0, dyn_reader, |_| Err(std::io::Error::from_raw_os_error(11)), || {});
    assert!(opened.is_none());
    assert!(reader.closed.load(Ordering::SeqCst), "the reader is closed");
    let reason = s.diagnostics().destroy_fallback_reason;
    assert!(reason.starts_with("start UDP destroy reader: ") && reason.contains("os error 11"), "{reason}");
}

/// UR22 — sing-box diagnostics_snapshot.go:336-363
#[test]
fn ur22_snapshot_reads_the_running_scheduler() {
    let state = UdpRecoveryDiagnostics {
        kernel_event_drops_known: true,
        kernel_event_drops: 1,
        deadline_overflows: 2,
        reader_failures: 3,
        sweeps: 4,
        partial_sweeps: 5,
        sweep_failures: 6,
        released_socket_scans: 7,
        released_socket_entries_scanned: 8,
        released_sockets_reclaimed: 9,
        released_socket_duplicates: 10,
        released_socket_scan_skips: 11,
        released_socket_skip_reason: "not_required".into(),
        released_socket_scan_failures: 12,
        released_socket_pressure: true,
        released_socket_pressures: 13,
        liveness_namespace_checks: 14,
        liveness_dumps: 15,
        liveness_cookies: 16,
        liveness_namespace_time_ns: 17,
        liveness_dump_time_ns: 18,
        reclaim_backend: "socket_diag".into(),
        destroy_fallback_reason: "x".into(),
        reconcile_interval_ns: 19,
        destroy_events: 20,
        destroy_reclaimed: 21,
        destroy_losses: 22,
        destroy_overflows: 23,
        destroy_failures: 24,
        userspace_queue_overflows: 99,
    };
    let mut r = crate::runtime_diagnostics::EbpfRecoveryStatus { last_error: "kept".into(), ..Default::default() };
    apply_cgroup_recovery_diagnostics(&mut r, &state);
    let c = r.cgroup_reclaim.clone().unwrap();
    assert_eq!(
        (c.scans, c.scanned_entries, c.candidate_duplicates, c.reclaimed_sockets, c.skipped_scans, c.failures),
        (7, 8, 10, 9, 11, 12)
    );
    assert_eq!((c.last_skip_reason.as_str(), c.pressure, c.pressure_activations), ("not_required", true, 13));
    assert_eq!(
        (c.namespace_checks, c.socket_dumps, c.dump_cookies, c.namespace_time_ns, c.dump_time_ns),
        (14, 15, 16, 17, 18)
    );
    assert_eq!((c.backend.as_str(), c.fallback_reason.as_str(), c.reconcile_interval_ns), ("socket_diag", "x", 19));
    assert_eq!(
        (
            c.destroy_events,
            c.destroy_reclaimed,
            c.destroy_loss_incidents,
            c.destroy_queue_overflows,
            c.destroy_reader_failures
        ),
        (20, 21, 22, 23, 24)
    );
    assert_eq!((r.cgroup_ringbuf_drops(), r.cgroup_deadline_overflows, r.cgroup_reader_failures), (Some(1), 2, 3));
    assert_eq!((r.cgroup_sweeps, r.cgroup_partial_sweeps, r.cgroup_sweep_failures), (4, 5, 6));
    assert_eq!((r.last_error.as_str(), r.cgroup_queue_overflows), ("kept", 0), "the overflow is the listener's own");
}

/// UR23 — sing-box diagnostics_snapshot.go:364-374
#[test]
fn ur23_cgroup_admission_stats() {
    let mut nat = crate::runtime_diagnostics::EbpfUdpNatDiagnostics { write_packets: 5, ..Default::default() };
    let read = std::sync::Mutex::new(Vec::new());
    let err = apply_cgroup_admission_stats(&mut nat, |i| {
        read.lock().unwrap().push(i);
        Ok(u64::from(i) * 10)
    });
    assert_eq!(err, None);
    assert_eq!(read.into_inner().unwrap(), [1, 2, 3, 4, 5, 6, 7], "stat 0 (release drops) is not read here");
    assert_eq!(
        (
            nat.redirect_admission_failures,
            nat.udp_token_admission_failures,
            nat.udp_token_reverse_failures,
            nat.udp_peer_admission_failures,
            nat.tcp_peer_admission_failures,
            nat.udp_recovery_admission_failures,
            nat.write_packets
        ),
        (30, 30, 40, 50, 60, 70, 5)
    );
    // failed reads count 0 and are joined
    let mut nat = crate::runtime_diagnostics::EbpfUdpNatDiagnostics::default();
    let err = apply_cgroup_admission_stats(&mut nat, |i| if i == 2 || i == 7 { Err(format!("e{i}")) } else { Ok(1) });
    assert_eq!(err.as_deref(), Some("e2\ne7"));
    assert_eq!(
        (nat.redirect_admission_failures, nat.udp_recovery_admission_failures, nat.udp_peer_admission_failures),
        (1, 0, 1)
    );
}
