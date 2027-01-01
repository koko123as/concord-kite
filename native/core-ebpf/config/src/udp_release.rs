//! The cgroup backend's UDP socket-release reader: in ring-buffer mode a thread reads each release
//! event, releases the socket's UDP NAT state and hands the event to the recovery scheduler; the
//! listener's close joins it once the backend is closed.
//!
//! sing-box @e04d310 `protocol/ebpf/lifecycle_start.go:464-484 startCgroupUDPReleaseReader`,
//! `cgroup_recovery.go:60-94` (`enqueueCgroupRecoveryEvent`, `requestCgroupRecoverySweep`,
//! `signalCgroupRecoveryReaderError`, `cgroupRecovery`) and `lifecycle_close.go:109-127
//! closeCgroupBackendOwner` (`i.cgroupReleaseWait.Wait()` after `backend.Close()`, review 定案④).
//!
//! Behaviour list (one test each, below):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | RL1 | the reader starts only in the `ringbuf` cleanup mode, and is counted in the slot's wait group | lifecycle_start.go:465-468 |
//! | RL2 | each event first releases the socket's UDP NAT state, then goes to the recovery scheduler | :480-481 |
//! | RL3 | a closed ring buffer (`os.ErrClosed`) or EOPNOTSUPP ends the reader silently; any other error warns `read cgroup eBPF UDP socket-release event: <err>`, signals the scheduler's reader failure and ends it | :472-478 |
//! | RL4 | the owner's close stops the scheduler, closes the backend, joins the readers, and only then asks whether the backend is closed | lifecycle_close.go:114-120 |
//! | RL5 | enqueue / sweep / reader-failure requests reach the running scheduler and are dropped without one | cgroup_recovery.go:60-94 |
//! | RL6 | a reader thread that cannot be spawned fails the stage with `start cgroup eBPF UDP socket-release reader: <err>` and is not counted (推断: a goroutine cannot fail) | lifecycle_start.go:468-469 |
//! | RL7 | the recovery scheduler starts only with a backend and a UDP timeout > 0 | cgroup_recovery.go:15-17 |
//! | RL8 | it runs the cgroup schedule (max idle 30 s, destroy notifications) with the listener's hooks, event-driven exactly in `ringbuf` mode, and a pending expiry sweep reaches it before it starts | :18-43 |
//! | RL9 | a scheduler already kept wins: the new one is neither kept nor started; a worker not spawned is the start's error and keeps the expiry sweep pending | :35-38, UR20, C17 |

use std::sync::Arc;
use std::thread::JoinHandle;

use crate::cgroup_network::CgroupRecoverySlot;
use crate::udp_recovery::{
    UdpRecoveryBackend, UdpRecoveryHooks, UdpRecoverySchedule, UdpRecoveryScheduler, UdpReleaseEvent,
};

/// How a release read failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UdpReleaseReadError {
    /// `os.ErrClosed`: the backend closed the ring buffer.
    Closed,
    /// `unix.EOPNOTSUPP`: the backend has no release ring.
    NotSupported,
    Other(String),
}

/// The backend's release ring (`CgroupBackend.{UDPUserspaceCleanupMode, ReadUDPRelease}`).
pub trait UdpReleaseSource: Send + Sync {
    /// `"ringbuf"` or `"deadline"`.
    fn udp_userspace_cleanup_mode(&self) -> String;
    /// Blocks until the next event; `Closed` once the backend is closed.
    fn read_udp_release(&self) -> Result<UdpReleaseEvent, UdpReleaseReadError>;
}

/// What the reader does with an event besides the scheduler: `i.udpNat.ReleaseSocket(cookie)`
/// and the listener's warning log.
#[derive(Clone)]
pub struct ReleaseSink {
    pub release_socket: Arc<dyn Fn(u64) + Send + Sync>,
    pub warn: Arc<dyn Fn(String) + Send + Sync>,
}

/// RL1–RL3: lifecycle_start.go:464-484 `startCgroupUDPReleaseReader`. Returns whether a reader
/// started; RL6 (推断: a goroutine cannot fail to start) a thread that cannot be spawned is the
/// error `start cgroup eBPF UDP socket-release reader: <err>`, with nothing counted in the slot.
pub fn start_cgroup_udp_release_reader(
    source: Arc<dyn UdpReleaseSource>,
    recovery: Arc<CgroupRecoverySlot>,
    sink: ReleaseSink,
) -> Result<bool, String> {
    start_reader_with(source, recovery, sink, |work| {
        std::thread::Builder::new().name("ebpf-udp-release".into()).spawn(work)
    })
}

fn start_reader_with(
    source: Arc<dyn UdpReleaseSource>,
    recovery: Arc<CgroupRecoverySlot>,
    sink: ReleaseSink,
    spawn: impl FnOnce(Box<dyn FnOnce() + Send>) -> std::io::Result<JoinHandle<()>>,
) -> Result<bool, String> {
    if source.udp_userspace_cleanup_mode() != "ringbuf" {
        return Ok(false);
    }
    let slot = recovery.clone();
    let reader = spawn(Box::new(move || loop {
        match source.read_udp_release() {
            Ok(event) => {
                (sink.release_socket)(event.socket_cookie);
                slot.enqueue_event(event);
            }
            Err(UdpReleaseReadError::Closed | UdpReleaseReadError::NotSupported) => return,
            Err(UdpReleaseReadError::Other(e)) => {
                (sink.warn)(format!("read cgroup eBPF UDP socket-release event: {e}"));
                slot.signal_reader_error();
                return;
            }
        }
    }))
    .map_err(|e| format!("start cgroup eBPF UDP socket-release reader: {e}"))?;
    recovery.add_release_reader(reader);
    Ok(true)
}

/// The started cgroup backend's UDP side, what `*commonEBPF.CgroupBackend` serves to
/// `startCgroupRecoveryScheduler` (as `UDPRecoveryBackend`) and `startCgroupUDPReleaseReader`
/// (its release ring). One backend object behind both handles; the cgroup data plane stage
/// publishes it next to its [`crate::cgroup_network::CgroupNetworkBackend`].
#[derive(Clone)]
pub struct CgroupUdpBackend {
    pub recovery: Arc<dyn UdpRecoveryBackend>,
    pub release: Arc<dyn UdpReleaseSource>,
}

impl CgroupUdpBackend {
    pub fn new<B: UdpRecoveryBackend + UdpReleaseSource + 'static>(backend: Arc<B>) -> Self {
        CgroupUdpBackend { recovery: backend.clone(), release: backend }
    }
}

/// RL7–RL9: sing-box cgroup_recovery.go:14-46 `startCgroupRecoveryScheduler`: nothing without a
/// backend or with a UDP timeout ≤ 0 (:15-17); otherwise a scheduler on the cgroup schedule (max
/// idle 30 s, destroy notifications, :18-24) with the listener's hooks (:25-32), kept in the slot
/// unless one runs, the pending expiry sweep requested before it starts (:33-42), started
/// event-driven exactly in the `ringbuf` cleanup mode (:43). Returns whether it was kept; a worker
/// not spawned is the error (UR20, C17).
pub fn start_cgroup_recovery_scheduler(
    backend: Option<&CgroupUdpBackend>,
    udp_timeout_ns: i64,
    recovery: &CgroupRecoverySlot,
    hooks: UdpRecoveryHooks,
) -> Result<bool, String> {
    let Some(backend) = backend else { return Ok(false) };
    if udp_timeout_ns <= 0 {
        return Ok(false);
    }
    let scheduler = UdpRecoveryScheduler::new(backend.recovery.clone(), UdpRecoverySchedule::cgroup(), hooks);
    let event_driven = backend.release.udp_userspace_cleanup_mode() == "ringbuf";
    let starter = scheduler.clone();
    recovery.try_start(Arc::new(scheduler), move || starter.start(event_driven).map(|_| ()))
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::{Condvar, Mutex};
    use std::time::Duration;

    use super::*;
    use crate::cgroup_network::{close_cgroup_backend_owner, CgroupNetworkBackend, ExpirySweeper};

    type Log = Arc<Mutex<Vec<String>>>;

    /// A ring that hands out its events, then blocks until closed (or fails with `end`).
    struct Ring {
        mode: &'static str,
        events: Mutex<VecDeque<UdpReleaseEvent>>,
        end: Mutex<Option<UdpReleaseReadError>>,
        closed: Mutex<bool>,
        wake: Condvar,
        log: Log,
    }

    impl Ring {
        fn new(
            mode: &'static str,
            events: Vec<UdpReleaseEvent>,
            end: Option<UdpReleaseReadError>,
            log: &Log,
        ) -> Arc<Self> {
            Arc::new(Ring {
                mode,
                events: Mutex::new(events.into()),
                end: Mutex::new(end),
                closed: Mutex::new(false),
                wake: Condvar::new(),
                log: log.clone(),
            })
        }
    }

    impl UdpReleaseSource for Ring {
        fn udp_userspace_cleanup_mode(&self) -> String {
            self.mode.into()
        }
        fn read_udp_release(&self) -> Result<UdpReleaseEvent, UdpReleaseReadError> {
            if let Some(event) = self.events.lock().unwrap().pop_front() {
                return Ok(event);
            }
            if let Some(end) = self.end.lock().unwrap().take() {
                return Err(end);
            }
            let mut closed = self.closed.lock().unwrap();
            while !*closed {
                closed = self.wake.wait(closed).unwrap();
            }
            // let the owner run on before the reader is seen to end
            std::thread::sleep(Duration::from_millis(20));
            self.log.lock().unwrap().push("reader ended".into());
            Err(UdpReleaseReadError::Closed)
        }
    }

    impl CgroupNetworkBackend for Ring {
        fn update_host_addresses(&self, _addresses: &[std::net::IpAddr]) -> Result<(), String> {
            Ok(())
        }
        fn reset_network_state(&self) -> Result<(), String> {
            Ok(())
        }
        fn close(&self) -> Result<(), String> {
            self.log.lock().unwrap().push("backend closed".into());
            *self.closed.lock().unwrap() = true;
            self.wake.notify_all();
            Ok(())
        }
        fn is_closed(&self) -> bool {
            self.log.lock().unwrap().push("is_closed".into());
            true
        }
    }

    #[derive(Default)]
    struct Scheduler {
        log: Log,
    }

    impl ExpirySweeper for Scheduler {
        fn request_expiry_sweep(&self) {}
        fn stop(&self) {
            self.log.lock().unwrap().push("scheduler stopped".into());
        }
        fn enqueue(&self, event: UdpReleaseEvent) -> bool {
            self.log.lock().unwrap().push(format!("enqueue {}", event.socket_cookie));
            true
        }
        fn request_sweep(&self) {
            self.log.lock().unwrap().push("sweep".into());
        }
        fn reader_failed(&self) {
            self.log.lock().unwrap().push("reader failed".into());
        }
    }

    fn event(cookie: u64) -> UdpReleaseEvent {
        UdpReleaseEvent {
            socket_cookie: cookie,
            listener: "127.64.0.1:1080".parse().unwrap(),
            network_generation: 1,
            released_at_ns: cookie,
        }
    }

    fn sink(log: &Log) -> ReleaseSink {
        let (released, warned) = (log.clone(), log.clone());
        ReleaseSink {
            release_socket: Arc::new(move |cookie| released.lock().unwrap().push(format!("release {cookie}"))),
            warn: Arc::new(move |line| warned.lock().unwrap().push(line)),
        }
    }

    fn running_slot(log: &Log) -> Arc<CgroupRecoverySlot> {
        let slot = Arc::new(CgroupRecoverySlot::default());
        assert!(slot.start(Arc::new(Scheduler { log: log.clone() }), || {}));
        slot
    }

    /// RL1 — lifecycle_start.go:465-468
    #[test]
    fn rl1_ringbuf_mode_only() {
        let log: Log = Arc::default();
        let slot = running_slot(&log);
        let deadline = Ring::new("deadline", vec![event(1)], None, &log);
        assert_eq!(start_cgroup_udp_release_reader(deadline, slot.clone(), sink(&log)), Ok(false));
        let ring = Ring::new("ringbuf", vec![], Some(UdpReleaseReadError::Closed), &log);
        assert_eq!(start_cgroup_udp_release_reader(ring, slot.clone(), sink(&log)), Ok(true));
        slot.wait_release_readers();
        assert!(log.lock().unwrap().is_empty(), "{:?}", log.lock().unwrap());
    }

    /// RL2 — lifecycle_start.go:480-481
    #[test]
    fn rl2_release_then_enqueue() {
        let log: Log = Arc::default();
        let slot = running_slot(&log);
        let ring = Ring::new("ringbuf", vec![event(7), event(8)], Some(UdpReleaseReadError::Closed), &log);
        start_cgroup_udp_release_reader(ring, slot.clone(), sink(&log)).unwrap();
        slot.wait_release_readers();
        assert_eq!(log.lock().unwrap().as_slice(), ["release 7", "enqueue 7", "release 8", "enqueue 8"]);
    }

    /// RL3 — lifecycle_start.go:472-478
    #[test]
    fn rl3_read_errors() {
        let log: Log = Arc::default();
        let slot = running_slot(&log);
        let unsupported = Ring::new("ringbuf", vec![], Some(UdpReleaseReadError::NotSupported), &log);
        start_cgroup_udp_release_reader(unsupported, slot.clone(), sink(&log)).unwrap();
        slot.wait_release_readers();
        assert!(log.lock().unwrap().is_empty());
        let failing =
            Ring::new("ringbuf", vec![event(1)], Some(UdpReleaseReadError::Other("ringbuf: EINVAL".into())), &log);
        start_cgroup_udp_release_reader(failing, slot.clone(), sink(&log)).unwrap();
        slot.wait_release_readers();
        assert_eq!(
            log.lock().unwrap().as_slice(),
            ["release 1", "enqueue 1", "read cgroup eBPF UDP socket-release event: ringbuf: EINVAL", "reader failed"]
        );
    }

    /// RL4 — lifecycle_close.go:114-120 (review 定案④)
    #[test]
    fn rl4_close_joins_the_reader_before_is_closed() {
        let log: Log = Arc::default();
        let slot = running_slot(&log);
        let ring = Ring::new("ringbuf", vec![], None, &log);
        start_cgroup_udp_release_reader(ring.clone(), slot.clone(), sink(&log)).unwrap();
        let backend: Arc<dyn CgroupNetworkBackend> = ring;
        let (kept, result) = close_cgroup_backend_owner(Some(backend), &slot);
        assert!(kept.is_none() && result.is_ok());
        assert_eq!(
            log.lock().unwrap().as_slice(),
            ["scheduler stopped", "backend closed", "reader ended", "is_closed"]
        );
    }

    /// RL5 — cgroup_recovery.go:60-94
    #[test]
    fn rl5_requests_reach_the_running_scheduler() {
        let log: Log = Arc::default();
        let idle = CgroupRecoverySlot::default();
        idle.enqueue_event(event(1));
        idle.request_sweep();
        idle.signal_reader_error();
        assert!(log.lock().unwrap().is_empty());
        let slot = running_slot(&log);
        slot.enqueue_event(event(2));
        slot.request_sweep();
        slot.signal_reader_error();
        assert_eq!(log.lock().unwrap().as_slice(), ["enqueue 2", "sweep", "reader failed"]);
        // the real scheduler counts the reader failure
        let scheduler =
            crate::udp_recovery::UdpRecoveryScheduler::new(Arc::new(NoBackend), Default::default(), Default::default());
        let real = CgroupRecoverySlot::default();
        assert!(real.start(Arc::new(scheduler.clone()), || {}));
        real.signal_reader_error();
        assert_eq!(scheduler.diagnostics().reader_failures, 1);
    }

    /// RL6 — lifecycle_start.go:468-469 (推断: a goroutine cannot fail to start)
    #[test]
    fn rl6_a_reader_not_spawned_is_the_error() {
        let log: Log = Arc::default();
        let slot = running_slot(&log);
        let ring = Ring::new("ringbuf", vec![event(1)], None, &log);
        let err =
            start_reader_with(ring.clone(), slot.clone(), sink(&log), |_| Err(std::io::Error::from_raw_os_error(11)))
                .unwrap_err();
        assert!(err.starts_with("start cgroup eBPF UDP socket-release reader: "), "{err}");
        // nothing counted: the owner's close does not wait on a reader
        let backend: Arc<dyn CgroupNetworkBackend> = ring;
        let (kept, result) = close_cgroup_backend_owner(Some(backend), &slot);
        assert!(kept.is_none() && result.is_ok());
        assert_eq!(log.lock().unwrap().as_slice(), ["scheduler stopped", "backend closed", "is_closed"]);
        // the deadline mode never spawns
        let deadline = Ring::new("deadline", vec![], None, &log);
        assert_eq!(start_reader_with(deadline, slot, sink(&log), |_| unreachable!()), Ok(false));
    }

    /// A cgroup backend's UDP side: its cleanup mode, the sweeps it was asked for, and a destroy
    /// reader that fails at once (so the fallback loop runs a pass right away).
    struct Udp {
        mode: &'static str,
        sweeps: Mutex<Vec<(Duration, u32)>>,
    }

    impl Udp {
        fn new(mode: &'static str) -> Arc<Self> {
            Arc::new(Udp { mode, sweeps: Mutex::default() })
        }
    }

    struct FailingDestroy;
    impl crate::udp_recovery::UdpDestroyReader for FailingDestroy {
        fn read(&self) -> Result<u64, crate::udp_recovery::ReadError> {
            Err(crate::udp_recovery::ReadError { errno: None, text: "destroy: closed".into() })
        }
        fn close(&self) {}
    }

    impl UdpReleaseSource for Udp {
        fn udp_userspace_cleanup_mode(&self) -> String {
            self.mode.into()
        }
        fn read_udp_release(&self) -> Result<UdpReleaseEvent, UdpReleaseReadError> {
            Err(UdpReleaseReadError::Closed)
        }
    }

    impl UdpRecoveryBackend for Udp {
        fn sweep_udp_recovery(
            &self,
            max_idle: Duration,
            budget: u32,
        ) -> (crate::udp_recovery::UdpRecoverySweepResult, Result<(), String>) {
            self.sweeps.lock().unwrap().push((max_idle, budget));
            (crate::udp_recovery::UdpRecoverySweepResult { complete: true, ..Default::default() }, Ok(()))
        }
        fn delete_udp_recovery(&self, _: std::net::SocketAddr, _: u64, _: u32, _: u64) -> Result<bool, String> {
            Ok(false)
        }
        fn udp_release_notification_drops(&self) -> Result<u64, String> {
            Ok(0)
        }
        fn is_closed(&self) -> bool {
            false
        }
        fn open_udp_destroy_reader(&self) -> Option<Result<Arc<dyn crate::udp_recovery::UdpDestroyReader>, String>> {
            Some(Ok(Arc::new(FailingDestroy)))
        }
    }

    fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
        for _ in 0..500 {
            if done() {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("timed out waiting for {what}");
    }

    /// RL7 — cgroup_recovery.go:15-17
    #[test]
    fn rl7_needs_a_backend_and_a_udp_timeout() {
        let slot = CgroupRecoverySlot::default();
        assert_eq!(start_cgroup_recovery_scheduler(None, 60_000_000_000, &slot, Default::default()), Ok(false));
        let backend = CgroupUdpBackend::new(Udp::new("ringbuf"));
        for timeout in [0, -1] {
            assert_eq!(start_cgroup_recovery_scheduler(Some(&backend), timeout, &slot, Default::default()), Ok(false));
        }
        assert!(!slot.is_running());
    }

    /// RL8 — cgroup_recovery.go:18-43
    #[test]
    fn rl8_cgroup_schedule_hooks_and_mode() {
        // ringbuf: event-driven, the pending expiry sweep handed to it before Start
        let slot = CgroupRecoverySlot::default();
        slot.request_expiry_sweep();
        let ring = Udp::new("ringbuf");
        let backend = CgroupUdpBackend::new(ring.clone());
        assert_eq!(start_cgroup_recovery_scheduler(Some(&backend), 1, &slot, Default::default()), Ok(true));
        assert!(!slot.expiry_pending());
        let d = slot.diagnostics().unwrap();
        assert_eq!((d.reclaim_backend.as_str(), d.reconcile_interval_ns), ("cgroup_release", 10_000_000_000));
        slot.enqueue_event(event(1));
        slot.stop_scheduler();
        assert!(ring.sweeps.lock().unwrap().is_empty(), "nothing due within max idle");
        // deadline: the fallback with destroy notifications on; the failed destroy reader's pass
        // sweeps with the cgroup max idle and the default budget, and its debug line reaches the hook
        let slot = CgroupRecoverySlot::default();
        let deadline = Udp::new("deadline");
        let backend = CgroupUdpBackend::new(deadline.clone());
        let debug: Log = Arc::default();
        let lines = debug.clone();
        let overflow = Arc::new(crate::udp_recovery::CgroupRecoveryOverflow::default());
        let hooks = crate::udp_recovery::cgroup_recovery_hooks(
            overflow,
            Arc::new(move |line| lines.lock().unwrap().push(line)),
        );
        assert_eq!(start_cgroup_recovery_scheduler(Some(&backend), 1, &slot, hooks), Ok(true));
        wait_for("the destroy fallback", || slot.diagnostics().is_some_and(|d| !d.destroy_fallback_reason.is_empty()));
        wait_for("the pass", || !deadline.sweeps.lock().unwrap().is_empty());
        assert_eq!(deadline.sweeps.lock().unwrap()[0], (Duration::from_secs(30), 1024));
        let d = slot.diagnostics().unwrap();
        assert_eq!(
            (d.reclaim_backend.as_str(), d.destroy_fallback_reason.as_str()),
            ("socket_diag", "destroy: closed")
        );
        slot.stop_scheduler();
    }

    /// RL9 — cgroup_recovery.go:35-38; UR20 / C17 through the stage
    #[test]
    fn rl9_a_running_scheduler_wins() {
        let log: Log = Arc::default();
        let slot = running_slot(&log);
        let ring = Udp::new("ringbuf");
        let backend = CgroupUdpBackend::new(ring);
        assert_eq!(start_cgroup_recovery_scheduler(Some(&backend), 1, &slot, Default::default()), Ok(false));
        assert_eq!(slot.diagnostics(), None, "the stub scheduler stays");
    }

    struct NoBackend;
    impl crate::udp_recovery::UdpRecoveryBackend for NoBackend {
        fn sweep_udp_recovery(
            &self,
            _: Duration,
            _: u32,
        ) -> (crate::udp_recovery::UdpRecoverySweepResult, Result<(), String>) {
            (Default::default(), Ok(()))
        }
        fn delete_udp_recovery(&self, _: std::net::SocketAddr, _: u64, _: u32, _: u64) -> Result<bool, String> {
            Ok(false)
        }
        fn udp_release_notification_drops(&self) -> Result<u64, String> {
            Ok(0)
        }
        fn is_closed(&self) -> bool {
            false
        }
    }
}
