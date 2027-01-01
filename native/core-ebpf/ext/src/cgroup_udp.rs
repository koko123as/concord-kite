//! The cgroup backend's UDP recovery stages of `startInbound`: `StartCgroupRecoveryScheduler` and
//! `StartCgroupUdpReleaseReader` (sing-box @e04d310 lifecycle_start.go:129-135, after
//! `cgroupBackend.Attach()`), over the ported scheduler and reader in
//! `core_ebpf_config::{udp_recovery, udp_release}`.
//!
//! The cgroup data plane stage publishes the started backend's UDP side with
//! [`publish_cgroup_udp_backend`] next to its network side
//! ([`crate::executor::publish_cgroup_backend`]); until it does (this build's cgroup data plane
//! stage still refuses) both stages find no backend and do nothing, as Go's
//! `i.cgroupBackendInstance()` is nil then.
//!
//! Behaviour list (one test each, below):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | X1 | without a published backend both stages do nothing | lifecycle_start.go:129, cgroup_recovery.go:15, lifecycle_start.go:465 |
//! | X2 | the scheduler stage starts the scheduler in the listener's recovery slot with the listener's UDP timeout and its hooks: debug lines `<operation>: <err>` at debug level, queue overflows counted on the listener (what `GET /ebpf` reports) | cgroup_recovery.go:14-46 |
//! | X3 | the reader stage starts a reader in `ringbuf` mode: each event is released from the listener's UDP NAT, then enqueued on the running scheduler; a read error warns and signals the scheduler | lifecycle_start.go:464-484 |
//! | X4 | a thread that cannot be spawned fails the stage with its error (推断; tested where the thread is spawned: config UR20 / RL6 / C17) | — |
//! | X5 | the backend published once stays for the listener's later starts until replaced | lifecycle_start.go:279-286 (`i.cgroupBackend`) |
//! | X6 | the production backend publishes its UDP side and its stat reader together | lifecycle_start.go:279-286, diagnostics_snapshot.go:364-374 |

use std::sync::Arc;

use core_ebpf_config::cgroup_network::CgroupRecoverySlot;
use core_ebpf_config::udp_recovery::{cgroup_recovery_hooks, CgroupRecoveryOverflow};
use core_ebpf_config::udp_release::{
    start_cgroup_recovery_scheduler, start_cgroup_udp_release_reader, CgroupUdpBackend, ReleaseSink,
};

use crate::tc_udp::TcUdpResets;

/// What the cgroup UDP stages keep on the listener (sing-box `Inbound` fields).
#[derive(Default)]
pub struct CgroupUdpState {
    /// `i.cgroupBackendInstance()` as the recovery backend and the release ring.
    pub backend: Option<CgroupUdpBackend>,
    /// `i.cgroupRecoveryQueueOverflows` / `i.cgroupRecoveryQueueOverflowAt` (inbound.go), kept
    /// for the listener's life like the Go fields.
    pub overflow: Arc<CgroupRecoveryOverflow>,
    /// `cgroupBackend.UDPReleaseStat` for `GET /ebpf` (X6; diagnostics_snapshot.rs N11).
    pub stats: Option<UdpStatReader>,
    /// The production UDP side, for `GET /ebpf`'s cgroup snapshot (diagnostics_snapshot.rs C1).
    pub prod: Option<Arc<core_ebpf_tc::cgroup_udp_prod::ProdCgroupUdp>>,
}

/// `backend.UDPReleaseStat(stat)` by its `CgroupUDPStat` index.
#[derive(Clone)]
pub struct UdpStatReader(pub Arc<dyn Fn(u32) -> Result<u64, String> + Send + Sync>);

impl std::fmt::Debug for UdpStatReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UdpStatReader")
    }
}

/// X5: lifecycle_start.go:279-286, the started backend's UDP side for the recovery stages.
pub fn publish_cgroup_udp_backend(state: &mut CgroupUdpState, backend: CgroupUdpBackend) {
    state.backend = Some(backend);
}

/// X6: lifecycle_start.go:279-286 with the production backend
/// (`core_ebpf_tc::cgroup_udp_prod` U7): its UDP side for the recovery stages and its stat reader
/// for `GET /ebpf`.
pub fn publish_prod_cgroup_udp_backend(
    state: &mut CgroupUdpState,
    backend: Arc<core_ebpf_tc::cgroup_lifecycle::CgroupBackend<core_ebpf_tc::cgroup_runtime_prod::ProdCgroupRuntime>>,
) {
    let (udp, published) = core_ebpf_tc::cgroup_udp_prod::prod_cgroup_udp_backend(backend);
    publish_cgroup_udp_backend(state, published);
    state.prod = Some(udp.clone());
    state.stats =
        Some(UdpStatReader(Arc::new(move |stat| udp.udp_release_stat_index(stat).map_err(|e| e.to_string()))));
}

/// X1, X2, X4: lifecycle_start.go:133 `i.startCgroupRecoveryScheduler(cgroupBackend)`.
pub fn start_recovery_scheduler(
    state: &CgroupUdpState,
    udp_timeout_ns: i64,
    recovery: &CgroupRecoverySlot,
) -> Result<(), String> {
    let hooks = cgroup_recovery_hooks(state.overflow.clone(), Arc::new(|line: String| tracing::debug!("{line}")));
    start_cgroup_recovery_scheduler(state.backend.as_ref(), udp_timeout_ns, recovery, hooks).map(|_| ())
}

/// X3: the reader's sink: `i.udpNat.ReleaseSocket` and `i.logger.Warn`.
pub fn release_sink(resets: TcUdpResets, warn: Arc<dyn Fn(String) + Send + Sync>) -> ReleaseSink {
    ReleaseSink { release_socket: Arc::new(move |cookie| resets.release_socket(cookie)), warn }
}

/// X1, X3, X4: lifecycle_start.go:134 `i.startCgroupUDPReleaseReader(cgroupBackend)`.
pub fn start_release_reader(
    state: &CgroupUdpState,
    recovery: Arc<CgroupRecoverySlot>,
    sink: ReleaseSink,
) -> Result<(), String> {
    let Some(backend) = &state.backend else { return Ok(()) };
    start_cgroup_udp_release_reader(backend.release.clone(), recovery, sink).map(|_| ())
}

/// The listener's warn line for the reader (`i.logger.Warn`).
pub fn warn_log() -> Arc<dyn Fn(String) + Send + Sync> {
    Arc::new(|line: String| tracing::warn!("{line}"))
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::net::SocketAddr;
    use std::sync::Mutex;
    use std::time::{Duration, SystemTime};

    use core_ebpf_config::runtime_diagnostics::EbpfRecoveryStatus;
    use core_ebpf_config::udp_recovery::{UdpRecoveryBackend, UdpRecoverySweepResult, UdpReleaseEvent};
    use core_ebpf_config::udp_release::{UdpReleaseReadError, UdpReleaseSource};

    use super::*;

    type Log = Arc<Mutex<Vec<String>>>;

    /// A cgroup backend's UDP side: a cleanup mode and the release events it hands out, then
    /// its end (a closed ring by default).
    struct Udp {
        mode: &'static str,
        events: Mutex<VecDeque<Result<UdpReleaseEvent, UdpReleaseReadError>>>,
    }

    impl Udp {
        fn new(mode: &'static str, events: Vec<Result<UdpReleaseEvent, UdpReleaseReadError>>) -> Arc<Self> {
            Arc::new(Udp { mode, events: Mutex::new(events.into()) })
        }
    }

    impl UdpReleaseSource for Udp {
        fn udp_userspace_cleanup_mode(&self) -> String {
            self.mode.into()
        }
        fn read_udp_release(&self) -> Result<UdpReleaseEvent, UdpReleaseReadError> {
            self.events.lock().unwrap().pop_front().unwrap_or(Err(UdpReleaseReadError::Closed))
        }
    }

    impl UdpRecoveryBackend for Udp {
        fn sweep_udp_recovery(&self, _: Duration, _: u32) -> (UdpRecoverySweepResult, Result<(), String>) {
            (UdpRecoverySweepResult { complete: true, ..Default::default() }, Ok(()))
        }
        fn delete_udp_recovery(&self, _: SocketAddr, _: u64, _: u32, _: u64) -> Result<bool, String> {
            Ok(false)
        }
        fn udp_release_notification_drops(&self) -> Result<u64, String> {
            Ok(0)
        }
        fn is_closed(&self) -> bool {
            false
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
            release_socket: Arc::new(move |c| released.lock().unwrap().push(format!("release {c}"))),
            warn: Arc::new(move |l| warned.lock().unwrap().push(l)),
        }
    }

    /// X1 — lifecycle_start.go:129, cgroup_recovery.go:15, lifecycle_start.go:465
    #[test]
    fn x1_no_backend_no_recovery() {
        let state = CgroupUdpState::default();
        let slot = Arc::new(CgroupRecoverySlot::default());
        assert_eq!(start_recovery_scheduler(&state, 60_000_000_000, &slot), Ok(()));
        assert!(!slot.is_running());
        let log: Log = Arc::default();
        assert_eq!(start_release_reader(&state, slot.clone(), sink(&log)), Ok(()));
        slot.wait_release_readers();
        assert!(log.lock().unwrap().is_empty());
    }

    /// X2 — cgroup_recovery.go:14-46 (the hooks :25-32, diagnostics_snapshot.go:252-256)
    #[test]
    fn x2_scheduler_in_the_slot_with_the_listener_hooks() {
        let mut state = CgroupUdpState::default();
        publish_cgroup_udp_backend(&mut state, CgroupUdpBackend::new(Udp::new("ringbuf", vec![])));
        let slot = CgroupRecoverySlot::default();
        assert_eq!(start_recovery_scheduler(&state, 0, &slot), Ok(()));
        assert!(!slot.is_running(), "a UDP timeout of 0 starts nothing");
        assert_eq!(start_recovery_scheduler(&state, 60_000_000_000, &slot), Ok(()));
        assert!(slot.is_running());
        assert_eq!(slot.diagnostics().unwrap().reclaim_backend, "cgroup_release");
        // a second start keeps the running scheduler
        assert_eq!(start_recovery_scheduler(&state, 60_000_000_000, &slot), Ok(()));
        // the overflow hook writes the listener's counters
        let hooks = cgroup_recovery_hooks(state.overflow.clone(), Arc::new(|_| {}));
        (hooks.queue_overflow.unwrap())(SystemTime::UNIX_EPOCH + Duration::from_secs(5));
        let mut status = EbpfRecoveryStatus::default();
        state.overflow.apply(&mut status);
        assert_eq!(status.cgroup_queue_overflows, 1);
        assert!(status.cgroup_queue_overflow_at.is_some());
        slot.stop_scheduler();
    }

    /// X3 — lifecycle_start.go:464-484
    #[test]
    fn x3_reader_releases_then_enqueues() {
        let log: Log = Arc::default();
        let mut state = CgroupUdpState::default();
        let udp = Udp::new("ringbuf", vec![Ok(event(3)), Err(UdpReleaseReadError::Other("ringbuf: EINVAL".into()))]);
        publish_cgroup_udp_backend(&mut state, CgroupUdpBackend::new(udp));
        let slot = Arc::new(CgroupRecoverySlot::default());
        start_recovery_scheduler(&state, 60_000_000_000, &slot).unwrap();
        assert_eq!(start_release_reader(&state, slot.clone(), sink(&log)), Ok(()));
        slot.wait_release_readers();
        assert_eq!(
            log.lock().unwrap().as_slice(),
            ["release 3", "read cgroup eBPF UDP socket-release event: ringbuf: EINVAL"]
        );
        let d = slot.diagnostics().unwrap();
        assert_eq!(d.reader_failures, 1, "the reader failure reached the scheduler");
        slot.stop_scheduler();
        // deadline mode: no reader
        let mut state = CgroupUdpState::default();
        publish_cgroup_udp_backend(&mut state, CgroupUdpBackend::new(Udp::new("deadline", vec![Ok(event(4))])));
        assert_eq!(start_release_reader(&state, slot.clone(), sink(&log)), Ok(()));
        slot.wait_release_readers();
        assert_eq!(log.lock().unwrap().len(), 2);
    }

    /// X3 — lifecycle_start.go:480: the sink releases from the listener's NAT handle (a no-op
    /// without one, tc_udp R1).
    #[test]
    fn x3_release_sink_uses_the_listener_nat() {
        let warned: Log = Arc::default();
        let w = warned.clone();
        let sink = release_sink(TcUdpResets::default(), Arc::new(move |l| w.lock().unwrap().push(l)));
        (sink.release_socket)(9);
        (sink.warn)("x".into());
        assert_eq!(warned.lock().unwrap().as_slice(), ["x"]);
    }

    /// X6 — lifecycle_start.go:279-286, diagnostics_snapshot.go:364-374 (a closed production
    /// backend: published, no release ring, its stats unsupported)
    #[test]
    fn x6_production_backend_publishes_udp_side_and_stats() {
        let backend = Arc::new(core_ebpf_tc::cgroup_lifecycle::CgroupBackend::new(
            core_ebpf_config::cgroup_network::CgroupNetworkState {
                runtime: None,
                rebuild_required: None,
                network_generation: 0,
                listener_port: 0,
                host: Default::default(),
            },
            Box::new(|| {}),
        ));
        let mut state = CgroupUdpState::default();
        publish_prod_cgroup_udp_backend(&mut state, backend);
        let published = state.backend.as_ref().expect("published");
        assert_eq!(published.release.udp_userspace_cleanup_mode(), "deadline");
        assert!(published.recovery.is_closed());
        assert_eq!((state.stats.as_ref().unwrap().0)(7), Err("operation not supported".into()));
    }

    /// X5 — lifecycle_start.go:279-286
    #[test]
    fn x5_published_backend_stays_until_replaced() {
        let mut state = CgroupUdpState::default();
        publish_cgroup_udp_backend(&mut state, CgroupUdpBackend::new(Udp::new("deadline", vec![])));
        assert_eq!(state.backend.as_ref().unwrap().release.udp_userspace_cleanup_mode(), "deadline");
        publish_cgroup_udp_backend(&mut state, CgroupUdpBackend::new(Udp::new("ringbuf", vec![])));
        assert_eq!(state.backend.as_ref().unwrap().release.udp_userspace_cleanup_mode(), "ringbuf");
    }
}
