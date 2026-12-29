//! Self-bypass ownership claim, initialize-phase stale-state reclaim ordering, and the cgroup
//! UDP recovery scheduler hand-off.
//!
//! Ports the pure logic of:
//! - protocol/ebpf/lifecycle_start.go::claimSelfBypass and the StartStateInitialize branch of
//!   Inbound.Start (claim -> retry retained -> reclaim redirect routes / route_localnet)
//! - protocol/ebpf/cgroup_recovery.go (start-once, pending expiry sweep, stop)
//! - intent of protocol/ebpf/lifecycle_claim_test.go::TestInitializeFailsWhenSelfBypassWasReleased
//!
//! System effects (the box's claim registry, route/localnet reclaim, the scheduler itself) sit
//! behind traits.

use std::sync::Mutex;

/// The self-bypass tracker prepared for an instance. The box closes it if nobody claims it.
pub trait SelfBypass {
    fn close(&mut self) -> Result<(), String>;
    fn is_closed(&self) -> bool;
}

/// The box-side registry that hands a prepared self-bypass to exactly one instance.
/// `None` from `claimer()` means the network manager has no claim support (claim is a no-op).
pub trait SelfBypassClaimer {
    /// Returns false when the box already released (closed) the tracker.
    fn claim(&self, instance: u64) -> bool;
}

pub const ERR_SELF_BYPASS_RELEASED: &str =
    "eBPF self-bypass was released before the inbound initialized";

/// lifecycle_start.go::claimSelfBypass
pub fn claim_self_bypass(
    has_self_bypass: bool,
    claimer: Option<&dyn SelfBypassClaimer>,
    instance: u64,
) -> Result<(), String> {
    if !has_self_bypass {
        return Ok(());
    }
    let Some(claimer) = claimer else {
        return Ok(());
    };
    if !claimer.claim(instance) {
        return Err(ERR_SELF_BYPASS_RELEASED.to_string());
    }
    Ok(())
}

/// System calls used by the initialize phase.
pub trait InitializeSys {
    /// lifecycle_retry.go::retryRetainedInbounds
    fn retry_retained(&mut self) -> Result<(), String>;
    /// commonEBPF.ReclaimRedirectRoutes
    fn reclaim_redirect_routes(&mut self) -> Result<(), String>;
    /// ebpfRuntime.ReclaimSharedRewriteLocalnet
    fn reclaim_shared_rewrite_localnet(&mut self) -> Result<(), String>;
}

/// Which data planes the instance uses; decides whether leftovers must be reclaimed.
#[derive(Clone, Copy, Debug, Default)]
pub struct InitializePlan {
    pub has_self_bypass: bool,
    pub local_cgroup: bool,
    pub shared_rewrite: bool,
}

impl InitializePlan {
    /// Redirect routes and route_localnet are only touched by the cgroup / shared-rewrite paths.
    pub fn needs_stale_reclaim(&self) -> bool {
        self.local_cgroup || self.shared_rewrite
    }
}

/// The ordered, fallible prefix of Inbound.Start(StartStateInitialize). Any error aborts the
/// remaining steps; the caller's scope cleanup closes the self-bypass (see tests).
pub fn initialize(
    plan: InitializePlan,
    claimer: Option<&dyn SelfBypassClaimer>,
    instance: u64,
    sys: &mut dyn InitializeSys,
) -> Result<(), String> {
    claim_self_bypass(plan.has_self_bypass, claimer, instance)?;
    sys.retry_retained()?;
    if plan.needs_stale_reclaim() {
        sys.reclaim_redirect_routes()
            .map_err(|e| format!("reclaim stale eBPF redirect routes: {e}"))?;
        sys.reclaim_shared_rewrite_localnet()
            .map_err(|e| format!("reclaim stale eBPF route_localnet settings: {e}"))?;
    }
    Ok(())
}

/// The UDP recovery scheduler (ebpfRuntime.UDPRecoveryScheduler) seen from the inbound.
pub trait RecoveryScheduler: Send {
    fn request_expiry_sweep(&self);
    fn request_sweep(&self);
    fn reader_failed(&self);
    fn start(&mut self, ringbuf: bool);
    fn stop(&mut self);
}

/// cgroup_recovery.go::cgroupRecoveryMaxIdle
pub const CGROUP_RECOVERY_MAX_IDLE_SECS: u64 = 30;

#[derive(Default)]
struct RecoveryState<S> {
    scheduler: Option<S>,
    expiry_pending: bool,
}

/// cgroup_recovery.go: owner of at most one running scheduler, remembering an expiry sweep
/// requested before the scheduler existed.
pub struct CgroupRecovery<S: RecoveryScheduler> {
    state: Mutex<RecoveryState<S>>,
}

impl<S: RecoveryScheduler> Default for CgroupRecovery<S> {
    fn default() -> Self {
        Self { state: Mutex::new(RecoveryState { scheduler: None, expiry_pending: false }) }
    }
}

impl<S: RecoveryScheduler> CgroupRecovery<S> {
    /// startCgroupRecoveryScheduler. `has_backend`/`udp_timeout_positive` gate it; a second
    /// start while one runs drops the new scheduler unstarted. Returns true if started.
    pub fn start(
        &self,
        has_backend: bool,
        udp_timeout_positive: bool,
        mut scheduler: S,
        ringbuf: bool,
    ) -> bool {
        if !has_backend || !udp_timeout_positive {
            return false;
        }
        let mut st = self.state.lock().unwrap();
        if st.scheduler.is_some() {
            return false;
        }
        let pending = std::mem::take(&mut st.expiry_pending);
        if pending {
            scheduler.request_expiry_sweep();
        }
        scheduler.start(ringbuf);
        st.scheduler = Some(scheduler);
        true
    }

    /// stopCgroupRecoveryScheduler: clears pending and stops outside the lock.
    pub fn stop(&self) {
        let sched = {
            let mut st = self.state.lock().unwrap();
            st.expiry_pending = false;
            st.scheduler.take()
        };
        if let Some(mut s) = sched {
            s.stop();
        }
    }

    pub fn request_sweep(&self) {
        if let Some(s) = self.state.lock().unwrap().scheduler.as_ref() {
            s.request_sweep();
        }
    }

    pub fn signal_reader_error(&self) {
        if let Some(s) = self.state.lock().unwrap().scheduler.as_ref() {
            s.reader_failed();
        }
    }

    /// requestCgroupRecoveryExpirySweep: deferred until start when no scheduler runs.
    pub fn request_expiry_sweep(&self) {
        let mut st = self.state.lock().unwrap();
        match st.scheduler.as_ref() {
            Some(s) => s.request_expiry_sweep(),
            None => st.expiry_pending = true,
        }
    }

    pub fn is_running(&self) -> bool {
        self.state.lock().unwrap().scheduler.is_some()
    }

    pub fn expiry_pending(&self) -> bool {
        self.state.lock().unwrap().expiry_pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex as M};

    struct Tracker(bool);
    impl SelfBypass for Tracker {
        fn close(&mut self) -> Result<(), String> {
            self.0 = true;
            Ok(())
        }
        fn is_closed(&self) -> bool {
            self.0
        }
    }

    struct Claimer(bool);
    impl SelfBypassClaimer for Claimer {
        fn claim(&self, _: u64) -> bool {
            self.0
        }
    }

    #[derive(Default)]
    struct Sys {
        log: Vec<&'static str>,
        fail: Option<&'static str>,
    }
    impl Sys {
        fn step(&mut self, n: &'static str) -> Result<(), String> {
            self.log.push(n);
            if self.fail == Some(n) {
                Err("boom".into())
            } else {
                Ok(())
            }
        }
    }
    impl InitializeSys for Sys {
        fn retry_retained(&mut self) -> Result<(), String> {
            self.step("retry")
        }
        fn reclaim_redirect_routes(&mut self) -> Result<(), String> {
            self.step("routes")
        }
        fn reclaim_shared_rewrite_localnet(&mut self) -> Result<(), String> {
            self.step("localnet")
        }
    }

    // lifecycle_claim_test.go::TestInitializeFailsWhenSelfBypassWasReleased
    #[test]
    fn initialize_fails_when_self_bypass_was_released() {
        let mut tracker = Tracker(false);
        let mut sys = Sys::default();
        let plan = InitializePlan { has_self_bypass: true, local_cgroup: true, ..Default::default() };
        let err = initialize(plan, Some(&Claimer(false)), 1, &mut sys).unwrap_err();
        assert_eq!(err, ERR_SELF_BYPASS_RELEASED);
        assert!(sys.log.is_empty(), "no step may run after a lost claim");
        // scope close releases the tracker
        tracker.close().unwrap();
        assert!(tracker.is_closed());
    }

    #[test]
    fn claim_is_noop_without_tracker_or_claimer() {
        assert!(claim_self_bypass(false, Some(&Claimer(false)), 1).is_ok());
        assert!(claim_self_bypass(true, None, 1).is_ok());
        assert!(claim_self_bypass(true, Some(&Claimer(true)), 1).is_ok());
    }

    #[test]
    fn initialize_order_and_reclaim_gating() {
        let mut sys = Sys::default();
        let plan = InitializePlan { has_self_bypass: true, shared_rewrite: true, ..Default::default() };
        initialize(plan, Some(&Claimer(true)), 1, &mut sys).unwrap();
        assert_eq!(sys.log, ["retry", "routes", "localnet"]);

        let mut sys = Sys::default();
        initialize(InitializePlan::default(), None, 1, &mut sys).unwrap();
        assert_eq!(sys.log, ["retry"]);
    }

    #[test]
    fn initialize_error_context_and_abort() {
        let mut sys = Sys { fail: Some("routes"), ..Default::default() };
        let plan = InitializePlan { local_cgroup: true, ..Default::default() };
        let err = initialize(plan, None, 1, &mut sys).unwrap_err();
        assert_eq!(err, "reclaim stale eBPF redirect routes: boom");
        assert_eq!(sys.log, ["retry", "routes"]);

        let mut sys = Sys { fail: Some("localnet"), ..Default::default() };
        let err = initialize(plan, None, 1, &mut sys).unwrap_err();
        assert!(err.starts_with("reclaim stale eBPF route_localnet settings"));
    }

    #[derive(Clone, Default)]
    struct Sched(Arc<M<Vec<String>>>);
    impl RecoveryScheduler for Sched {
        fn request_expiry_sweep(&self) {
            self.0.lock().unwrap().push("expiry".into());
        }
        fn request_sweep(&self) {
            self.0.lock().unwrap().push("sweep".into());
        }
        fn reader_failed(&self) {
            self.0.lock().unwrap().push("reader".into());
        }
        fn start(&mut self, ringbuf: bool) {
            self.0.lock().unwrap().push(format!("start:{ringbuf}"));
        }
        fn stop(&mut self) {
            self.0.lock().unwrap().push("stop".into());
        }
    }

    #[test]
    fn recovery_gating_and_start_once() {
        let r = CgroupRecovery::<Sched>::default();
        assert!(!r.start(false, true, Sched::default(), false));
        assert!(!r.start(true, false, Sched::default(), false));
        let a = Sched::default();
        assert!(r.start(true, true, a.clone(), true));
        let b = Sched::default();
        assert!(!r.start(true, true, b.clone(), true));
        assert!(b.0.lock().unwrap().is_empty(), "second scheduler must stay unstarted");
        r.request_sweep();
        r.signal_reader_error();
        r.stop();
        assert!(!r.is_running());
        assert_eq!(*a.0.lock().unwrap(), ["start:true", "sweep", "reader", "stop"]);
    }

    #[test]
    fn recovery_pending_expiry_is_delivered_on_start_and_cleared_on_stop() {
        let r = CgroupRecovery::<Sched>::default();
        r.request_sweep(); // dropped, nothing running
        r.request_expiry_sweep();
        assert!(r.expiry_pending());
        let a = Sched::default();
        r.start(true, true, a.clone(), false);
        assert!(!r.expiry_pending());
        assert_eq!(*a.0.lock().unwrap(), ["expiry", "start:false"]);

        r.stop();
        r.request_expiry_sweep();
        r.stop();
        assert!(!r.expiry_pending());
    }
}
