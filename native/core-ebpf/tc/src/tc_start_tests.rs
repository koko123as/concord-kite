use std::sync::{Arc, Mutex};

use super::*;

#[derive(Default)]
struct Ops {
    log: Vec<String>,
    prepare: Vec<Result<u32, TcError>>,
    tracker: bool,
    close_tracker: Option<Result<Option<TcError>, TcError>>,
    register: Option<TcError>,
    close_runtime: Option<TcError>,
    start_runtime: Option<TcError>,
}

impl TcStartOps for Ops {
    type Backend = u32;
    fn prepare(&mut self, config: &TcStartConfig) -> Result<u32, TcError> {
        self.log.push(format!("prepare track={}", config.track_process));
        self.prepare.remove(0)
    }
    fn has_process_tracker(&self) -> bool {
        self.tracker
    }
    fn close_process_tracker(&mut self) -> Result<Option<TcError>, TcError> {
        self.log.push("close tracker".into());
        let r = self.close_tracker.take().unwrap_or(Ok(None));
        if r.is_ok() {
            self.tracker = false;
        }
        r
    }
    fn register_listeners(&mut self, backend: &u32) -> Result<(), TcError> {
        self.log.push(format!("register {backend}"));
        self.register.take().map_or(Ok(()), Err)
    }
    fn set_unstarted_runtime(&mut self, backend: u32) {
        self.log.push(format!("unstarted {backend}"));
    }
    fn close_runtime(&mut self) -> Result<(), TcError> {
        self.log.push("close runtime".into());
        self.close_runtime.take().map_or(Ok(()), Err)
    }
    fn start_runtime(&mut self, backend: u32) -> Result<(), TcError> {
        self.log.push(format!("set runtime {backend}"));
        self.start_runtime.take().map_or(Ok(()), Err)
    }
    fn warn_if_local_fakeip_icmp_ipv6_unroutable(&mut self) {
        self.log.push("icmp warning".into());
    }
    fn debug(&mut self, line: String) {
        self.log.push(format!("debug {line}"));
    }
}

fn enabled() -> TcStartConfig {
    tc_start_config(&TcStartInputs { local_enabled: true, track_process: true, listener_port: 1, ..Default::default() })
}

fn e(s: &str) -> TcError {
    TcError::kernel(s)
}

// D2: lifecycle_start.go:295-314 — families gated per path, IPv4 always, generation 0 → 1, Android
// compact capacity.
#[test]
fn d2_start_config() {
    let i = TcStartInputs {
        listener_port: 4000,
        local_enabled: true,
        shared_enabled: false,
        local_ipv6: true,
        shared_ipv6: true,
        enable_tcp: true,
        enable_udp: false,
        filter_netns: true,
        track_process: true,
        icmp_echo_reply: true,
        network_generation: 0,
        android: false,
        ..Default::default()
    };
    let c = tc_start_config(&i);
    assert!(c.tc.enable_local && !c.tc.enable_shared);
    assert!(c.tc.path.enable_ipv4 && c.tc.path.enable_local_ipv6 && !c.tc.path.enable_shared_ipv6);
    assert!(c.tc.path.enable_tcp && !c.tc.path.enable_udp);
    assert_eq!(c.tc.listener_port, 4000);
    assert_eq!(c.tc.network_generation, 1);
    assert_eq!(c.tc.assignment_capacity, 0);
    assert!(c.tc.filter_netns && c.track_process && c.icmp_echo_reply);
    let c = tc_start_config(&TcStartInputs { android: true, network_generation: 0x8000_0005, ..i });
    assert_eq!(c.tc.assignment_capacity, COMPACT_TC_ASSIGNMENT_CAPACITY);
    assert_eq!(c.tc.network_generation, 5);
}

// D3: lifecycle_start.go:315-319, 339-341 — nothing runs without an enabled path.
#[test]
fn d3_no_path_no_prepare() {
    let mut ops = Ops { tracker: true, ..Default::default() };
    let config = tc_start_config(&TcStartInputs { listener_port: 1, ..Default::default() });
    assert_eq!(start_tc_data_plane(&mut ops, config).unwrap(), None);
    assert!(ops.log.is_empty());
}

// D4: lifecycle_start.go:320-335 — tracker closed, retried without tracking, Debug on success
// with E.Errors(prepare, close).
#[test]
fn d4_retry_without_process_tracking() {
    let mut ops = Ops {
        prepare: vec![Err(e("tracking program refused")), Ok(7)],
        tracker: true,
        close_tracker: Some(Ok(Some(e("detach failed")))),
        ..Default::default()
    };
    assert_eq!(start_tc_data_plane(&mut ops, enabled()).unwrap(), Some(7));
    assert_eq!(
        ops.log,
        [
            "prepare track=true",
            "close tracker",
            "prepare track=false",
            "debug eBPF cgroup process tracking unavailable; using userspace process search: (tracking program refused | detach failed)",
            "register 7",
            "set runtime 7",
            "icmp warning",
        ]
    );
}

// D4: lifecycle_start.go:326-328 — a tracker that stays open is not retried.
#[test]
fn d4_tracker_still_open_no_retry() {
    let mut ops = Ops {
        prepare: vec![Err(e("load failed"))],
        tracker: true,
        close_tracker: Some(Err(e("eBPF process tracker remained open after close"))),
        ..Default::default()
    };
    let err = start_tc_data_plane(&mut ops, enabled()).unwrap_err();
    assert_eq!(
        err.message,
        "(load failed | cleanup eBPF process tracker: eBPF process tracker remained open after close)"
    );
    assert_eq!(ops.log, ["prepare track=true", "close tracker"]);
}

// D4: the retry's own error is returned, no Debug line; without a tracker no retry at all.
#[test]
fn d4_retry_failure_and_no_tracker() {
    let mut ops = Ops { prepare: vec![Err(e("first")), Err(e("second"))], tracker: true, ..Default::default() };
    assert_eq!(start_tc_data_plane(&mut ops, enabled()).unwrap_err().message, "second");
    assert!(!ops.log.iter().any(|l| l.starts_with("debug")));
    let mut ops = Ops { prepare: vec![Err(e("only"))], ..Default::default() };
    assert_eq!(start_tc_data_plane(&mut ops, enabled()).unwrap_err().message, "only");
    assert_eq!(ops.log, ["prepare track=true"]);
}

// D5: lifecycle_start.go:342-345 — unstarted runtime set then closed, errors joined, no runtime.
#[test]
fn d5_register_failure_closes_unstarted_runtime() {
    let mut ops = Ops {
        prepare: vec![Ok(3)],
        register: Some(e("register refused")),
        close_runtime: Some(e("close failed")),
        ..Default::default()
    };
    let err = start_tc_data_plane(&mut ops, enabled()).unwrap_err();
    assert_eq!(err.message, "(register refused | close failed)");
    assert_eq!(ops.log, ["prepare track=true", "register 3", "unstarted 3", "close runtime"]);
}

// D6: lifecycle_start.go:346-358 — the runtime's error is returned (it was set by start_runtime),
// no ICMP warning.
#[test]
fn d6_runtime_failure() {
    let mut ops = Ops { prepare: vec![Ok(4)], start_runtime: Some(e("namespace gone")), ..Default::default() };
    assert_eq!(start_tc_data_plane(&mut ops, enabled()).unwrap_err().message, "namespace gone");
    assert_eq!(ops.log, ["prepare track=true", "register 4", "set runtime 4"]);
}

struct Be {
    log: Arc<Mutex<Vec<&'static str>>>,
    enable: Option<&'static str>,
    close_fails: Arc<Mutex<bool>>,
}

impl EnableBackend for Be {
    fn enable(&self) -> Result<(), TcError> {
        self.log.lock().unwrap().push("enable");
        self.enable.map_or(Ok(()), |m| Err(e(m)))
    }
}

impl UnstartedBackend for Be {
    fn disable(&self) -> Result<(), TcError> {
        self.log.lock().unwrap().push("disable");
        Ok(())
    }
    fn close(&self) -> Result<(), TcError> {
        self.log.lock().unwrap().push("close");
        if *self.close_fails.lock().unwrap() {
            return Err(e("close busy"));
        }
        Ok(())
    }
}

fn be(enable: Option<&'static str>) -> Be {
    Be { log: Arc::default(), enable, close_fails: Arc::default() }
}

// D7: lifecycle_start.go:137-141.
#[test]
fn d7_enable_only_with_backend() {
    enable_tc_backend::<Be>(None).unwrap();
    let b = be(Some("control write failed"));
    assert_eq!(enable_tc_backend(Some(&b)).unwrap_err().message, "control write failed");
    assert_eq!(*b.log.lock().unwrap(), ["enable"]);
}

// D5a: tc_dataplane.go:1108-1143 — Disable then Close; a failed Close keeps the backend (still
// open), a later Close releases it.
#[test]
fn d5a_unstarted_close() {
    let b = be(None);
    *b.close_fails.lock().unwrap() = true;
    let (log, fails) = (b.log.clone(), b.close_fails.clone());
    let mut r = UnstartedTcRuntime::new(b);
    assert!(!r.is_closed());
    assert_eq!(r.close_backend().unwrap_err().message, "close busy");
    assert!(!r.is_closed());
    *fails.lock().unwrap() = false;
    r.close_backend().unwrap();
    assert!(r.is_closed());
    assert_eq!(*log.lock().unwrap(), ["disable", "close", "disable", "close"]);
    r.close_backend().unwrap();
}

struct Rt {
    closed: bool,
    close_err: Option<&'static str>,
    stays_open: bool,
}

impl TcDataPlaneOps for Rt {
    fn is_closed(&self) -> bool {
        self.closed
    }
    fn health_check(&mut self, _: &str, _: &[String], _: &[IpAddr]) -> Result<bool, TcError> {
        Ok(true)
    }
    fn repair_infrastructure(&mut self) -> Result<bool, TcError> {
        Ok(false)
    }
    fn attachment_state_changed(&mut self, _: &str, _: &[String]) -> Result<bool, TcError> {
        Ok(false)
    }
    fn attachment_diagnostics(&self) -> Option<Vec<EbpfAttachmentDiagnostics>> {
        None
    }
    fn reconcile(&mut self, _: &str, _: &[String], _: &[IpAddr]) -> Result<(), TcError> {
        Ok(())
    }
    fn update_host_addresses(&mut self, _: &[IpAddr]) -> Result<(), TcError> {
        Ok(())
    }
    fn set_network_generation(&mut self, _: u32) -> Result<(), TcError> {
        Ok(())
    }
}

impl TcRuntime for Rt {
    fn backend(&self) -> Option<Arc<TcBackend>> {
        None
    }
    fn close(&mut self) -> Result<(), TcError> {
        self.closed = !self.stays_open;
        self.close_err.map_or(Ok(()), |m| Err(e(m)))
    }
    fn as_ops(&mut self) -> &mut dyn TcDataPlaneOps {
        self
    }
}

// D11: lifecycle_resources.go:204-221 — closed → slot empty; still open → put back, with the
// remained-open error when Close reported none.
#[test]
fn d11_close_taken_runtime() {
    let mut slot: Option<Box<dyn TcRuntime>> = None;
    close_taken_tc_runtime(&mut slot).unwrap();
    slot = Some(Box::new(Rt { closed: false, close_err: None, stays_open: false }));
    close_taken_tc_runtime(&mut slot).unwrap();
    assert!(slot.is_none());
    slot = Some(Box::new(Rt { closed: false, close_err: None, stays_open: true }));
    assert_eq!(close_taken_tc_runtime(&mut slot).unwrap_err().message, "TC eBPF data plane remained open after close");
    assert!(slot.is_some());
    slot = Some(Box::new(Rt { closed: false, close_err: Some("detach failed"), stays_open: true }));
    assert_eq!(close_taken_tc_runtime(&mut slot).unwrap_err().message, "detach failed");
    assert!(slot.is_some());
    // a failed Close of a runtime that did close leaves the slot empty with the error
    slot = Some(Box::new(Rt { closed: false, close_err: Some("late"), stays_open: false }));
    assert_eq!(close_taken_tc_runtime(&mut slot).unwrap_err().message, "late");
    assert!(slot.is_none());
}

// D11a: lifecycle_resources.go:50-57 — no runtime, no backend.
#[test]
fn d11a_current_backend_follows_the_slot() {
    let mut slot: Option<Box<dyn TcRuntime>> = None;
    assert!(current_backend(&slot).is_none());
    slot = Some(Box::new(Rt { closed: false, close_err: None, stays_open: false }));
    assert!(current_backend(&slot).is_none());
}

// D11a / D8w: lifecycle_resources.go:50-57 under its own lock (review §113): readable while the
// caller holds another (interface) lock, shared by clones, `None` once the backend is closed.
#[test]
fn d11a_current_backend_slot_has_its_own_lock() {
    use crate::backend::tests::{loaded, prepared, Shared};
    let slot = CurrentTcBackend::default();
    assert!(slot.get().is_none() && slot.store().is_none());
    let s = Shared::default();
    let backend = Arc::new(TcBackend::assemble(&prepared(), loaded(&s), || Ok(())).unwrap());
    let interfaces = Mutex::new(());
    let reader = slot.clone();
    let _held = interfaces.lock().unwrap();
    slot.set(Some(backend.clone()));
    assert!(Arc::ptr_eq(&reader.get().unwrap(), &backend));
    assert!(Arc::ptr_eq(reader.store().as_ref().unwrap(), backend.store()));
    backend.close().unwrap();
    assert!(reader.get().is_none());
    slot.set(None);
    assert!(reader.store().is_none());
}
