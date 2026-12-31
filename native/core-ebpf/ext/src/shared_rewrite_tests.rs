//! SR1-SR5 of [`super`] (sing-box reF1nd @e04d310 `protocol/ebpf/lifecycle_start.go`,
//! `lifecycle_close.go`, `lifecycle_resources.go`, `shared_rewrite.go`, `shared_runtime.go`).

use std::sync::atomic::{AtomicUsize, Ordering};

use core_ebpf_config::runtime_diagnostics::EbpfAttachmentDiagnostics;
use core_ebpf_tc::interfaces::SharedDataPlaneOps;
use core_ebpf_tc::shared_rewrite::SharedRewriteOptions;

use super::*;
use crate::interfaces::Interfaces;

type Log = Arc<Mutex<Vec<String>>>;

fn push(log: &Log, line: impl Into<String>) {
    log.lock().unwrap().push(line.into());
}

/// A plane that records its calls; `stays_open` keeps it open after Close.
struct Plane {
    log: Log,
    enabled: bool,
    closed: bool,
    stays_open: bool,
}

impl SharedDataPlaneOps for Plane {
    fn health_check(&mut self, _: &[String], _: &[IpAddr]) -> Result<bool, TcError> {
        Ok(true)
    }
    fn reconcile(&mut self, shared: &[String], _: &[IpAddr]) -> Result<(), TcError> {
        push(&self.log, format!("loop reconcile {shared:?}"));
        Ok(())
    }
    fn attachment_diagnostics(&self) -> Option<Vec<EbpfAttachmentDiagnostics>> {
        Some(Vec::new())
    }
    fn state(&self) -> (bool, bool) {
        (false, false)
    }
}

impl SharedKernelRuntime for Plane {
    fn reconcile(&mut self, interfaces: &[String], _: &[IpAddr]) -> Result<(), TcError> {
        push(&self.log, format!("reconcile {interfaces:?}"));
        self.enabled = !interfaces.is_empty();
        Ok(())
    }
    fn close(&mut self) -> Result<(), TcError> {
        push(&self.log, "close");
        if self.stays_open {
            return Err(TcError::kernel("detach failed"));
        }
        self.closed = true;
        Ok(())
    }
    fn is_closed(&self) -> bool {
        self.closed
    }
    fn enabled(&self) -> bool {
        self.enabled
    }
    fn has_backend(&self) -> bool {
        self.enabled
    }
}

struct Parts {
    log: Log,
    interfaces: SharedInterfaces,
    stays_open: bool,
    listeners_closed: bool,
}

impl SharedRewriteParts for Parts {
    type Runtime = SharedPlaneHandle;
    fn start_listeners(&mut self) -> Result<(), TcError> {
        push(&self.log, "listeners");
        self.listeners_closed = false;
        Ok(())
    }
    fn close_listeners(&mut self) -> Result<(), TcError> {
        push(&self.log, "close listeners");
        self.listeners_closed = true;
        Ok(())
    }
    fn listeners_closed(&self) -> bool {
        self.listeners_closed
    }
    fn new_runtime(&mut self, priority: u16) -> SharedPlaneHandle {
        push(&self.log, format!("runtime {priority}"));
        let plane = Plane { log: self.log.clone(), enabled: false, closed: false, stays_open: self.stays_open };
        install_shared_plane(&self.interfaces, Box::new(plane))
    }
    fn start_janitor(&mut self) {
        push(&self.log, "janitor");
    }
    fn stop_janitor(&mut self) {
        push(&self.log, "stop janitor");
    }
    fn close_udp_nat(&mut self) -> Result<(), TcError> {
        Ok(())
    }
    fn debug(&mut self, event: &str, _: Vec<(&'static str, String)>) {
        push(&self.log, format!("debug {event}"));
    }
}

fn interfaces() -> SharedInterfaces {
    Arc::new(Mutex::new(Interfaces {
        state: core_ebpf_tc::interfaces::TcInterfaceState::new(false, vec!["wlan0".into()], false, true),
        tc: None,
        shared: None,
        maintenance: None,
        tc_backend: Default::default(),
        shared_reconcile_failures: Default::default(),
        udp_resets: Default::default(),
        cgroup: None,
        cgroup_recovery: Default::default(),
        fakeip_icmp_route: Default::default(),
    }))
}

fn rewrite(stays_open: bool) -> (Log, SharedInterfaces, SharedRewrite<Parts>) {
    let log: Log = Arc::default();
    let ifs = interfaces();
    let parts = Parts { log: log.clone(), interfaces: ifs.clone(), stays_open, listeners_closed: true };
    let options = SharedRewriteOptions { interfaces: vec!["wlan0".into()], tc_priority: 3, ..Default::default() };
    (log, ifs, SharedRewrite::new(&options, parts))
}

fn lines(log: &Log) -> Vec<String> {
    std::mem::take(&mut *log.lock().unwrap())
}

struct Named(&'static str);

impl Resource for Named {
    fn name(&self) -> &str {
        self.0
    }
    fn close(&mut self) -> Result<(), String> {
        Ok(())
    }
}

/// SR1 — shared_rewrite.go:83-87, 208-226; interface_reconcile.go:51-56, 136-152;
/// interface_retry.go:150-165 (K2)
#[test]
fn sr1_the_started_plane_is_the_loops() {
    let (log, ifs, mut shared) = rewrite(false);
    shared.start(&["wlan0".into()], &[]).expect("start");
    assert_eq!(lines(&log), ["listeners", "runtime 3", "reconcile [\"wlan0\"]", "janitor"]);
    // the loop reaches the same runtime through the slot
    {
        let mut i = ifs.lock().unwrap();
        let p = i.shared.as_deref_mut().expect("published");
        SharedDataPlaneOps::reconcile(p, &["eth0".into()], &[]).expect("loop");
        // interface_retry.go:150-165: the 10-minute check, as for a TC data plane
        assert_eq!(
            core_ebpf_tc::interfaces::interface_drift_check_interval(i.tc.is_some(), i.shared.is_some()),
            core_ebpf_tc::interfaces::interface_drift_check_interval(true, false)
        );
        assert_ne!(core_ebpf_tc::interfaces::interface_drift_check_interval(false, true), std::time::Duration::ZERO);
    }
    assert_eq!(lines(&log), ["loop reconcile [\"eth0\"]"]);
    let handle = shared.data_plane().expect("handle");
    assert!(handle.enabled() && handle.has_backend() && !handle.is_closed());
}

/// SR2 — shared_rewrite.go:170-182, 220-226
#[test]
fn sr2_close_clears_the_slot_once_closed() {
    let (_, ifs, mut shared) = rewrite(true);
    shared.start(&["wlan0".into()], &[]).expect("start");
    let mut handle = SharedPlaneHandle(ifs.clone());
    assert_eq!(handle.close().unwrap_err().to_string(), "detach failed");
    assert!(ifs.lock().unwrap().shared.is_some() && !handle.is_closed());
    let (_, ifs, mut shared) = rewrite(false);
    shared.start(&[], &[]).expect("start");
    let mut handle = SharedPlaneHandle(ifs.clone());
    handle.close().expect("close");
    assert!(ifs.lock().unwrap().shared.is_none() && handle.is_closed());
    // a closed handle closes nothing more and is neither enabled nor holding a backend
    handle.close().expect("again");
    assert!(!handle.enabled() && !handle.has_backend());
    assert!(handle.reconcile(&[], &[]).is_err());
}

/// SR3 — lifecycle_start.go:145, 363-367; lifecycle_close.go:32-34
#[test]
fn sr3_start_sets_the_owner_the_monitor_flag_and_the_hook() {
    let (log, _, shared) = rewrite(false);
    let owner: SharedRewriteOwner<Parts> = Arc::default();
    let mut runtime = RuntimeState::default();
    let mut resources = Resources::default();
    resources.hooks.push(Box::new(Named(crate::interfaces::WORKERS)));
    resources.hooks.push(Box::new(Named(crate::tc_dataplane::TC_HOOK)));
    start_shared_rewrite_data_plane(&owner, shared, &mut runtime, &mut resources, &["wlan0".into()], &[])
        .expect("start");
    assert!(runtime.shared_rewrite);
    assert!(owner.lock().unwrap().is_some());
    let names: Vec<&str> = resources.hooks.iter().map(|r| r.name()).collect();
    assert_eq!(names, [crate::interfaces::WORKERS, SHARED_REWRITE, crate::tc_dataplane::TC_HOOK]);
    register_shared_rewrite_resource(&owner, &mut resources);
    assert_eq!(resources.hooks.len(), 3);
    assert_eq!(lines(&log), ["listeners", "runtime 3", "reconcile [\"wlan0\"]", "janitor"]);
}

/// SR4 — lifecycle_close.go:94-106
#[test]
fn sr4_the_owner_close_keeps_an_open_rewrite() {
    let (_, _, mut shared) = rewrite(true);
    shared.start(&["wlan0".into()], &[]).expect("start");
    let owner: SharedRewriteOwner<Parts> = Arc::new(Mutex::new(Some(shared)));
    let mut hook = SharedRewriteResource(owner.clone());
    assert_eq!(hook.close().unwrap_err(), "detach failed");
    assert!(owner.lock().unwrap().is_some());
    let (log, _, mut shared) = rewrite(false);
    shared.start(&["wlan0".into()], &[]).expect("start");
    lines(&log);
    let owner: SharedRewriteOwner<Parts> = Arc::new(Mutex::new(Some(shared)));
    let mut hook = SharedRewriteResource(owner.clone());
    hook.close().expect("close");
    assert!(owner.lock().unwrap().is_none());
    assert_eq!(lines(&log), ["stop janitor", "close", "close listeners"]);
    hook.close().expect("no owner");
}

/// SR5 — shared_runtime.go:19-28; shared_rewrite.go:128-148
#[test]
fn sr5_hook_events_are_applied_in_order() {
    let (log, _, mut shared) = rewrite(false);
    shared.udp_nat = true;
    shared.start(&["wlan0".into()], &[]).expect("start");
    lines(&log);
    let owner: SharedRewriteOwner<Parts> = Arc::new(Mutex::new(Some(shared)));
    let purges = Arc::new(AtomicUsize::new(0));
    let warned: Log = Arc::default();
    let (tx, rx) = std::sync::mpsc::channel();
    tx.send(SharedHookEvent::PurgeUserspaceFlow).unwrap();
    tx.send(SharedHookEvent::Ready(vec!["wlan0(clsact)".into()])).unwrap();
    tx.send(SharedHookEvent::WarnFlowPurge { interface: "wlan0".into(), error: TcError::kernel("boom") }).unwrap();
    drop(tx);
    let p = purges.clone();
    let w = warned.clone();
    let ctx = SharedHookContext {
        fields: SharedActiveFields::default(),
        purge_udp: Box::new(move || {
            p.fetch_add(1, Ordering::SeqCst);
        }),
        warnings: Arc::new(WarningLimiter::default()),
        log: Box::new(move |l| push(&w, l)),
    };
    spawn_shared_hook_events(rx, owner.clone(), ctx).expect("spawn").join().expect("loop ends");
    assert_eq!(purges.load(Ordering::SeqCst), 1);
    assert_eq!(lines(&log), ["janitor", "debug shared_active"]);
    assert_eq!(lines(&warned), ["purge shared packet-rewrite state for wlan0: boom"]);
    // without an owner the event is dropped
    let (tx, rx) = std::sync::mpsc::channel();
    tx.send(SharedHookEvent::PurgeUserspaceFlow).unwrap();
    drop(tx);
    let none: SharedRewriteOwner<Parts> = Arc::default();
    let ctx = SharedHookContext {
        fields: SharedActiveFields::default(),
        purge_udp: Box::new(|| panic!("no owner")),
        warnings: Arc::new(WarningLimiter::default()),
        log: Box::new(|_| {}),
    };
    run_shared_hook_events(rx, none, ctx);
}

/// A backend the listeners reach, counting its releases.
#[derive(Default)]
struct Flows(AtomicUsize);

impl core_ebpf_tc::shared_backend_ops::SharedFlowBackend for Flows {
    fn lookup_flow(
        &self,
        _: u8,
        _: std::net::SocketAddr,
        _: std::net::SocketAddr,
    ) -> Result<(std::net::SocketAddr, Vec<u8>, core_ebpf_tc::shared_network::FlowHandle), TcError> {
        Err(TcError::kernel("unused"))
    }
    fn release_flow(&self, _: &core_ebpf_tc::shared_network::FlowHandle) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// A plane holding [`Flows`] as its backend.
struct FlowPlane(Arc<Flows>);

impl SharedDataPlaneOps for FlowPlane {
    fn health_check(&mut self, _: &[String], _: &[IpAddr]) -> Result<bool, TcError> {
        Ok(true)
    }
    fn reconcile(&mut self, _: &[String], _: &[IpAddr]) -> Result<(), TcError> {
        Ok(())
    }
    fn attachment_diagnostics(&self) -> Option<Vec<EbpfAttachmentDiagnostics>> {
        None
    }
    fn state(&self) -> (bool, bool) {
        (false, false)
    }
}

impl SharedKernelRuntime for FlowPlane {
    fn reconcile(&mut self, _: &[String], _: &[IpAddr]) -> Result<(), TcError> {
        Ok(())
    }
    fn close(&mut self) -> Result<(), TcError> {
        Ok(())
    }
    fn is_closed(&self) -> bool {
        false
    }
    fn enabled(&self) -> bool {
        true
    }
    fn has_backend(&self) -> bool {
        true
    }
    fn flow_backend(&self) -> Option<Arc<dyn core_ebpf_tc::shared_backend_ops::SharedFlowBackend>> {
        Some(self.0.clone())
    }
}

/// SR6 — shared_rewrite.go:228-234 `sharedBackendInstance` through the published plane
#[test]
fn sr6_the_handle_forwards_the_planes_flow_backend() {
    let ifs = interfaces();
    let handle = SharedPlaneHandle(ifs.clone());
    assert!(handle.flow_backend().is_none(), "no plane, no backend");
    let flows = Arc::new(Flows::default());
    let handle = install_shared_plane(&ifs, Box::new(FlowPlane(flows.clone())));
    let backend = handle.flow_backend().expect("the plane's backend");
    backend.release_flow(&Default::default());
    assert_eq!(flows.0.load(Ordering::SeqCst), 1);
    // a plane without a reachable backend (the default) and an emptied slot give none
    let (_, ifs, mut shared) = rewrite(false);
    shared.start(&["wlan0".into()], &[]).expect("start");
    assert!(SharedPlaneHandle(ifs.clone()).flow_backend().is_none());
    ifs.lock().unwrap().shared = None;
    assert!(handle.flow_backend().is_some(), "the first slot still holds its plane");
    let empty = SharedPlaneHandle(ifs);
    assert!(empty.flow_backend().is_none());
}
