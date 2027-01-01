//! K2-1..K2-7 of [`super`] (sing-box reF1nd @e04d310 `protocol/ebpf/shared_rewrite.go`).

use std::cell::RefCell;
use std::rc::Rc;

use super::*;
use crate::shared_dataplane_prod::{COMPACT_SHARED_BYPASS_CAPACITY, SHARED_BYPASS_CAPACITY, SHARED_PROXY_CAPACITY};

type Log = Rc<RefCell<Vec<String>>>;

#[derive(Default, Clone)]
struct Script {
    listeners_fail: bool,
    close_listeners_fail: bool,
    reconcile_fail: bool,
    close_fail: bool,
    stays_open: bool,
    has_backend: bool,
    enabled: bool,
    udp_fail: bool,
}

struct Runtime {
    log: Log,
    s: Script,
    closed: bool,
}

impl SharedKernelRuntime for Runtime {
    fn reconcile(&mut self, interfaces: &[String], hosts: &[IpAddr]) -> Result<(), TcError> {
        self.log.borrow_mut().push(format!("reconcile {interfaces:?} {}", hosts.len()));
        if self.s.reconcile_fail {
            return Err(TcError::kernel("reconcile failed"));
        }
        Ok(())
    }
    fn close(&mut self) -> Result<(), TcError> {
        self.log.borrow_mut().push("runtime close".into());
        self.closed = !self.s.stays_open;
        if self.s.close_fail {
            return Err(TcError::kernel("runtime close failed"));
        }
        Ok(())
    }
    fn is_closed(&self) -> bool {
        self.closed
    }
    fn enabled(&self) -> bool {
        self.s.enabled
    }
    fn has_backend(&self) -> bool {
        self.s.has_backend
    }
}

struct Parts {
    log: Log,
    s: Script,
    listeners_closed: bool,
}

impl SharedRewriteParts for Parts {
    type Runtime = Runtime;
    fn start_listeners(&mut self) -> Result<(), TcError> {
        self.log.borrow_mut().push("listeners start".into());
        if self.s.listeners_fail {
            return Err(TcError::kernel("listen failed"));
        }
        self.listeners_closed = false;
        Ok(())
    }
    fn close_listeners(&mut self) -> Result<(), TcError> {
        self.log.borrow_mut().push("listeners close".into());
        self.listeners_closed = true;
        if self.s.close_listeners_fail {
            return Err(TcError::kernel("listeners close failed"));
        }
        Ok(())
    }
    fn listeners_closed(&self) -> bool {
        self.listeners_closed
    }
    fn new_runtime(&mut self, priority: u16) -> Runtime {
        self.log.borrow_mut().push(format!("runtime new {priority}"));
        Runtime { log: self.log.clone(), s: self.s.clone(), closed: false }
    }
    fn start_janitor(&mut self) {
        self.log.borrow_mut().push("janitor start".into());
    }
    fn stop_janitor(&mut self) {
        self.log.borrow_mut().push("janitor stop".into());
    }
    fn close_udp_nat(&mut self) -> Result<(), TcError> {
        self.log.borrow_mut().push("udp nat close".into());
        if self.s.udp_fail {
            return Err(TcError::kernel("udp nat close failed"));
        }
        Ok(())
    }
    fn debug(&mut self, event: &str, fields: Vec<(&'static str, String)>) {
        let f: Vec<String> = fields.iter().map(|(k, v)| format!("{k}={v}")).collect();
        self.log.borrow_mut().push(format!("debug {event} {}", f.join(",")));
    }
}

fn shared(s: Script, udp: bool) -> (Log, SharedRewrite<Parts>) {
    let log: Log = Rc::default();
    let parts = Parts { log: log.clone(), s, listeners_closed: true };
    let options = SharedRewriteOptions {
        interfaces: vec!["wlan0".into()],
        tc_priority: 7,
        enable_udp: udp,
        ..Default::default()
    };
    (log, SharedRewrite::new(&options, parts))
}

fn lines(log: &Log) -> Vec<String> {
    log.borrow().clone()
}

/// K2-1: shared_rewrite.go:47-67.
#[test]
fn k2_1_new() {
    let base = SharedRewriteOptions {
        interfaces: vec!["wlan0".into(), "rndis0".into()],
        tc_priority: 3,
        enable_udp: false,
        ..Default::default()
    };
    let log: Log = Rc::default();
    let parts = || Parts { log: log.clone(), s: Script::default(), listeners_closed: true };
    let s = SharedRewrite::new(&base, parts());
    assert_eq!(s.interfaces, ["wlan0", "rndis0"]);
    assert_eq!((s.tc_priority, s.udp_nat), (3, false));
    assert_eq!(s.map_capacity, SharedMapCapacity { proxy: SHARED_PROXY_CAPACITY, bypass: 1 });
    let s = SharedRewrite::new(&SharedRewriteOptions { include_mac: 1, enable_udp: true, ..base.clone() }, parts());
    assert_eq!(s.map_capacity.bypass, SHARED_BYPASS_CAPACITY);
    assert!(s.udp_nat);
    let s = SharedRewrite::new(&SharedRewriteOptions { android: true, bypass_rule_sets: 2, ..base.clone() }, parts());
    assert_eq!(s.map_capacity.bypass, COMPACT_SHARED_BYPASS_CAPACITY);
    for o in [
        SharedRewriteOptions { include_source_cidr: 1, ..base.clone() },
        SharedRewriteOptions { exclude_source_cidr: 1, ..base.clone() },
        SharedRewriteOptions { exclude_mac: 1, ..base.clone() },
    ] {
        assert_eq!(SharedRewrite::new(&o, parts()).map_capacity.bypass, SHARED_BYPASS_CAPACITY);
    }
    // K2-1a (E1-B1): 8fcc403 shared_rewrite.go:55 — bypass-private-address alone, full capacity
    let s = SharedRewrite::new(&SharedRewriteOptions { bypass_private: true, ..base.clone() }, parts());
    assert_eq!(s.map_capacity, SharedMapCapacity { proxy: SHARED_PROXY_CAPACITY, bypass: SHARED_BYPASS_CAPACITY });
    let s = SharedRewrite::new(&SharedRewriteOptions { bypass_private: true, android: true, ..base.clone() }, parts());
    assert_eq!(s.map_capacity.bypass, COMPACT_SHARED_BYPASS_CAPACITY);
}

/// K2-1a (E1-B1): sing-box 8fcc403 protocol/ebpf/shared_rewrite.go:69-75
/// `sharedBypassFlowCachePossible`'s `sharedBypassPrivate` term, with the e04d310
/// shared_rewrite.go:52-57 terms (rule sets, source CIDR, source MAC); nothing else enables it.
#[test]
fn k2_1a_bypass_flow_cache_possible() {
    let none = SharedRewriteOptions {
        interfaces: vec!["wlan0".into()],
        android: true,
        tc_priority: 9,
        enable_udp: true,
        ..Default::default()
    };
    assert!(!none.bypass_flow_cache_possible(), "interfaces, Android, priority and UDP do not count");
    for o in [
        SharedRewriteOptions { bypass_private: true, ..none.clone() },
        SharedRewriteOptions { bypass_rule_sets: 1, ..none.clone() },
        SharedRewriteOptions { include_source_cidr: 1, ..none.clone() },
        SharedRewriteOptions { exclude_source_cidr: 1, ..none.clone() },
        SharedRewriteOptions { include_mac: 1, ..none.clone() },
        SharedRewriteOptions { exclude_mac: 1, ..none.clone() },
    ] {
        assert!(o.bypass_flow_cache_possible(), "{o:?}");
    }
}

/// K2-2: shared_rewrite.go:80-95.
#[test]
fn k2_2_start() {
    let (log, mut s) = shared(Script::default(), false);
    let host: IpAddr = "192.168.1.1".parse().unwrap();
    s.start(&["wlan0".into()], &[host]).unwrap();
    assert_eq!(
        lines(&log),
        [
            "listeners start",
            "runtime new 7",
            "reconcile [\"wlan0\"] 1",
            "janitor start",
            "debug shared_waiting interfaces=[\"wlan0\"]"
        ]
    );
    // with a backend already: no shared_waiting
    let (log, mut s) = shared(Script { has_backend: true, ..Default::default() }, false);
    s.start(&[], &[]).unwrap();
    assert_eq!(lines(&log).last().unwrap(), "janitor start");
    // a listener error is joined with closing them
    let (log, mut s) = shared(Script { listeners_fail: true, close_listeners_fail: true, ..Default::default() }, false);
    let e = s.start(&[], &[]).unwrap_err();
    assert_eq!(e.message, "(listen failed | listeners close failed)");
    assert_eq!(lines(&log), ["listeners start", "listeners close"]);
    // a reconcile error is joined with Close
    let (log, mut s) = shared(Script { reconcile_fail: true, ..Default::default() }, true);
    let e = s.start(&[], &[]).unwrap_err();
    assert_eq!(e.message, "reconcile failed");
    assert_eq!(
        lines(&log)[2..],
        ["reconcile [] 0", "janitor stop", "runtime close", "listeners close", "udp nat close"].map(String::from)
    );
    assert!(s.is_closed());
}

/// K2-3: shared_rewrite.go:98-113.
#[test]
fn k2_3_backend_config() {
    let i = SharedBackendInputs {
        listener_port: 7892,
        enable_tcp: true,
        enable_udp: false,
        redirect_ipv4: Some(Prefix::must("127.64.0.0/10")),
        redirect_ipv6: Some(Prefix::must("fd00:7f::/64")),
        ipv6_enabled: false,
        policy: CompiledPolicy { shared_default_bypass: true, ..Default::default() },
        map_capacity: SharedMapCapacity { proxy: 9, bypass: 1 },
        udp_timeout_ns: 5,
        fakeip_icmp_reply: true,
    };
    let c = shared_backend_config(&i);
    assert_eq!((c.listener_port, c.enable_tcp, c.enable_udp), (7892, true, false));
    assert_eq!(c.redirect_ipv4, i.redirect_ipv4);
    assert_eq!(c.redirect_ipv6, None, "IPv6 only when shared IPv6 is enabled");
    assert!(c.policy.shared_default_bypass);
    assert_eq!((c.map_capacity, c.udp_timeout_ns, c.icmp_echo_reply), (i.map_capacity, 5, true));
    let c = shared_backend_config(&SharedBackendInputs { ipv6_enabled: true, ..i.clone() });
    assert_eq!(c.redirect_ipv6, i.redirect_ipv6);
}

/// K2-4: shared_rewrite.go:114-126.
#[test]
fn k2_4_prepare_backend() {
    let cfg = SharedRewriteConfig::default();
    let log: Log = Rc::default();
    let l = log.clone();
    let b = prepare_shared_backend(
        &cfg,
        |_| Ok(1u8),
        || Ok(vec![]),
        |_, d| {
            l.borrow_mut().push(format!("update {}", d.len()));
            Ok(true)
        },
        |_| panic!("not closed"),
    )
    .unwrap();
    assert_eq!(b, 1);
    assert_eq!(lines(&log), ["update 0"]);
    // a prepare error is returned as is, nothing else runs
    let e = prepare_shared_backend(
        &cfg,
        |_| Err::<u8, _>(TcError::kernel("prepare failed")),
        || panic!("no policy"),
        |_, _| panic!("no update"),
        |_| panic!("no close"),
    )
    .unwrap_err();
    assert_eq!(e.message, "prepare failed");
    // a starting-policy error closes the backend, joined
    let e = prepare_shared_backend(
        &cfg,
        |_| Ok(1u8),
        || Err(TcError::invalid("policy failed")),
        |_, _| panic!("no update"),
        |_| Err(TcError::kernel("close failed")),
    )
    .unwrap_err();
    assert_eq!(e.message, "(policy failed | close failed)");
    // an update error closes the backend
    let e = prepare_shared_backend(
        &cfg,
        |_| Ok(1u8),
        || Ok(vec![]),
        |_, _| Err(TcError::kernel("update failed")),
        |_| Ok(()),
    )
    .unwrap_err();
    assert_eq!(e.message, "update failed");
}

/// K2-5: shared_rewrite.go:128-148.
#[test]
fn k2_5_ready() {
    let fields = SharedActiveFields { listener_port: 7892, dns_mode: "hijack".into(), ..Default::default() };
    // no data plane: nothing
    let (log, mut s) = shared(Script { enabled: true, ..Default::default() }, false);
    s.ready(&["wlan0".into()], &fields);
    assert!(lines(&log).is_empty());
    // not enabled: nothing
    let (log, mut s) = shared(Script::default(), false);
    s.start(&[], &[]).unwrap();
    log.borrow_mut().clear();
    s.ready(&["wlan0".into()], &fields);
    assert!(lines(&log).is_empty());
    // enabled: janitor, then shared_active
    let (log, mut s) = shared(Script { enabled: true, has_backend: true, ..Default::default() }, false);
    s.start(&[], &[]).unwrap();
    log.borrow_mut().clear();
    s.ready(&["wlan0/ingress".into()], &fields);
    let l = lines(&log);
    assert_eq!(l[0], "janitor start");
    assert!(l[1].starts_with("debug shared_active attachments=[\"wlan0/ingress\"],allow_default_upstream_interface=false,listener_port=7892,dns_mode=hijack,ipv6=false"));
    assert!(l[1].ends_with("source_mac_exclude=0"));
}

/// K2-6: shared_rewrite.go:165-187.
#[test]
fn k2_6_close() {
    let (log, mut s) = shared(Script { close_fail: true, udp_fail: true, ..Default::default() }, true);
    s.start(&[], &[]).unwrap();
    log.borrow_mut().clear();
    let e = s.close().unwrap_err();
    assert_eq!(e.message, "(runtime close failed | udp nat close failed)");
    assert_eq!(lines(&log), ["janitor stop", "runtime close", "listeners close", "udp nat close"]);
    assert!(s.is_closed());
    // a runtime that stays open is put back; listeners are left alone
    let (log, mut s) = shared(Script { stays_open: true, ..Default::default() }, false);
    s.start(&[], &[]).unwrap();
    log.borrow_mut().clear();
    let e = s.close().unwrap_err();
    assert_eq!(e.message, REMAINED_OPEN);
    assert_eq!(lines(&log), ["janitor stop", "runtime close"]);
    assert!(s.data_plane().is_some());
    let (_log, mut s) = shared(Script { stays_open: true, close_fail: true, ..Default::default() }, false);
    s.start(&[], &[]).unwrap();
    assert_eq!(s.close().unwrap_err().message, "runtime close failed");
    // no UDP NAT: not closed
    let (log, mut s) = shared(Script::default(), false);
    s.close().unwrap();
    assert_eq!(lines(&log), ["janitor stop", "listeners close"]);
}

/// K2-7: shared_rewrite.go:193-200.
#[test]
fn k2_7_is_closed() {
    let (_log, mut s) = shared(Script::default(), false);
    assert!(s.is_closed());
    s.start(&[], &[]).unwrap();
    assert!(!s.is_closed());
    s.close().unwrap();
    assert!(s.is_closed());
}

/// K3-1: shared_runtime.go:19-28: the three hooks only queue events; the factory is called.
#[test]
fn k3_1_hooks_queue_events() {
    use crate::shared_dataplane::SharedRewriteHooks;
    let (tx, rx) = std::sync::mpsc::channel();
    let mut hooks = kernel_runtime_hooks::<u8>(Box::new(|| Ok(5)), tx);
    assert_eq!(hooks.prepare_backend().unwrap().unwrap(), 5);
    hooks.purge_userspace_flow();
    hooks.ready(vec!["wlan0".into()]);
    hooks.warn_flow_purge("wlan0", &TcError::kernel("gone"));
    let got: Vec<SharedHookEvent> = rx.try_iter().collect();
    assert_eq!(
        got,
        [
            SharedHookEvent::PurgeUserspaceFlow,
            SharedHookEvent::Ready(vec!["wlan0".into()]),
            SharedHookEvent::WarnFlowPurge { interface: "wlan0".into(), error: TcError::kernel("gone") },
        ]
    );
    // a dropped receiver: the hooks still return
    drop(rx);
    hooks.purge_userspace_flow();
}

/// K3-2: udp_nat.go:457-463: a purge without a UDP NAT service does nothing.
#[test]
fn k3_2_purge() {
    let limiter = core_ebpf_config::warning_limiter::WarningLimiter::default();
    let fields = SharedActiveFields::default();
    let (_log, mut s) = shared(Script::default(), true);
    let mut purged = 0;
    s.handle_hook_event(SharedHookEvent::PurgeUserspaceFlow, &fields, || purged += 1, &limiter, |_| {});
    assert_eq!(purged, 1);
    let (_log, mut s) = shared(Script::default(), false);
    s.handle_hook_event(SharedHookEvent::PurgeUserspaceFlow, &fields, || panic!("no UDP NAT"), &limiter, |_| {});
}

/// K3-3: shared_runtime.go:23: ready is sharedRewriteReady.
#[test]
fn k3_3_ready() {
    let limiter = core_ebpf_config::warning_limiter::WarningLimiter::default();
    let fields = SharedActiveFields::default();
    let (log, mut s) = shared(Script { enabled: true, has_backend: true, ..Default::default() }, false);
    s.start(&[], &[]).unwrap();
    log.borrow_mut().clear();
    s.handle_hook_event(SharedHookEvent::Ready(vec!["wlan0".into()]), &fields, || {}, &limiter, |_| {});
    assert_eq!(lines(&log)[0], "janitor start");
    assert!(lines(&log)[1].starts_with("debug shared_active attachments=[\"wlan0\"]"));
}

/// K3-4: shared_runtime.go:24-26 through the limiter.
#[test]
fn k3_4_warn() {
    let limiter = core_ebpf_config::warning_limiter::WarningLimiter::default();
    let fields = SharedActiveFields::default();
    let (_log, mut s) = shared(Script::default(), false);
    let warned = RefCell::new(Vec::new());
    let ev = || SharedHookEvent::WarnFlowPurge { interface: "rndis0".into(), error: TcError::kernel("busy") };
    s.handle_hook_event(ev(), &fields, || {}, &limiter, |m| warned.borrow_mut().push(m));
    s.handle_hook_event(ev(), &fields, || {}, &limiter, |m| warned.borrow_mut().push(m));
    assert_eq!(*warned.borrow(), ["purge shared packet-rewrite state for rndis0: busy"], "the second is suppressed");
    assert_eq!(flow_purge_warning("a", &TcError::kernel("b")), "purge shared packet-rewrite state for a: b");
}

/// A backend the K2-8 runtime holds no interface for (never called).
struct IdleBackend;

impl crate::shared_dataplane::SharedRewriteBackendOps for IdleBackend {
    fn update_host_addresses(&mut self, _: &[IpAddr]) -> Result<(), TcError> {
        Ok(())
    }
    fn enable(&mut self) -> Result<(), TcError> {
        Ok(())
    }
    fn disable(&mut self) -> Result<(), TcError> {
        Ok(())
    }
    fn close(&mut self) -> Result<(), TcError> {
        Ok(())
    }
    fn is_closed(&self) -> bool {
        false
    }
    fn requires_rebuild(&self) -> bool {
        false
    }
    fn icmp_echo_reply_enabled(&self) -> bool {
        false
    }
    fn purge_interface_flows(&mut self, _: u32, _: u32) -> Result<(), TcError> {
        Ok(())
    }
    fn proxy_capacity(&self) -> u32 {
        0
    }
    fn ingress_program_fd(&self) -> i32 {
        -1
    }
    fn egress_program_fd(&self) -> i32 {
        -1
    }
    fn icmp_program_fd(&self) -> i32 {
        -1
    }
}

/// K2-8 — shared_runtime.go:9-17; api.go:296-357: the production runtime as `sharedKernelRuntime`
/// (no interface wanted, so no kernel call and no backend), then closed.
#[test]
fn k2_8_production_runtime_is_the_kernel_runtime() {
    use crate::shared_dataplane_prod::{new_shared_packet_rewrite_runtime, ProdSharedRewriteKernel};
    let hooks: SharedPacketRewriteHookFns<IdleBackend> = Default::default();
    let mut rt = new_shared_packet_rewrite_runtime(ProdSharedRewriteKernel::default(), Box::new(hooks), 0);
    let k: &mut dyn SharedPlaneRuntime = &mut rt;
    SharedKernelRuntime::reconcile(k, &[], &[]).expect("reconcile");
    assert!(!k.enabled() && !k.has_backend() && !SharedKernelRuntime::is_closed(k));
    assert_eq!(crate::interfaces::SharedDataPlaneOps::attachment_diagnostics(k), Some(Vec::new()));
    SharedKernelRuntime::close(k).expect("close");
    assert!(SharedKernelRuntime::is_closed(k));
    assert_eq!(
        SharedKernelRuntime::reconcile(k, &[], &[]).unwrap_err().to_string(),
        "shared packet-rewrite runtime is closed"
    );
}
