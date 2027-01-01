//! Behaviour list K1–K8 of [`super`], one test each (sing-ebpf @57b271b internal/core/tc.go).

use super::*;
use crate::assignment_store::tests::FakeMap;
use crate::assignment_store::AssignmentError;
use crate::config::{prepare_tc, TcConfig};
use crate::error::KernelError;
use crate::janitor::TcFlowSweeper;
use crate::TcErrorKind;
use core_ebpf_abi::tc::{TcBypassPolicy, TcControl};
use core_ebpf_config::tc_flags::TcPathConfig;
use std::time::Duration;

#[derive(Default)]
struct Log {
    controls: Vec<TcControl>,
    bypass: Vec<TcBypassPolicy>,
    fail_control: usize,
    closes: Vec<(bool, bool)>,
    close_error: Option<TcError>,
}

#[derive(Clone, Default)]
pub(crate) struct Shared(Arc<Mutex<Log>>);

impl Shared {
    fn log(&self) -> std::sync::MutexGuard<'_, Log> {
        self.0.lock().unwrap()
    }
}

impl ControlWriter for Shared {
    fn write_bypass_policy(&mut self, policy: &TcBypassPolicy) -> Result<(), KernelError> {
        self.log().bypass.push(*policy);
        Ok(())
    }
    fn write_control(&mut self, control: &TcControl) -> Result<(), KernelError> {
        let mut l = self.log();
        if l.fail_control > 0 {
            l.fail_control -= 1;
            return Err(KernelError::other("control write failed"));
        }
        l.controls.push(*control);
        Ok(())
    }
}

impl TcObjects for Shared {
    fn close(&mut self, external_self_map: bool, external_self_storage: bool) -> Result<(), TcError> {
        let mut l = self.log();
        l.closes.push((external_self_map, external_self_storage));
        l.close_error.clone().map_or(Ok(()), Err)
    }
}

pub(crate) fn prepared() -> PreparedTc {
    let c = TcConfig {
        enable_local: true,
        path: TcPathConfig { enable_tcp: true, enable_ipv4: true, ..Default::default() },
        listener_port: 7895,
        ..Default::default()
    };
    prepare_tc(&c, &|_, _| Ok(0), &|_, _| Ok(())).unwrap()
}

pub(crate) fn loaded(s: &Shared) -> LoadedTc {
    LoadedTc {
        objects: Box::new(s.clone()),
        control_maps: Box::new(s.clone()),
        assignment: Box::new(FakeMap::new()),
        udp_lookup: Box::new(FakeMap::new()),
        claim: Some(Box::new(FakeMap::new())),
        returns: Some(Box::new(FakeMap::new())),
        return_fragments: None,
        peer_redirect_available: false,
        shared_redirect: Default::default(),
        tcp_listener_map: true,
        udp_listener_map: true,
        self_map_external: true,
        self_storage_external: false,
        host_addresses: Box::new(crate::host_policy::tests::FakeHost::default()),
        listener_sockets: None,
    }
}

fn sa(s: &str) -> std::net::SocketAddr {
    s.parse().unwrap()
}

/// K1 tc.go:423, 457, 685-697: the pending bypass policy once, then the control value (enabled 0).
#[test]
fn k1_first_control_update_publishes_bypass_then_control() {
    let s = Shared::default();
    let b = TcBackend::assemble(&prepared(), loaded(&s), || Ok(())).unwrap();
    assert_eq!(s.log().bypass.len(), 1);
    assert_eq!(s.log().controls.len(), 1);
    assert_eq!(s.log().controls[0].enabled, 0);
    assert_eq!(s.log().controls[0], prepared().control);
    assert!(!b.is_closed());
    b.enable().unwrap();
    assert_eq!(s.log().bypass.len(), 1, "the bypass policy is written once");
    assert_eq!(s.log().controls.last().unwrap().enabled, 1);
}

/// K2 tc.go:457-459: `return nil, E.Errors(err, backend.Close())`.
#[test]
fn k2_failed_first_control_update_closes_and_joins() {
    let s = Shared::default();
    s.log().fail_control = 1;
    let e = TcBackend::assemble(&prepared(), loaded(&s), || panic!("policy is not written")).err().unwrap();
    assert!(e.message.starts_with("update TC eBPF control"), "{}", e.message);
    assert_eq!(s.log().closes, vec![(true, false)], "the object is closed once");

    let s = Shared::default();
    s.log().fail_control = 1;
    s.log().close_error = Some(TcError::kernel("close object"));
    let e = TcBackend::assemble(&prepared(), loaded(&s), || Ok(())).err().unwrap();
    assert!(e.message.contains("update TC eBPF control") && e.message.contains("close object"), "{}", e.message);
}

/// K3 tc.go:460-479: a failed populateCompiledPolicyMaps closes the backend, error joined.
#[test]
fn k3_failed_policy_population_closes_and_joins() {
    let s = Shared::default();
    s.log().close_error = Some(TcError::kernel("close object"));
    let e = TcBackend::assemble(&prepared(), loaded(&s), || Err(TcError::kernel("populate policy"))).err().unwrap();
    assert!(e.message.contains("populate policy") && e.message.contains("close object"), "{}", e.message);
    assert_eq!(s.log().closes.len(), 1);
    // Close switched the data path off first (tc.go:1466-1467)
    assert_eq!(s.log().controls.last().unwrap().enabled, 0);
}

/// K4 tc.go:424-430: each backend starts from a zero flow store; closing one does not touch the
/// next one's (a new return-route state per assemble).
#[test]
fn k4_each_backend_has_a_new_flow_store() {
    let s1 = Shared::default();
    let b1 = TcBackend::assemble(&prepared(), loaded(&s1), || Ok(())).unwrap();
    let s2 = Shared::default();
    let b2 = TcBackend::assemble(&prepared(), loaded(&s2), || Ok(())).unwrap();
    assert!(!Arc::ptr_eq(b1.store(), b2.store()));
    b1.close().unwrap();
    assert!(b1.store().is_closed());
    assert!(!b2.store().is_closed());
    assert_eq!(b2.store().released_pending(), 0);
    let r = b2.store().lookup_assignment(6, sa("10.0.0.1:1000"), sa("1.1.1.1:443"), 3, false);
    assert!(matches!(r, Err(AssignmentError::NotFound(_))), "{r:?}");
}

/// K5 tc.go:1463-1481, 186-200: enabled 0 published, the object closed with the external-map
/// flags, the flow store reset (lookups EBADF); Close returns the object's error.
#[test]
fn k5_close_disables_closes_objects_and_resets_the_store() {
    let s = Shared::default();
    let b = TcBackend::assemble(&prepared(), loaded(&s), || Ok(())).unwrap();
    b.enable().unwrap();
    s.log().close_error = Some(TcError::kernel("close object"));
    let e = b.close().unwrap_err();
    assert_eq!(e.message, "close object");
    assert_eq!(s.log().controls.last().unwrap().enabled, 0);
    assert_eq!(s.log().closes, vec![(true, false)]);
    let r = b.store().lookup_assignment(6, sa("10.0.0.1:1000"), sa("1.1.1.1:443"), 3, false);
    assert_eq!(r.unwrap_err(), AssignmentError::Closed);
    assert_eq!(b.enable().unwrap_err().kind, TcErrorKind::Closed);
}

/// K5 tc.go:1467 `_ = b.updateControlLocked()`: a failed disable write does not stop Close.
#[test]
fn k5_close_ignores_the_disable_write_error() {
    let s = Shared::default();
    let b = TcBackend::assemble(&prepared(), loaded(&s), || Ok(())).unwrap();
    s.log().fail_control = 1;
    b.close().unwrap();
    assert!(b.is_closed());
    assert_eq!(s.log().closes.len(), 1);
}

/// K6 tc.go:1463-1465: the second Close finds no runtime and returns nil.
#[test]
fn k6_close_twice() {
    let s = Shared::default();
    let b = TcBackend::assemble(&prepared(), loaded(&s), || Ok(())).unwrap();
    s.log().close_error = Some(TcError::kernel("close object"));
    assert!(b.close().is_err());
    assert_eq!(b.close(), Ok(()));
    assert_eq!(s.log().closes.len(), 1);
}

/// K7 tc.go:660-673, 766-770, tc_maintenance.go:126-145: after Close the backend and the
/// janitor's sweeper are closed, a sweep is EBADF and SetNetworkGeneration is EBADF.
#[test]
fn k7_closed_state_is_seen_everywhere() {
    let s = Shared::default();
    let b = TcBackend::assemble(&prepared(), loaded(&s), || Ok(())).unwrap();
    let mut sweeper = b.sweeper();
    assert!(!sweeper.closed());
    b.set_network_generation(7).unwrap();
    assert_eq!(b.control().network_generation, 7);
    b.close().unwrap();
    assert!(b.is_closed());
    assert!(sweeper.closed());
    let (_, r) = sweeper.sweep_flows(Duration::from_secs(60), 16);
    assert_eq!(r.unwrap_err().message, "bad file descriptor");
    let writes = s.log().controls.len();
    assert_eq!(b.set_network_generation(8).unwrap_err().kind, TcErrorKind::Closed);
    assert_eq!(s.log().controls.len(), writes, "nothing written after close");
}

/// K8 tc.go:1454-1462: Close takes the sweep lock first, so it waits for a running sweep (here
/// a held sweep lock) before touching the backend.
#[test]
fn k8_close_waits_for_the_sweep_lock() {
    let s = Shared::default();
    let b = Arc::new(TcBackend::assemble(&prepared(), loaded(&s), || Ok(())).unwrap());
    let guard = b.store().lock_sweep();
    let b2 = b.clone();
    let t = std::thread::spawn(move || b2.close());
    std::thread::sleep(Duration::from_millis(100));
    assert!(!b.is_closed(), "Close is waiting on the sweep lock");
    assert!(s.log().closes.is_empty());
    drop(guard);
    t.join().unwrap().unwrap();
    assert!(b.is_closed());
}

/// K9 tc.go:1459-1462, 1468: Close takes the flow store's access (the return-route state is only
/// reached through it) before `runtime.close`: a lookup in flight when Close starts finishes on
/// open maps, and the object is closed only after it.
#[test]
fn k9_close_waits_for_a_lookup_in_flight() {
    let s = Shared::default();
    let assignment = FakeMap::new();
    let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let release_rx = Mutex::new(release_rx);
    // only the first lookup waits (the store looks the key up again for an unsettled record)
    let first = std::sync::atomic::AtomicBool::new(true);
    *assignment.on_lookup.lock().unwrap() = Some(Box::new(move |_| {
        if first.swap(false, std::sync::atomic::Ordering::SeqCst) {
            let _ = entered_tx.send(());
            let _ = release_rx.lock().unwrap().recv();
        }
    }));
    let mut l = loaded(&s);
    l.assignment = Box::new(assignment);
    let b = Arc::new(TcBackend::assemble(&prepared(), l, || Ok(())).unwrap());
    let b1 = b.clone();
    let lookup = std::thread::spawn(move || {
        let src = "10.0.0.2:40000".parse().unwrap();
        let dst = "1.1.1.1:443".parse().unwrap();
        b1.store().lookup_assignment(6, src, dst, 3, false)
    });
    entered_rx.recv_timeout(Duration::from_secs(5)).expect("the lookup reached the map");
    let b2 = b.clone();
    let close = std::thread::spawn(move || b2.close());
    std::thread::sleep(Duration::from_millis(100));
    assert!(s.log().closes.is_empty(), "the object is not closed under a lookup in flight");
    release_tx.send(()).unwrap();
    let _ = lookup.join().unwrap();
    close.join().unwrap().unwrap();
    assert_eq!(s.log().closes.len(), 1);
    assert!(b.is_closed());
}

/// load.rs L10 / tc.go:415: the backend keeps the load's selections (an assembled backend starts
/// with none until the prepare hands them over).
#[test]
fn k10_backend_keeps_the_load_selections() {
    let s = Shared::default();
    let b = TcBackend::assemble(&prepared(), loaded(&s), || Ok(())).unwrap();
    assert!(b.selections().is_empty());
    let mut sel = crate::load::seeded_tc_selections(false);
    crate::load::record_rejection(&mut sel, crate::prepare::OPTIONAL_SK_LOOKUP_REJECTION, Some(&TcError::kernel("x")));
    b.set_load_selections(sel.clone());
    assert_eq!(b.selections(), sel);
    assert_eq!(b.selections()["udp_sk_lookup"].fallback_reason, "sk_lookup_program_load_failed");
}

/// A stand-in for `b.icmpEchoReply` (tc.go:234): fds 31/32 local, 33/34 shared by framing, a
/// recorded close and an optional close error.
#[derive(Clone, Default)]
struct FakeIcmp(Arc<Mutex<(usize, Option<TcError>)>>);

impl crate::icmp_echo_reply_prod::IcmpPrograms for FakeIcmp {
    fn local_reply_program_fd(&self, framing: crate::icmp_echo_reply::LinkFraming) -> i32 {
        use crate::icmp_echo_reply::LinkFraming as F;
        match framing {
            F::Ethernet => 31,
            F::RawIp => 32,
            F::Other => -1,
        }
    }
    fn shared_reply_program_fd(&self, framing: crate::icmp_echo_reply::LinkFraming) -> i32 {
        use crate::icmp_echo_reply::LinkFraming as F;
        match framing {
            F::Ethernet => 33,
            F::RawIp => 34,
            F::Other => -1,
        }
    }
    fn stat(&self, index: u32) -> Result<u64, TcError> {
        Ok(100 + u64::from(index))
    }
    fn close(&self) -> Result<(), TcError> {
        let mut g = self.0.lock().unwrap();
        g.0 += 1;
        g.1.clone().map_or(Ok(()), Err)
    }
    fn runtime_resources(&self) -> crate::runtime_resources::RuntimeResources {
        let mut r = crate::runtime_resources::RuntimeResources::default();
        r.errors.push("icmp share".into());
        r
    }
}

/// IT1 tc.go:480-487, 1469-1470: the responder set after the policy is kept for the backend's
/// life; Close closes the runtime first, then the responder, joining both errors
/// (`E.Errors(closeErr, b.icmpEchoReply.Close())`), and drops it (a second Close closes nothing).
#[test]
fn it1_close_closes_the_responder_after_the_runtime_and_joins() {
    let s = Shared::default();
    let b = TcBackend::assemble(&prepared(), loaded(&s), || Ok(())).unwrap();
    let icmp = FakeIcmp::default();
    icmp.0.lock().unwrap().1 = Some(TcError::kernel("close icmp"));
    b.set_icmp_echo_reply(Box::new(icmp.clone()));
    s.log().close_error = Some(TcError::kernel("close object"));
    let e = b.close().unwrap_err();
    assert_eq!(e.message, "(close object | close icmp)");
    assert_eq!(icmp.0.lock().unwrap().0, 1);
    assert!(!b.icmp_echo_reply_enabled(), "b.icmpEchoReply = nil");
    assert_eq!(b.close(), Ok(()));
    assert_eq!(icmp.0.lock().unwrap().0, 1, "closed once");

    // only the responder's error
    let s = Shared::default();
    let b = TcBackend::assemble(&prepared(), loaded(&s), || Ok(())).unwrap();
    let icmp = FakeIcmp::default();
    icmp.0.lock().unwrap().1 = Some(TcError::kernel("close icmp"));
    b.set_icmp_echo_reply(Box::new(icmp));
    assert_eq!(b.close().unwrap_err().message, "close icmp");
}

/// IT2 tc_icmp_echo_reply.go:19-26: `ICMPEchoReplyEnabled` is whether the responder is held.
#[test]
fn it2_enabled_follows_the_responder() {
    let s = Shared::default();
    let b = TcBackend::assemble(&prepared(), loaded(&s), || Ok(())).unwrap();
    assert!(!b.icmp_echo_reply_enabled());
    b.set_icmp_echo_reply(Box::new(FakeIcmp::default()));
    assert!(b.icmp_echo_reply_enabled());
    b.close().unwrap();
    assert!(!b.icmp_echo_reply_enabled());
}

/// IT3 tc_icmp_echo_reply.go:28-56: the reply programs of the framing, -1 without the responder;
/// reading them does not mark the programs exposed (only `programFD`, tc.go:1424-1435). Through
/// the data plane's [`BackendPrograms`] (O1) the ICMP roles take them.
#[test]
fn it3_reply_program_fds_by_framing() {
    use crate::attach::{LinkFraming, ProgramFds};
    use crate::dataplane_ops_prod::BackendPrograms;
    use crate::icmp_echo_reply::LinkFraming as F;
    use core_ebpf_config::tc_cleanup::TcFilterRole;
    let s = Shared::default();
    let b = TcBackend::assemble(&prepared(), loaded(&s), || Ok(())).unwrap();
    assert_eq!(b.icmp_echo_local_reply_program_fd(F::Ethernet), -1);
    assert_eq!(b.icmp_echo_shared_reply_program_fd(F::RawIp), -1);
    b.set_icmp_echo_reply(Box::new(FakeIcmp::default()));
    assert_eq!(b.icmp_echo_local_reply_program_fd(F::Ethernet), 31);
    assert_eq!(b.icmp_echo_local_reply_program_fd(F::RawIp), 32);
    assert_eq!(b.icmp_echo_shared_reply_program_fd(F::Ethernet), 33);
    assert_eq!(b.icmp_echo_shared_reply_program_fd(F::RawIp), 34);
    assert!(!b.programs_exposed());
    let eth = BackendPrograms { backend: &b, framing: LinkFraming::Ethernet };
    let raw = BackendPrograms { backend: &b, framing: LinkFraming::Raw };
    assert!(eth.icmp_echo_reply_enabled(TcFilterRole::LocalIcmp));
    assert!(eth.icmp_echo_reply_enabled(TcFilterRole::SharedIcmp));
    assert_eq!(eth.program_fd(TcFilterRole::LocalIcmp), 31);
    assert_eq!(raw.program_fd(TcFilterRole::LocalIcmp), 32);
    assert_eq!(eth.program_fd(TcFilterRole::SharedIcmp), 33);
    assert_eq!(raw.program_fd(TcFilterRole::SharedIcmp), 34);
    assert_eq!(raw.program_fd(TcFilterRole::RewriteIcmp), -1, "rewrite roles are not this plane's");
    assert!(!b.programs_exposed());
    b.close().unwrap();
    assert_eq!(b.icmp_echo_local_reply_program_fd(F::Ethernet), -1);
    assert_eq!(eth.program_fd(TcFilterRole::SharedIcmp), -1);
}

/// IT4 tc_icmp_echo_reply.go:77-91: the counters are the responder's; `errBackendClosed`
/// without it (never loaded, or after Close).
#[test]
fn it4_counters_are_the_responders() {
    let s = Shared::default();
    let b = TcBackend::assemble(&prepared(), loaded(&s), || Ok(())).unwrap();
    assert_eq!(b.icmp_echo_stat(0).unwrap_err().kind, TcErrorKind::Closed);
    b.set_icmp_echo_reply(Box::new(FakeIcmp::default()));
    assert_eq!(b.icmp_echo_stat(2), Ok(102));
    assert_eq!(b.icmp_echo_reply_count(), Ok(100 + u64::from(core_ebpf_abi::icmp::STAT_REPLY)));
    assert_eq!(b.icmp_echo_pass_through_count(), Ok(100 + u64::from(core_ebpf_abi::icmp::STAT_PASS_THROUGH)));
    assert_eq!(b.icmp_echo_rewrite_failure_count(), Ok(100 + u64::from(core_ebpf_abi::icmp::STAT_REWRITE_FAILURE)));
    b.close().unwrap();
    assert_eq!(b.icmp_echo_stat(2).unwrap_err().kind, TcErrorKind::Closed);
    assert_eq!(b.icmp_echo_reply_count().unwrap_err().message, "bad file descriptor");
}

/// IT5 runtime_resources.go:68-79: the responder's resources are merged after the runtime's
/// (:77); none without it or once closed.
#[test]
fn it5_runtime_resources_merge_the_responders() {
    let s = Shared::default();
    let b = TcBackend::assemble(&prepared(), loaded(&s), || Ok(())).unwrap();
    assert!(!b.runtime_resources().errors.iter().any(|e| e == "icmp share"));
    b.set_icmp_echo_reply(Box::new(FakeIcmp::default()));
    assert_eq!(b.runtime_resources().errors.last().map(String::as_str), Some("icmp share"));
    b.close().unwrap();
    assert!(b.runtime_resources().errors.is_empty());
}
