//! PB1-PB6 of [`super`].

use super::*;
use crate::assignment_store::tests::FakeMap;
use crate::backend::{LoadedTc, TcObjects};
use crate::config::{prepare_tc, PreparedTc, TcConfig};
use crate::control::ControlWriter;
use crate::delivery::DeliveryBackend;
use crate::error::KernelError;
use crate::listener::ListenerMode;
use crate::prepare::SharedRedirectState;
use core_ebpf_abi::tc::{flag, TcBypassPolicy, TcControl, DELIVERY_PEER};
use core_ebpf_config::tc_flags::TcPathConfig;
use std::sync::{Arc, Mutex};

#[derive(Clone, Default)]
pub(crate) struct Controls(Arc<Mutex<Vec<TcControl>>>);

impl ControlWriter for Controls {
    fn write_bypass_policy(&mut self, _: &TcBypassPolicy) -> Result<(), KernelError> {
        Ok(())
    }
    fn write_control(&mut self, control: &TcControl) -> Result<(), KernelError> {
        self.0.lock().unwrap().push(*control);
        Ok(())
    }
}

struct Programs(Vec<(&'static str, i32)>);

impl TcObjects for Programs {
    fn close(&mut self, _: bool, _: bool) -> Result<(), TcError> {
        Ok(())
    }
    fn program_fd(&self, kernel_name: &str) -> Option<i32> {
        self.0.iter().find(|(n, _)| *n == kernel_name).map(|(_, fd)| *fd)
    }
}

pub(crate) fn prepared(tcp: bool, udp: bool) -> PreparedTc {
    let c = TcConfig {
        enable_local: true,
        path: TcPathConfig { enable_tcp: tcp, enable_udp: udp, enable_ipv4: true, ..Default::default() },
        listener_port: 7895,
        ..Default::default()
    };
    prepare_tc(&c, &|_, _| Ok(0), &|_, _| Ok(())).unwrap()
}

pub(crate) fn backend(
    prepared: &PreparedTc,
    programs: Vec<(&'static str, i32)>,
    shared: Option<SharedRedirectState>,
    controls: &Controls,
) -> TcBackend {
    let peer = shared.as_ref().is_some_and(SharedRedirectState::peer_program_loaded);
    let loaded = LoadedTc {
        objects: Box::new(Programs(programs)),
        control_maps: Box::new(controls.clone()),
        assignment: Box::new(FakeMap::new()),
        udp_lookup: Box::new(FakeMap::new()),
        claim: None,
        returns: None,
        return_fragments: None,
        peer_redirect_available: peer,
        shared_redirect: shared.as_ref().map(SharedRedirectState::to_selection).unwrap_or_default(),
        tcp_listener_map: true,
        udp_listener_map: true,
        self_map_external: false,
        self_storage_external: false,
        host_addresses: Box::new(crate::host_policy::tests::FakeHost::default()),
        listener_sockets: None,
    };
    TcBackend::assemble(prepared, loaded, || Ok(())).unwrap()
}

const ALL: [(&str, i32); 4] = [
    (kernel_name::TC_RETURN, 10),
    (kernel_name::TC_DELIVERY, 11),
    (kernel_name::TC_DELIVERY_SK_LOOKUP, 12),
    (kernel_name::UDP_SK_LOOKUP, 13),
];

/// PB1: tc.go:1313-1320, 1413-1448
#[test]
fn pb1_program_descriptors() {
    let c = Controls::default();
    let b = backend(&prepared(true, true), ALL.to_vec(), None, &c);
    assert!(DeliveryBackend::isolated_return_program_available(&b));
    assert!(DeliveryBackend::udp_sk_lookup_program_available(&b));
    let fd = |p| HookBackend::program_fd(&b, p);
    assert_eq!(fd(HookProgram::IsolatedReturn), Some(10));
    assert_eq!(fd(HookProgram::DeliveryIngress { sk_lookup: false }), Some(11));
    assert_eq!(fd(HookProgram::DeliveryIngress { sk_lookup: true }), Some(12));
    assert_eq!(fd(HookProgram::UdpSkLookup), Some(13));
    // a program the object did not load
    let b2 = backend(&prepared(true, false), vec![(kernel_name::TC_RETURN, 10)], None, &c);
    assert_eq!(HookBackend::program_fd(&b2, HookProgram::DeliveryIngress { sk_lookup: false }), None);
    assert!(!DeliveryBackend::udp_sk_lookup_program_available(&b2));
    // closed: nothing
    b.close().unwrap();
    assert_eq!(HookBackend::program_fd(&b, HookProgram::IsolatedReturn), None);
    assert!(!DeliveryBackend::isolated_return_program_available(&b));
}

/// PB2: tc.go:734-761, 1368-1372
#[test]
fn pb2_delivery_target_and_generation() {
    let c = Controls::default();
    let mut b = backend(&prepared(true, true), ALL.to_vec(), None, &c);
    assert_eq!(DeliveryBackend::network_generation(&b), b.control().network_generation);
    DeliveryBackend::set_delivery_target(&mut b, 7, [2, 0, 0, 0, 0, 9], false, true).unwrap();
    let last = *c.0.lock().unwrap().last().unwrap();
    assert_eq!((last.delivery_ifindex, last.delivery_mac), (7, [2, 0, 0, 0, 0, 9]));
    assert_ne!(last.flags & flag::PRIVATE_LOOKUP, 0);
    assert_eq!(
        DeliveryBackend::set_delivery_target(&mut b, 7, [2, 0, 0, 0, 0, 9], true, false).unwrap_err().message,
        "TC peer redirection is unavailable"
    );
    assert_eq!(
        DeliveryBackend::set_delivery_target(&mut b, DELIVERY_PEER | 7, [0; 6], false, false).unwrap_err().message,
        "invalid TC delivery interface index"
    );
    // a peer target with the peer program loaded
    let shared = SharedRedirectState { probed: "pass", stage: "object_load", fallback_reason: None, load_error: None };
    let mut p = backend(&prepared(true, true), ALL.to_vec(), Some(shared), &c);
    DeliveryBackend::set_delivery_target(&mut p, 7, [2, 0, 0, 0, 0, 9], true, false).unwrap();
    assert_eq!(c.0.lock().unwrap().last().unwrap().delivery_ifindex, DELIVERY_PEER | 7);
    // TCP only: the private-lookup flag needs UDP
    let mut t = backend(&prepared(true, false), ALL.to_vec(), None, &c);
    DeliveryBackend::set_delivery_target(&mut t, 7, [0; 6], false, true).unwrap();
    assert_eq!(c.0.lock().unwrap().last().unwrap().flags & flag::PRIVATE_LOOKUP, 0);
}

/// PB3: tc.go:885-952
#[test]
fn pb3_udp_state() {
    let c = Controls::default();
    let b = backend(&prepared(true, true), ALL.to_vec(), None, &c);
    assert!(DeliveryBackend::udp_enabled(&b));
    // nothing registered yet: an enabled family unregistered
    assert_eq!(DeliveryBackend::udp_listener_lookup_mode(&b), "direct");
    assert!(!DeliveryBackend::udp_sk_lookup_ready(&b));
    let l = b.listener_state();
    assert_eq!(l.udp_modes, [ListenerMode::Unregistered; 2]);
    assert_eq!((l.udp_enabled, l.tcp_enabled), ([true, false], [true, false]));
    let t = backend(&prepared(true, false), ALL.to_vec(), None, &c);
    assert!(!DeliveryBackend::udp_enabled(&t));
    assert_eq!(DeliveryBackend::udp_listener_lookup_mode(&t), "");
}

/// PB4: tc_redirect.go:28-57
#[test]
fn pb4_shared_redirect_candidate() {
    let c = Controls::default();
    let b = backend(&prepared(true, true), ALL.to_vec(), None, &c);
    assert_eq!(HookBackend::shared_redirect_candidate(&b), (BackendSelection::default(), false));
    let pass = SharedRedirectState { probed: "pass", stage: "object_load", fallback_reason: None, load_error: None };
    let (s, ok) = HookBackend::shared_redirect_candidate(&backend(&prepared(true, true), ALL.to_vec(), Some(pass), &c));
    assert!(ok);
    assert_eq!(
        (s.requested.as_str(), s.probed.as_str(), s.stage.as_str()),
        ("bpf_redirect_peer", "pass", "object_load")
    );
    let failed = SharedRedirectState {
        probed: "pass",
        stage: "object_load",
        fallback_reason: Some("redirect_peer_load_failed"),
        load_error: Some("load eBPF programs: invalid argument".into()),
    };
    let (s, ok) =
        HookBackend::shared_redirect_candidate(&backend(&prepared(true, true), ALL.to_vec(), Some(failed), &c));
    assert!(!ok);
    assert_eq!(s.fallback_reason, "redirect_peer_load_failed");
    assert_eq!(s.fallback_attempts[0].detail, "load eBPF programs: invalid argument");
    let unavailable = SharedRedirectState {
        probed: "fail",
        stage: "probe",
        fallback_reason: Some("redirect_peer_unavailable"),
        load_error: None,
    };
    let (s, ok) =
        HookBackend::shared_redirect_candidate(&backend(&prepared(true, true), ALL.to_vec(), Some(unavailable), &c));
    assert!(!ok);
    assert_eq!((s.probed.as_str(), s.fallback_reason.as_str()), ("fail", "redirect_peer_unavailable"));
    assert!(s.fallback_attempts.is_empty());
}

/// PB5: tc.go:1351-1366
#[test]
fn pb5_private_lookup_ready() {
    let c = Controls::default();
    let b = backend(&prepared(true, true), ALL.to_vec(), None, &c);
    // enabled listeners not in the SOCKMAP yet
    assert!(!HookBackend::private_lookup_ready(&b));
    b.close().unwrap();
    assert!(!HookBackend::private_lookup_ready(&b));
}

/// PB6: tc.go:1325-1349, 1376-1411 (the objects' load is not ported yet, NL4)
#[test]
fn pb6_native_netkit_loads_are_interim_errors() {
    let c = Controls::default();
    let mut b = backend(&prepared(true, true), ALL.to_vec(), None, &c);
    let generation = b.network_generation();
    assert_eq!(HookBackend::load_private_lookup(&mut b, 3, generation).unwrap_err().message, NATIVE_NETKIT_UNAVAILABLE);
    assert_eq!(
        HookBackend::load_netkit_delivery_programs(&mut b, false, false).unwrap_err().message,
        NATIVE_NETKIT_UNAVAILABLE
    );
}
