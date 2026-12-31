//! S1-S8 of [`super`] (sing-ebpf @57b271b). Without clsact / a private namespace on the build
//! kernel, the start is checked up to the first kernel step that needs them; the runtime calls
//! over a plane whose parts are already gone or hand-made.

use super::*;
use crate::attach::{AttachmentType, InterfaceAttachment};
use crate::dataplane_attach::OwnedAttachment;
use crate::dataplane_close::DataPlaneParts;
use crate::delivery_backend_prod::tests::{backend, prepared, Controls};
use crate::prepare::kernel_name;

fn tc_backend() -> Arc<TcBackend> {
    Arc::new(backend(&prepared(true, true), vec![(kernel_name::TC_LOCAL_ETHERNET, 21)], None, &Controls::default()))
}

fn config(backend: Arc<TcBackend>, namespace: Option<Arc<TcNamespace>>, priority: u16) -> TcRuntimeConfig {
    TcRuntimeConfig {
        namespace,
        backend,
        ipv6_enabled: false,
        local_interface: String::new(),
        shared_interfaces: Vec::new(),
        host_addresses: Vec::new(),
        shared_source_mac_policy: false,
        priority,
    }
}

/// S1: api.go:14-19, 106-108; tc_dataplane.go:225-235
#[test]
fn s1_start_without_namespace_closes_everything() {
    let b = tc_backend();
    let (plane, r) = ProdTcDataPlane::start(config(b.clone(), None, 0));
    assert!(plane.is_none());
    assert_eq!(r.unwrap_err().message, "socket assignment requires a private listener namespace");
    assert!(b.is_closed(), "the backend closed with the plane");
    assert_eq!(DEFAULT_TC_PRIORITY, 1);
    let ops = ProdReconcileOps::new(tc_backend(), None, false, DEFAULT_TC_PRIORITY);
    let p = ProdTcDataPlane { plane: empty_plane(None), ops, enable_ipv6: false };
    assert_eq!(p.priority(), 1);
}

/// S2: tc_dataplane.go:236-251 (a namespace that cannot be entered), tc.go:601-617
#[test]
fn s2_start_fails_entering_the_namespace_and_routing_mark_zero() {
    let b = tc_backend();
    let n = Arc::new(TcNamespace::from_handle(std::fs::File::open("/dev/null").unwrap().into()));
    let (plane, r) = ProdTcDataPlane::start(config(b.clone(), Some(n), 3));
    assert!(plane.is_none());
    assert_eq!(r.unwrap_err().message, "invalid argument");
    assert!(b.is_closed());
    // SetRoutingMark
    let b = tc_backend();
    assert_eq!(b.set_routing_mark(0).unwrap_err().message, "invalid TC eBPF routing mark");
    b.set_routing_mark(0x2a).unwrap();
    assert_eq!(b.control().routing_mark, 0x2a);
    b.close().unwrap();
    assert_eq!(b.set_routing_mark(0x2b).unwrap_err().message, TcError::closed().message);
}

/// S3: tc_dataplane.go:280-351 over the real host links: a missing shared-only link is skipped,
/// a missing local one is `find TC eBPF interface …: Link not found`
#[test]
fn s3_attach_interfaces_finds_links() {
    let mut ops = ProdReconcileOps::new(tc_backend(), None, false, 1);
    let mut steps = ProdStartSteps { ops: &mut ops, enable_ipv6: false, reply_mtu: 1500 };
    let (a, r) = steps.attach_interfaces("", &["sbnosuchlink1".to_string()]);
    assert!(a.is_empty());
    r.unwrap();
    let (a, r) = steps.attach_interfaces("sbnosuchlink1", &[]);
    assert!(a.is_empty());
    assert_eq!(r.unwrap_err().message, "find TC eBPF interface sbnosuchlink1: Link not found");
    // a link that vanished between the two lookups
    let mut nl = ProdReconcileNetlink;
    let (a, r) = lock_and_attach(&mut nl, &tc_backend(), false, 1, "sbnosuchlink1", InterfaceRole::default());
    assert!(a.is_none());
    assert_eq!(r.unwrap_err().message, "Link not found");
}

fn empty_plane(backend: Option<SharedTcBackend>) -> ProdPlane {
    StartedPlane {
        parts: DataPlaneParts { backend, ..Default::default() },
        reply_mtu: 1500,
        local_interface: String::new(),
        shared_interfaces: Vec::new(),
        host_addresses: Vec::new(),
    }
}

fn plane_over(b: &Arc<TcBackend>) -> ProdTcDataPlane {
    ProdTcDataPlane {
        plane: empty_plane(Some(SharedTcBackend(b.clone()))),
        ops: ProdReconcileOps::new(b.clone(), None, false, 1),
        enable_ipv6: false,
    }
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// S4: api.go:233-255
#[test]
fn s4_runtime_calls_over_the_plane() {
    let b = tc_backend();
    let mut p = plane_over(&b);
    // host addresses go to the backend and are recorded; unchanged is a no-op
    p.update_host_addresses(&[ip("10.0.0.1")]).unwrap();
    assert_eq!(p.plane.host_addresses, vec![ip("10.0.0.1")]);
    assert!(b.control().flags & core_ebpf_abi::tc::flag::HOST_IPV4 != 0);
    p.update_host_addresses(&[ip("10.0.0.1")]).unwrap();
    // no routing: unhealthy; no attachments wanted and none present: the state is unchanged
    assert!(!p.health_check("", &[], &[ip("10.0.0.1")]).unwrap());
    assert!(!p.attachment_state_changed("", &[]).unwrap());
    // repair without routing: the error, no changed flag
    assert_eq!(p.repair_infrastructure().unwrap_err().message, "TC eBPF policy routing is unavailable");
    // reconcile to the same empty state with new host addresses
    p.reconcile("", &[], &[ip("10.0.0.2")]).unwrap();
    assert_eq!(p.plane.host_addresses, vec![ip("10.0.0.2")]);
    // a closed backend makes the plane unhealthy
    b.close().unwrap();
    assert!(!p.health_check("", &[], &[ip("10.0.0.2")]).unwrap());
    // the ops a call uses track the MTU it measured
    let mut ops = ProdReconcileOps::new(tc_backend(), None, false, 1);
    let mut o = PlaneOps { ops: &mut ops, enable_ipv6: false, reply_mtu: 9000 };
    assert_eq!(o.isolated_reply_mtu("", &[]).unwrap(), 1500);
    assert_eq!(o.reply_mtu, 1500);
}

/// S5: api.go:73-90
#[test]
fn s5_set_network_generation() {
    let b = tc_backend();
    let mut p = plane_over(&b);
    p.set_network_generation(7).unwrap();
    assert_eq!(b.network_generation(), 7);
    p.plane.parts.closing = true;
    assert_eq!(p.set_network_generation(8).unwrap_err().message, "TC eBPF data plane is closed");
    let mut gone = ProdTcDataPlane { plane: empty_plane(None), ..plane_over(&b) };
    assert_eq!(gone.set_network_generation(8).unwrap_err().message, "TC eBPF data plane is closed");
    // the backend's error
    let mut p = plane_over(&b);
    b.close().unwrap();
    assert!(p.set_network_generation(9).is_err());
}

fn attachment(name: &str, index: i32, framing: LinkFraming, role: InterfaceRole, slot: usize) -> ProdAttachment {
    let mut a = InterfaceAttachment::new(name, index, slot, framing);
    a.role = role;
    a.attachment_type = Some(AttachmentType::Clsact);
    OwnedAttachment { attachment: a, lock: None, lock_owned: false, closing: false }
}

/// S6: tc_dataplane.go:369-404, link.go:30-39
#[test]
fn s6_attachment_diagnostics() {
    let b = tc_backend();
    let mut p = plane_over(&b);
    p.plane.parts.attachments = vec![
        attachment("wlan0", 30, LinkFraming::Ethernet, InterfaceRole { local: true, shared: true }, 1),
        attachment("rmnet0", 12, LinkFraming::Raw, InterfaceRole { local: true, shared: false }, 0),
    ];
    let d = p.attachment_diagnostics().unwrap();
    assert_eq!(d.iter().map(|x| x.interface_name.as_str()).collect::<Vec<_>>(), vec!["rmnet0", "wlan0"]);
    assert_eq!((d[0].interface_index, d[0].role.as_str(), d[0].framing.as_str()), (12, "local", "l3"));
    assert_eq!((d[1].role.as_str(), d[1].framing.as_str(), d[1].slot), ("local+shared", "l2", 1));
    assert_eq!(d[1].mechanism, "clsact");
    assert!(!d[1].icmp_echo_reply);
    let f = &d[1].selections["framing"];
    assert_eq!(
        (f.requested.as_str(), f.probed.as_str(), f.verified, f.selected.as_str(), f.stage.as_str()),
        ("auto", "unknown", true, "l2", "interface_classification")
    );
    p.plane.parts.attachments.clear();
}

/// S7: tc_dataplane.go:1098-1140
#[test]
fn s7_close() {
    let b = tc_backend();
    let mut p = plane_over(&b);
    assert!(!p.is_closed());
    p.close().unwrap();
    assert!(p.is_closed());
    assert!(b.is_closed());
    p.close().unwrap();
}

/// S8: the interface loop's `TcPlane`
#[test]
fn s8_plane_is_send() {
    fn send<T: Send>() {}
    send::<ProdTcDataPlane>();
    let b = tc_backend();
    let boxed: Box<dyn TcDataPlaneOps + Send> = Box::new(plane_over(&b));
    assert!(!boxed.is_closed());
}
