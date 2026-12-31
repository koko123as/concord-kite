//! H1-H7 of [`crate::dataplane_health`] (sing-ebpf @57b271b `runtime/tc_health.go`,
//! `tc_topology.go` line numbers), over the fakes of the reconcile tests.

use super::*;
use crate::dataplane_health::*;

impl BackendHealth for Backend {
    fn is_closed(&self) -> bool {
        self.closed
    }
    fn requires_rebuild(&self) -> bool {
        self.rebuild
    }
    fn network_generation(&self) -> u32 {
        self.generation
    }
}

impl RoutingHealth for Rt {
    fn healthy(&mut self) -> Result<bool, TcError> {
        self.w.borrow_mut().log.push("routing healthy".into());
        self.healthy.map_err(TcError::kernel)
    }
}

impl DeliveryHealth for Dlv {
    fn private_generation(&self) -> Option<u32> {
        self.private_generation
    }
    fn reply_mtu(&self) -> i32 {
        self.mtu
    }
    fn healthy(&mut self) -> Result<bool, TcError> {
        self.healthy.map_err(TcError::kernel)
    }
}

fn healthy_plane(w: &W) -> Plane {
    link(w, "wlan0", IDX + 70);
    let mut p = plane(w, vec![att(w, "wlan0", IDX + 70, LOCAL)]);
    p.parts.delivery = Some(dlv(w, "delivery"));
    p
}

fn check(p: &mut Plane, o: &mut Ops) -> Result<bool, TcError> {
    health_check(p, o, "wlan0", &[], &[])
}

/// H1 (tc_health.go:26-28)
#[test]
fn h1_backend_state() {
    let w = W::default();
    let mut p = healthy_plane(&w);
    assert!(check(&mut p, &mut ops(&w)).unwrap());
    for case in 0..4 {
        let mut p = healthy_plane(&W::default());
        match case {
            0 => p.parts.backend = None,
            1 => p.parts.backend.as_mut().unwrap().closed = true,
            2 => p.parts.backend.as_mut().unwrap().rebuild = true,
            _ => p.parts.closing = true,
        }
        assert!(!check(&mut p, &mut ops(&w)).unwrap(), "case {case}");
    }
}

/// H2 (:29-32)
#[test]
fn h2_retired_and_host() {
    let w = W::default();
    let mut p = healthy_plane(&w);
    p.parts.retired_deliveries.push(dlv(&w, "old"));
    assert!(!check(&mut p, &mut ops(&w)).unwrap());
    let mut p = healthy_plane(&W::default());
    p.host_addresses = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
    assert!(!check(&mut p, &mut ops(&w)).unwrap());
    let w2 = W::default();
    let mut p = healthy_plane(&w2);
    p.parts.retired_attachments.push(att(&w2, "old0", IDX + 71, NONE));
    assert!(!check(&mut p, &mut ops(&w2)).unwrap());
}

/// H3 (:33-39, tc_topology.go:89-97)
#[test]
fn h3_wanted_state_and_topology() {
    let w = W::default();
    let mut p = healthy_plane(&w);
    let mut o = ops(&w);
    o.lookup_err = Some("EPERM");
    assert_eq!(check(&mut p, &mut o).unwrap_err().message, "find TC eBPF interface wlan0: EPERM");
    // another index, role, or an extra wanted interface
    link(&w, "wlan0", IDX + 72);
    assert!(!check(&mut p, &mut ops(&w)).unwrap());
    link(&w, "wlan0", IDX + 70);
    assert!(!health_check(&mut p, &mut ops(&w), "wlan0", &s(&["wlan0"]), &[]).unwrap(), "role");
    link(&w, "eth0", IDX + 73);
    assert!(!health_check(&mut p, &mut ops(&w), "wlan0", &s(&["eth0"]), &[]).unwrap(), "count");
    // the local retention keeps a plane without a default interface healthy
    assert!(health_check(&mut p, &mut ops(&w), "", &[], &[]).unwrap());
    let mut a = att(&w, "rmnet0", IDX + 74, LOCAL);
    a.framing = LinkFraming::Raw;
    let st = |index, framing, role| AttachmentState { index, framing, role };
    let d: Desired = [("rmnet0".to_string(), st(IDX + 74, LinkFraming::Ethernet, LOCAL))].into();
    assert!(tc_attachment_topology_changed(std::slice::from_ref(&a), &d), "framing");
    let d: Desired = [("rmnet0".to_string(), st(IDX + 74, LinkFraming::Raw, LOCAL))].into();
    assert!(!tc_attachment_topology_changed(std::slice::from_ref(&a), &d));
}

/// H4 (:40-45)
#[test]
fn h4_filters() {
    let w = W::default();
    let mut p = healthy_plane(&w);
    let mut o = ops(&w);
    o.attached.insert("wlan0".into(), Ok(false));
    assert!(!check(&mut p, &mut o).unwrap());
    o.attached.insert("wlan0".into(), Err("EPERM"));
    assert_eq!(check(&mut p, &mut o).unwrap_err().message, "EPERM", "uncaused");
    assert!(!log(&w).iter().any(|l| l == "routing healthy"), "routing not reached");
}

/// H5 (:46-50)
#[test]
fn h5_routing() {
    let w = W::default();
    let mut p = healthy_plane(&w);
    check(&mut p, &mut ops(&w)).unwrap();
    let l = log(&w);
    let i = l.iter().position(|x| x == "routing healthy").unwrap();
    assert_eq!(l[i - 1], "enter ns");
    p.parts.routing.as_mut().unwrap().healthy = Ok(false);
    assert!(!check(&mut p, &mut ops(&w)).unwrap());
    p.parts.routing.as_mut().unwrap().healthy = Err("EPERM");
    assert_eq!(check(&mut p, &mut ops(&w)).unwrap_err().message, "EPERM");
    p.parts.routing = None;
    assert!(!check(&mut p, &mut ops(&w)).unwrap(), "no routing");
}

/// H6 (:51-65)
#[test]
fn h6_delivery() {
    let w = W::default();
    let mut p = healthy_plane(&w);
    p.parts.delivery.as_mut().unwrap().private_generation = Some(1);
    assert!(check(&mut p, &mut ops(&w)).unwrap(), "same generation");
    p.parts.delivery.as_mut().unwrap().private_generation = Some(2);
    assert!(!check(&mut p, &mut ops(&w)).unwrap(), "another generation");
    p.parts.delivery.as_mut().unwrap().private_generation = None;
    let mut o = ops(&w);
    o.namespace = true;
    o.mtu = Ok(1400);
    assert!(!check(&mut p, &mut o).unwrap(), "another reply MTU");
    o.mtu = Ok(1500);
    assert!(check(&mut p, &mut o).unwrap());
    o.mtu = Err("no route");
    assert_eq!(check(&mut p, &mut o).unwrap_err().message, "no route");
    p.parts.delivery.as_mut().unwrap().healthy = Ok(false);
    assert!(!check(&mut p, &mut ops(&w)).unwrap());
    p.parts.delivery.as_mut().unwrap().healthy = Err("EIO");
    assert_eq!(check(&mut p, &mut ops(&w)).unwrap_err().message, "EIO");
    p.parts.delivery = None;
    assert!(check(&mut p, &mut ops(&w)).unwrap(), "no delivery link is fine");
}

/// H7 (tc_topology.go:11-35)
#[test]
fn h7_attachment_state_changed() {
    let w = W::default();
    let p = healthy_plane(&w);
    assert!(!attachment_state_changed(&p, &mut ops(&w), "wlan0", &[]).unwrap());
    assert!(attachment_state_changed(&p, &mut ops(&w), "wlan0", &s(&["wlan0"])).unwrap(), "role");
    let mut o = ops(&w);
    o.attached.insert("wlan0".into(), Ok(false));
    assert!(attachment_state_changed(&p, &mut o, "wlan0", &[]).unwrap(), "missing filter");
    o.attached.insert("wlan0".into(), Err("EPERM"));
    assert_eq!(attachment_state_changed(&p, &mut o, "wlan0", &[]).unwrap_err().message, "EPERM");
    // no default interface and the retained local link is gone: not a change, filters not read
    w.borrow_mut().links.clear();
    let mut o = ops(&w);
    o.attached.insert("wlan0".into(), Err("must not be read"));
    assert!(!attachment_state_changed(&p, &mut o, "", &[]).unwrap());
    o.lookup_err = Some("EPERM");
    assert_eq!(
        attachment_state_changed(&p, &mut o, "", &[]).unwrap_err().message,
        "EPERM",
        "a lookup error of the retained link is returned as is"
    );
}

/// tc_dataplane.go:50-58
#[test]
fn role_strings() {
    assert_eq!(role_string(BOTH), "local+shared");
    assert_eq!(role_string(SHARED), "shared");
    assert_eq!(role_string(LOCAL), "local");
    assert_eq!(role_string(NONE), "local");
}
