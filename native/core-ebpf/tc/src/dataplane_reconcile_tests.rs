//! R1-R21 of [`super`] (sing-ebpf @57b271b; `tc_reconcile.go` line numbers unless named). The
//! interface lock is a fake registry of held indexes (Go's tests hold slot 0 of a test index and
//! probe it with `tcLockHeld`, tc_dataplane_lock_test.go:24-37).

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::rc::Rc;

use super::*;
use crate::dataplane_close::DataPlaneParts;

#[derive(Default)]
struct World {
    locks: BTreeSet<i32>,
    links: BTreeMap<String, LinkInfo>,
    log: Vec<String>,
}

type W = Rc<RefCell<World>>;

fn held(w: &W, index: i32) -> bool {
    w.borrow().locks.contains(&index)
}

fn log(w: &W) -> Vec<String> {
    w.borrow().log.clone()
}

fn ether(index: i32) -> LinkInfo {
    LinkInfo { index, encap_type: "ether".into(), hardware_addr_len: 6 }
}

fn link(w: &W, name: &str, index: i32) {
    w.borrow_mut().links.insert(name.into(), ether(index));
}

struct Att {
    name: String,
    index: i32,
    framing: LinkFraming,
    role: InterfaceRole,
    closing: bool,
    lock: Option<i32>,
    fail_lock_close: bool,
    w: W,
}

impl AttachmentView for Att {
    fn interface_name(&self) -> &str {
        &self.name
    }
    fn interface_index(&self) -> i32 {
        self.index
    }
    fn framing(&self) -> LinkFraming {
        self.framing
    }
    fn role(&self) -> InterfaceRole {
        self.role
    }
    fn closing(&self) -> bool {
        self.closing
    }
}

impl Closable for Att {
    fn close(&mut self) -> Result<(), TcError> {
        self.closing = true;
        self.w.borrow_mut().log.push(format!("close {}", self.name));
        if self.fail_lock_close {
            return Err(TcError::kernel("synthetic lock release failure"));
        }
        if let Some(i) = self.lock.take() {
            self.w.borrow_mut().locks.remove(&i);
        }
        Ok(())
    }
    fn is_closed(&self) -> bool {
        self.lock.is_none()
    }
}

/// `newTestTCAttachment` (tc_dataplane_lock_test.go:105-126): owns a held lock and nothing else.
fn att(w: &W, name: &str, index: i32, role: InterfaceRole) -> Att {
    assert!(w.borrow_mut().locks.insert(index), "index {index} already held");
    Att {
        name: name.into(),
        index,
        framing: LinkFraming::Ethernet,
        role,
        closing: false,
        lock: Some(index),
        fail_lock_close: false,
        w: w.clone(),
    }
}

const LOCAL: InterfaceRole = InterfaceRole { local: true, shared: false };
const SHARED: InterfaceRole = InterfaceRole { local: false, shared: true };
const BOTH: InterfaceRole = InterfaceRole { local: true, shared: true };
const NONE: InterfaceRole = InterfaceRole { local: false, shared: false };

struct Ops {
    w: W,
    lookup_err: Option<&'static str>,
    attach_fail: bool,
    /// `filtersAttached` per name (default: attached)
    attached: BTreeMap<String, Result<bool, &'static str>>,
    clear_err: Option<&'static str>,
    update_fail: Vec<InterfaceRole>,
    reset_err: bool,
    namespace: bool,
    mtu: Result<i32, &'static str>,
    created_deliveries: Vec<(Option<Dlv>, Result<(), TcError>)>,
}

impl ReconcileOps<Att> for Ops {
    type Lock = i32;
    fn link_by_name(&mut self, name: &str) -> Result<Option<LinkInfo>, TcError> {
        if let Some(e) = self.lookup_err {
            return Err(TcError::kernel(e));
        }
        Ok(self.w.borrow().links.get(name).cloned())
    }
    fn filters_attached(&mut self, a: &Att) -> Result<bool, TcError> {
        self.w.borrow_mut().log.push(format!("inspect {}", a.name));
        self.attached.get(&a.name).cloned().unwrap_or(Ok(true)).map_err(TcError::kernel)
    }
    fn clear_stale_attachments(&mut self, a: &mut Att) -> Result<(), TcError> {
        self.w.borrow_mut().log.push(format!("clear {}", a.name));
        self.clear_err.map_or(Ok(()), |e| Err(TcError::kernel(e)))
    }
    fn update_attachment(&mut self, a: &mut Att, role: InterfaceRole) -> Result<(), TcError> {
        self.w.borrow_mut().log.push(format!("update {} {role:?}", a.name));
        if self.update_fail.contains(&role) {
            return Err(TcError::kernel("synthetic update failure"));
        }
        a.role = role;
        Ok(())
    }
    fn reset_attachment(&mut self, a: &mut Att) -> Result<(), TcError> {
        self.w.borrow_mut().log.push(format!("reset {}", a.name));
        if self.reset_err {
            return Err(TcError::kernel("EBUSY"));
        }
        a.role = NONE;
        Ok(())
    }
    fn acquire_lock(&mut self, name: &str, index: i32) -> Result<i32, TcError> {
        if !self.w.borrow_mut().locks.insert(index) {
            return Err(TcError::kernel(format!("interface {name} is already managed")));
        }
        Ok(index)
    }
    fn attach(
        &mut self,
        name: &str,
        state: AttachmentState,
        lock: i32,
        owned: bool,
    ) -> Result<Att, (Option<Att>, TcError)> {
        let held: Vec<i32> = self.w.borrow().locks.iter().copied().collect();
        self.w.borrow_mut().log.push(format!("attach {name}@{} held={held:?}", state.index));
        if self.attach_fail {
            // attachTCInterfaceWithLock releases a lock it owns when it fails
            if owned {
                self.w.borrow_mut().locks.remove(&lock);
            }
            return Err((None, TcError::kernel("synthetic attach failure")));
        }
        Ok(Att {
            name: name.into(),
            index: state.index,
            framing: state.framing,
            role: state.role,
            closing: false,
            lock: Some(lock),
            fail_lock_close: false,
            w: self.w.clone(),
        })
    }
    fn has_namespace(&self) -> bool {
        self.namespace
    }
    fn isolated_reply_mtu(&mut self, _: &str, _: &[String]) -> Result<i32, TcError> {
        self.mtu.map_err(TcError::kernel)
    }
    fn in_namespace(&mut self, f: &mut dyn FnMut() -> Result<(), TcError>) -> Result<(), TcError> {
        self.w.borrow_mut().log.push("enter ns".into());
        f()
    }
}

impl DeliveryFactory<Dlv> for Ops {
    fn create_delivery(&mut self) -> (Option<Dlv>, Result<(), TcError>) {
        self.created_deliveries.remove(0)
    }
}

struct Backend {
    w: W,
    fail_host: bool,
    closed: bool,
    rebuild: bool,
    generation: u32,
}

impl DataPlaneBackend for Backend {
    fn disable(&mut self) -> Result<(), TcError> {
        Ok(())
    }
    fn close(&mut self) -> Result<(), TcError> {
        Ok(())
    }
}

impl HostAddressBackend for Backend {
    fn update_host_addresses(&mut self, host: &[IpAddr]) -> Result<(), TcError> {
        self.w.borrow_mut().log.push(format!("host {host:?}"));
        if self.fail_host && !host.is_empty() {
            return Err(TcError::kernel("synthetic host failure"));
        }
        Ok(())
    }
}

struct Rt {
    w: W,
    ensure: Result<bool, &'static str>,
    healthy: Result<bool, &'static str>,
}

impl Closable for Rt {
    fn close(&mut self) -> Result<(), TcError> {
        Ok(())
    }
    fn is_closed(&self) -> bool {
        false
    }
}

impl RoutingOps for Rt {
    fn ensure(&mut self) -> Result<bool, TcError> {
        self.w.borrow_mut().log.push("ensure routing".into());
        self.ensure.map_err(TcError::kernel)
    }
}

struct Dlv {
    name: &'static str,
    w: W,
    mtu: i32,
    configure_err: bool,
    repair: (bool, bool, Option<&'static str>),
    close_err: bool,
    closed: bool,
    private_generation: Option<u32>,
    healthy: Result<bool, &'static str>,
}

fn dlv(w: &W, name: &'static str) -> Dlv {
    Dlv {
        name,
        w: w.clone(),
        mtu: 1500,
        configure_err: false,
        repair: (false, false, None),
        close_err: false,
        closed: false,
        private_generation: None,
        healthy: Ok(true),
    }
}

impl Closable for Dlv {
    fn close(&mut self) -> Result<(), TcError> {
        self.w.borrow_mut().log.push(format!("close {}", self.name));
        if self.close_err {
            return Err(TcError::kernel("EBUSY"));
        }
        self.closed = true;
        Ok(())
    }
    fn is_closed(&self) -> bool {
        self.closed
    }
}

impl DeliveryOps for Dlv {
    fn reply_mtu(&self) -> i32 {
        self.mtu
    }
    fn set_reply_mtu(&mut self, mtu: i32) {
        self.mtu = mtu;
    }
    fn configure_isolated_peer(&mut self) -> Result<(), TcError> {
        self.w.borrow_mut().log.push(format!("configure {} mtu {}", self.name, self.mtu));
        if self.configure_err {
            return Err(TcError::kernel("synthetic configure failure"));
        }
        Ok(())
    }
    fn repair(&mut self) -> (bool, bool, Result<(), TcError>) {
        let (c, r, e) = self.repair;
        (c, r, e.map_or(Ok(()), |e| Err(TcError::kernel(e))))
    }
}

type Plane = StartedPlane<Backend, Rt, Dlv, Att>;

fn plane(w: &W, attachments: Vec<Att>) -> Plane {
    StartedPlane {
        parts: DataPlaneParts {
            backend: Some(Backend { w: w.clone(), fail_host: false, closed: false, rebuild: false, generation: 1 }),
            routing: Some(Rt { w: w.clone(), ensure: Ok(false), healthy: Ok(true) }),
            attachments,
            ..Default::default()
        },
        reply_mtu: 0,
        local_interface: String::new(),
        shared_interfaces: Vec::new(),
        host_addresses: Vec::new(),
    }
}

fn ops(w: &W) -> Ops {
    Ops {
        w: w.clone(),
        lookup_err: None,
        attach_fail: false,
        attached: BTreeMap::new(),
        clear_err: None,
        update_fail: Vec::new(),
        reset_err: false,
        namespace: false,
        mtu: Ok(1500),
        created_deliveries: Vec::new(),
    }
}

fn names(p: &Plane) -> Vec<(String, i32)> {
    p.parts.attachments.iter().map(|a| (a.name.clone(), a.index)).collect()
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

const IDX: i32 = 0x7f00;

#[path = "dataplane_health_tests.rs"]
mod health;

/// R1 (:20-27)
#[test]
fn closed_plane_is_refused() {
    let w = W::default();
    let mut p = plane(&w, vec![]);
    p.parts.closing = true;
    let e = reconcile(&mut p, &mut ops(&w), "wlan0", &[], &[]).unwrap_err();
    assert_eq!(e.message, "TC eBPF data plane is closed");
    assert_eq!(e.kind, TcErrorKind::Closed);
    p.parts.closing = false;
    p.parts.backend = None;
    assert!(reconcile(&mut p, &mut ops(&w), "wlan0", &[], &[]).is_err());
    assert!(log(&w).is_empty());
}

/// R2 (:28-30)
#[test]
fn retired_close_error_returns_first() {
    let w = W::default();
    link(&w, "wlan0", IDX);
    let mut p = plane(&w, vec![]);
    let mut stuck = att(&w, "old0", IDX + 1, LOCAL);
    stuck.fail_lock_close = true;
    p.parts.retired_attachments.push(stuck);
    let e = reconcile(&mut p, &mut ops(&w), "wlan0", &[], &[]).unwrap_err();
    assert_eq!(e.message, "synthetic lock release failure");
    assert_eq!(log(&w), vec!["close old0"], "nothing ran after the retired close");
    assert_eq!(p.parts.retired_attachments.len(), 1, "an unclosed retired attachment is kept");
}

/// R3 (tc_topology.go:47-87, tc_netlink.go:309-322)
#[test]
fn desired_state_roles_lookup_and_framing() {
    let mut links: BTreeMap<&str, LinkInfo> = BTreeMap::new();
    links.insert("wlan0", ether(3));
    links.insert("rmnet0", LinkInfo { index: 4, encap_type: "none".into(), hardware_addr_len: 0 });
    let lookup = |n: &str| Ok(links.get(n).cloned());
    let d = desired_tc_attachment_state("wlan0", &s(&["wlan0", "rmnet0", "gone0"]), lookup).unwrap();
    assert_eq!(d["wlan0"], AttachmentState { index: 3, framing: LinkFraming::Ethernet, role: BOTH });
    assert_eq!(d["rmnet0"], AttachmentState { index: 4, framing: LinkFraming::Raw, role: SHARED });
    assert!(!d.contains_key("gone0"), "a missing link is skipped");

    let e = desired_tc_attachment_state("wlan0", &[], |_| Err(TcError::kernel("EPERM"))).unwrap_err();
    assert_eq!(e.message, "find TC eBPF interface wlan0: EPERM");
    let odd = |_: &str| Ok(Some(LinkInfo { index: 5, encap_type: "infiniband".into(), hardware_addr_len: 20 }));
    let e = desired_tc_attachment_state("ib0", &[], odd).unwrap_err();
    assert_eq!(e.message, "TC eBPF interface ib0 has unsupported link encapsulation infiniband");
}

/// R4 (:214-228; TestOrderedTCAttachmentNamesLocalFirst / …WithoutLocalTarget)
#[test]
fn ordered_names_local_first() {
    let st = AttachmentState { index: 0, framing: LinkFraming::Ethernet, role: NONE };
    let d: Desired = [("wlan2", st), ("eth0", st), ("wlan0", st)].into_iter().map(|(n, s)| (n.into(), s)).collect();
    assert_eq!(ordered_tc_attachment_names("wlan0", &d), s(&["wlan0", "eth0", "wlan2"]));
    assert_eq!(ordered_tc_attachment_names("", &d), s(&["eth0", "wlan0", "wlan2"]));
    assert_eq!(ordered_tc_attachment_names("rmnet0", &d), s(&["eth0", "wlan0", "wlan2"]), "an unwanted local");
}

/// R5 (:242-280; TestRetainLocalAttachmentStates{KeepsAnIndexNobodyElseClaims,
/// DropsAnIndexAnotherInterfaceHolds, KeepsAResolvedInterface}, tc_dataplane_lock_test.go:692-756)
#[test]
fn retain_local_attachment_states_cases() {
    let w = W::default();
    let a = att(&w, "wlan0", 5, LOCAL);
    let st = |index, role| AttachmentState { index, framing: LinkFraming::Ethernet, role };

    let mut d: Desired = [("shared0".to_string(), st(6, SHARED))].into();
    retain_local_attachment_states("", &mut d, std::slice::from_ref(&a));
    assert_eq!(d["wlan0"], st(5, LOCAL), "kept at its own index");

    let mut d: Desired = [("shared0".to_string(), st(5, SHARED))].into();
    retain_local_attachment_states("", &mut d, std::slice::from_ref(&a));
    assert!(!d.contains_key("wlan0"), "another interface reports its index");
    assert_eq!(d["shared0"], st(5, SHARED));

    let mut d: Desired = [("wlan0".to_string(), st(7, SHARED))].into();
    retain_local_attachment_states("", &mut d, std::slice::from_ref(&a));
    assert_eq!(d["wlan0"], st(7, BOTH), "a resolved interface keeps the looked-up index and gains local");

    let mut d: Desired = Desired::new();
    retain_local_attachment_states("rmnet0", &mut d, std::slice::from_ref(&a));
    assert!(d.is_empty(), "only an empty local interface retains");
}

/// R6 (:35-47)
#[test]
fn namespace_reply_mtu_and_delivery_peer() {
    let w = W::default();
    link(&w, "wlan0", IDX);
    let mut p = plane(&w, vec![]);
    p.parts.delivery = Some(dlv(&w, "delivery"));
    let mut o = ops(&w);
    o.namespace = true;
    o.mtu = Ok(1400);
    reconcile(&mut p, &mut o, "wlan0", &[], &[]).unwrap();
    assert_eq!(p.reply_mtu, 1400);
    assert_eq!(p.parts.delivery.as_ref().unwrap().mtu, 1400);
    assert_eq!(log(&w)[..2], ["enter ns", "configure delivery mtu 1400"]);

    // unchanged MTU: no reconfigure
    w.borrow_mut().log.clear();
    reconcile(&mut p, &mut o, "wlan0", &[], &[]).unwrap();
    assert!(!log(&w).iter().any(|l| l.starts_with("configure")));

    // a failed reconfigure returns; the MTU is already recorded on the delivery (Go :41-42)
    o.mtu = Ok(1300);
    p.parts.delivery.as_mut().unwrap().configure_err = true;
    let e = reconcile(&mut p, &mut o, "wlan0", &[], &[]).unwrap_err();
    assert_eq!(e.message, "synthetic configure failure");
    assert_eq!(p.parts.delivery.as_ref().unwrap().mtu, 1300);
    assert_eq!(p.reply_mtu, 1400, "the plane's MTU is recorded only after the peer");

    o.mtu = Err("no route");
    assert_eq!(reconcile(&mut p, &mut o, "wlan0", &[], &[]).unwrap_err().message, "no route");
}

/// R7 (:55-59, 206)
#[test]
fn host_addresses_go_first() {
    let w = W::default();
    link(&w, "wlan0", IDX);
    let mut p = plane(&w, vec![]);
    let host = [IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))];
    reconcile(&mut p, &mut ops(&w), "wlan0", &[], &host).unwrap();
    let l = log(&w);
    assert!(l[0].starts_with("host [10.0.0.2]"), "{l:?}");
    assert_eq!(p.host_addresses, host);

    w.borrow_mut().log.clear();
    reconcile(&mut p, &mut ops(&w), "wlan0", &[], &host).unwrap();
    assert!(!log(&w).iter().any(|l| l.starts_with("host")), "unchanged host addresses are not sent");

    let mut p = plane(&w, vec![]);
    p.parts.backend.as_mut().unwrap().fail_host = true;
    let e = reconcile(&mut p, &mut ops(&w), "wlan0", &[], &host).unwrap_err();
    assert_eq!(e.message, "synthetic host failure");
    assert!(p.parts.attachments.is_empty());
}

/// R8 (:626-661; TestCloseStaleTCAttachmentsFreesReusedIndex, …KeepsAttachmentsAtTheirOwnIndex,
/// …ReleasesRenumberedInterface, tc_dataplane_lock_test.go:128-199)
#[test]
fn close_stale_attachments_cases() {
    let w = W::default();
    let st = |index| AttachmentState { index, framing: LinkFraming::Ethernet, role: NONE };

    // removed0 left; created0 has its index
    let mut v = vec![att(&w, "removed0", IDX + 1, NONE)];
    let mut cur: BTreeSet<String> = ["removed0".to_string()].into();
    let d: Desired = [("created0".to_string(), st(IDX + 1))].into();
    close_stale_tc_attachments(&mut v, &mut cur, &d).unwrap();
    assert!(!held(&w, IDX + 1) && v.is_empty() && cur.is_empty());

    // kept at its own index
    let mut v = vec![att(&w, "kept0", IDX + 2, NONE)];
    let mut cur: BTreeSet<String> = ["kept0".to_string()].into();
    let d: Desired = [("kept0".to_string(), st(IDX + 2))].into();
    close_stale_tc_attachments(&mut v, &mut cur, &d).unwrap();
    assert!(held(&w, IDX + 2) && v.len() == 1 && cur.len() == 1);

    // renumbered: still wanted by name, at another index
    let mut v = vec![att(&w, "renumbered0", IDX + 3, NONE)];
    let mut cur: BTreeSet<String> = ["renumbered0".to_string()].into();
    let d: Desired = [("renumbered0".to_string(), st(IDX + 4))].into();
    close_stale_tc_attachments(&mut v, &mut cur, &d).unwrap();
    assert!(!held(&w, IDX + 3) && v.is_empty() && cur.is_empty());

    // reframed, and a closing one (a partial close finishes even when wanted again)
    let mut a = att(&w, "rmnet0", IDX + 5, NONE);
    a.framing = LinkFraming::Raw;
    let mut b = att(&w, "half0", IDX + 6, NONE);
    b.closing = true;
    let mut v = vec![a, b];
    let mut cur: BTreeSet<String> = ["rmnet0".to_string(), "half0".to_string()].into();
    let d: Desired = [("rmnet0".to_string(), st(IDX + 5)), ("half0".to_string(), st(IDX + 6))].into();
    close_stale_tc_attachments(&mut v, &mut cur, &d).unwrap();
    assert!(v.is_empty());
    assert_eq!(log(&w)[log(&w).len() - 2..], ["close half0", "close rmnet0"], "sorted");

    // a failed close keeps it in both and reports
    let mut a = att(&w, "stuck0", IDX + 7, NONE);
    a.fail_lock_close = true;
    let mut v = vec![a];
    let mut cur: BTreeSet<String> = ["stuck0".to_string()].into();
    let e = close_stale_tc_attachments(&mut v, &mut cur, &Desired::new()).unwrap_err();
    assert_eq!(e.message, "synthetic lock release failure");
    assert!(v.len() == 1 && cur.len() == 1 && v[0].closing);
}

/// R8 through reconcile (:60-68; TestReconcileOrderReportsReleaseFailure, lock_test:585-635)
#[test]
fn release_failure_stops_before_any_attach() {
    let w = W::default();
    link(&w, "created4", IDX + 10);
    let mut stuck = att(&w, "stuck0", IDX + 10, NONE);
    stuck.fail_lock_close = true;
    let mut p = plane(&w, vec![stuck]);
    p.host_addresses = vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))];
    let host = [IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))];
    let e = reconcile(&mut p, &mut ops(&w), "created4", &[], &host).unwrap_err();
    assert_eq!(e.message, "synthetic lock release failure");
    let l = log(&w);
    assert!(!l.iter().any(|l| l.starts_with("attach")), "{l:?}");
    assert_eq!(l.last().unwrap(), "host [10.0.0.1]", "the host addresses are restored");
    assert_eq!(p.host_addresses, vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))]);
}

/// R9 (:153-169, 663-682; TestReconcileStagesLocalReplacementBeforeClosingPrevious,
/// lock_test:210-260)
#[test]
fn local_replacement_is_staged_before_the_previous_closes() {
    let w = W::default();
    link(&w, "rmnet_data0", IDX + 21);
    let mut p = plane(&w, vec![att(&w, "wlan0", IDX + 20, LOCAL)]);
    reconcile(&mut p, &mut ops(&w), "rmnet_data0", &[], &[]).unwrap();
    let l = log(&w);
    let attach = l.iter().position(|x| x.starts_with("attach rmnet_data0")).unwrap();
    assert!(l[attach].contains(&format!("{}", IDX + 20)), "previous was live during attach: {l:?}");
    assert!(l[attach + 1..].contains(&"close wlan0".to_string()), "closed after: {l:?}");
    assert!(!held(&w, IDX + 20));
    assert_eq!(names(&p), vec![("rmnet_data0".to_string(), IDX + 21)]);
    assert_eq!(p.local_interface, "rmnet_data0");

    // can_stage refuses: the replacement takes the old index
    let a = att(&w, "wlan9", IDX + 30, LOCAL);
    let st = |index, role| AttachmentState { index, framing: LinkFraming::Ethernet, role };
    let d: Desired = [("rmnet9".to_string(), st(IDX + 30, LOCAL))].into();
    assert!(!can_stage_tc_local_replacement(&a, &d));
    let d: Desired = [("rmnet9".to_string(), st(IDX + 31, LOCAL)), ("eth9".to_string(), st(IDX + 30, SHARED))].into();
    assert!(!can_stage_tc_local_replacement(&a, &d), "another interface reports the index");
    let d: Desired = [("rmnet9".to_string(), st(IDX + 31, LOCAL))].into();
    assert!(can_stage_tc_local_replacement(&a, &d));
    let d: Desired = [("eth9".to_string(), st(IDX + 31, SHARED))].into();
    assert!(!can_stage_tc_local_replacement(&a, &d), "no local replacement wanted");
    let shared = att(&w, "eth8", IDX + 32, SHARED);
    assert!(!can_stage_tc_local_replacement(&shared, &[("x".to_string(), st(1, LOCAL))].into()));
}

/// R9 / U1 (:672-680): whichever local entry Go's map yields first, the answer is "a local entry
/// is wanted and no wanted entry has the old index". Every order of every small wanted set.
#[test]
fn can_stage_does_not_depend_on_which_local_entry_is_first() {
    let w = W::default();
    let a = att(&w, "wlan0", 5, LOCAL);
    let roles = [NONE, LOCAL, SHARED, BOTH];
    let names = ["a0", "b0", "wlan0"];
    let mut checked = 0;
    // each of the three names: absent, or one of 4 roles at index 5 or 6
    for code in 0..9usize.pow(3) {
        let mut entries: Vec<(&str, AttachmentState)> = Vec::new();
        let mut c = code;
        for name in names {
            let k = c % 9;
            c /= 9;
            if k == 8 {
                continue;
            }
            let state =
                AttachmentState { index: 5 + (k / 4) as i32, framing: LinkFraming::Ethernet, role: roles[k % 4] };
            entries.push((name, state));
        }
        let expected = entries.iter().any(|(_, s)| s.role.local) && !entries.iter().any(|(_, s)| s.index == 5);
        // Go's loop for every choice of the first local entry
        for first in entries.iter().filter(|(_, s)| s.role.local) {
            let go = first.1.index != 5 && !entries.iter().any(|(n, s)| *n != first.0 && s.index == 5);
            assert_eq!(go, expected, "{entries:?} first {}", first.0);
        }
        let desired: Desired = entries.iter().map(|(n, s)| (n.to_string(), *s)).collect();
        assert_eq!(can_stage_tc_local_replacement(&a, &desired), expected, "{entries:?}");
        checked += 1;
    }
    assert_eq!(checked, 729);
}

/// R9 (TestReconcileKeepsLocalAttachmentWhenReplacementFails, lock_test:262-316)
#[test]
fn failed_replacement_keeps_the_local_attachment() {
    let w = W::default();
    link(&w, "rmnet_data1", IDX + 23);
    let mut p = plane(&w, vec![att(&w, "wlan0", IDX + 22, LOCAL)]);
    let mut o = ops(&w);
    o.attach_fail = true;
    let e = reconcile(&mut p, &mut o, "rmnet_data1", &[], &[]).unwrap_err();
    assert_eq!(e.message, "attach TC eBPF interface rmnet_data1: synthetic attach failure");
    assert!(held(&w, IDX + 22) && !held(&w, IDX + 23));
    assert_eq!(names(&p), vec![("wlan0".to_string(), IDX + 22)]);
    assert!(!p.parts.attachments[0].closing);
}

/// R10 (:94-104)
#[test]
fn healthy_unchanged_attachment_is_kept() {
    let w = W::default();
    link(&w, "wlan0", IDX + 40);
    let mut p = plane(&w, vec![att(&w, "wlan0", IDX + 40, LOCAL)]);
    reconcile(&mut p, &mut ops(&w), "wlan0", &[], &[]).unwrap();
    assert_eq!(log(&w), vec!["inspect wlan0"]);
    assert_eq!(names(&p), vec![("wlan0".to_string(), IDX + 40)]);
}

/// R11 (:96-110)
#[test]
fn missing_filter_is_repaired_in_place() {
    let w = W::default();
    link(&w, "wlan0", IDX + 41);
    let mut p = plane(&w, vec![att(&w, "wlan0", IDX + 41, LOCAL)]);
    let mut o = ops(&w);
    o.attached.insert("wlan0".into(), Ok(false));
    reconcile(&mut p, &mut o, "wlan0", &[], &[]).unwrap();
    assert_eq!(
        log(&w),
        vec!["inspect wlan0", "clear wlan0", "update wlan0 InterfaceRole { local: true, shared: false }"]
    );
    assert_eq!(names(&p).len(), 1);

    o.attached.insert("wlan0".into(), Err("EPERM"));
    let e = reconcile(&mut p, &mut o, "wlan0", &[], &[]).unwrap_err();
    assert_eq!(e.message, "inspect TC eBPF interface wlan0: EPERM");
    o.attached.insert("wlan0".into(), Ok(false));
    o.clear_err = Some("EPERM");
    let e = reconcile(&mut p, &mut o, "wlan0", &[], &[]).unwrap_err();
    assert_eq!(e.message, "inspect TC eBPF interface wlan0 for stale attachments: EPERM");
    assert_eq!(names(&p).len(), 1, "a failed inspect keeps the attachment");
}

/// R12 (:111-139; tc_dataplane.go:949-972)
#[test]
fn role_change_updates_in_place_and_restores_on_failure() {
    let w = W::default();
    link(&w, "wlan0", IDX + 42);
    let mut p = plane(&w, vec![att(&w, "wlan0", IDX + 42, LOCAL)]);
    reconcile(&mut p, &mut ops(&w), "wlan0", &s(&["wlan0"]), &[]).unwrap();
    assert_eq!(p.parts.attachments[0].role, BOTH);
    assert_eq!(p.shared_interfaces, s(&["wlan0"]));
    assert!(!log(&w).iter().any(|l| l.starts_with("inspect")), "a role change skips the health check");

    w.borrow_mut().log.clear();
    let mut o = ops(&w);
    o.update_fail = vec![LOCAL];
    let e = reconcile(&mut p, &mut o, "wlan0", &[], &[]).unwrap_err();
    assert_eq!(e.message, "update TC eBPF interface wlan0: synthetic update failure");
    assert_eq!(p.parts.attachments[0].role, BOTH, "restored");
    assert_eq!(p.shared_interfaces, s(&["wlan0"]), "nothing was committed");
    assert_eq!(
        log(&w),
        vec![
            "update wlan0 InterfaceRole { local: true, shared: false }",
            "reset wlan0",
            "update wlan0 InterfaceRole { local: true, shared: true }",
        ]
    );

    o.update_fail = vec![LOCAL, BOTH];
    o.reset_err = true;
    let e = reconcile(&mut p, &mut o, "wlan0", &[], &[]).unwrap_err();
    assert_eq!(
        e.message,
        "update TC eBPF interface wlan0: (synthetic update failure | reset TC eBPF interface wlan0: EBUSY | \
         restore TC eBPF interface wlan0: synthetic update failure)"
    );
    w.borrow_mut().log.clear();
    o.reset_err = false;
    o.update_fail = vec![LOCAL];
    let _ = reconcile(&mut p, &mut o, "wlan0", &[], &[]);
    assert_eq!(
        log(&w),
        vec![
            "update wlan0 InterfaceRole { local: true, shared: false }",
            "reset wlan0",
            "update wlan0 InterfaceRole { local: true, shared: true }",
        ]
    );
}

/// R13 (:140-152)
#[test]
fn new_interface_lock_and_attach_errors() {
    let w = W::default();
    link(&w, "eth0", IDX + 43);
    w.borrow_mut().locks.insert(IDX + 43); // another runtime holds it
    let mut p = plane(&w, vec![]);
    let e = reconcile(&mut p, &mut ops(&w), "", &s(&["eth0"]), &[]).unwrap_err();
    assert_eq!(e.message, "lock TC eBPF interface eth0: interface eth0 is already managed");
    w.borrow_mut().locks.clear();
    let mut o = ops(&w);
    o.attach_fail = true;
    let e = reconcile(&mut p, &mut o, "", &s(&["eth0"]), &[]).unwrap_err();
    assert_eq!(e.message, "attach TC eBPF interface eth0: synthetic attach failure");
    reconcile(&mut p, &mut ops(&w), "", &s(&["eth0"]), &[]).unwrap();
    assert_eq!(p.parts.attachments[0].role, SHARED);
    assert!(held(&w, IDX + 43));
}

/// R14 (:69-90)
#[test]
fn rollback_restores_roles_closes_created_and_host() {
    let w = W::default();
    link(&w, "wlan0", IDX + 50);
    link(&w, "eth0", IDX + 51);
    link(&w, "usb0", IDX + 52);
    let mut p = plane(&w, vec![att(&w, "wlan0", IDX + 50, LOCAL)]);
    let mut o = ops(&w);
    // wlan0 gains shared (updated), eth0 attaches (created), usb0 fails to lock
    w.borrow_mut().locks.insert(IDX + 52);
    let host = [IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9))];
    let e = reconcile(&mut p, &mut o, "wlan0", &s(&["wlan0", "eth0", "usb0"]), &host).unwrap_err();
    assert_eq!(e.message, "lock TC eBPF interface usb0: interface usb0 is already managed");
    let l = log(&w);
    let tail: Vec<&str> = l.iter().skip_while(|x| !x.starts_with("reset")).map(String::as_str).collect();
    assert_eq!(
        tail,
        ["reset wlan0", "update wlan0 InterfaceRole { local: true, shared: false }", "close eth0", "host []"]
    );
    assert_eq!(p.parts.attachments[0].role, LOCAL);
    assert_eq!(names(&p), vec![("wlan0".to_string(), IDX + 50)]);
    assert!(!held(&w, IDX + 51), "the created attachment was closed");
    assert!(p.host_addresses.is_empty());

    // a created attachment that does not close is retired
    let w = W::default();
    let mut a = att(&w, "eth0", IDX + 53, SHARED);
    a.fail_lock_close = true;
    let mut p = plane(&w, vec![]);
    let e = rollback(&mut p, &mut ops(&w), &BTreeMap::new(), vec![a], false, TcError::kernel("x"));
    assert_eq!(e.message, "(x | synthetic lock release failure)");
    assert_eq!(p.parts.retired_attachments.len(), 1);
}

/// R15 (:161-176)
#[test]
fn commit_records_order_and_names() {
    let w = W::default();
    link(&w, "wlan0", IDX + 60);
    link(&w, "eth0", IDX + 61);
    link(&w, "ap0", IDX + 62);
    let mut p = plane(&w, vec![]);
    reconcile(&mut p, &mut ops(&w), "wlan0", &s(&["eth0", "ap0"]), &[]).unwrap();
    assert_eq!(
        names(&p),
        vec![("wlan0".to_string(), IDX + 60), ("ap0".to_string(), IDX + 62), ("eth0".to_string(), IDX + 61)]
    );
    assert_eq!(p.local_interface, "wlan0");
    assert_eq!(p.shared_interfaces, s(&["eth0", "ap0"]), "as given, not sorted");
    // an empty local interface keeps the recorded one (the handoff retention)
    reconcile(&mut p, &mut ops(&w), "", &s(&["eth0"]), &[]).unwrap();
    assert_eq!(p.local_interface, "wlan0");
    assert_eq!(names(&p).len(), 2, "wlan0 retained, ap0 released");
}

/// R16 (TestReconcileOrderReleasesBeforeLockingAReusedIndex lock_test:318-373,
/// …ReleasesInterfaceThatIsNoLongerWanted :375-406)
#[test]
fn reused_index_and_removed_interface() {
    let w = W::default();
    link(&w, "created1", IDX + 4);
    let mut p = plane(&w, vec![att(&w, "removed1", IDX + 4, NONE)]);
    reconcile(&mut p, &mut ops(&w), "created1", &[], &[]).unwrap();
    assert_eq!(names(&p), vec![("created1".to_string(), IDX + 4)]);

    let w = W::default();
    let mut p = plane(&w, vec![att(&w, "removed2", IDX + 5, NONE)]);
    reconcile(&mut p, &mut ops(&w), "", &[], &[]).unwrap();
    assert!(p.parts.attachments.is_empty() && !held(&w, IDX + 5));
    assert!(!log(&w).iter().any(|l| l.starts_with("attach")));
}

/// R16 (TestReconcileOrderRenumberedInterfaceFreesItsOldIndex, lock_test:418-481)
#[test]
fn renumbered_interface_frees_its_old_index() {
    let w = W::default();
    link(&w, "wlan0", IDX + 7);
    link(&w, "newif", IDX + 6);
    let mut p = plane(&w, vec![att(&w, "wlan0", IDX + 6, NONE)]);
    reconcile(&mut p, &mut ops(&w), "wlan0", &s(&["newif"]), &[]).unwrap();
    let mut got = names(&p);
    got.sort();
    assert_eq!(got, vec![("newif".to_string(), IDX + 6), ("wlan0".to_string(), IDX + 7)]);
}

/// R16 (TestReconcileOrderRecoversAndClosesAfterAttachFailure, lock_test:483-583)
#[test]
fn recovers_after_attach_failure_and_close_frees_the_lock() {
    let w = W::default();
    link(&w, "created3", IDX + 8);
    let mut p = plane(&w, vec![att(&w, "removed3", IDX + 8, NONE)]);
    let mut o = ops(&w);
    o.attach_fail = true;
    let e = reconcile(&mut p, &mut o, "created3", &[], &[]).unwrap_err();
    assert!(e.message.contains("synthetic attach failure"));
    assert!(p.parts.attachments.is_empty(), "the released attachment is not reported");
    assert!(!held(&w, IDX + 8));
    o.attach_fail = false;
    reconcile(&mut p, &mut o, "created3", &[], &[]).unwrap();
    assert_eq!(names(&p), vec![("created3".to_string(), IDX + 8)]);
    assert!(held(&w, IDX + 8));
    assert_eq!(log(&w).iter().filter(|l| l.starts_with("attach")).count(), 2);
    p.parts.close(|f| f()).unwrap();
    assert!(p.parts.attachments.is_empty() && !held(&w, IDX + 8));
}

/// R16 (TestReconcileOrderRetainedLocalDoesNotBlockAReusedIndex, lock_test:637-690)
#[test]
fn retained_local_does_not_block_a_reused_index() {
    let w = W::default();
    link(&w, "shared0", IDX + 11);
    let mut p = plane(&w, vec![att(&w, "wlan0", IDX + 11, LOCAL)]);
    reconcile(&mut p, &mut ops(&w), "", &s(&["shared0"]), &[]).unwrap();
    assert_eq!(names(&p), vec![("shared0".to_string(), IDX + 11)]);
}

/// A fake of the clsact kernel queries.
#[derive(Default)]
struct Kq {
    link: Option<i32>,
    listed: BTreeSet<String>,
    list_err: Option<&'static str>,
    queries: Vec<String>,
}

impl TcLinkOps for Kq {
    type Filter = String;
    fn link_index(&mut self, _: &str) -> Result<i32, TcError> {
        self.link.ok_or_else(|| TcError::kernel("Link not found"))
    }
    fn ensure_clsact(&mut self, _: i32) -> Result<(), TcError> {
        Ok(())
    }
    fn attach_filter(&mut self, _: i32, spec: &crate::attach::FilterSpec) -> Result<String, TcError> {
        Ok(spec.name.clone())
    }
    fn detach_filter(&mut self, _: &String) -> Result<(), TcError> {
        Ok(())
    }
}

impl TcFilterQuery for Kq {
    fn link_lookup(&mut self, _: &str) -> Result<Option<LinkInfo>, TcError> {
        Ok(self.link.map(ether))
    }
    fn filter_attached(&mut self, _: i32, _: u32, name: &str, _: u16, _: u16) -> Result<bool, TcError> {
        self.queries.push(name.into());
        if let Some(e) = self.list_err {
            return Err(TcError::kernel(e));
        }
        Ok(self.listed.contains(name))
    }
}

fn clsact(role: InterfaceRole) -> InterfaceAttachment<String> {
    let mut a = InterfaceAttachment::new("wlan0", 7, 0, LinkFraming::Ethernet);
    a.attachment_type = Some(AttachmentType::Clsact);
    a.role = role;
    a.local = Some("sb_tc_local".into());
    a
}

/// R17 (:284-378, 445-448)
#[test]
fn clsact_filters_attached() {
    let id = |r| tc_slot_filter(0, 0, r).name;
    let all: BTreeSet<String> =
        [TcFilterRole::Local, TcFilterRole::LocalIcmp, TcFilterRole::Shared, TcFilterRole::SharedIcmp].map(id).into();
    let mut k = Kq { link: Some(7), listed: all.clone(), ..Default::default() };
    assert!(filters_attached(&mut k, &clsact(BOTH), 1, true).unwrap());
    assert_eq!(k.queries.len(), 4);

    k.listed.remove(&id(TcFilterRole::SharedIcmp));
    assert!(!filters_attached(&mut k, &clsact(BOTH), 1, true).unwrap());
    assert!(filters_attached(&mut k, &clsact(BOTH), 1, false).unwrap(), "ICMP filters only when enabled");

    let mut k = Kq { link: None, ..Default::default() };
    assert!(!filters_attached(&mut k, &clsact(LOCAL), 1, false).unwrap(), "link gone");
    let mut k = Kq { link: Some(8), listed: all.clone(), ..Default::default() };
    assert!(!filters_attached(&mut k, &clsact(LOCAL), 1, false).unwrap(), "renumbered");
    let mut k = Kq { link: Some(7), listed: all, ..Default::default() };
    let mut a = clsact(LOCAL);
    a.attachment_type = None;
    assert!(!filters_attached(&mut k, &a, 1, false).unwrap(), "not clsact");
    assert!(k.queries.is_empty());

    let mut k = Kq { link: Some(7), list_err: Some("EPERM"), ..Default::default() };
    let e = filters_attached(&mut k, &clsact(SHARED), 1, false).unwrap_err();
    assert_eq!(e.message, "inspect TC shared ingress filter on interface wlan0: EPERM");
    let e = filters_attached(&mut k, &clsact(LOCAL), 1, false).unwrap_err();
    assert_eq!(e.message, "inspect TC local egress filter on interface wlan0: EPERM");
}

/// R18 (:384-471)
#[test]
fn clsact_clear_stale() {
    let id = |r| tc_slot_filter(0, 0, r).name;
    let mut a = clsact(BOTH);
    a.shared = Some(id(TcFilterRole::Shared));
    let mut k = Kq { link: Some(7), listed: [id(TcFilterRole::Shared)].into(), ..Default::default() };
    clear_stale_attachments(&mut k, &mut a, 1, true).unwrap();
    assert!(a.local.is_none(), "not listed any more: forgotten");
    assert!(a.shared.is_some(), "listed: kept");
    assert_eq!(k.queries, vec![id(TcFilterRole::Local), id(TcFilterRole::Shared)], "unset ICMP slots need no query");

    let mut k = Kq { link: None, ..Default::default() };
    let mut a = clsact(LOCAL);
    clear_stale_attachments(&mut k, &mut a, 1, false).unwrap();
    assert!(a.local.is_some(), "a gone link clears nothing");
    let mut k = Kq { link: Some(7), list_err: Some("EPERM"), ..Default::default() };
    let e = clear_stale_attachments(&mut k, &mut a, 1, false).unwrap_err();
    assert_eq!(e.message, "inspect TC local egress filter on interface wlan0: EPERM");
}

/// R19 (tc_netlink.go:221-248)
#[test]
fn filter_listed_matches_handle_priority_name_direct_action() {
    use crate::netlink::{filter_listed, ListedFilter};
    let f = |name: &str, handle, priority, da| ListedFilter {
        ifindex: 7,
        parent: 0xFFFF_FFF3,
        handle,
        priority,
        kind: "bpf".into(),
        name: Some(name.into()),
        direct_action: da,
    };
    assert!(filter_listed(&[f("sb_tc_local", 0x10, 1, true)], "sb_tc_local", 0x10, 1));
    assert!(!filter_listed(&[f("sb_tc_local", 0x11, 1, true)], "sb_tc_local", 0x10, 1));
    assert!(!filter_listed(&[f("sb_tc_local", 0x10, 2, true)], "sb_tc_local", 0x10, 1));
    assert!(!filter_listed(&[f("sb_tc_other", 0x10, 1, true)], "sb_tc_local", 0x10, 1));
    assert!(!filter_listed(&[f("sb_tc_local", 0x10, 1, false)], "sb_tc_local", 0x10, 1));
    let mut u32f = f("sb_tc_local", 0x10, 1, true);
    u32f.kind = "u32".into();
    assert!(!filter_listed(&[u32f], "sb_tc_local", 0x10, 1));
}

/// R20 (:537-548)
#[test]
fn update_host_addresses_cases() {
    let w = W::default();
    let mut p = plane(&w, vec![]);
    update_host_addresses(&mut p, &[]).unwrap();
    assert!(log(&w).is_empty(), "unchanged");
    let host = [IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3))];
    p.parts.backend.as_mut().unwrap().fail_host = true;
    assert!(update_host_addresses(&mut p, &host).is_err());
    assert!(p.host_addresses.is_empty(), "a failed update keeps the old addresses");
    p.parts.backend.as_mut().unwrap().fail_host = false;
    update_host_addresses(&mut p, &host).unwrap();
    assert_eq!(p.host_addresses, host);
    // no backend: errBackendClosed, nothing recorded (internal/core/tc.go:1198-1201)
    p.parts.backend = None;
    let e = update_host_addresses(&mut p, &[]).unwrap_err();
    assert_eq!(e.kind, TcErrorKind::Closed);
    assert_eq!(p.host_addresses, host);
}

/// R21 (:550-604)
#[test]
fn repair_infrastructure_cases() {
    let w = W::default();
    // closed
    let mut p = plane(&w, vec![]);
    p.parts.closing = true;
    assert_eq!(repair_infrastructure(&mut p, &mut ops(&w)).1.unwrap_err().message, "TC eBPF data plane is closed");

    // no delivery: the routing result
    let mut p = plane(&w, vec![]);
    p.parts.routing.as_mut().unwrap().ensure = Ok(true);
    let (changed, r) = repair_infrastructure(&mut p, &mut ops(&w));
    assert!(changed && r.is_ok());
    assert_eq!(log(&w), vec!["enter ns", "ensure routing"]);

    // routing error joined with a delivery repair error; MTU refreshed first
    let mut p = plane(&w, vec![]);
    p.parts.routing.as_mut().unwrap().ensure = Err("rule gone");
    let mut d = dlv(&w, "delivery");
    d.repair = (true, false, Some("peer down"));
    p.parts.delivery = Some(d);
    let mut o = ops(&w);
    o.namespace = true;
    o.mtu = Ok(1280);
    let (changed, r) = repair_infrastructure(&mut p, &mut o);
    assert!(changed);
    assert_eq!(r.unwrap_err().message, "(rule gone | peer down)");
    assert_eq!((p.reply_mtu, p.parts.delivery.as_ref().unwrap().mtu), (1280, 1280));
    o.mtu = Err("no route");
    let (_, r) = repair_infrastructure(&mut p, &mut o);
    assert_eq!(r.unwrap_err().message, "(rule gone | no route)");

    // replace: a failed create is retired and caused
    let mut p = plane(&w, vec![]);
    let mut d = dlv(&w, "old");
    d.repair = (false, true, None);
    p.parts.delivery = Some(d);
    let mut o = ops(&w);
    o.created_deliveries.push((Some(dlv(&w, "half")), Err(TcError::kernel("EEXIST"))));
    let (changed, r) = repair_infrastructure(&mut p, &mut o);
    assert!(!changed);
    assert_eq!(r.unwrap_err().message, "restore TC eBPF delivery link: EEXIST");
    assert_eq!(p.parts.retired_deliveries.len(), 1);
    assert_eq!(p.parts.delivery.as_ref().unwrap().name, "old");

    // replace: the new one takes over, the old one is closed (or retired when it does not close)
    let mut p = plane(&w, vec![]);
    let mut d = dlv(&w, "old");
    d.repair = (false, true, None);
    d.close_err = true;
    p.parts.delivery = Some(d);
    let mut o = ops(&w);
    o.created_deliveries.push((Some(dlv(&w, "new")), Ok(())));
    let (changed, r) = repair_infrastructure(&mut p, &mut o);
    assert!(changed);
    assert_eq!(r.unwrap_err().message, "remove stale TC eBPF delivery link: EBUSY");
    assert_eq!(p.parts.delivery.as_ref().unwrap().name, "new");
    assert_eq!(p.parts.retired_deliveries[0].name, "old");
    p.parts.retired_deliveries[0].close_err = false;
    // the next repair closes the retired delivery first
    p.parts.delivery.as_mut().unwrap().repair = (false, false, None);
    let (changed, r) = repair_infrastructure(&mut p, &mut o);
    assert!(!changed && r.is_ok());
    assert!(p.parts.retired_deliveries.is_empty());

    // no routing: tc_routing.go:126-129, the delivery is still repaired
    let mut p = plane(&w, vec![]);
    p.parts.routing = None;
    let (_, r) = repair_infrastructure(&mut p, &mut ops(&w));
    assert_eq!(r.unwrap_err().message, "TC eBPF policy routing is unavailable");
    // a create that hands back no link with success leaves none and closes the old one (:588-596)
    let mut p = plane(&w, vec![]);
    let mut d = dlv(&w, "old2");
    d.repair = (false, true, None);
    p.parts.delivery = Some(d);
    let mut o = ops(&w);
    o.created_deliveries.push((None, Ok(())));
    let (changed, r) = repair_infrastructure(&mut p, &mut o);
    assert!(changed && r.is_ok());
    assert!(p.parts.delivery.is_none());
    assert!(log(&w).contains(&"close old2".to_string()));
}
