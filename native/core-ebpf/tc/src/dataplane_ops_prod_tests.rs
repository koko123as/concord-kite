//! O1-O9 of [`super`] (sing-ebpf @57b271b). The netlink side is a fake for O3-O7 and O9 (no
//! clsact on the build kernel); O2 reads the real loopback link; O6 takes real abstract-socket
//! interface slots.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::*;
use crate::attach::{AttachmentType, InterfaceAttachment, ProgramFds};
use crate::dataplane_attach::InterfaceLock;
use crate::delivery_backend_prod::tests::{backend, prepared, Controls};
use core_ebpf_config::tc_cleanup::{tc_slot_filter, TcFilterRole};

fn programs() -> Vec<(&'static str, i32)> {
    vec![
        (kernel_name::TC_LOCAL_ETHERNET, 21),
        (kernel_name::TC_LOCAL_RAW_IP, 22),
        (kernel_name::TC_SHARED_ETHERNET, 23),
        (kernel_name::TC_SHARED_RAW_IP, 24),
    ]
}

fn tc_backend(programs: Vec<(&'static str, i32)>) -> Arc<TcBackend> {
    Arc::new(backend(&prepared(true, true), programs, None, &Controls::default()))
}

fn fds(b: &TcBackend, framing: LinkFraming) -> (i32, i32) {
    let p = BackendPrograms { backend: b, framing };
    (p.program_fd(TcFilterRole::Local), p.program_fd(TcFilterRole::Shared))
}

/// O1: tc.go:1269-1311, 1424-1435; tc_icmp_echo_reply.go:19-26
#[test]
fn o1_role_programs_follow_the_framing() {
    let b = tc_backend(programs());
    let _ = BackendPrograms { backend: &b, framing: LinkFraming::Ethernet };
    assert!(!b.programs_exposed(), "building the program source reads nothing");
    assert_eq!(fds(&b, LinkFraming::Ethernet), (21, 23));
    assert!(b.programs_exposed(), "handing out a descriptor marks the programs exposed (tc.go:1433)");
    assert_eq!(fds(&b, LinkFraming::Raw), (22, 24));
    // without the responder no ICMP echo-reply filters, and no descriptor for them
    // (tc_icmp_echo_reply.go:19-36; with it: backend_tests.rs IT2/IT3)
    let p = BackendPrograms { backend: &b, framing: LinkFraming::Raw };
    assert!(!p.icmp_echo_reply_enabled(TcFilterRole::LocalIcmp));
    assert!(!p.icmp_echo_reply_enabled(TcFilterRole::SharedIcmp));
    assert_eq!(p.program_fd(TcFilterRole::LocalIcmp), -1);
    // a program the object did not load is -1 and exposes nothing (tc.go:1429-1431)
    let partial = tc_backend(vec![(kernel_name::TC_LOCAL_ETHERNET, 21)]);
    assert_eq!(fds(&partial, LinkFraming::Raw), (-1, -1));
    assert!(!partial.programs_exposed());
    // a closed backend hands out no descriptor
    b.close().unwrap();
    assert_eq!(fds(&b, LinkFraming::Ethernet), (-1, -1));
}

/// O2: tc_dataplane.go:190-195, tc_netlink.go:301-307 over the real loopback link
#[test]
fn o2_link_by_name_reads_the_link() {
    let mut ops = ProdReconcileOps::new(tc_backend(programs()), None, false, 1);
    let lo = ops.link_by_name("lo").unwrap().expect("loopback");
    assert_eq!(lo.index, 1);
    assert_eq!(lo.encap_type, "loopback");
    assert_eq!(lo.hardware_addr_len, 6);
    assert_eq!(ops.link_by_name("sbnosuchlink0").unwrap(), None);
}

/// The netlink fake: links by name, listed filters per (index, parent), held slot filters.
#[derive(Default)]
struct Nl {
    links: BTreeMap<String, LinkInfo>,
    mtus: BTreeMap<String, i32>,
    listed: Vec<(i32, u32, String, u16, u16)>,
    attached: Vec<(i32, FilterSpec)>,
    detached: Vec<String>,
    fail_detach: Option<String>,
    fail_attach: Option<String>,
    reclaim_listed: Vec<i32>,
}

impl TcLinkOps for Nl {
    type Filter = AttachedFilter;
    fn link_index(&mut self, name: &str) -> Result<i32, TcError> {
        self.links.get(name).map(|l| l.index).ok_or_else(|| TcError::kernel("Link not found"))
    }
    fn ensure_clsact(&mut self, _: i32) -> Result<(), TcError> {
        Ok(())
    }
    fn attach_filter(&mut self, ifindex: i32, spec: &FilterSpec) -> Result<AttachedFilter, TcError> {
        if self.fail_attach.as_deref() == Some(spec.name.as_str()) {
            return Err(TcError::kernel("synthetic attach failure"));
        }
        self.attached.push((ifindex, spec.clone()));
        Ok(AttachedFilter {
            ifindex,
            parent: spec.parent,
            handle: spec.handle,
            priority: spec.priority,
            name: spec.name.clone(),
        })
    }
    fn detach_filter(&mut self, f: &AttachedFilter) -> Result<(), TcError> {
        if self.fail_detach.as_deref() == Some(f.name.as_str()) {
            return Err(TcError::kernel("EBUSY"));
        }
        self.detached.push(f.name.clone());
        Ok(())
    }
}

impl TcFilterQuery for Nl {
    fn link_lookup(&mut self, name: &str) -> Result<Option<LinkInfo>, TcError> {
        Ok(self.links.get(name).cloned())
    }
    fn filter_attached(&mut self, i: i32, p: u32, n: &str, h: u16, pr: u16) -> Result<bool, TcError> {
        Ok(self.listed.iter().any(|f| *f == (i, p, n.to_string(), h, pr)))
    }
}

impl ReclaimNetlink for Nl {
    fn link_exists(&mut self, _: i32) -> Result<bool, NetlinkError> {
        Ok(true)
    }
    fn filter_list(&mut self, index: i32, _: u32) -> Result<Vec<TcFilter>, NetlinkError> {
        self.reclaim_listed.push(index);
        Ok(Vec::new())
    }
    fn filter_del(&mut self, _: &TcFilter) -> Result<(), NetlinkError> {
        Ok(())
    }
}

impl ReconcileNetlink for Nl {
    fn link_mtu(&mut self, name: &str) -> Result<Option<i32>, TcError> {
        if name == "broken" {
            return Err(TcError::kernel("synthetic lookup failure"));
        }
        Ok(self.mtus.get(name).copied())
    }
}

fn ether(index: i32) -> LinkInfo {
    LinkInfo { index, encap_type: "ether".into(), hardware_addr_len: 6 }
}

fn ops(nl: Nl) -> ProdReconcileOps<Nl> {
    ProdReconcileOps {
        backend: tc_backend(programs()),
        namespace: None,
        shared_source_mac_policy: false,
        priority: 7,
        netlink: nl,
    }
}

fn attachment(index: i32, framing: LinkFraming, role: InterfaceRole) -> ProdAttachment {
    let mut a = InterfaceAttachment::new("eth9", index, 0, framing);
    a.role = role;
    a.attachment_type = Some(AttachmentType::Clsact);
    OwnedAttachment { attachment: a, lock: None, lock_owned: false, closing: false }
}

fn filter(role: TcFilterRole, ifindex: i32, priority: u16) -> AttachedFilter {
    let id = tc_slot_filter(0, 0, role);
    AttachedFilter { ifindex, parent: id.parent, handle: id.handle, priority, name: id.name }
}

const LOCAL: InterfaceRole = InterfaceRole { local: true, shared: false };
const SHARED: InterfaceRole = InterfaceRole { local: false, shared: true };

/// O3: tc_reconcile.go:284-378, 384-471
#[test]
fn o3_filter_inspection_uses_the_plane_priority_without_icmp() {
    let id = tc_slot_filter(0, 0, TcFilterRole::Local);
    let mut nl = Nl::default();
    nl.links.insert("eth9".into(), ether(5));
    nl.listed.push((5, id.parent, id.name.clone(), id.handle, 7));
    let mut o = ops(nl);
    let mut a = attachment(5, LinkFraming::Ethernet, LOCAL);
    a.attachment.local = Some(filter(TcFilterRole::Local, 5, 7));
    assert!(o.filters_attached(&a).unwrap());
    // another priority is not ours
    o.priority = 8;
    assert!(!o.filters_attached(&a).unwrap());
    o.clear_stale_attachments(&mut a).unwrap();
    assert!(a.attachment.local.is_none(), "an unlisted filter is forgotten");
    // non-clsact and renumbered attachments are not attached and are left alone
    o.priority = 7;
    let mut tcx = attachment(5, LinkFraming::Ethernet, LOCAL);
    tcx.attachment.attachment_type = None;
    tcx.attachment.local = Some(filter(TcFilterRole::Local, 5, 7));
    assert!(!o.filters_attached(&tcx).unwrap());
    let mut moved = attachment(6, LinkFraming::Ethernet, SHARED);
    moved.attachment.shared = Some(filter(TcFilterRole::Shared, 6, 7));
    assert!(!o.filters_attached(&moved).unwrap());
    o.clear_stale_attachments(&mut moved).unwrap();
    assert!(moved.attachment.shared.is_some());
}

/// O4: tc_dataplane.go:632-659, 661-788, 960-972
#[test]
fn o4_update_uses_the_framing_programs() {
    let mut nl = Nl::default();
    nl.links.insert("eth9".into(), ether(5));
    let mut o = ops(nl);
    let mut a = attachment(5, LinkFraming::Raw, LOCAL);
    a.attachment.local = Some(filter(TcFilterRole::Local, 5, 7));
    o.update_attachment(&mut a, SHARED).unwrap();
    let (ifindex, spec) = o.netlink.attached.last().cloned().unwrap();
    assert_eq!((ifindex, spec.program_fd, spec.priority), (5, 24, 7));
    assert_eq!(spec.name, tc_slot_filter(0, 0, TcFilterRole::Shared).name);
    assert_eq!(o.netlink.detached, vec![tc_slot_filter(0, 0, TcFilterRole::Local).name]);
    assert_eq!(a.attachment.role, SHARED);
    assert!(a.attachment.local.is_none() && a.attachment.shared.is_some());
    // restore to local on Ethernet framing picks the Ethernet local program
    let mut e = attachment(5, LinkFraming::Ethernet, InterfaceRole::default());
    o.update_attachment(&mut e, LOCAL).unwrap();
    assert_eq!(o.netlink.attached.last().unwrap().1.program_fd, 21);
    // the source-MAC policy refuses a shared role on raw-IP framing
    o.shared_source_mac_policy = true;
    let mut r = attachment(5, LinkFraming::Raw, InterfaceRole::default());
    assert!(o.update_attachment(&mut r, SHARED).is_err());
}

/// O5: tc_dataplane.go:949-958, 1006-1020
#[test]
fn o5_reset_detaches_everything_and_keeps_the_role() {
    let both = InterfaceRole { local: true, shared: true };
    let mut o = ops(Nl::default());
    let mut a = attachment(5, LinkFraming::Ethernet, both);
    a.attachment.local = Some(filter(TcFilterRole::Local, 5, 7));
    a.attachment.shared = Some(filter(TcFilterRole::Shared, 5, 7));
    o.reset_attachment(&mut a).unwrap();
    assert_eq!(
        o.netlink.detached,
        vec![tc_slot_filter(0, 0, TcFilterRole::Shared).name, tc_slot_filter(0, 0, TcFilterRole::Local).name]
    );
    assert!(!a.attachment.has_filters());
    assert_eq!(a.attachment.attachment_type, None);
    assert_eq!(a.attachment.role, both);
    // a failed detach keeps the type (and the filter)
    let mut b = attachment(5, LinkFraming::Ethernet, LOCAL);
    b.attachment.local = Some(filter(TcFilterRole::Local, 5, 7));
    o.netlink.fail_detach = Some(tc_slot_filter(0, 0, TcFilterRole::Local).name);
    assert_eq!(o.reset_attachment(&mut b).unwrap_err().message, "EBUSY");
    assert_eq!(b.attachment.attachment_type, Some(AttachmentType::Clsact));
    assert!(b.attachment.local.is_some());
    assert_eq!(b.attachment.role, LOCAL);
}

fn test_index() -> i32 {
    // an index no real interface has, different per test process
    1_000_000 + (std::process::id() as i32 % 1_000_000)
}

/// O6: tc_reconcile.go:140-146 (acquireTCInterfaceLock over real abstract-socket slots)
#[test]
fn o6_lock_is_the_interface_slot() {
    let index = test_index();
    let mut o = ops(Nl::default());
    let mut lock = o.acquire_lock("eth9", index).unwrap();
    assert_eq!(lock.slot(), 0);
    assert_eq!(o.netlink.reclaim_listed.first(), Some(&index), "stale slot filters reclaimed");
    // a second runtime instance takes the next slot
    let mut second = o.acquire_lock("eth9", index).unwrap();
    assert_eq!(second.slot(), 1);
    second.close().unwrap();
    lock.close().unwrap();
}

/// O7: tc_dataplane.go:197-216, 435-547
#[test]
fn o7_attach_with_the_plane_settings() {
    let index = test_index() + 1;
    let mut nl = Nl::default();
    nl.links.insert("eth9".into(), ether(index));
    let mut o = ops(nl);
    let lock = o.acquire_lock("eth9", index).unwrap();
    let state =
        AttachmentState { index, framing: LinkFraming::Ethernet, role: InterfaceRole { local: true, shared: true } };
    let mut a = o.attach("eth9", state, lock, true).unwrap_or_else(|(_, e)| panic!("{}", e.message));
    let fds: Vec<(i32, u16)> = o.netlink.attached.iter().map(|(_, s)| (s.program_fd, s.priority)).collect();
    assert_eq!(fds, vec![(21, 7), (23, 7)]);
    assert_eq!(a.attachment.attachment_type, Some(AttachmentType::Clsact));
    assert!(a.lock_owned && a.lock.is_some());
    // closing releases the slot, so a fresh lock is slot 0 again
    crate::dataplane_attach::OwnedAttachment::close(&mut a, &mut o.netlink).unwrap();
    let lock = o.acquire_lock("eth9", index).unwrap();
    assert_eq!(lock.slot(), 0);
    // a failed attach releases the lock it owned and hands nothing back
    o.netlink.fail_attach = Some(tc_slot_filter(0, 0, TcFilterRole::Shared).name);
    let (left, e) = o.attach("eth9", state, lock, true).err().unwrap();
    assert!(left.is_none());
    assert!(e.message.contains("synthetic attach failure"), "{}", e.message);
    let mut again = o.acquire_lock("eth9", index).unwrap();
    assert_eq!(again.slot(), 0);
    again.close().unwrap();
    // a renumbered interface is refused
    let lock = o.acquire_lock("eth9", index).unwrap();
    let moved = AttachmentState { index: index + 1, ..state };
    let (_, e) = o.attach("eth9", moved, lock, true).err().unwrap();
    assert_eq!(e.message, "TC eBPF interface eth9 changed while attaching");
}

/// O8: tc_isolated_delivery.go:49-54, tc_namespace.go:62-126
#[test]
fn o8_in_namespace() {
    let mut o = ops(Nl::default());
    assert!(!o.has_namespace());
    let caller = std::thread::current().id();
    let mut ran_on = None;
    o.in_namespace(&mut || {
        ran_on = Some(std::thread::current().id());
        Ok(())
    })
    .unwrap();
    assert_eq!(ran_on, Some(caller), "without a namespace the block runs in place");
    // a handle that is not a namespace: the switch fails with its errno text, the block does not run
    let n = TcNamespace::from_handle(std::fs::File::open("/dev/null").unwrap().into());
    o.namespace = Some(Arc::new(n));
    assert!(o.has_namespace());
    let mut ran = false;
    let e = o
        .in_namespace(&mut || {
            ran = true;
            Ok(())
        })
        .unwrap_err();
    assert!(!ran);
    assert_eq!(e.message, "invalid argument");
    // a closed namespace
    o.namespace.as_ref().unwrap().close().unwrap();
    let e = o.in_namespace(&mut || Ok(())).unwrap_err();
    assert_eq!(e.message, "file already closed");
}

/// O9: tc_isolated_delivery.go:26-47
#[test]
fn o9_reply_mtu_over_the_link_mtu() {
    let mut nl = Nl::default();
    nl.mtus.insert("wlan0".into(), 1400);
    nl.mtus.insert("rmnet0".into(), 1280);
    nl.mtus.insert("zero".into(), 0);
    let mut o = ops(nl);
    let shared = vec!["rmnet0".to_string(), "gone".to_string(), "zero".to_string()];
    assert_eq!(o.isolated_reply_mtu("wlan0", &shared).unwrap(), 1280);
    assert_eq!(o.isolated_reply_mtu("", &["gone".to_string()]).unwrap(), 1500);
    assert_eq!(o.isolated_reply_mtu("broken", &[]).unwrap_err().message, "synthetic lookup failure");
}

/// O8: what the production plane's namespace blocks capture is `Send` (the [`AssertSend`] safety
/// argument).
#[test]
fn production_parts_are_send() {
    fn send<T: Send>() {}
    send::<crate::routing::TcPolicyRouting<crate::routing_netlink::NetlinkRouting>>();
    send::<crate::delivery::OwnedDeliveryOf<crate::delivery_handles_prod::ProdDeliveryHandles>>();
    send::<ProdAttachment>();
}

/// O10 (review §96 / §101②): an update reads no descriptor up front — only the filter it attaches.
/// tc_dataplane.go:671-680 (checks before any descriptor), 711-745 (each descriptor read as the
/// `attachSlotFilter` argument, only for a missing filter of a wanted role); tc.go:1424-1435.
#[test]
fn o10_update_reads_descriptors_only_when_attaching() {
    let mut nl = Nl::default();
    nl.links.insert("eth9".into(), ether(5));
    let mut o = ops(nl);
    // every wanted filter already present: nothing attached, nothing exposed
    let mut held = attachment(5, LinkFraming::Ethernet, LOCAL);
    held.attachment.local = Some(filter(TcFilterRole::Local, 5, 7));
    o.update_attachment(&mut held, LOCAL).unwrap();
    assert!(o.netlink.attached.is_empty());
    assert!(!o.backend.programs_exposed(), "an update that attaches nothing reads no descriptor");
    // refused before any filter: renumbered interface, MAC policy on raw IP
    let mut moved = attachment(6, LinkFraming::Ethernet, InterfaceRole::default());
    assert!(o.update_attachment(&mut moved, LOCAL).is_err());
    o.shared_source_mac_policy = true;
    let mut raw = attachment(5, LinkFraming::Raw, InterfaceRole::default());
    assert!(o.update_attachment(&mut raw, SHARED).is_err());
    assert!(!o.backend.programs_exposed());
    // dropping a role detaches without reading a descriptor
    o.update_attachment(&mut held, InterfaceRole::default()).unwrap();
    assert!(!o.backend.programs_exposed());
    // the first filter attached reads its descriptor then
    o.shared_source_mac_policy = false;
    let mut fresh = attachment(5, LinkFraming::Ethernet, InterfaceRole::default());
    o.update_attachment(&mut fresh, LOCAL).unwrap();
    assert_eq!(o.netlink.attached.last().unwrap().1.program_fd, 21);
    assert!(o.backend.programs_exposed());
}

/// O10: the attach (`attachTCInterfaceWithLock`, tc_dataplane.go:455-466 checks, 491-546 the
/// per-filter descriptors) reads no descriptor when it is refused before its first filter, and a
/// local-only attach reads only the local program.
#[test]
fn o10_attach_reads_descriptors_only_when_attaching() {
    let index = test_index() + 2;
    let mut nl = Nl::default();
    nl.links.insert("eth9".into(), ether(index));
    let mut o = ops(nl);
    let lock = o.acquire_lock("eth9", index).unwrap();
    let state = AttachmentState { index: index + 1, framing: LinkFraming::Ethernet, role: LOCAL };
    let (_, e) = o.attach("eth9", state, lock, true).err().unwrap();
    assert_eq!(e.message, "TC eBPF interface eth9 changed while attaching");
    assert!(!o.backend.programs_exposed(), "a refused attach reads no descriptor");
    // a local-only attach on a backend with only the local program: succeeds without ever asking
    // for the shared one (an up-front read of both would still succeed, but would expose for the
    // shared program too; here the partial backend shows the local read is the only one)
    o.backend = tc_backend(vec![(kernel_name::TC_LOCAL_ETHERNET, 21)]);
    let lock = o.acquire_lock("eth9", index).unwrap();
    let state = AttachmentState { index, framing: LinkFraming::Ethernet, role: LOCAL };
    let mut a = o.attach("eth9", state, lock, true).unwrap_or_else(|(_, e)| panic!("{}", e.message));
    let fds: Vec<i32> = o.netlink.attached.iter().map(|(_, s)| s.program_fd).collect();
    assert_eq!(fds, vec![21]);
    assert!(o.backend.programs_exposed());
    crate::dataplane_attach::OwnedAttachment::close(&mut a, &mut o.netlink).unwrap();
}

/// O10: the start's `lockAndAttachInterface` (tc_dataplane.go:332-351) reads no descriptor itself:
/// a link of an unsupported framing, or one whose name is gone or renumbered by the time the
/// attach checks it under the lock (tc_dataplane.go:455-466), leaves the programs unexposed; a
/// successful attach exposes them through the filter it attached. The link is the one the caller
/// found (A5: no second lookup).
#[test]
fn o10_lock_and_attach_reads_descriptors_only_when_attaching() {
    use crate::dataplane_prod::lock_and_attach;
    let index = test_index() + 3;
    let b = tc_backend(programs());
    let mut nl = Nl::default();
    let odd = LinkInfo { index, encap_type: "infiniband".into(), hardware_addr_len: 20 };
    let (none, r) = lock_and_attach(&mut nl, &b, false, 7, "tun9", &odd, LOCAL);
    assert!(none.is_none());
    assert!(r.unwrap_err().message.contains("unsupported link encapsulation infiniband"));
    assert!(!b.programs_exposed(), "an unsupported link reads no descriptor");
    // the name is gone by the time the attach checks it under the lock
    let raw = LinkInfo { index, encap_type: "none".into(), hardware_addr_len: 0 };
    let (gone, r) = lock_and_attach(&mut nl, &b, false, 7, "rmnet9", &raw, SHARED);
    assert!(gone.is_none(), "the owned lock is released");
    assert!(r.is_err());
    assert!(!b.programs_exposed(), "a vanished link reads no descriptor");
    // shared role + MAC policy on a raw-IP link is refused before any filter
    nl.links.insert("rmnet9".into(), raw.clone());
    let (left, r) = lock_and_attach(&mut nl, &b, true, 7, "rmnet9", &raw, SHARED);
    assert!(left.is_none(), "the owned lock is released");
    assert!(r.is_err());
    assert!(!b.programs_exposed(), "a refused attach reads no descriptor");
    assert!(nl.attached.is_empty());
    // a shared-only attach reads the shared program only
    let (a, r) = lock_and_attach(&mut nl, &b, false, 7, "rmnet9", &raw, SHARED);
    r.unwrap();
    let fds: Vec<i32> = nl.attached.iter().map(|(_, s)| s.program_fd).collect();
    assert_eq!(fds, vec![24]);
    assert!(b.programs_exposed());
    crate::dataplane_attach::OwnedAttachment::close(&mut a.unwrap(), &mut nl).unwrap();
}
