//! clsact filter attach / detach for one interface, per role, with rollback.
//!
//! sing-ebpf `runtime/tc_dataplane.go::{updateTCInterfaceAttachmentWithOps,
//! tcInterfaceAttachment.{attachSlotFilter, closeFilters}, detachTCFilterOwnedWith}`: the local
//! role is the egress filter (and its ICMP echo-reply filter), the shared role the ingress one.
//! Filters this call added are detached again when a later step fails; filters of a role the
//! interface no longer has are detached last. The filter identity (parent, name, handle) is
//! `core-ebpf-config::tc_cleanup::tc_slot_filter(slot, 0, role)`, the same table `cleanup-tc`
//! matches stale filters by. TCX attachments (`updateTCXInterfaceAttachment`) are not ported (user
//! decision: TCX is not done): an interface recorded as `tcx` is refused here.

use core_ebpf_config::tc_cleanup::{tc_slot_filter, TcFilterRole};

use crate::error::join;
use crate::TcError;

/// What an attach needs to know about a filter (netlink `BpfFilter` attributes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterSpec {
    pub parent: u32,
    pub name: String,
    pub handle: u16,
    pub priority: u16,
    pub program_fd: i32,
}

/// The kernel side of an attachment; [`crate::netlink::NetlinkTcOps`] in production.
pub trait TcLinkOps {
    /// The record of an attached filter, enough to detach it.
    type Filter;
    /// `LinkByName(name).Attrs().Index`
    fn link_index(&mut self, name: &str) -> Result<i32, TcError>;
    /// ensureTCClsact
    fn ensure_clsact(&mut self, ifindex: i32) -> Result<(), TcError>;
    /// attachTCFilter: replaces a filter of the same program name, refuses a handle owned by
    /// another filter, adds a direct-action BPF filter for all protocols.
    fn attach_filter(&mut self, ifindex: i32, spec: &FilterSpec) -> Result<Self::Filter, TcError>;
    /// detachTCFilter: an already-gone filter (or qdisc) is not an error.
    fn detach_filter(&mut self, filter: &Self::Filter) -> Result<(), TcError>;
}

/// tcInterfaceRole
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct InterfaceRole {
    pub local: bool,
    pub shared: bool,
}

/// TCLinkFraming
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkFraming {
    Ethernet,
    Raw,
}

/// The program fds for the interface's framing (`LocalEgressProgramFD(framing)` …). The ICMP
/// echo-reply fds are present exactly when `ICMPEchoReplyEnabled()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RolePrograms {
    pub local_egress: i32,
    pub local_icmp: Option<i32>,
    pub shared_ingress: i32,
    pub shared_icmp: Option<i32>,
}

/// Where an attach reads its program descriptors from. Upstream reads each descriptor at the step
/// that attaches its filter (`rawTCBackend(backend).LocalEgressProgramFD(framing)` evaluated as the
/// `attachSlotFilter` argument, tc_dataplane.go:498-503, 522-527, 711-717, 737-743), and only for a
/// filter the role wants and the attachment does not hold yet; reading one marks the backend's
/// programs exposed (tc.go:1424-1435). So the attach asks for a descriptor only there, never up
/// front (review §96 / §101②).
pub trait ProgramFds {
    /// `backend.ICMPEchoReplyEnabled()` for this filter role (`LocalIcmp` / `SharedIcmp`): read
    /// without handing out a descriptor.
    fn icmp_echo_reply_enabled(&self, role: TcFilterRole) -> bool;
    /// The descriptor of the program for this filter role, -1 when unavailable. Called only right
    /// before that filter is attached.
    fn program_fd(&self, role: TcFilterRole) -> i32;
}

/// Fixed descriptors (tests): an ICMP filter role is enabled when its descriptor is present.
impl ProgramFds for RolePrograms {
    fn icmp_echo_reply_enabled(&self, role: TcFilterRole) -> bool {
        match role {
            TcFilterRole::LocalIcmp => self.local_icmp.is_some(),
            TcFilterRole::SharedIcmp => self.shared_icmp.is_some(),
            _ => false,
        }
    }
    fn program_fd(&self, role: TcFilterRole) -> i32 {
        match role {
            TcFilterRole::Local => self.local_egress,
            TcFilterRole::LocalIcmp => self.local_icmp.unwrap_or(-1),
            TcFilterRole::Shared => self.shared_ingress,
            TcFilterRole::SharedIcmp => self.shared_icmp.unwrap_or(-1),
            _ => -1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachmentType {
    Clsact,
    Tcx,
}

/// tcInterfaceAttachment (the clsact half).
#[derive(Debug)]
pub struct InterfaceAttachment<F> {
    pub interface_name: String,
    pub interface_index: i32,
    pub slot: usize,
    pub framing: LinkFraming,
    pub attachment_type: Option<AttachmentType>,
    pub role: InterfaceRole,
    pub local: Option<F>,
    pub local_icmp: Option<F>,
    pub shared: Option<F>,
    pub shared_icmp: Option<F>,
}

impl<F> InterfaceAttachment<F> {
    pub fn new(interface_name: impl Into<String>, interface_index: i32, slot: usize, framing: LinkFraming) -> Self {
        Self {
            interface_name: interface_name.into(),
            interface_index,
            slot,
            framing,
            attachment_type: None,
            role: InterfaceRole::default(),
            local: None,
            local_icmp: None,
            shared: None,
            shared_icmp: None,
        }
    }

    pub fn has_filters(&self) -> bool {
        self.local.is_some() || self.local_icmp.is_some() || self.shared.is_some() || self.shared_icmp.is_some()
    }
}

/// detachTCFilterOwnedWith: the slot is emptied only when the detach succeeded.
fn detach_owned<O: TcLinkOps + ?Sized>(ops: &mut O, slot: &mut Option<O::Filter>) -> Result<(), TcError> {
    if let Some(f) = slot.as_ref() {
        ops.detach_filter(f)?;
        *slot = None;
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum Slot {
    Local,
    LocalIcmp,
    Shared,
    SharedIcmp,
}

fn slot_mut<F>(a: &mut InterfaceAttachment<F>, s: Slot) -> &mut Option<F> {
    match s {
        Slot::Local => &mut a.local,
        Slot::LocalIcmp => &mut a.local_icmp,
        Slot::Shared => &mut a.shared,
        Slot::SharedIcmp => &mut a.shared_icmp,
    }
}

/// updateTCInterfaceAttachmentWithOps for a clsact interface.
pub fn update_interface_attachment<O: TcLinkOps + ?Sized, P: ProgramFds + ?Sized>(
    ops: &mut O,
    attachment: &mut InterfaceAttachment<O::Filter>,
    role: InterfaceRole,
    programs: &P,
    shared_source_mac_policy: bool,
    priority: u16,
) -> Result<(), TcError> {
    let name = attachment.interface_name.clone();
    let index = ops.link_index(&name)?;
    if index != attachment.interface_index {
        return Err(TcError::kernel(format!("TC eBPF interface {name} changed while updating")));
    }
    if role.shared && shared_source_mac_policy && attachment.framing != LinkFraming::Ethernet {
        return Err(TcError::invalid(format!(
            "shared source MAC policy requires Ethernet framing on interface {name}"
        )));
    }
    if attachment.attachment_type == Some(AttachmentType::Tcx) {
        // updateTCXInterfaceAttachment: not ported (TCX is not done, user decision)
        return Err(TcError::invalid(format!("TC eBPF TCX attachment on interface {name} is not supported yet")));
    }
    ops.ensure_clsact(index).map_err(|e| e.cause(format!("ensure TC clsact on interface {name}")))?;
    attachment.attachment_type = Some(AttachmentType::Clsact);

    // the filter, whether the role wants it, and the step's error context; the descriptor is read
    // in the loop, only when the filter is attached (ProgramFds)
    let steps: [(bool, Slot, TcFilterRole, &str); 4] = [
        (role.local, Slot::Local, TcFilterRole::Local, "attach TC local egress filter"),
        (
            role.local && programs.icmp_echo_reply_enabled(TcFilterRole::LocalIcmp),
            Slot::LocalIcmp,
            TcFilterRole::LocalIcmp,
            "attach icmp_echo_reply local reply filter",
        ),
        (role.shared, Slot::Shared, TcFilterRole::Shared, "attach TC shared ingress filter"),
        (
            role.shared && programs.icmp_echo_reply_enabled(TcFilterRole::SharedIcmp),
            Slot::SharedIcmp,
            TcFilterRole::SharedIcmp,
            "attach icmp_echo_reply shared reply filter",
        ),
    ];
    let mut added: Vec<Slot> = Vec::new();
    let rollback = |ops: &mut O, attachment: &mut InterfaceAttachment<O::Filter>, added: &[Slot], err: TcError| {
        // upstream order: shared ICMP, shared, local ICMP, local (reverse of the attach order)
        let mut errs = vec![Some(err)];
        for s in added.iter().rev() {
            errs.push(detach_owned(ops, slot_mut(attachment, *s)).err());
        }
        join(errs).expect("cause is present")
    };
    for (wanted, slot, filter_role, what) in steps {
        if !wanted || slot_mut(attachment, slot).is_some() {
            continue;
        }
        let fd = programs.program_fd(filter_role);
        if fd < 0 {
            let e = TcError::kernel("TC eBPF program is unavailable").cause(format!("{what} on interface {name}"));
            return Err(rollback(ops, attachment, &added, e));
        }
        let id = tc_slot_filter(attachment.slot, 0, filter_role);
        let spec = FilterSpec { parent: id.parent, name: id.name, handle: id.handle, priority, program_fd: fd };
        match ops.attach_filter(index, &spec) {
            Ok(f) => {
                *slot_mut(attachment, slot) = Some(f);
                added.push(slot);
            }
            Err(e) => return Err(rollback(ops, attachment, &added, e.cause(format!("{what} on interface {name}")))),
        }
    }
    let detaches: [(bool, Slot, &str); 4] = [
        (!role.shared, Slot::SharedIcmp, "detach icmp_echo_reply shared reply filter from interface"),
        (!role.shared, Slot::Shared, "detach TC shared ingress filter from interface"),
        (!role.local, Slot::LocalIcmp, "detach icmp_echo_reply local reply filter from interface"),
        (!role.local, Slot::Local, "detach TC local egress filter from interface"),
    ];
    for (unwanted, slot, what) in detaches {
        if !unwanted {
            continue;
        }
        if let Err(e) = detach_owned(ops, slot_mut(attachment, slot)) {
            return Err(rollback(ops, attachment, &added, e.cause(format!("{what} {name}"))));
        }
    }
    attachment.role = role;
    Ok(())
}

/// tcInterfaceAttachment.closeFilters: every filter, each failure kept, the rest still tried.
pub fn close_filters<O: TcLinkOps + ?Sized>(
    ops: &mut O,
    attachment: &mut InterfaceAttachment<O::Filter>,
) -> Result<(), TcError> {
    let errs = [Slot::SharedIcmp, Slot::Shared, Slot::LocalIcmp, Slot::Local]
        .map(|s| detach_owned(ops, slot_mut(attachment, s)).err());
    match join(errs) {
        Some(e) => Err(e),
        None => {
            attachment.role = InterfaceRole::default();
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_ebpf_config::tc_cleanup::{HANDLE_MIN_EGRESS, HANDLE_MIN_INGRESS};

    #[derive(Default)]
    struct Fake {
        index: i32,
        attached: Vec<(i32, FilterSpec)>,
        fail_attach: Option<&'static str>,
        fail_detach: Option<&'static str>,
        log: Vec<String>,
    }

    impl TcLinkOps for Fake {
        type Filter = String;
        fn link_index(&mut self, _: &str) -> Result<i32, TcError> {
            Ok(self.index)
        }
        fn ensure_clsact(&mut self, i: i32) -> Result<(), TcError> {
            self.log.push(format!("clsact {i}"));
            Ok(())
        }
        fn attach_filter(&mut self, i: i32, spec: &FilterSpec) -> Result<String, TcError> {
            if self.fail_attach.is_some_and(|n| spec.name.starts_with(n)) {
                return Err(TcError::kernel("EPERM"));
            }
            self.log.push(format!("attach {}", spec.name));
            self.attached.push((i, spec.clone()));
            Ok(spec.name.clone())
        }
        fn detach_filter(&mut self, f: &String) -> Result<(), TcError> {
            if self.fail_detach.is_some_and(|n| f.starts_with(n)) {
                return Err(TcError::kernel("EBUSY"));
            }
            self.log.push(format!("detach {f}"));
            self.attached.retain(|(_, s)| &s.name != f);
            Ok(())
        }
    }

    const PROGS: RolePrograms =
        RolePrograms { local_egress: 10, local_icmp: Some(11), shared_ingress: 12, shared_icmp: None };
    const LOCAL: InterfaceRole = InterfaceRole { local: true, shared: false };
    const BOTH: InterfaceRole = InterfaceRole { local: true, shared: true };
    const SHARED: InterfaceRole = InterfaceRole { local: false, shared: true };

    #[test]
    fn attaches_role_filters_with_slot_identities() {
        let mut ops = Fake { index: 7, ..Default::default() };
        let mut a = InterfaceAttachment::new("wlan0", 7, 0, LinkFraming::Ethernet);
        update_interface_attachment(&mut ops, &mut a, BOTH, &PROGS, false, 1).unwrap();
        assert_eq!(ops.log, ["clsact 7", "attach sb_tc_local", "attach sb_icmp_local", "attach sb_tc_shared"]);
        let local = &ops.attached[0].1;
        assert_eq!((local.parent, local.handle, local.priority, local.program_fd), (HANDLE_MIN_EGRESS, 0x5344, 1, 10));
        assert_eq!(ops.attached[2].1.parent, HANDLE_MIN_INGRESS);
        assert_eq!(a.role, BOTH);
        // slot 2 names / handles
        let mut ops2 = Fake { index: 3, ..Default::default() };
        let mut b = InterfaceAttachment::new("rmnet0", 3, 2, LinkFraming::Raw);
        update_interface_attachment(&mut ops2, &mut b, LOCAL, &PROGS, true, 5).unwrap();
        assert_eq!(ops2.attached[0].1.name, "sb_tc_local.2");
        assert_eq!(ops2.attached[0].1.handle, 0x7000 | 2 << 8);
    }

    #[test]
    fn role_change_detaches_the_dropped_role_and_keeps_existing_filters() {
        let mut ops = Fake { index: 7, ..Default::default() };
        let mut a = InterfaceAttachment::new("wlan0", 7, 0, LinkFraming::Ethernet);
        update_interface_attachment(&mut ops, &mut a, BOTH, &PROGS, false, 1).unwrap();
        ops.log.clear();
        update_interface_attachment(&mut ops, &mut a, SHARED, &PROGS, false, 1).unwrap();
        assert_eq!(ops.log, ["clsact 7", "detach sb_icmp_local", "detach sb_tc_local"]);
        assert!(a.local.is_none() && a.shared.is_some());
    }

    #[test]
    fn failed_attach_rolls_back_only_what_this_call_added() {
        let mut ops = Fake { index: 7, ..Default::default() };
        let mut a = InterfaceAttachment::new("wlan0", 7, 0, LinkFraming::Ethernet);
        update_interface_attachment(&mut ops, &mut a, LOCAL, &PROGS, false, 1).unwrap();
        ops.log.clear();
        let progs = RolePrograms { shared_icmp: Some(13), ..PROGS };
        ops.fail_attach = Some("sb_icmp_shared");
        let e = update_interface_attachment(&mut ops, &mut a, BOTH, &progs, false, 1).unwrap_err();
        assert_eq!(e.message, "attach icmp_echo_reply shared reply filter on interface wlan0: EPERM");
        assert_eq!(ops.log, ["clsact 7", "attach sb_tc_shared", "detach sb_tc_shared"]);
        assert!(a.local.is_some() && a.local_icmp.is_some() && a.shared.is_none());
        assert_eq!(a.role, LOCAL);
    }

    #[test]
    fn checks_before_touching_the_link() {
        let mut ops = Fake { index: 8, ..Default::default() };
        let mut a = InterfaceAttachment::new("wlan0", 7, 0, LinkFraming::Ethernet);
        assert_eq!(
            update_interface_attachment(&mut ops, &mut a, LOCAL, &PROGS, false, 1).unwrap_err().message,
            "TC eBPF interface wlan0 changed while updating"
        );
        let mut ops = Fake { index: 7, ..Default::default() };
        let mut r = InterfaceAttachment::new("rmnet0", 7, 0, LinkFraming::Raw);
        assert!(update_interface_attachment(&mut ops, &mut r, SHARED, &PROGS, true, 1).is_err());
        let bad = RolePrograms { local_egress: -1, ..PROGS };
        let e = update_interface_attachment(&mut ops, &mut a, LOCAL, &bad, false, 1).unwrap_err();
        assert_eq!(e.message, "attach TC local egress filter on interface wlan0: TC eBPF program is unavailable");
        assert!(ops.attached.is_empty());
    }

    #[test]
    fn close_keeps_failed_filters_and_reports() {
        let mut ops = Fake { index: 7, ..Default::default() };
        let mut a = InterfaceAttachment::new("wlan0", 7, 0, LinkFraming::Ethernet);
        update_interface_attachment(&mut ops, &mut a, BOTH, &PROGS, false, 1).unwrap();
        ops.fail_detach = Some("sb_tc_shared");
        assert_eq!(close_filters(&mut ops, &mut a).unwrap_err().message, "EBUSY");
        assert!(a.shared.is_some() && a.local.is_none());
        ops.fail_detach = None;
        close_filters(&mut ops, &mut a).unwrap();
        assert!(!a.has_filters());
    }

    /// Records which descriptors were asked for.
    struct Recording {
        icmp: bool,
        read: std::cell::RefCell<Vec<TcFilterRole>>,
    }

    impl ProgramFds for Recording {
        fn icmp_echo_reply_enabled(&self, _: TcFilterRole) -> bool {
            self.icmp
        }
        fn program_fd(&self, role: TcFilterRole) -> i32 {
            self.read.borrow_mut().push(role);
            20 + role as i32
        }
    }

    /// Review §96 / §101②: each descriptor is read only at the step that attaches its filter, as
    /// Go evaluates `rawTCBackend(backend).LocalEgressProgramFD(framing)` in the `attachSlotFilter`
    /// call (sing-ebpf runtime/tc_dataplane.go:671-680 checks first, 711-745 per filter).
    #[test]
    fn descriptors_are_read_only_for_the_filters_attached() {
        let rec = || Recording { icmp: true, read: Default::default() };
        // refused before any filter: nothing read
        let mut ops = Fake { index: 8, ..Default::default() };
        let mut a = InterfaceAttachment::new("wlan0", 7, 0, LinkFraming::Ethernet);
        let p = rec();
        assert!(update_interface_attachment(&mut ops, &mut a, BOTH, &p, false, 1).is_err());
        let mut r = InterfaceAttachment::new("rmnet0", 8, 0, LinkFraming::Raw);
        assert!(update_interface_attachment(&mut ops, &mut r, SHARED, &p, true, 1).is_err());
        assert!(p.read.borrow().is_empty());
        // local only: the local and local ICMP programs, in attach order, nothing shared
        let mut ops = Fake { index: 7, ..Default::default() };
        update_interface_attachment(&mut ops, &mut a, LOCAL, &p, false, 1).unwrap();
        assert_eq!(*p.read.borrow(), [TcFilterRole::Local, TcFilterRole::LocalIcmp]);
        assert_eq!(ops.attached[0].1.program_fd, 20);
        // filters already held are not asked for again; only the shared ones are new
        p.read.borrow_mut().clear();
        update_interface_attachment(&mut ops, &mut a, BOTH, &p, false, 1).unwrap();
        assert_eq!(*p.read.borrow(), [TcFilterRole::Shared, TcFilterRole::SharedIcmp]);
        // dropping a role and re-asserting the rest reads nothing
        p.read.borrow_mut().clear();
        update_interface_attachment(&mut ops, &mut a, SHARED, &p, false, 1).unwrap();
        assert!(p.read.borrow().is_empty());
        // a failed attach stops reading at the failed step
        let mut ops = Fake { index: 7, fail_attach: Some("sb_tc_local"), ..Default::default() };
        let mut b = InterfaceAttachment::new("wlan0", 7, 0, LinkFraming::Ethernet);
        let p = rec();
        assert!(update_interface_attachment(&mut ops, &mut b, BOTH, &p, false, 1).is_err());
        assert_eq!(*p.read.borrow(), [TcFilterRole::Local]);
    }
}
