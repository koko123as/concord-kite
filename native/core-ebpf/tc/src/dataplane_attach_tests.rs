//! T1-T7 of [`super`] (sing-ebpf @57b271b `runtime/tc_dataplane.go` line numbers).

use super::*;
use crate::attach::{FilterSpec, RolePrograms};

#[derive(Default)]
struct Ops {
    index: i32,
    fail_clsact: bool,
    fail_attach: Option<&'static str>,
    fail_detach: Option<&'static str>,
    log: Vec<String>,
}

impl TcLinkOps for Ops {
    type Filter = String;
    fn link_index(&mut self, _: &str) -> Result<i32, TcError> {
        Ok(self.index)
    }
    fn ensure_clsact(&mut self, i: i32) -> Result<(), TcError> {
        if self.fail_clsact {
            return Err(TcError::kernel("operation not permitted"));
        }
        self.log.push(format!("clsact {i}"));
        Ok(())
    }
    fn attach_filter(&mut self, _: i32, spec: &FilterSpec) -> Result<String, TcError> {
        if self.fail_attach.is_some_and(|n| spec.name.contains(n)) {
            return Err(TcError::kernel("file exists"));
        }
        self.log.push(format!("attach {}", spec.name));
        Ok(spec.name.clone())
    }
    fn detach_filter(&mut self, f: &String) -> Result<(), TcError> {
        if self.fail_detach.is_some_and(|n| f.contains(n)) {
            return Err(TcError::kernel("device or resource busy"));
        }
        self.log.push(format!("detach {f}"));
        Ok(())
    }
}

#[derive(Debug)]
struct Lock {
    slot: usize,
    fail: bool,
    closed: bool,
}

impl InterfaceLock for Lock {
    fn slot(&self) -> usize {
        self.slot
    }
    fn close(&mut self) -> Result<(), TcError> {
        if self.fail {
            return Err(TcError::kernel("lock busy"));
        }
        self.closed = true;
        Ok(())
    }
}

fn lock(slot: usize) -> Option<Lock> {
    Some(Lock { slot, fail: false, closed: false })
}

const PROGRAMS: RolePrograms =
    RolePrograms { local_egress: 10, local_icmp: Some(11), shared_ingress: 12, shared_icmp: None };

fn state(local: bool, shared: bool, framing: LinkFraming) -> AttachmentState {
    AttachmentState { index: 7, framing, role: InterfaceRole { local, shared } }
}

/// T1 — tc_dataplane.go:284-303
#[test]
fn t1_roles_sorted() {
    let r = attachment_roles("wlan0", &["eth1".into(), "wlan0".into(), "ap0".into()]);
    let got: Vec<(&str, bool, bool)> = r.iter().map(|(n, r)| (n.as_str(), r.local, r.shared)).collect();
    assert_eq!(got, [("ap0", false, true), ("eth1", false, true), ("wlan0", true, true)]);
    assert!(attachment_roles("", &[]).is_empty());
}

/// T2 — :309-316: a missing shared-only interface is skipped, a missing local one is an error.
#[test]
fn t2_missing_interfaces() {
    let mut ops = Ops { index: 7, ..Default::default() };
    let mut attached = Vec::new();
    let (a, r) = attach_tc_interfaces::<_, Lock, ()>(
        &mut ops,
        "wlan0",
        &["eth9".into()],
        |n| Ok((n != "eth9").then_some(())),
        |ops, n, (), role| {
            attached.push(n.to_owned());
            attach_tc_interface_with_lock(
                ops,
                n,
                AttachmentState { index: 7, framing: LinkFraming::Raw, role },
                &PROGRAMS,
                false,
                1,
                lock(0),
                true,
            )
        },
    );
    assert!(r.is_ok());
    assert_eq!(attached, ["wlan0"]);
    assert_eq!(a.len(), 1);
    let (a, r) = attach_tc_interfaces::<_, Lock, ()>(&mut ops, "wlan0", &[], |_| Ok(None), |_, _, _, _| unreachable!());
    assert!(a.is_empty());
    assert_eq!(r.unwrap_err().message, "find TC eBPF interface wlan0: Link not found");
    let (_, r) = attach_tc_interfaces::<_, Lock, ()>(
        &mut ops,
        "",
        &["eth0".into()],
        |_| Err(TcError::kernel("EPERM")),
        |_, _, _, _| unreachable!(),
    );
    assert_eq!(r.unwrap_err().message, "find TC eBPF interface eth0: EPERM");
}

/// T3 — :304-325, 360-366, 1080-1086: the failed attach's cause, earlier attachments closed in
/// reverse order, only owners returned.
#[test]
fn t3_failure_closes_in_reverse() {
    let mut ops = Ops { index: 7, ..Default::default() };
    let (a, r) = attach_tc_interfaces::<_, Lock, ()>(
        &mut ops,
        "",
        &["a".into(), "b".into(), "c".into()],
        |_| Ok(Some(())),
        |ops, n, (), role| {
            if n == "c" {
                return (None, Err(TcError::kernel("boom")));
            }
            let slot = if n == "a" { 1 } else { 2 };
            attach_tc_interface_with_lock(
                ops,
                n,
                AttachmentState { index: 7, framing: LinkFraming::Ethernet, role },
                &PROGRAMS,
                false,
                1,
                lock(slot),
                true,
            )
        },
    );
    assert_eq!(r.unwrap_err().message, "attach TC eBPF interface c: boom");
    assert!(a.is_empty());
    let detaches: Vec<&String> = ops.log.iter().filter(|l| l.starts_with("detach")).collect();
    assert_eq!(detaches.len(), 2);
    assert!(detaches[0].contains("2") && detaches[1].contains("1"), "{detaches:?}");
    // a close that fails keeps the owner and joins its error
    let mut ops = Ops { index: 7, fail_detach: Some(""), ..Default::default() };
    let (a, r) = attach_tc_interfaces::<_, Lock, ()>(
        &mut ops,
        "",
        &["a".into(), "b".into()],
        |_| Ok(Some(())),
        |ops, n, (), role| {
            if n == "b" {
                return (None, Err(TcError::kernel("boom")));
            }
            attach_tc_interface_with_lock(
                ops,
                n,
                AttachmentState { index: 7, framing: LinkFraming::Ethernet, role },
                &PROGRAMS,
                false,
                1,
                lock(1),
                true,
            )
        },
    );
    assert_eq!(a.len(), 1);
    let m = r.unwrap_err().message;
    assert_eq!(m, "(attach TC eBPF interface b: boom | device or resource busy)");
}

/// T4 — :455-466
#[test]
fn t4_preconditions() {
    let mut ops = Ops { index: 8, ..Default::default() };
    let (a, r) = attach_tc_interface_with_lock(
        &mut ops,
        "eth0",
        state(true, false, LinkFraming::Raw),
        &PROGRAMS,
        false,
        1,
        lock(0),
        true,
    );
    assert!(a.is_none());
    assert_eq!(r.unwrap_err().message, "TC eBPF interface eth0 changed while attaching");
    let mut ops = Ops { index: 7, ..Default::default() };
    let (_, r) = attach_tc_interface_with_lock(
        &mut ops,
        "rmnet0",
        state(false, true, LinkFraming::Raw),
        &PROGRAMS,
        true,
        1,
        lock(0),
        true,
    );
    assert_eq!(r.unwrap_err().message, "shared source MAC policy requires Ethernet framing on interface rmnet0");
    let (a, r) = attach_tc_interface_with_lock::<_, Lock, _>(
        &mut ops,
        "eth0",
        state(true, false, LinkFraming::Raw),
        &PROGRAMS,
        false,
        1,
        None,
        false,
    );
    assert!(a.is_none());
    assert_eq!(r.unwrap_err().message, "TC eBPF interface lock is unavailable");
    assert!(ops.log.is_empty());
}

/// T5 — :491-546: clsact first, then local (+ICMP), shared; under the lock's slot.
#[test]
fn t5_clsact_order_and_causes() {
    let mut ops = Ops { index: 7, ..Default::default() };
    let (a, r) = attach_tc_interface_with_lock(
        &mut ops,
        "eth0",
        state(true, true, LinkFraming::Ethernet),
        &PROGRAMS,
        true,
        3,
        lock(2),
        true,
    );
    r.unwrap();
    let a = a.unwrap();
    assert_eq!(a.attachment.attachment_type, Some(AttachmentType::Clsact));
    assert_eq!(a.attachment.slot, 2);
    assert_eq!(a.attachment.role, InterfaceRole { local: true, shared: true });
    assert_eq!(ops.log[0], "clsact 7");
    assert_eq!(ops.log.len(), 4, "{:?}", ops.log); // local, local ICMP, shared (no shared ICMP program)
    let mut ops = Ops { index: 7, fail_clsact: true, ..Default::default() };
    let (a, r) = attach_tc_interface_with_lock(
        &mut ops,
        "eth0",
        state(true, false, LinkFraming::Raw),
        &PROGRAMS,
        false,
        1,
        lock(0),
        true,
    );
    assert!(a.is_none());
    assert_eq!(r.unwrap_err().message, "ensure TC clsact on interface eth0: operation not permitted");
    let mut ops = Ops { index: 7, fail_attach: Some(""), ..Default::default() };
    let (_, r) = attach_tc_interface_with_lock(
        &mut ops,
        "eth0",
        state(false, true, LinkFraming::Raw),
        &PROGRAMS,
        false,
        1,
        lock(0),
        true,
    );
    assert_eq!(r.unwrap_err().message, "attach TC shared ingress filter on interface eth0: file exists");
}

/// T6 — :986-1004: filters first (shared ICMP, shared, local ICMP, local), the lock only when
/// none is left.
#[test]
fn t6_close_order_and_lock() {
    let mut ops = Ops { index: 7, ..Default::default() };
    let (a, _) = attach_tc_interface_with_lock(
        &mut ops,
        "eth0",
        state(true, true, LinkFraming::Ethernet),
        &PROGRAMS,
        false,
        1,
        lock(0),
        true,
    );
    let mut a = a.unwrap();
    ops.log.clear();
    ops.fail_detach = Some("");
    assert!(a.close(&mut ops).is_err());
    assert!(!a.lock.as_ref().unwrap().closed, "the lock stays while a filter is attached");
    assert!(a.has_owned_resources());
    ops.fail_detach = None;
    a.close(&mut ops).unwrap();
    assert!(a.is_closed());
    assert!(a.lock.is_none());
    assert_eq!(ops.log.len(), 3);
    assert!(ops.log[0].starts_with("detach") && ops.log[2].starts_with("detach"));
    // a lock that does not close keeps the attachment owning it
    let mut ops = Ops { index: 7, ..Default::default() };
    let (a, _) = attach_tc_interface_with_lock(
        &mut ops,
        "eth0",
        state(true, false, LinkFraming::Raw),
        &PROGRAMS,
        false,
        1,
        Some(Lock { slot: 0, fail: true, closed: false }),
        true,
    );
    let mut a = a.unwrap();
    assert_eq!(a.close(&mut ops).unwrap_err().message, "lock busy");
    assert!(!a.is_closed());
}

/// T7 — :159-167 and TestRetiredTCCleanupQueuesAreBounded.
#[test]
fn t7_retired_queue_bounded() {
    let mut q = Vec::new();
    for i in 0..MAX_RETIRED_TC_RESOURCES * 4 {
        retain_retired(&mut q, i, |_| false);
    }
    assert_eq!(q.len(), MAX_RETIRED_TC_RESOURCES);
    assert_eq!(q[0], MAX_RETIRED_TC_RESOURCES * 3);
    retain_retired(&mut q, 999, |_| true);
    assert!(!q.contains(&999));
}
