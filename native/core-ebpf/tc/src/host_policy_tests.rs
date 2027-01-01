//! HA1-HA7 of [`super`] (sing-ebpf @57b271b `internal/core/policy_runtime.go`, `tc.go`).

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use super::*;
use crate::backend::{LoadedTc, TcBackend, TcObjects};
use crate::control::ControlWriter;
use crate::error::KernelError;
use crate::TcError;
use core_ebpf_abi::tc::{flag, TcBypassPolicy, TcControl};

#[derive(Default)]
pub(crate) struct HostState {
    pub v4: BTreeSet<Vec<u8>>,
    pub v6: BTreeSet<Vec<u8>>,
    pub log: Vec<String>,
    /// (op, family, key) → errno, every time
    pub fail: Vec<(&'static str, bool, Vec<u8>, i32)>,
}

/// The two host maps in memory, shared with the test that made them.
#[derive(Clone, Default)]
pub(crate) struct FakeHost(pub Arc<Mutex<HostState>>);

impl FakeHost {
    fn failing(&self, op: &'static str, ipv6: bool, key: &[u8]) -> Option<Errno> {
        let s = self.0.lock().unwrap();
        s.fail.iter().find(|(o, f, k, _)| *o == op && *f == ipv6 && k == key).map(|(.., e)| Errno(*e))
    }
    fn fail(&self, op: &'static str, ipv6: bool, key: &[u8], errno: i32) {
        self.0.lock().unwrap().fail.push((op, ipv6, key.to_vec(), errno));
    }
    fn v4(&self) -> Vec<Vec<u8>> {
        self.0.lock().unwrap().v4.iter().cloned().collect()
    }
    fn v6(&self) -> Vec<Vec<u8>> {
        self.0.lock().unwrap().v6.iter().cloned().collect()
    }
    fn log(&self) -> Vec<String> {
        self.0.lock().unwrap().log.clone()
    }
}

impl HostAddressMaps for FakeHost {
    fn update(&mut self, ipv6: bool, key: &[u8]) -> Result<(), Errno> {
        self.0.lock().unwrap().log.push(format!("update {}{key:?}", if ipv6 { "6" } else { "4" }));
        if let Some(e) = self.failing("update", ipv6, key) {
            return Err(e);
        }
        let mut s = self.0.lock().unwrap();
        if ipv6 { &mut s.v6 } else { &mut s.v4 }.insert(key.to_vec());
        Ok(())
    }
    fn delete(&mut self, ipv6: bool, key: &[u8]) -> Result<(), Errno> {
        self.0.lock().unwrap().log.push(format!("delete {}{key:?}", if ipv6 { "6" } else { "4" }));
        if let Some(e) = self.failing("delete", ipv6, key) {
            return Err(e);
        }
        let mut s = self.0.lock().unwrap();
        if !if ipv6 { &mut s.v6 } else { &mut s.v4 }.remove(key) {
            return Err(Errno(libc::ENOENT));
        }
        Ok(())
    }
}

const A: [u8; 4] = [10, 0, 0, 1];
const B: [u8; 4] = [10, 0, 0, 2];
const C: [u8; 4] = [10, 0, 0, 3];
const D: [u8; 4] = [10, 0, 0, 4];
const X: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

fn seeded(v4: &[[u8; 4]]) -> FakeHost {
    let h = FakeHost::default();
    h.0.lock().unwrap().v4 = v4.iter().map(|k| k.to_vec()).collect();
    h
}

/// HA1: policy_runtime.go:365-388
#[test]
fn ha1_diff_adds_then_deletes_and_leaves_unchanged_keys() {
    let mut h = seeded(&[A, B]);
    replace_host_address_map(&mut h, false, &[A, B], &[B, C, D]).unwrap();
    assert_eq!(h.log(), vec!["update 4[10, 0, 0, 3]", "update 4[10, 0, 0, 4]", "delete 4[10, 0, 0, 1]"]);
    assert_eq!(h.v4(), vec![B.to_vec(), C.to_vec(), D.to_vec()]);
}

/// HA2: policy_runtime.go:389-396; the first-add case is the E.Cause(nil) divergence
#[test]
fn ha2_first_add_failure_has_no_rollback_mark() {
    let mut h = seeded(&[]);
    h.fail("update", false, &A, libc::EPERM);
    let e = replace_host_address_map(&mut h, false, &[], &[A, B]).unwrap_err();
    assert_eq!(
        e,
        HostPolicyError { message: "update: operation not permitted".into(), rollback_failed: false, parts: vec![] }
    );
}

/// HA2: policy_runtime.go:389-396, map.go:455-460
#[test]
fn ha2_failed_add_rolls_back_the_added_keys() {
    let mut h = seeded(&[]);
    h.fail("update", false, &C, libc::E2BIG);
    let e = replace_host_address_map(&mut h, false, &[], &[A, B, C]).unwrap_err();
    assert_eq!(e.message, "update: key too big for map: argument list too long");
    assert!(!e.rollback_failed);
    assert!(h.v4().is_empty(), "A and B deleted again");
    // the rollback failing too
    let mut h = seeded(&[]);
    h.fail("update", false, &C, libc::EPERM);
    h.fail("delete", false, &A, libc::EBUSY);
    h.fail("delete", false, &B, libc::EIO);
    let e = replace_host_address_map(&mut h, false, &[], &[A, B, C]).unwrap_err();
    assert_eq!(
        e.message,
        "update: operation not permitted\nrollback added host addresses: \
         (delete: device or resource busy | delete: input/output error)"
    );
    assert!(e.rollback_failed);
}

/// HA3: policy_runtime.go:397-408
#[test]
fn ha3_delete_failure_rollback_ok() {
    // an already-gone key is fine
    let mut h = seeded(&[B]);
    replace_host_address_map(&mut h, false, &[A, B], &[B]).unwrap();
    assert_eq!(h.v4(), vec![B.to_vec()]);
    // A deleted, B fails: A re-added, the added C deleted
    let mut h = seeded(&[A, B]);
    h.fail("delete", false, &B, libc::EPERM);
    let e = replace_host_address_map(&mut h, false, &[A, B], &[C]).unwrap_err();
    assert_eq!(
        e,
        HostPolicyError { message: "delete: operation not permitted".into(), rollback_failed: false, parts: vec![] }
    );
    assert_eq!(h.v4(), vec![A.to_vec(), B.to_vec()]);
}

/// HA3: policy_runtime.go:397-408, map.go:455-460
#[test]
fn ha3_delete_failure_rollback_failed() {
    let mut h = seeded(&[A, B]);
    h.fail("delete", false, &B, libc::EPERM);
    h.fail("update", false, &A, libc::ENOMEM);
    let e = replace_host_address_map(&mut h, false, &[A, B], &[C]).unwrap_err();
    assert_eq!(
        e.message,
        "delete: operation not permitted\nrollback host address update: update: cannot allocate memory"
    );
    assert!(e.rollback_failed);
}

/// HA4: policy_runtime.go:342-363, map.go:462-465
#[test]
fn ha4_policy_ipv4_then_ipv6_with_ipv4_rollback() {
    // IPv4 fails: caused, IPv6 untouched
    let mut h = seeded(&[]);
    h.fail("update", false, &A, libc::EPERM);
    let e = replace_host_address_policy(&mut h, &[], &[], &[A], &[X]).unwrap_err();
    assert_eq!(e.message, "update TC eBPF IPv4 host addresses: update: operation not permitted");
    assert!(h.v6().is_empty());
    // IPv6 fails: IPv4 put back
    let mut h = seeded(&[A]);
    h.fail("update", true, &X, libc::EPERM);
    let e = replace_host_address_policy(&mut h, &[A], &[], &[B], &[X]).unwrap_err();
    assert_eq!(
        e,
        HostPolicyError {
            message: "update TC eBPF IPv6 host addresses: update: operation not permitted".into(),
            rollback_failed: false,
            parts: vec![]
        }
    );
    assert_eq!(h.v4(), vec![A.to_vec()]);
    // and that rollback fails
    let mut h = seeded(&[A]);
    h.fail("update", true, &X, libc::EPERM);
    h.fail("update", false, &A, libc::EIO);
    let e = replace_host_address_policy(&mut h, &[A], &[], &[B], &[X]).unwrap_err();
    assert_eq!(
        e.message,
        "update TC eBPF IPv6 host addresses: update: operation not permitted\n\
         rollback TC eBPF IPv4 host addresses: update: input/output error"
    );
    assert!(e.rollback_failed);
    // a map's own failed rollback keeps its mark through the cause
    let mut h = seeded(&[]);
    h.fail("update", false, &B, libc::EPERM);
    h.fail("delete", false, &A, libc::EBUSY);
    let e = replace_host_address_policy(&mut h, &[], &[], &[A, B], &[]).unwrap_err();
    assert!(e.message.starts_with("update TC eBPF IPv4 host addresses: update: operation not permitted\n"));
    assert!(e.rollback_failed);
}

// ---- the backend (HA5-HA7) ----

#[derive(Clone, Default)]
/// Records the control writes; `.1` fails every write, `.2` the next N.
struct Writer(Arc<Mutex<(Vec<TcControl>, bool, usize)>>);

impl ControlWriter for Writer {
    fn write_bypass_policy(&mut self, _: &TcBypassPolicy) -> Result<(), KernelError> {
        Ok(())
    }
    fn write_control(&mut self, control: &TcControl) -> Result<(), KernelError> {
        let mut g = self.0.lock().unwrap();
        if g.1 {
            return Err(KernelError::errno(libc::EIO));
        }
        if g.2 > 0 {
            g.2 -= 1;
            return Err(KernelError::errno(libc::EIO));
        }
        g.0.push(*control);
        Ok(())
    }
}

impl Writer {
    fn last(&self) -> TcControl {
        *self.0.lock().unwrap().0.last().unwrap()
    }
    fn set_fail(&self, fail: bool) {
        self.0.lock().unwrap().1 = fail;
    }
    fn fail_next(&self, n: usize) {
        self.0.lock().unwrap().2 = n;
    }
}

struct Nop;

impl TcObjects for Nop {
    fn close(&mut self, _: bool, _: bool) -> Result<(), TcError> {
        Ok(())
    }
}

fn backend(h: &FakeHost, w: &Writer) -> TcBackend {
    use crate::assignment_store::tests::FakeMap;
    let loaded = LoadedTc {
        objects: Box::new(Nop),
        control_maps: Box::new(w.clone()),
        assignment: Box::new(FakeMap::new()),
        udp_lookup: Box::new(FakeMap::new()),
        claim: None,
        returns: None,
        return_fragments: None,
        peer_redirect_available: false,
        shared_redirect: Default::default(),
        tcp_listener_map: true,
        udp_listener_map: true,
        self_map_external: false,
        self_storage_external: false,
        host_addresses: Box::new(h.clone()),
        listener_sockets: None,
    };
    let prepared = crate::delivery_backend_prod::tests::prepared(true, false);
    TcBackend::assemble(&prepared, loaded, || Ok(())).unwrap()
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// HA5: tc.go:1198-1227
#[test]
fn ha5_capacity_state_and_replace_errors() {
    let (h, w) = (FakeHost::default(), Writer::default());
    let b = backend(&h, &w);
    let many: Vec<IpAddr> = (0..=4096u32).map(|i| IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + i))).collect();
    let e = b.update_host_addresses(&many).unwrap_err();
    assert_eq!(e.message, "TC eBPF host address policy exceeds map capacity");
    assert!(h.log().is_empty());
    // a plain failure is returned as it is
    h.fail("update", false, &A, libc::EPERM);
    let e = b.update_host_addresses(&[ip("10.0.0.1")]).unwrap_err();
    assert_eq!(e.message, "update TC eBPF IPv4 host addresses: update: operation not permitted");
    assert!(!b.requires_rebuild());
    // a failed rollback invalidates
    h.0.lock().unwrap().fail.clear();
    b.update_host_addresses(&[ip("10.0.0.1")]).unwrap();
    h.fail("update", true, &X, libc::EPERM);
    h.fail("update", false, &A, libc::EIO);
    let e = b.update_host_addresses(&[ip("10.0.0.2"), ip("2001:db8::1")]).unwrap_err();
    assert!(e.message.contains("rollback TC eBPF IPv4 host addresses"), "{}", e.message);
    assert!(e.message.contains("TC backend requires rebuild after failed host address policy rollback"));
    assert!(b.requires_rebuild());
    assert_eq!(w.last().enabled, 0);
    // a rebuild-required backend refuses
    let e = b.update_host_addresses(&[]).unwrap_err();
    assert!(e.message.contains("requires rebuild"), "{}", e.message);
    // a closed backend refuses
    let (h, w) = (FakeHost::default(), Writer::default());
    let b = backend(&h, &w);
    b.close().unwrap();
    assert_eq!(b.update_host_addresses(&[ip("10.0.0.1")]).unwrap_err().message, TcError::closed().message);
    assert!(h.log().is_empty());
}

/// HA6: tc.go:1228-1244 (also compileHostAddresses: IPv4-mapped unmapped, deduplicated)
#[test]
fn ha6_records_and_sets_the_host_flags() {
    let (h, w) = (FakeHost::default(), Writer::default());
    let b = backend(&h, &w);
    b.update_host_addresses(&[ip("10.0.0.2"), ip("::ffff:10.0.0.1"), ip("10.0.0.2"), ip("2001:db8::1")]).unwrap();
    assert_eq!(h.v4(), vec![A.to_vec(), B.to_vec()]);
    assert_eq!(h.v6(), vec![X.to_vec()]);
    let f = w.last().flags;
    assert!(f & flag::HOST_IPV4 != 0 && f & flag::HOST_IPV6 != 0);
    // the next update diffs against the recorded lists
    b.update_host_addresses(&[ip("10.0.0.1")]).unwrap();
    assert_eq!(h.v4(), vec![A.to_vec()]);
    assert!(h.v6().is_empty());
    let f = w.last().flags;
    assert!(f & flag::HOST_IPV4 != 0 && f & flag::HOST_IPV6 == 0);
    assert!(h.log().ends_with(&["delete 4[10, 0, 0, 2]".to_string(), format!("delete 6{X:?}")]));
    b.update_host_addresses(&[]).unwrap();
    assert_eq!(w.last().flags & (flag::HOST_IPV4 | flag::HOST_IPV6), 0);
}

/// HA7: tc.go:1245-1266
#[test]
fn ha7_failed_publish_restores_the_maps() {
    let (h, w) = (FakeHost::default(), Writer::default());
    let b = backend(&h, &w);
    b.update_host_addresses(&[ip("10.0.0.1")]).unwrap();
    let before = w.last();
    w.set_fail(true);
    let e = b.update_host_addresses(&[ip("10.0.0.2")]).unwrap_err();
    assert_eq!(e.message, "update TC eBPF control: input/output error");
    assert_eq!(h.v4(), vec![A.to_vec()], "maps back to the previous lists");
    assert_eq!(b.control(), before);
    assert!(!b.requires_rebuild());
    w.set_fail(false);
    // the record is the previous one: the next update re-adds 10.0.0.2 from 10.0.0.1
    b.update_host_addresses(&[ip("10.0.0.2")]).unwrap();
    assert_eq!(h.v4(), vec![B.to_vec()]);
    // the restore failing too invalidates with both errors
    w.set_fail(true);
    h.fail("update", false, &B, libc::EIO);
    let e = b.update_host_addresses(&[ip("10.0.0.3")]).unwrap_err();
    // HA7-1: tc.go:1257-1260 policyUpdateError(err, restoreErr) is expanded by invalidateLocked's
    // E.Errors (tc.go:675-683; sing common/exceptions/multi.go:23-49, map.go:451-453): ` | ` members
    assert_eq!(
        e.message,
        "(update TC eBPF control: input/output error | update TC eBPF IPv4 host addresses: update: input/output \
         error | disable unusable TC backend: update TC eBPF control: input/output error | TC backend \
         requires rebuild after failed host address policy rollback)"
    );
    assert!(b.requires_rebuild());
}

/// HA7-1 — tc.go:1224-1225 + 675-683, policy_runtime.go:359, map.go:451-453, sing
/// common/exceptions/multi.go:23-49: an IPv6 failure whose IPv4 rollback fails is a top-level
/// `policyRollbackError`; `E.Errors` makes the update and the rollback separate ` | ` members.
#[test]
fn ha7_1_rollback_failure_members_are_separate_items() {
    let (h, w) = (FakeHost::default(), Writer::default());
    let b = backend(&h, &w);
    b.update_host_addresses(&[ip("10.0.0.1")]).unwrap();
    h.fail("update", true, &X, libc::EPERM);
    h.fail("update", false, &A, libc::EIO);
    let e = b.update_host_addresses(&[ip("10.0.0.2"), ip("2001:db8::1")]).unwrap_err();
    assert_eq!(
        e.message,
        "(update TC eBPF IPv6 host addresses: update: operation not permitted \
         | rollback TC eBPF IPv4 host addresses: update: input/output error \
         | TC backend requires rebuild after failed host address policy rollback)"
    );
    assert!(!e.message.contains('\n'));
}

/// HA7-1 — policy_runtime.go:351 + sing common/exceptions/cause.go:3-14, multi.go:39-47: a
/// rollback failure inside the IPv4 map step is wrapped by `E.Cause`, whose `Unwrap` returns one
/// error, so `E.Errors` keeps it as one member (line break inside it).
#[test]
fn ha7_1_cause_wrapped_rollback_failure_stays_one_member() {
    let (h, w) = (FakeHost::default(), Writer::default());
    let b = backend(&h, &w);
    b.update_host_addresses(&[ip("10.0.0.1")]).unwrap();
    // 10.0.0.2 goes in, 10.0.0.3 fails, deleting 10.0.0.2 back fails
    h.fail("update", false, &[10, 0, 0, 3], libc::EPERM);
    h.fail("delete", false, &B, libc::EIO);
    let e = b.update_host_addresses(&[ip("10.0.0.2"), ip("10.0.0.3")]).unwrap_err();
    assert_eq!(
        e.message,
        "(update TC eBPF IPv4 host addresses: update: operation not permitted\nrollback added host addresses: \
         delete: input/output error | TC backend requires rebuild after failed host address policy rollback)"
    );
    assert!(b.requires_rebuild());
}

/// HA8: tc.go:1479-1480 — Close clears `b.hostIPv4` / `b.hostIPv6` (the maps themselves go with
/// the object; only the record is the backend's).
#[test]
fn ha8_close_clears_the_host_address_record() {
    let (h, w) = (FakeHost::default(), Writer::default());
    let b = backend(&h, &w);
    b.update_host_addresses(&[ip("10.0.0.1"), ip("2001:db8::1")]).unwrap();
    assert_eq!(b.host_address_record(), (vec![A], vec![X]));
    let writes = h.log().len();
    b.close().unwrap();
    assert_eq!(b.host_address_record(), (vec![], vec![]));
    assert_eq!(h.log().len(), writes, "Close writes nothing to the host maps");
    // a closed backend still refuses, the cleared record changes nothing there
    assert_eq!(b.update_host_addresses(&[ip("10.0.0.1")]).unwrap_err().message, TcError::closed().message);
    b.close().unwrap();
    assert_eq!(b.host_address_record(), (vec![], vec![]));
}

/// HA7: tc.go:1229-1264 — when the restore fails too, Go has already moved `b.hostIPv4/6` and
/// `b.control.Flags` to the new lists and leaves them there, so `invalidateLocked` writes
/// `{enabled 0, new host flags}` (review §128.4).
#[test]
fn ha7_failed_restore_invalidates_with_the_new_flags() {
    let (h, w) = (FakeHost::default(), Writer::default());
    let b = backend(&h, &w);
    b.update_host_addresses(&[ip("10.0.0.1")]).unwrap();
    assert_eq!(b.control().flags & (flag::HOST_IPV4 | flag::HOST_IPV6), flag::HOST_IPV4);
    w.fail_next(1);
    h.fail("update", false, &A, libc::EIO); // 10.0.0.1 cannot come back
    let e = b.update_host_addresses(&[ip("10.0.0.2"), ip("2001:db8::1")]).unwrap_err();
    assert!(b.requires_rebuild(), "{}", e.message);
    let both = flag::HOST_IPV4 | flag::HOST_IPV6;
    assert_eq!(b.control().flags & both, both);
    let last = w.last();
    assert_eq!((last.enabled, last.flags & both), (0, both), "the disable write carries the new flags");
}
