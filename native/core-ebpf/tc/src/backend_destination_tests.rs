//! W1–W14 of docs/next-gaps/07-w3-behaviour-list.md (sing-ebpf @57b271b `internal/core/tc.go`,
//! sing-box @e04d310 `protocol/ebpf/inbound_policy.go`), one test each. The kernel test is
//! `#[ignore]`d: `KITE_EBPF_PRIV=1 cargo test -p core-ebpf-tc w11_ -- --ignored` (root).

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use super::*;
use crate::assignment_store::tests::FakeMap;
use crate::destination_backend::{tc_policy_backends_with_lpm_gate, DestinationTrieMaps, TcDestinationBackend};
use crate::error::KernelError;
use crate::TcErrorKind;
use core_ebpf_abi::tc::{TcBypassPolicy, TcControl};
use core_ebpf_config::consts::MAX_DESTINATION_CIDR_POLICY_ENTRIES;
use core_ebpf_config::policy::Decision;
use core_ebpf_config::prefix::Prefix;
use core_ebpf_config::ruleset::{PolicyBackend, PrefixMapError, PrefixSetMap};

// ---- fakes ----

/// One in-memory trie; `fail_insert` fails every insert of that prefix (errno-like text),
/// `fail_after` fails every insert once that many have succeeded (a rollback that cannot finish).
#[derive(Default)]
struct TrieState {
    set: BTreeSet<String>,
    ops: usize,
    fail_insert: Option<String>,
    fail_after: Option<usize>,
}

#[derive(Clone, Default)]
struct Trie(Arc<Mutex<TrieState>>);

impl Trie {
    fn entries(&self) -> Vec<String> {
        self.0.lock().unwrap().set.iter().cloned().collect()
    }
    fn ops(&self) -> usize {
        self.0.lock().unwrap().ops
    }
}

impl PrefixSetMap for Trie {
    fn capacity(&self) -> u32 {
        0
    }
    fn insert(&mut self, p: &Prefix, no_exist: bool) -> Result<(), PrefixMapError> {
        let mut s = self.0.lock().unwrap();
        s.ops += 1;
        if s.fail_insert.as_deref() == Some(&p.to_string()) {
            return Err(PrefixMapError::Other("operation not permitted".into()));
        }
        if let Some(n) = s.fail_after.as_mut() {
            if *n == 0 {
                return Err(PrefixMapError::Other("input/output error".into()));
            }
            *n -= 1;
        }
        if !s.set.insert(p.to_string()) && no_exist {
            return Err(PrefixMapError::Exist);
        }
        Ok(())
    }
    fn delete(&mut self, p: &Prefix) -> Result<(), PrefixMapError> {
        let mut s = self.0.lock().unwrap();
        s.ops += 1;
        if s.set.remove(&p.to_string()) {
            Ok(())
        } else {
            Err(PrefixMapError::NotExist)
        }
    }
}

/// The object: four tries by scope, or none (`lacks`), or a lookup error (`broken`).
#[derive(Clone, Default)]
struct Objects {
    local: (Trie, Trie),
    shared: (Trie, Trie),
    lacks: bool,
    broken: Option<String>,
}

impl TcObjects for Objects {
    fn close(&mut self, _: bool, _: bool) -> Result<(), TcError> {
        Ok(())
    }
    fn destination_tries(&self, which: DestinationScope) -> Result<DestinationTrieMaps, TcError> {
        if let Some(e) = &self.broken {
            return Err(TcError::kernel(e.clone()));
        }
        if self.lacks {
            return Ok(DestinationTrieMaps::default());
        }
        let (a, b) = match which {
            DestinationScope::Local => &self.local,
            DestinationScope::Shared => &self.shared,
        };
        Ok(DestinationTrieMaps { ipv4: Some(Box::new(a.clone())), ipv6: Some(Box::new(b.clone())) })
    }
}

#[derive(Clone, Default)]
struct Writer(Arc<Mutex<(Vec<TcControl>, usize)>>);

impl Writer {
    fn last(&self) -> TcControl {
        *self.0.lock().unwrap().0.last().unwrap()
    }
    fn writes(&self) -> usize {
        self.0.lock().unwrap().0.len()
    }
    fn fail_next(&self, n: usize) {
        self.0.lock().unwrap().1 = n;
    }
}

impl ControlWriter for Writer {
    fn write_bypass_policy(&mut self, _: &TcBypassPolicy) -> Result<(), KernelError> {
        Ok(())
    }
    fn write_control(&mut self, control: &TcControl) -> Result<(), KernelError> {
        let mut g = self.0.lock().unwrap();
        if g.1 > 0 {
            g.1 -= 1;
            return Err(KernelError::errno(libc::EIO));
        }
        g.0.push(*control);
        Ok(())
    }
}

fn backend(o: &Objects, w: &Writer) -> TcBackend {
    let loaded = LoadedTc {
        objects: Box::new(o.clone()),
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
        host_addresses: Box::new(crate::host_policy::tests::FakeHost::default()),
        listener_sockets: None,
    };
    let prepared = crate::delivery_backend_prod::tests::prepared(true, false);
    TcBackend::assemble(&prepared, loaded, || Ok(())).unwrap()
}

fn pass(list: &[&str]) -> Vec<CidrDecision> {
    list.iter().map(|s| CidrDecision { prefix: Prefix::must(s), action: Decision::PASS, echo_reply: false }).collect()
}

fn ok(_: &str, _: usize) -> Result<(), String> {
    Ok(())
}

fn update(b: &TcBackend, which: DestinationScope, list: &[&str]) -> Result<bool, TcError> {
    b.update_destination_decisions_with(which, &pass(list), &ok)
}

const LOCAL: DestinationScope = DestinationScope::Local;
const SHARED: DestinationScope = DestinationScope::Shared;
const LOCAL_FLAGS: u32 = flag::BYPASS_IPV4 | flag::BYPASS_IPV6;
const SHARED_FLAGS: u32 = flag::SHARED_BYPASS_IPV4 | flag::SHARED_BYPASS_IPV6;

// ---- W1–W10 ----

/// W1 — tc.go:1091-1107, decision.go:11-24: decisions compile first; a bad one writes nothing.
#[test]
fn w1_invalid_decisions_write_nothing() {
    let (o, w) = (Objects::default(), Writer::default());
    let b = backend(&o, &w);
    let writes = w.writes();
    let mut bad = pass(&["10.0.0.0/8"]);
    bad[0].action = Decision(7);
    let e = b.update_local_destination_decisions(&bad).unwrap_err();
    assert_eq!(e.message, "invalid eBPF destination decision");
    bad[0].action = Decision::INTERCEPT;
    let e = b.update_shared_destination_decisions(&bad).unwrap_err();
    assert_eq!(e.message, "destination decision updates require pass actions");
    assert_eq!((o.local.0.ops(), o.shared.0.ops(), w.writes()), (0, 0, writes));
    assert_eq!(b.destination_record(LOCAL), DualStackCidrPrefixes::default());
}

/// W2 — tc.go:1110-1115: capacity, then the LPM gate (scope `TC eBPF bypass CIDR`, v4+v6 count),
/// both before the backend's state: a closed backend still reports them.
#[test]
fn w2_capacity_and_lpm_gate_come_before_the_backend_state() {
    let (o, w) = (Objects::default(), Writer::default());
    let b = backend(&o, &w);
    b.close().unwrap();
    let many: Vec<String> = (0..=MAX_DESTINATION_CIDR_POLICY_ENTRIES as u32)
        // every other /24, so compiling cannot merge them
        .map(|i| std::net::Ipv4Addr::from(0x0a00_0000 + (i << 9)).to_string() + "/24")
        .collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    let never = |_: &str, _: usize| -> Result<(), String> { panic!("the gate runs after the capacity check") };
    let e = b.update_destination_decisions_with(LOCAL, &pass(&many), &never).unwrap_err();
    assert_eq!(e.message, "TC eBPF bypass CIDR policy exceeds map capacity");
    let seen = Mutex::new(Vec::new());
    let refuse = |s: &str, n: usize| {
        seen.lock().unwrap().push((s.to_string(), n));
        Err("refusing LPM trie".to_string())
    };
    let e = b.update_destination_decisions_with(SHARED, &pass(&["10.0.0.0/8", "2001:db8::/32"]), &refuse).unwrap_err();
    assert_eq!(e.kind, TcErrorKind::LpmRefused);
    assert_eq!(*seen.lock().unwrap(), vec![("TC eBPF bypass CIDR".to_string(), 2)]);
    assert_eq!(o.shared.0.ops() + o.shared.1.ops(), 0);
}

/// W3 — tc.go:1116-1120, 640-642: a closed backend is EBADF and writes no trie.
#[test]
fn w3_closed_or_rebuild_required_backend_refuses() {
    let (o, w) = (Objects::default(), Writer::default());
    let b = backend(&o, &w);
    b.close().unwrap();
    let e = update(&b, LOCAL, &["10.0.0.0/8"]).unwrap_err();
    assert_eq!((e.kind, e.message.as_str()), (TcErrorKind::Closed, "bad file descriptor"));
    assert_eq!(o.local.0.ops(), 0);
    // rebuild required (here after a failed host-address rollback, tc.go:1245-1266)
    let (o, w) = (Objects::default(), Writer::default());
    let b = backend(&o, &w);
    let mut g = b.lock();
    let Inner { control, control_maps, .. } = &mut *g;
    control.invalidate(control_maps.as_mut(), "host address policy", TcError::kernel("x"));
    drop(g);
    let e = update(&b, SHARED, &["10.0.0.0/8"]).unwrap_err();
    assert_eq!(e.message, "TC backend requires rebuild after failed host address policy rollback");
    assert_eq!(o.shared.0.ops(), 0);
}

/// W4/W5 — tc.go:1121-1166: each scope its tries, flags and record; diff against the record;
/// unchanged is `false` (the control value is still published); empty clears the flags.
#[test]
fn w4_w5_scopes_pick_their_tries_flags_and_records() {
    let (o, w) = (Objects::default(), Writer::default());
    let b = backend(&o, &w);
    assert!(update(&b, LOCAL, &["10.0.0.0/8", "2001:db8::/32"]).unwrap());
    assert_eq!(o.local.0.entries(), vec!["10.0.0.0/8"]);
    assert_eq!(o.local.1.entries(), vec!["2001:db8::/32"]);
    assert_eq!(w.last().flags & (LOCAL_FLAGS | SHARED_FLAGS), LOCAL_FLAGS);
    assert!(update(&b, SHARED, &["192.168.0.0/16"]).unwrap());
    assert_eq!(o.shared.0.entries(), vec!["192.168.0.0/16"]);
    assert!(o.shared.1.entries().is_empty());
    assert_eq!(w.last().flags & (LOCAL_FLAGS | SHARED_FLAGS), LOCAL_FLAGS | flag::SHARED_BYPASS_IPV4);
    assert_eq!(b.destination_record(SHARED).ipv4, vec![Prefix::must("192.168.0.0/16")]);
    assert_eq!(b.destination_record(LOCAL).ipv6, vec![Prefix::must("2001:db8::/32")]);
    // the next update diffs against the record: only the change is written
    let before = o.local.0.ops();
    assert!(update(&b, LOCAL, &["10.0.0.0/8", "172.16.0.0/12", "2001:db8::/32"]).unwrap());
    assert_eq!(o.local.0.ops() - before, 1);
    assert_eq!(o.local.1.ops(), 1);
    // unchanged: false, control still written
    let writes = w.writes();
    assert!(!update(&b, LOCAL, &["10.0.0.0/8", "172.16.0.0/12", "2001:db8::/32"]).unwrap());
    assert_eq!(w.writes(), writes + 1);
    // empty clears the scope's flags and tries, the other scope stays
    assert!(update(&b, LOCAL, &[]).unwrap());
    assert!(o.local.0.entries().is_empty() && o.local.1.entries().is_empty());
    assert_eq!(w.last().flags & (LOCAL_FLAGS | SHARED_FLAGS), flag::SHARED_BYPASS_IPV4);
    assert_eq!(o.shared.0.entries(), vec!["192.168.0.0/16"]);
}

/// W6 — tc.go:1136-1146: a failed write that rolled itself back is returned as it is.
#[test]
fn w6_failed_write_keeps_the_record() {
    let (o, w) = (Objects::default(), Writer::default());
    let b = backend(&o, &w);
    update(&b, LOCAL, &["10.0.0.0/8"]).unwrap();
    let flags = w.last().flags;
    o.local.0 .0.lock().unwrap().fail_insert = Some("192.168.0.0/16".into());
    let e = update(&b, LOCAL, &["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]).unwrap_err();
    assert_eq!(e.message, "update TC IPv4 bypass CIDR map: operation not permitted");
    assert_eq!(o.local.0.entries(), vec!["10.0.0.0/8"], "172.16/12 rolled back");
    assert_eq!(b.destination_record(LOCAL).ipv4, vec![Prefix::must("10.0.0.0/8")]);
    assert_eq!(w.last().flags, flags);
    assert!(!b.requires_rebuild());
    o.local.0 .0.lock().unwrap().fail_insert = None;
    assert!(update(&b, LOCAL, &["192.168.0.0/16"]).unwrap());
}

/// W7 — tc.go:1141-1143, 675-697: a failed rollback invalidates (`bypass CIDR policy`).
#[test]
fn w7_failed_rollback_invalidates() {
    let (o, w) = (Objects::default(), Writer::default());
    let b = backend(&o, &w);
    b.enable().unwrap();
    update(&b, SHARED, &["2001:db8::/32"]).unwrap();
    // IPv6 moves first, then the IPv4 write fails and the IPv6 rollback cannot re-insert
    o.shared.0 .0.lock().unwrap().fail_insert = Some("10.0.0.0/8".into());
    o.shared.1 .0.lock().unwrap().fail_after = Some(1);
    let e = update(&b, SHARED, &["10.0.0.0/8", "fd00::/8"]).unwrap_err();
    assert_eq!(e.kind, TcErrorKind::RebuildRequired, "{}", e.message);
    assert!(e.message.contains("rollback TC IPv6 bypass CIDR map"), "{}", e.message);
    assert!(
        e.message.contains("TC backend requires rebuild after failed bypass CIDR policy rollback"),
        "{}",
        e.message
    );
    assert!(b.requires_rebuild());
    assert_eq!(w.last().enabled, 0);
    // HA7-1 (W7): policy_runtime.go:184 policyUpdateError at the top level, expanded by
    // tc.go:675-683 E.Errors (sing common/exceptions/multi.go:23-49, map.go:451-453)
    assert_eq!(
        e.message,
        "(update TC IPv4 bypass CIDR map: operation not permitted | rollback TC IPv6 bypass CIDR map: \
         input/output error | TC backend requires rebuild after failed bypass CIDR policy rollback)"
    );
    let e = update(&b, LOCAL, &["10.0.0.0/8"]).unwrap_err();
    assert_eq!(e.message, "TC backend requires rebuild after failed bypass CIDR policy rollback");
}

/// W8 — tc.go:1147-1195: a failed control write puts the tries back (record and flags too); a
/// failed put-back invalidates with the record and the flags at the new policy (tc.go:1147-1186
/// set them before the write and do not restore them on that path), written with enabled 0.
#[test]
fn w8_failed_control_write_restores_the_tries() {
    let (o, w) = (Objects::default(), Writer::default());
    let b = backend(&o, &w);
    update(&b, LOCAL, &["10.0.0.0/8"]).unwrap();
    let flags = b.control().flags;
    w.fail_next(1);
    let e = update(&b, LOCAL, &["192.168.0.0/16", "2001:db8::/32"]).unwrap_err();
    assert_eq!(e.kind, TcErrorKind::Kernel);
    assert_eq!(o.local.0.entries(), vec!["10.0.0.0/8"]);
    assert!(o.local.1.entries().is_empty());
    assert_eq!(b.destination_record(LOCAL).ipv4, vec![Prefix::must("10.0.0.0/8")]);
    assert_eq!(b.control().flags, flags);
    assert!(!b.requires_rebuild());
    // the put-back fails: invalidated, record and flags at the new policy
    w.fail_next(1);
    o.local.0 .0.lock().unwrap().fail_after = Some(1); // 192.168/16 in, then 10/8 cannot return
    let e = update(&b, LOCAL, &["192.168.0.0/16", "2001:db8::/32"]).unwrap_err();
    assert_eq!(e.kind, TcErrorKind::RebuildRequired, "{}", e.message);
    // HA7-1 (W8): tc.go:1182-1185 policyUpdateError(err, restoreErr), expanded by tc.go:675-683
    // E.Errors (sing common/exceptions/multi.go:23-49, map.go:451-453): ` | ` members
    assert_eq!(
        e.message,
        "(update TC eBPF control: input/output error | update TC IPv4 bypass CIDR map: input/output error \
         | TC backend requires rebuild after failed bypass CIDR policy rollback)"
    );
    assert!(b.requires_rebuild());
    let record = b.destination_record(LOCAL);
    assert_eq!(record.ipv4, vec![Prefix::must("192.168.0.0/16")]);
    assert_eq!(record.ipv6, vec![Prefix::must("2001:db8::/32")]);
    let new_flags = flags | flag::BYPASS_IPV6;
    assert_eq!(b.control().flags, new_flags);
    assert_eq!((w.last().enabled, w.last().flags), (0, new_flags));
}

/// W9 — tc.go:1475-1478: Close clears both records; a later update is EBADF.
#[test]
fn w9_close_clears_the_records() {
    let (o, w) = (Objects::default(), Writer::default());
    let b = backend(&o, &w);
    update(&b, LOCAL, &["10.0.0.0/8"]).unwrap();
    update(&b, SHARED, &["fd00::/8"]).unwrap();
    b.close().unwrap();
    assert_eq!(b.destination_record(LOCAL), DualStackCidrPrefixes::default());
    assert_eq!(b.destination_record(SHARED), DualStackCidrPrefixes::default());
    assert_eq!(update(&b, SHARED, &[]).unwrap_err().kind, TcErrorKind::Closed);
}

/// W10 — policy_runtime.go:192-199: a map the object lacks fails (EBADF) only when there is
/// something to write; a lookup error is that error. Neither invalidates.
#[test]
fn w10_missing_trie_is_ebadf_only_with_a_delta() {
    let w = Writer::default();
    let o = Objects { lacks: true, ..Default::default() };
    let b = backend(&o, &w);
    assert!(!update(&b, LOCAL, &[]).unwrap());
    let e = update(&b, LOCAL, &["10.0.0.0/8"]).unwrap_err();
    assert_eq!(e.message, "update TC IPv4 bypass CIDR map: bad file descriptor");
    assert!(!b.requires_rebuild());
    let o = Objects { broken: Some("duplicate eBPF map tc_shared_bypass_ipv6: EMFILE".into()), ..Default::default() };
    let b = backend(&o, &w);
    let e = update(&b, SHARED, &["fd00::/8"]).unwrap_err();
    assert_eq!(e.message, "update TC IPv6 bypass CIDR map: duplicate eBPF map tc_shared_bypass_ipv6: EMFILE");
    assert!(!b.requires_rebuild());
}

// ---- W11: the aya object ----

/// W11 — tc.go:1121-1133: the attempt's maps by C name; absent ones are `None`, a descriptor that
/// is not a map fails the capacity read; a closed object is EBADF.
#[test]
fn w11_aya_objects_name_the_scope_tries() {
    use crate::aya_load::{AyaTcMaps, AyaTcObjects};
    assert_eq!(LOCAL.map_names(), ("tc_local_bypass_ipv4", "tc_local_bypass_ipv6"));
    assert_eq!(SHARED.map_names(), ("tc_shared_bypass_ipv4", "tc_shared_bypass_ipv6"));
    let none = AyaTcObjects(Some(AyaTcMaps::for_tests(Default::default(), None)));
    let t = none.destination_tries(LOCAL).unwrap();
    assert!(t.ipv4.is_none() && t.ipv6.is_none());
    let mut maps = std::collections::BTreeMap::new();
    maps.insert(
        "tc_shared_bypass_ipv6".to_string(),
        std::os::fd::OwnedFd::from(std::fs::File::open("/dev/null").unwrap()),
    );
    let objects = AyaTcObjects(Some(AyaTcMaps::for_tests(maps, None)));
    assert!(objects.destination_tries(LOCAL).unwrap().ipv6.is_none(), "the other scope's map is not used");
    let e = objects.destination_tries(SHARED).err().unwrap();
    assert!(e.message.starts_with("inspect eBPF policy map: "), "{}", e.message);
    let closed = AyaTcObjects(None);
    assert_eq!(closed.destination_tries(SHARED).err().unwrap().kind, TcErrorKind::Closed);
}

/// W11 in the kernel: real LPM tries (`sb_tc_ipv4_lpm_key` / v6, value u8) behind the backend;
/// the update lands in the kernel map by `{prefixlen, addr}` and the capacity is `max_entries`.
#[test]
#[ignore]
fn w11_aya_destination_tries_over_the_kernel() {
    use crate::aya_load::{AyaTcMaps, AyaTcObjects};
    use crate::populate_sys::{cidr_key, CidrKey};
    use core_ebpf_maps::MapFd;
    use std::os::fd::{BorrowedFd, OwnedFd};
    if std::env::var("KITE_EBPF_PRIV").as_deref() != Ok("1") {
        eprintln!("skipped: set KITE_EBPF_PRIV=1 (needs CAP_BPF / root)");
        return;
    }
    const LPM: u32 = 11;
    const NO_PREALLOC: u32 = 1;
    let created: Vec<(&str, MapFd)> = [("tc_local_bypass_ipv4", 8), ("tc_local_bypass_ipv6", 20)]
        .into_iter()
        .map(|(n, k)| (n, MapFd::create(LPM, k, 1, 16, NO_PREALLOC).expect("create LPM trie")))
        .collect();
    let owned = |fd: &MapFd| -> OwnedFd {
        // SAFETY: the fd is open for the borrow.
        unsafe { BorrowedFd::borrow_raw(fd.raw()) }.try_clone_to_owned().unwrap()
    };
    let maps = created.iter().map(|(n, fd)| (n.to_string(), owned(fd))).collect();
    let objects = AyaTcObjects(Some(AyaTcMaps::for_tests(maps, None)));
    let t = objects.destination_tries(LOCAL).unwrap();
    assert_eq!(t.ipv4.as_ref().unwrap().capacity(), 16);
    assert_eq!(t.ipv6.as_ref().unwrap().capacity(), 16);
    assert!(objects.destination_tries(SHARED).unwrap().ipv4.is_none());
    drop(t);
    let w = Writer::default();
    let loaded = LoadedTc {
        objects: Box::new(objects),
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
        host_addresses: Box::new(crate::host_policy::tests::FakeHost::default()),
        listener_sockets: None,
    };
    let prepared = crate::delivery_backend_prod::tests::prepared(true, false);
    let b = TcBackend::assemble(&prepared, loaded, || Ok(())).unwrap();
    assert!(update(&b, LOCAL, &["10.0.0.0/8", "2001:db8::/32"]).unwrap());
    let mut v = 0u8;
    let CidrKey::V4(k4) = cidr_key(&Prefix::must("10.0.0.0/8")) else { panic!() };
    created[0].1.lookup(&k4, &mut v).expect("10/8 in the kernel trie");
    assert_eq!(v, 1);
    let CidrKey::V6(k6) = cidr_key(&Prefix::must("2001:db8::/32")) else { panic!() };
    created[1].1.lookup(&k6, &mut v).expect("2001:db8::/32 in the kernel trie");
    assert_eq!(w.last().flags & LOCAL_FLAGS, LOCAL_FLAGS);
    // removing it again deletes the kernel entry
    assert!(update(&b, LOCAL, &["2001:db8::/32"]).unwrap());
    assert!(created[0].1.lookup(&k4, &mut v).is_err());
    b.close().unwrap();
}

// ---- W12–W14: the rule sets' TC target ----

/// W12 — inbound_policy.go:36-42, 52-54, 61-63: name `TC`, apply = the scope's update (the
/// changed flag dropped, the error as text), requires_rebuild = the backend's.
#[test]
fn w12_policy_backend_adapter() {
    let (o, w) = (Objects::default(), Writer::default());
    let b = Arc::new(backend(&o, &w));
    let mut shared = TcDestinationBackend::with_lpm_gate(b.clone(), SHARED, ok);
    assert_eq!(shared.name(), "TC");
    shared.apply(&pass(&["10.0.0.0/8"])).unwrap();
    assert_eq!(o.shared.0.entries(), vec!["10.0.0.0/8"]);
    assert!(o.local.0.entries().is_empty());
    let mut bad = pass(&["10.0.0.0/8"]);
    bad[0].action = Decision::INTERCEPT;
    assert_eq!(shared.apply(&bad).unwrap_err(), "destination decision updates require pass actions");
    assert!(!shared.requires_rebuild());
    let mut local = TcDestinationBackend::with_lpm_gate(b.clone(), LOCAL, ok);
    local.apply(&pass(&["172.16.0.0/12"])).unwrap();
    // removing 10/8 publishes no control and cannot put 10/8 back: invalidated
    w.fail_next(1);
    o.shared.0 .0.lock().unwrap().fail_after = Some(0);
    let e = shared.apply(&[]).unwrap_err();
    assert!(e.contains("TC backend requires rebuild after failed bypass CIDR policy rollback"), "{e}");
    assert!(shared.requires_rebuild() && local.requires_rebuild(), "one backend, one health");
}

/// W12 — inbound.go:198-212: the TC entry only with socket_assign for the scope and a current
/// backend.
#[test]
fn w12_tc_policy_backends_follow_the_data_plane() {
    let (o, w) = (Objects::default(), Writer::default());
    let b = Arc::new(backend(&o, &w));
    assert!(tc_policy_backends_with_lpm_gate(None, LOCAL, true, ok).is_empty());
    assert!(tc_policy_backends_with_lpm_gate(Some(b.clone()), LOCAL, false, ok).is_empty());
    let mut list = tc_policy_backends_with_lpm_gate(Some(b.clone()), SHARED, true, ok);
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].name(), "TC");
    list[0].apply(&pass(&["fd00::/8"])).unwrap();
    assert_eq!(o.shared.1.entries(), vec!["fd00::/8"]);
}

/// W13 — tc.go:414-450, inbound_policy.go:49-69: the provider is asked on every lookup, so a
/// rebuilt backend is written next, from its own (empty) record; the rule sets' host takes it.
#[test]
fn w13_a_new_backend_starts_from_an_empty_record() {
    use crate::bypass_host::RuleSetHost;
    use core_ebpf_config::bypass_rule_set::BypassRuleSetHost;
    let w = Writer::default();
    let (o1, o2) = (Objects::default(), Objects::default());
    let first = Arc::new(backend(&o1, &w));
    let current: Arc<Mutex<Option<Arc<TcBackend>>>> = Arc::new(Mutex::new(Some(first.clone())));
    let mut host = RuleSetHost::new(
        Box::new(|_| Vec::new()),
        Arc::new(|_| {}),
        Arc::new(core_ebpf_config::warning_limiter::WarningLimiter::default()),
        Default::default(),
    );
    let slot = current.clone();
    host.backends = Some(Box::new(move |shared| {
        let scope = if shared { SHARED } else { LOCAL };
        tc_policy_backends_with_lpm_gate(slot.lock().unwrap().clone(), scope, true, ok)
    }));
    for b in host.policy_backends(false) {
        b.apply(&pass(&["10.0.0.0/8"])).unwrap();
    }
    assert_eq!(o1.local.0.entries(), vec!["10.0.0.0/8"]);
    // rebuilt: the old one closed, a new one current
    first.close().unwrap();
    let second = Arc::new(backend(&o2, &w));
    assert_eq!(second.destination_record(LOCAL), DualStackCidrPrefixes::default());
    *current.lock().unwrap() = Some(second.clone());
    for b in host.policy_backends(false) {
        b.apply(&pass(&["10.0.0.0/8", "192.168.0.0/16"])).unwrap();
    }
    assert_eq!(o2.local.0.entries(), vec!["10.0.0.0/8", "192.168.0.0/16"]);
    assert_eq!(second.destination_record(LOCAL).ipv4.len(), 2);
    // no backend: nothing listed
    *current.lock().unwrap() = None;
    assert!(host.policy_backends(true).is_empty());
}

/// W14 — inbound_policy.go:325-332: the revert is another apply of the confirmed policy on the
/// same backend, diffed against the latest record.
#[test]
fn w14_revert_is_another_apply() {
    let (o, w) = (Objects::default(), Writer::default());
    let b = Arc::new(backend(&o, &w));
    let mut t = TcDestinationBackend::with_lpm_gate(b.clone(), LOCAL, ok);
    t.apply(&pass(&["10.0.0.0/8"])).unwrap();
    t.apply(&pass(&["10.0.0.0/8", "192.168.0.0/16", "fd00::/8"])).unwrap();
    t.apply(&pass(&["10.0.0.0/8"])).unwrap();
    assert_eq!(o.local.0.entries(), vec!["10.0.0.0/8"]);
    assert!(o.local.1.entries().is_empty());
    assert_eq!(b.destination_record(LOCAL).ipv4, vec![Prefix::must("10.0.0.0/8")]);
    assert_eq!(w.last().flags & LOCAL_FLAGS, flag::BYPASS_IPV4);
}

// ---- R1–R7: the rule sets' backend provider (W3 wire side) ----

/// A later target (cgroup / packet_rewrite) that records its applies.
struct Later(&'static str, Arc<Mutex<usize>>);

impl PolicyBackend for Later {
    fn name(&self) -> &str {
        self.0
    }
    fn apply(&mut self, _: &[CidrDecision]) -> Result<(), String> {
        *self.1.lock().unwrap() += 1;
        Ok(())
    }
    fn requires_rebuild(&self) -> bool {
        false
    }
}

fn later_targets() -> crate::destination_backend::LaterPolicyBackends {
    Box::new(|shared| {
        let name = if shared { "packet_rewrite" } else { "cgroup" };
        vec![Box::new(Later(name, Arc::default())) as crate::bypass_host::SharedPolicyBackend]
    })
}

fn no_later() -> crate::destination_backend::LaterPolicyBackends {
    Box::new(|_| Vec::new())
}

fn host_with(provider: crate::bypass_host::BackendProvider) -> crate::bypass_host::RuleSetHost {
    let mut host = crate::bypass_host::RuleSetHost::new(
        Box::new(|_| Vec::new()),
        Arc::new(|_| {}),
        Arc::new(core_ebpf_config::warning_limiter::WarningLimiter::default()),
        Default::default(),
    );
    host.backends = Some(provider);
    host
}

fn names(host: &mut crate::bypass_host::RuleSetHost, shared: bool) -> Vec<String> {
    use core_ebpf_config::bypass_rule_set::BypassRuleSetHost;
    host.policy_backends(shared).iter().map(|b| b.name().to_string()).collect()
}

/// R1 / R2 — inbound_policy.go:52-54 (shared), 61-63 (local); inbound.go:198-200, 207-209: each
/// scope lists TC only when its own data plane is socket_assign, writing that scope's tries.
#[test]
fn r1_r2_each_scope_follows_its_data_plane() {
    use crate::destination_backend::rule_set_backend_provider_with_lpm_gate as provider;
    use core_ebpf_config::bypass_rule_set::BypassRuleSetHost;
    let (o, w) = (Objects::default(), Writer::default());
    let current = crate::tc_start::CurrentTcBackend::default();
    current.set(Some(Arc::new(backend(&o, &w))));
    let mut local_only = host_with(provider(current.clone(), true, false, no_later(), ok));
    assert_eq!(names(&mut local_only, false), vec!["TC"]);
    assert!(names(&mut local_only, true).is_empty());
    for b in local_only.policy_backends(false) {
        b.apply(&pass(&["10.0.0.0/8"])).unwrap();
    }
    assert_eq!(o.local.0.entries(), vec!["10.0.0.0/8"]);
    assert!(o.shared.0.entries().is_empty());
    let mut shared_only = host_with(provider(current.clone(), false, true, no_later(), ok));
    assert!(names(&mut shared_only, false).is_empty());
    for b in shared_only.policy_backends(true) {
        b.apply(&pass(&["fd00::/8"])).unwrap();
    }
    assert_eq!(o.shared.1.entries(), vec!["fd00::/8"]);
    let mut both = host_with(provider(current, true, true, no_later(), ok));
    assert_eq!((names(&mut both, false), names(&mut both, true)), (vec!["TC".into()], vec!["TC".into()]));
}

/// R3 — inbound_policy.go:52-59, 61-66: TC comes first, then cgroup (local) / packet_rewrite
/// (shared), each asked with its scope.
#[test]
fn r3_tc_comes_before_cgroup_and_packet_rewrite() {
    use crate::destination_backend::rule_set_backend_provider_with_lpm_gate as provider;
    let (o, w) = (Objects::default(), Writer::default());
    let current = crate::tc_start::CurrentTcBackend::default();
    current.set(Some(Arc::new(backend(&o, &w))));
    let mut host = host_with(provider(current, true, true, later_targets(), ok));
    assert_eq!(names(&mut host, false), vec!["TC", "cgroup"]);
    assert_eq!(names(&mut host, true), vec!["TC", "packet_rewrite"]);
}

/// R4 — inbound_policy.go:52, 61 (`i.tcBackend()` on every call), lifecycle_resources.go:50-57,
/// 167-172: each lookup writes the backend current at that moment.
#[test]
fn r4_each_lookup_reads_the_current_backend() {
    use crate::destination_backend::rule_set_backend_provider_with_lpm_gate as provider;
    use core_ebpf_config::bypass_rule_set::BypassRuleSetHost;
    let w = Writer::default();
    let (o1, o2) = (Objects::default(), Objects::default());
    let current = crate::tc_start::CurrentTcBackend::default();
    let mut host = host_with(provider(current.clone(), true, false, no_later(), ok));
    assert!(names(&mut host, false).is_empty(), "set later than the rule sets' host");
    current.set(Some(Arc::new(backend(&o1, &w))));
    for b in host.policy_backends(false) {
        b.apply(&pass(&["10.0.0.0/8"])).unwrap();
    }
    current.set(Some(Arc::new(backend(&o2, &w))));
    for b in host.policy_backends(false) {
        b.apply(&pass(&["192.168.0.0/16"])).unwrap();
    }
    assert_eq!(o1.local.0.entries(), vec!["10.0.0.0/8"]);
    assert_eq!(o2.local.0.entries(), vec!["192.168.0.0/16"]);
}

/// R5 — inbound_policy.go:52, 61 (`backend != nil`), lifecycle_resources.go:53-55: no current
/// backend lists only the later targets.
#[test]
fn r5_no_backend_lists_only_the_later_targets() {
    use crate::destination_backend::rule_set_backend_provider_with_lpm_gate as provider;
    let mut host = host_with(provider(crate::tc_start::CurrentTcBackend::default(), true, true, later_targets(), ok));
    assert_eq!(names(&mut host, false), vec!["cgroup"]);
    assert_eq!(names(&mut host, true), vec!["packet_rewrite"]);
}

/// R6 — sing-ebpf runtime/tc_dataplane.go:1136-1140 (a closed runtime drops its backend, so
/// `Backend()` is nil): a closed backend is not listed.
#[test]
fn r6_a_closed_backend_is_not_listed() {
    use crate::destination_backend::rule_set_backend_provider_with_lpm_gate as provider;
    let (o, w) = (Objects::default(), Writer::default());
    let b = Arc::new(backend(&o, &w));
    let current = crate::tc_start::CurrentTcBackend::default();
    current.set(Some(b.clone()));
    let mut host = host_with(provider(current, true, true, no_later(), ok));
    assert_eq!(names(&mut host, false), vec!["TC"]);
    b.close().unwrap();
    assert!(names(&mut host, false).is_empty());
}

/// R7 — lifecycle_resources.go:50-57 (`tcDataPlaneAccess.RLock` only, never `lifecycleAccess`),
/// review §113: the lookup takes only CurrentTcBackend's lock and has dropped it before the later
/// targets are asked (another thread can publish a backend from inside them).
#[test]
fn r7_only_the_current_backend_lock_and_not_held_across_the_lookup() {
    use crate::destination_backend::rule_set_backend_provider_with_lpm_gate as provider;
    let (o, w) = (Objects::default(), Writer::default());
    let current = crate::tc_start::CurrentTcBackend::default();
    current.set(Some(Arc::new(backend(&o, &w))));
    let publisher = current.clone();
    let later: crate::destination_backend::LaterPolicyBackends = Box::new(move |_| {
        let p = publisher.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            p.set(None);
            let _ = tx.send(());
        });
        rx.recv_timeout(std::time::Duration::from_secs(5)).expect("CurrentTcBackend's lock was held");
        Vec::new()
    });
    let mut host = host_with(provider(current.clone(), true, false, later, ok));
    assert_eq!(names(&mut host, false), vec!["TC"]);
    assert!(current.get().is_none(), "published from inside the lookup");
}
