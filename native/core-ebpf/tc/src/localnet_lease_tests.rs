//! L1-L9, R1-R8, `localnet_lease.rs` (sing-ebpf @57b271b runtime/sysctl_lease.go,
//! runtime/localnet_restore.go).

use std::collections::BTreeMap;
use std::net::IpAddr;

use super::*;

#[derive(Debug)]
struct FLease {
    value: String,
    id: u32,
}

impl LeaseValue for FLease {
    fn value(&self) -> &str {
        &self.value
    }
}

#[derive(Default)]
struct Sys {
    log: Vec<String>,
    localnet: BTreeMap<String, String>,
    others: Option<Vec<String>>,
    recorded: bool,
    fail_lock: bool,
    fail_read: bool,
    fail_acquire: bool,
    fail_close: bool,
    fail_record: bool,
    fail_recorded: bool,
    fail_restore: bool,
    fail_forget: bool,
    next_id: u32,
}

impl Sys {
    fn new(value: &str) -> Self {
        let mut s = Sys { others: Some(Vec::new()), ..Default::default() };
        s.localnet.insert("eth0".into(), value.into());
        s
    }
}

impl LocalnetLeaseSys for Sys {
    type Mutex = ();
    type Lease = FLease;
    fn lock(&mut self, key: &str) -> Result<(), TcError> {
        if self.fail_lock {
            return Err(TcError::kernel("lock failed"));
        }
        self.log.push(format!("lock lease/{key}"));
        Ok(())
    }
    fn acquire_lease(&mut self, _key: &str, value: &str) -> Result<FLease, TcError> {
        if self.fail_acquire {
            return Err(TcError::kernel("acquire failed"));
        }
        self.next_id += 1;
        self.log.push(format!("acquire {value}#{}", self.next_id));
        Ok(FLease { value: value.into(), id: self.next_id })
    }
    fn close_lease(&mut self, lease: &mut FLease) -> Result<(), TcError> {
        if self.fail_close {
            return Err(TcError::kernel(format!("close #{} failed", lease.id)));
        }
        self.log.push(format!("close #{}", lease.id));
        Ok(())
    }
    fn lease_values(&mut self, _key: &str, _own: Option<&FLease>) -> Option<Vec<String>> {
        self.others.clone()
    }
    fn read_localnet(&mut self, name: &str) -> Result<String, TcError> {
        if self.fail_read {
            return Err(TcError::kernel("read failed"));
        }
        self.log.push("read".into());
        self.localnet.get(name).cloned().ok_or_else(|| TcError::kernel("no file"))
    }
    fn ensure_localnet(&mut self, name: &str) -> Result<bool, TcError> {
        match self.localnet.get(name).map(String::as_str) {
            Some("1") => Ok(false),
            Some("0") => {
                self.log.push("write 1".into());
                self.localnet.insert(name.into(), "1".into());
                Ok(true)
            }
            _ => Err(TcError::invalid(format!("unexpected route_localnet value for {name}"))),
        }
    }
    fn restore_localnet(&mut self, name: &str) -> Result<(), TcError> {
        if self.fail_restore {
            return Err(TcError::kernel(format!("restore {name} failed")));
        }
        self.log.push("write 0".into());
        self.localnet.insert(name.into(), "0".into());
        Ok(())
    }
    fn record_restore(&mut self, _name: &str) -> Result<(), TcError> {
        if self.fail_record {
            return Err(TcError::kernel("record failed"));
        }
        self.log.push("record".into());
        self.recorded = true;
        Ok(())
    }
    fn restore_recorded(&mut self, _name: &str) -> Result<bool, TcError> {
        if self.fail_recorded {
            return Err(TcError::kernel("recorded failed"));
        }
        Ok(self.recorded)
    }
    fn forget_restore(&mut self, _name: &str) -> Result<(), TcError> {
        if self.fail_forget {
            return Err(TcError::kernel("forget failed"));
        }
        self.log.push("forget".into());
        self.recorded = false;
        Ok(())
    }
}

fn msg(e: TcError) -> String {
    e.to_string()
}

/// L1 (sysctl_lease.go:37-41): FNV-64a of the production path, lowercase hex
#[test]
fn l1_lease_key() {
    let path = "/proc/sys/net/ipv4/conf/eth0/route_localnet";
    assert_eq!(localnet_path("eth0"), path);
    // FNV-64a reference: offset basis / prime over the bytes
    let mut h: u64 = 0xcbf29ce484222325;
    for b in path.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x100000001b3);
    }
    assert_eq!(lease_key("eth0"), format!("sysctl-{h:x}"));
    assert_eq!(fnv64a(b""), 0xcbf29ce484222325);
    assert_eq!(fnv64a(b"a"), 0xaf63dc4c8601ec8c);
    assert_eq!(fnv32a(b"a"), 0xe40c292c);
}

/// L2 (sysctl_lease.go:106-112): a held lease and "1" is nothing to do
#[test]
fn l2_claim_with_lease_and_enabled_is_noop() {
    let mut s = Sys::new("1");
    let mut lease = Some(FLease { value: "0".into(), id: 9 });
    claim_localnet(&mut s, "eth0", &mut lease).unwrap();
    assert_eq!(s.log, ["read"]);
    assert_eq!(lease.unwrap().id, 9);
}

/// L3 (sysctl_lease.go:113-121): the mutex first, then ensure; errors as is
#[test]
fn l3_claim_locks_then_ensures() {
    let mut s = Sys::new("0");
    s.fail_lock = true;
    let mut lease = None;
    assert_eq!(msg(claim_localnet(&mut s, "eth0", &mut lease).unwrap_err()), "lock failed");
    assert_eq!(s.localnet["eth0"], "0");
    let mut s = Sys::new("7");
    let e = claim_localnet(&mut s, "eth0", &mut lease).unwrap_err();
    assert_eq!(msg(e), "unexpected route_localnet value for eth0");
    assert_eq!(s.log, [format!("lock lease/{}", lease_key("eth0"))]);
    assert!(lease.is_none());
}

/// L4 (sysctl_lease.go:123-124, 138-142): a change records and leases "0"
#[test]
fn l4_claim_that_changed_records_and_leases_zero() {
    let mut s = Sys::new("0");
    let mut lease = None;
    claim_localnet(&mut s, "eth0", &mut lease).unwrap();
    assert_eq!(s.log[1..], ["write 1", "record", "acquire 0#1"]);
    assert_eq!(lease.unwrap().value, "0");
    let mut s = Sys::new("0");
    s.fail_record = true;
    let mut lease = None;
    let e = claim_localnet(&mut s, "eth0", &mut lease).unwrap_err();
    assert_eq!(msg(e), "record failed");
    assert_eq!(s.log[1..], ["write 1", "write 0"]);
    s.fail_restore = true;
    s.localnet.insert("eth0".into(), "0".into());
    let e = claim_localnet(&mut s, "eth0", &mut lease).unwrap_err();
    assert!(msg(e.clone()).contains("record failed") && msg(e).contains("restore eth0 failed"));
}

/// L5 (sysctl_lease.go:125-126, 76-79): a held lease that changed nothing keeps its value
#[test]
fn l5_claim_with_lease_keeps_its_value() {
    // the fast-path read fails, the slow path finds "1": the lease's value, no new lease
    let mut s = Sys::new("1");
    s.fail_read = true;
    let mut lease = Some(FLease { value: "-".into(), id: 4 });
    claim_localnet(&mut s, "eth0", &mut lease).unwrap();
    assert_eq!(s.log, [format!("lock lease/{}", lease_key("eth0"))]);
    assert_eq!(lease.as_ref().unwrap().id, 4);
    // a repair (someone wrote 0) changes it again: the lease becomes "0"
    let mut s = Sys::new("0");
    claim_localnet(&mut s, "eth0", &mut lease).unwrap();
    assert_eq!(s.log[2..], ["write 1", "record", "acquire 0#1", "close #4"]);
    assert_eq!(lease.unwrap().value, "0");
}

/// L6 (sysctl_lease.go:127-135, 63-72): inherit, recorded, or "-"
#[test]
fn l6_first_claim_inherits() {
    let mut s = Sys::new("1");
    s.others = Some(vec!["-".into(), "0".into()]);
    let mut lease = None;
    claim_localnet(&mut s, "eth0", &mut lease).unwrap();
    assert_eq!(lease.unwrap().value, "0");
    let mut s = Sys::new("1");
    s.others = None;
    let mut lease = None;
    claim_localnet(&mut s, "eth0", &mut lease).unwrap();
    assert_eq!(lease.unwrap().value, "-");
    let mut s = Sys::new("1");
    s.recorded = true;
    let mut lease = None;
    claim_localnet(&mut s, "eth0", &mut lease).unwrap();
    assert_eq!(lease.unwrap().value, "0");
    let mut s = Sys::new("1");
    s.fail_recorded = true;
    let mut lease = None;
    assert_eq!(msg(claim_localnet(&mut s, "eth0", &mut lease).unwrap_err()), "recorded failed");
    assert!(lease.is_none());
}

/// L7 (sysctl_lease.go:75-90, 143-148): acquire before close; failure joins
#[test]
fn l7_renew_order_and_failures() {
    let mut s = Sys::new("1");
    let mut lease = Some(FLease { value: "-".into(), id: 1 });
    s.next_id = 1;
    renew(&mut s, "k", &mut lease, "0").unwrap();
    assert_eq!(s.log, ["acquire 0#2", "close #1"]);
    assert_eq!(lease.as_ref().unwrap().id, 2);
    // a failed acquire after a change with no lease: forget and restore
    let mut s = Sys::new("0");
    s.fail_acquire = true;
    let mut lease = None;
    let e = claim_localnet(&mut s, "eth0", &mut lease).unwrap_err();
    assert_eq!(s.log[1..], ["write 1", "record", "forget", "write 0"]);
    assert!(msg(e).contains("acquire failed"));
    // a failed old close: the new lease is closed too, the old kept
    let mut s = Sys::new("1");
    s.fail_close = true;
    let mut lease = Some(FLease { value: "-".into(), id: 1 });
    s.next_id = 1;
    let e = renew(&mut s, "k", &mut lease, "0").unwrap_err();
    assert!(msg(e.clone()).contains("close #1 failed") && msg(e).contains("close #2 failed"));
    assert_eq!(lease.unwrap().id, 1);
}

/// L8 (sysctl_lease.go:154-172): the last restoring lease restores and forgets
#[test]
fn l8_release_last_restores() {
    let mut s = Sys::new("1");
    let mut lease: Option<FLease> = None;
    release_localnet(&mut s, "eth0", &mut lease).unwrap();
    assert!(s.log.is_empty());
    let mut lease = Some(FLease { value: "0".into(), id: 3 });
    s.recorded = true;
    release_localnet(&mut s, "eth0", &mut lease).unwrap();
    assert_eq!(s.log[1..], ["write 0", "forget", "close #3"]);
    assert!(lease.is_none());
    let mut s = Sys::new("1");
    s.fail_forget = true;
    let mut lease = Some(FLease { value: "0".into(), id: 3 });
    assert_eq!(msg(release_localnet(&mut s, "eth0", &mut lease).unwrap_err()), "forget failed");
    assert!(lease.is_some());
    // "-" restores nothing
    let mut s = Sys::new("1");
    let mut lease = Some(FLease { value: "-".into(), id: 3 });
    release_localnet(&mut s, "eth0", &mut lease).unwrap();
    assert_eq!(s.log[1..], ["close #3"]);
}

/// L9 (sysctl_lease.go:56-60): other leases, or none listed, keep the setting
#[test]
fn l9_release_keeps_setting_for_others() {
    for others in [Some(vec!["-".to_string()]), None] {
        let mut s = Sys::new("1");
        s.others = others;
        let mut lease = Some(FLease { value: "0".into(), id: 3 });
        release_localnet(&mut s, "eth0", &mut lease).unwrap();
        assert_eq!(s.log[1..], ["close #3"]);
        assert_eq!(s.localnet["eth0"], "1");
    }
}

#[derive(Default)]
struct Nl {
    links: BTreeMap<String, i32>,
    routes: Vec<RestoreRoute>,
    fail_list: bool,
    fail_replace: bool,
    del_errno: Option<i32>,
    log: Vec<String>,
}

fn nlerr(errno: Option<i32>, m: &str) -> NlError {
    NlError { errno, message: m.into() }
}

impl RestoreNetlink for Nl {
    fn link_index(&mut self, name: &str) -> Result<Option<i32>, NlError> {
        if name == "boom" {
            return Err(nlerr(Some(libc::EPERM), "operation not permitted"));
        }
        Ok(self.links.get(name).copied())
    }
    fn link_name(&mut self, index: i32) -> Result<Option<String>, NlError> {
        Ok(self.links.iter().find(|(_, i)| **i == index).map(|(n, _)| n.clone()))
    }
    fn route_list(&mut self) -> Result<Vec<RestoreRoute>, NlError> {
        if self.fail_list {
            return Err(nlerr(None, "dump failed"));
        }
        Ok(self.routes.clone())
    }
    fn route_replace(&mut self, route: &RestoreRoute) -> Result<(), NlError> {
        if self.fail_replace {
            return Err(nlerr(None, "replace failed"));
        }
        self.log.push(format!("replace {:?}", route.dst));
        self.routes.retain(|r| !(r.table == route.table && r.dst == route.dst && r.priority == route.priority));
        self.routes.push(route.clone());
        Ok(())
    }
    fn route_del(&mut self, route: &RestoreRoute) -> Result<(), NlError> {
        if let Some(e) = self.del_errno {
            return Err(nlerr(Some(e), "del failed"));
        }
        self.log.push(format!("del {:?}", route.dst));
        self.routes.retain(|r| r != route);
        Ok(())
    }
}

/// R1 (localnet_restore.go:19-40)
#[test]
fn r1_record_route() {
    let r = restore_route(0x0102_0304, "eth0");
    assert_eq!(r.family, libc::AF_INET as u8);
    assert_eq!(r.dst, Some((IpAddr::from([1, 2, 3, 4]), 32)));
    assert_eq!((r.table, r.route_type, r.protocol), (2026, 7, 85));
    assert_eq!(r.priority, fnv32a(b"eth0"));
}

/// R2 (localnet_restore.go:42-51)
#[test]
fn r2_record_index_only_from_unreachable_v4_host() {
    let r = restore_route(7, "eth0");
    assert_eq!(restore_interface_index(&r), Some(7));
    let mut other = r.clone();
    other.route_type = 1;
    assert_eq!(restore_interface_index(&other), None);
    let mut other = r.clone();
    other.dst = Some((IpAddr::from([0, 0, 0, 0]), 24));
    assert_eq!(restore_interface_index(&other), None);
    let mut other = r.clone();
    other.dst = Some(("::7".parse().unwrap(), 128));
    assert_eq!(restore_interface_index(&other), None);
    other.dst = None;
    assert_eq!(restore_interface_index(&other), None);
}

/// R3 (localnet_restore.go:61-82)
#[test]
fn r3_record_refuses_foreign_route() {
    let mut n = Nl::default();
    assert_eq!(msg(record_restore(&mut n, "eth0").unwrap_err()), "find interface eth0: Link not found");
    assert_eq!(msg(record_restore(&mut n, "boom").unwrap_err()), "find interface boom: operation not permitted");
    n.links.insert("eth0".into(), 5);
    let mut foreign = restore_route(5, "eth0");
    foreign.protocol = 4;
    n.routes.push(foreign.clone());
    assert_eq!(
        msg(record_restore(&mut n, "eth0").unwrap_err()),
        "route_localnet restore record collides with a foreign route for eth0"
    );
    foreign.priority += 1;
    n.routes = vec![foreign];
    record_restore(&mut n, "eth0").unwrap();
    assert!(n.routes.contains(&restore_route(5, "eth0")));
    n.fail_replace = true;
    assert_eq!(
        msg(record_restore(&mut n, "eth0").unwrap_err()),
        "record route_localnet restore for eth0: replace failed"
    );
}

/// R4 (localnet_restore.go:53-59, 84-100)
#[test]
fn r4_recorded() {
    let mut n = Nl::default();
    n.links.insert("eth0".into(), 5);
    assert!(!restore_recorded(&mut n, "eth0").unwrap());
    let mut wrong_proto = restore_route(5, "eth0");
    wrong_proto.protocol = 3;
    n.routes.push(wrong_proto);
    assert!(!restore_recorded(&mut n, "eth0").unwrap());
    n.routes.push(restore_route(5, "eth1"));
    assert!(!restore_recorded(&mut n, "eth0").unwrap());
    n.routes.push(restore_route(5, "eth0"));
    assert!(restore_recorded(&mut n, "eth0").unwrap());
    n.fail_list = true;
    assert_eq!(msg(restore_recorded(&mut n, "eth0").unwrap_err()), "list route_localnet restore records: dump failed");
}

/// R5 (localnet_restore.go:102-119)
#[test]
fn r5_forget() {
    let mut n = Nl::default();
    forget_restore(&mut n, "eth0").unwrap();
    assert!(n.log.is_empty());
    n.links.insert("eth0".into(), 5);
    n.routes.push(restore_route(5, "eth0"));
    forget_restore(&mut n, "eth0").unwrap();
    assert!(n.routes.is_empty());
    for errno in [libc::ENOENT, libc::ESRCH] {
        n.del_errno = Some(errno);
        forget_restore(&mut n, "eth0").unwrap();
    }
    n.del_errno = Some(libc::EPERM);
    assert_eq!(msg(forget_restore(&mut n, "eth0").unwrap_err()), "remove route_localnet restore record: del failed");
    assert!(forget_restore(&mut n, "boom").is_err());
}

/// R6 (localnet_restore.go:124-151)
#[test]
fn r6_reclaim_drops_stale_records() {
    let mut n = Nl::default();
    n.links.insert("eth0".into(), 5);
    let mut not_record = restore_route(9, "x");
    not_record.route_type = 1;
    let gone = restore_route(9, "eth9");
    let renamed = restore_route(5, "old0");
    n.routes = vec![not_record.clone(), gone, renamed];
    let mut s = Sys::new("1");
    reclaim_shared_rewrite_localnet(&mut n, &mut s).unwrap();
    assert_eq!(n.routes, vec![not_record]);
    assert!(s.log.is_empty(), "no lease work for stale records");
}

/// R7 (localnet_restore.go:152-174)
#[test]
fn r7_reclaim_live_record() {
    let mut n = Nl::default();
    n.links.insert("eth0".into(), 5);
    n.routes = vec![restore_route(5, "eth0")];
    let mut s = Sys::new("1");
    s.others = Some(vec!["0".into()]);
    reclaim_shared_rewrite_localnet(&mut n, &mut s).unwrap();
    assert_eq!(n.routes.len(), 1);
    assert_eq!(s.localnet["eth0"], "1");
    s.others = None;
    reclaim_shared_rewrite_localnet(&mut n, &mut s).unwrap();
    assert_eq!(n.routes.len(), 1);
    s.others = Some(vec![]);
    reclaim_shared_rewrite_localnet(&mut n, &mut s).unwrap();
    assert!(n.routes.is_empty());
    assert_eq!(s.localnet["eth0"], "0");
    assert_eq!(s.log.last().unwrap(), "write 0");
    // errors are joined across records
    n.links.insert("eth1".into(), 6);
    n.routes = vec![restore_route(5, "eth0"), restore_route(6, "eth1")];
    s.fail_restore = true;
    let e = reclaim_shared_rewrite_localnet(&mut n, &mut s).unwrap_err();
    assert_eq!(msg(e), "(restore eth0 failed | restore eth1 failed)");
    n.fail_list = true;
    assert!(reclaim_shared_rewrite_localnet(&mut n, &mut s).is_err());
}

/// R8 (route_linux.go prepareRouteReq / deserializeRoute)
#[test]
fn r8_request_and_decode() {
    let r = restore_route(0x0102_0304, "eth0");
    let (m, attrs) = restore_route_request(&r);
    assert_eq!(m[0], libc::AF_INET as u8);
    assert_eq!(m[1], 32);
    assert_eq!(m[4], 0, "table >= 256 goes in RTA_TABLE");
    assert_eq!((m[5], m[6], m[7]), (85, 0, 7));
    assert_eq!(attrs[0], (1, vec![1, 2, 3, 4]));
    assert_eq!(attrs[1], (15, 2026u32.to_ne_bytes().to_vec()));
    assert_eq!(attrs[2], (6, r.priority.to_ne_bytes().to_vec()));
    // a payload built from the request decodes back
    let mut payload = m.to_vec();
    for (t, d) in &attrs {
        let len = 4 + d.len();
        payload.extend_from_slice(&(len as u16).to_ne_bytes());
        payload.extend_from_slice(&t.to_ne_bytes());
        payload.extend_from_slice(d);
        while payload.len() % 4 != 0 {
            payload.push(0);
        }
    }
    assert_eq!(parse_restore_route(&payload), Some(r));
    let mut cloned = payload.clone();
    cloned[8..12].copy_from_slice(&0x200u32.to_ne_bytes());
    assert_eq!(parse_restore_route(&cloned), None);
    assert_eq!(parse_restore_route(&payload[..4]), None);
    // link name: IFLA_IFNAME with its NUL cut
    let mut link = vec![0u8; 16];
    link.extend_from_slice(&9u16.to_ne_bytes());
    link.extend_from_slice(&3u16.to_ne_bytes());
    link.extend_from_slice(b"eth0\0");
    link.extend_from_slice(&[0, 0, 0]);
    assert_eq!(parse_link_name(&link).as_deref(), Some("eth0"));
    // the table / protocol filter of listLocalnetRestores
    let mut n = Nl::default();
    let mut main = restore_route(1, "a");
    main.table = 254;
    n.routes = vec![main, restore_route(2, "b")];
    assert_eq!(list_restores(&mut n).unwrap(), vec![restore_route(2, "b")]);
}
