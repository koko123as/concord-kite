//! D1-D23, `shared_dataplane.rs` (sing-ebpf @57b271b runtime/shared_rewrite_dataplane.go).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use super::*;
use crate::attach::TcLinkOps;
use crate::dataplane_reconcile::LinkInfo;

type Log = Arc<Mutex<Vec<String>>>;

fn push(log: &Log, s: impl Into<String>) {
    log.lock().unwrap().push(s.into());
}

fn take(log: &Log) -> Vec<String> {
    std::mem::take(&mut *log.lock().unwrap())
}

struct FLock {
    slot: usize,
    fail: bool,
    log: Log,
}

impl InterfaceLock for FLock {
    fn slot(&self) -> usize {
        self.slot
    }
    fn close(&mut self) -> Result<(), TcError> {
        if self.fail {
            return Err(TcError::kernel("slot close failed"));
        }
        push(&self.log, format!("unlock:{}", self.slot));
        Ok(())
    }
}

#[derive(Default)]
struct K {
    links: BTreeMap<String, LinkInfo>,
    lookup_err: Option<String>,
    attached: BTreeSet<(i32, u32, String)>,
    fail_attach: Option<String>,
    fail_detach: bool,
    fail_lock_acquire: bool,
    next_slot: usize,
    fail_claim: bool,
    localnet: BTreeMap<String, String>,
    leases: u32,
    log: Log,
}

fn ether(index: i32) -> LinkInfo {
    LinkInfo { index, encap_type: "ether".into(), hardware_addr_len: 6 }
}

impl TcLinkOps for K {
    type Filter = (i32, u32, String);
    fn link_index(&mut self, name: &str) -> Result<i32, TcError> {
        Ok(self.links[name].index)
    }
    fn ensure_clsact(&mut self, i: i32) -> Result<(), TcError> {
        push(&self.log, format!("clsact:{i}"));
        Ok(())
    }
    fn attach_filter(&mut self, i: i32, spec: &FilterSpec) -> Result<Self::Filter, TcError> {
        if self.fail_attach.as_deref().is_some_and(|f| spec.name.starts_with(f)) {
            return Err(TcError::kernel("attach failed"));
        }
        push(&self.log, format!("attach:{i}:{}:{}:{}", spec.name, spec.handle, spec.program_fd));
        let f = (i, spec.parent, spec.name.clone());
        self.attached.insert(f.clone());
        Ok(f)
    }
    fn detach_filter(&mut self, f: &Self::Filter) -> Result<(), TcError> {
        if self.fail_detach {
            return Err(TcError::kernel("detach failed"));
        }
        push(&self.log, format!("detach:{}:{}", f.0, f.2));
        self.attached.remove(f);
        Ok(())
    }
}

impl TcFilterQuery for K {
    fn link_lookup(&mut self, name: &str) -> Result<Option<LinkInfo>, TcError> {
        if self.lookup_err.as_deref() == Some(name) {
            return Err(TcError::kernel("lookup failed"));
        }
        Ok(self.links.get(name).cloned())
    }
    fn filter_attached(&mut self, i: i32, parent: u32, name: &str, _: u16, _: u16) -> Result<bool, TcError> {
        Ok(self.attached.contains(&(i, parent, name.to_string())))
    }
}

impl SharedRewriteKernel for K {
    type Lock = FLock;
    type Lease = u32;
    fn acquire_lock(&mut self, _: &str, _: i32) -> Result<FLock, TcError> {
        if self.fail_lock_acquire {
            return Err(TcError::kernel("lock busy"));
        }
        let slot = self.next_slot;
        self.next_slot += 1;
        Ok(FLock { slot, fail: false, log: self.log.clone() })
    }
    fn claim_localnet(&mut self, name: &str, lease: &mut Option<u32>) -> Result<(), TcError> {
        if self.fail_claim {
            return Err(TcError::kernel("sysctl"));
        }
        self.localnet.insert(name.into(), "1".into());
        if lease.is_none() {
            self.leases += 1;
            *lease = Some(self.leases);
        }
        Ok(())
    }
    fn release_localnet(&mut self, name: &str, lease: &mut Option<u32>) -> Result<(), TcError> {
        if let Some(l) = lease.take() {
            push(&self.log, format!("release:{name}:{l}"));
        }
        Ok(())
    }
    fn read_localnet(&mut self, name: &str) -> Result<Option<String>, TcError> {
        Ok(self.localnet.get(name).cloned())
    }
}

#[derive(Default)]
struct Be {
    /// SH3: what the backend reports as a kernel-runtime owner.
    resources: crate::runtime_resources::RuntimeResources,
    log: Log,
    closed: bool,
    rebuild: bool,
    icmp: bool,
    fail_host: bool,
    fail_enable: bool,
    fail_purge: bool,
}

impl SharedRewriteBackendOps for Be {
    fn update_host_addresses(&mut self, host: &[IpAddr]) -> Result<(), TcError> {
        push(&self.log, format!("host:{}", host.len()));
        if self.fail_host {
            return Err(TcError::kernel("map"));
        }
        Ok(())
    }
    fn enable(&mut self) -> Result<(), TcError> {
        if self.fail_enable {
            return Err(TcError::kernel("enable failed"));
        }
        push(&self.log, "enable");
        Ok(())
    }
    fn disable(&mut self) -> Result<(), TcError> {
        push(&self.log, "disable");
        Ok(())
    }
    fn close(&mut self) -> Result<(), TcError> {
        push(&self.log, "backend-close");
        self.closed = true;
        Ok(())
    }
    fn is_closed(&self) -> bool {
        self.closed
    }
    fn requires_rebuild(&self) -> bool {
        self.rebuild
    }
    fn icmp_echo_reply_enabled(&self) -> bool {
        self.icmp
    }
    fn purge_interface_flows(&mut self, i: u32, cap: u32) -> Result<(), TcError> {
        push(&self.log, format!("purge:{i}:{cap}"));
        if self.fail_purge {
            return Err(TcError::kernel("purge failed"));
        }
        Ok(())
    }
    fn proxy_capacity(&self) -> u32 {
        4096
    }
    fn ingress_program_fd(&self) -> i32 {
        11
    }
    fn egress_program_fd(&self) -> i32 {
        12
    }
    fn icmp_program_fd(&self) -> i32 {
        13
    }
    fn runtime_resources(&self) -> crate::runtime_resources::RuntimeResources {
        self.resources.clone()
    }
}

struct Hooks {
    log: Log,
    prepare: Option<Result<(), &'static str>>,
    icmp: bool,
    fail_host: bool,
}

impl SharedRewriteHooks<Be> for Hooks {
    fn prepare_backend(&mut self) -> Option<Result<Be, TcError>> {
        push(&self.log, "prepare");
        self.prepare.map(|r| {
            r.map(|()| Be { log: self.log.clone(), icmp: self.icmp, fail_host: self.fail_host, ..Default::default() })
                .map_err(TcError::kernel)
        })
    }
    fn purge_userspace_flow(&mut self) {
        push(&self.log, "hook:purge");
    }
    fn ready(&mut self, a: Vec<String>) {
        push(&self.log, format!("hook:ready:{}", a.join(",")));
    }
    fn warn_flow_purge(&mut self, n: &str, e: &TcError) {
        push(&self.log, format!("hook:warn:{n}:{e}"));
    }
}

type Plane = SharedRewriteDataPlane<Be, (i32, u32, String), FLock, u32>;

fn setup(links: &[(&str, i32)]) -> (K, Plane, Log) {
    let log: Log = Arc::default();
    let mut k = K { log: log.clone(), ..Default::default() };
    for (n, i) in links {
        k.links.insert(n.to_string(), ether(*i));
    }
    let hooks = Hooks { log: log.clone(), prepare: Some(Ok(())), icmp: false, fail_host: false };
    (k, Plane::new(Box::new(hooks), 1), log)
}

fn names(n: &[&str]) -> Vec<String> {
    n.iter().map(|s| s.to_string()).collect()
}

fn host() -> Vec<IpAddr> {
    vec![IpAddr::from([192, 168, 1, 2])]
}

fn with_hooks(p: &mut Plane, log: &Log, prepare: Option<Result<(), &'static str>>, icmp: bool, fail_host: bool) {
    p.hooks = Box::new(Hooks { log: log.clone(), prepare, icmp, fail_host });
}

/// D1: :45-82
#[test]
fn d1_lock_holders() {
    let log: Log = Arc::default();
    let mut a = SharedSlotLock::new(FLock { slot: 3, fail: false, log: log.clone() });
    let mut b = a.share();
    assert_eq!((a.index(), b.index(), a.holder_count()), (3, 3, 2));
    a.close().unwrap();
    assert!(take(&log).is_empty(), "not the last holder");
    assert_eq!(a.index(), 0);
    a.close().unwrap();
    b.close().unwrap();
    assert_eq!(take(&log), vec!["unlock:3"]);
    let mut f = SharedSlotLock::new(FLock { slot: 1, fail: true, log });
    assert!(f.close().is_err());
    assert!(f.is_held(), "a failed slot close keeps the holder");
}

/// D2: :85-102
#[test]
fn d2_replacement_generation() {
    let (mut k, mut p, _) = setup(&[("eth0", 5)]);
    p.reconcile(&mut k, &names(&["eth0"]), &host()).unwrap();
    let prev = p.attachments.remove("eth0").unwrap();
    assert_eq!(p.replacement_generation(&prev).unwrap(), 1);
    for g in 1..TC_FILTER_GENERATIONS {
        let mut r = SharedRewriteAttachment::new("eth0", 5);
        r.slot = prev.slot;
        r.generation = g;
        r.localnet = Some(9);
        p.retired.push(r);
    }
    assert_eq!(
        p.replacement_generation(&prev).unwrap_err().message,
        "every filter generation of interface eth0 is held by an attachment that could not detach"
    );
    p.retired[3].localnet = None; // closed: its generation is free again
    assert_eq!(p.replacement_generation(&prev).unwrap(), 4);
}

/// D3: :117-127
#[test]
fn d3_retired_queue_bounded() {
    let (_, mut p, _) = setup(&[]);
    p.retain_retired(SharedRewriteAttachment::new("closed", 1));
    assert!(p.retired.is_empty());
    for i in 0..20 {
        let mut a = SharedRewriteAttachment::new("x", i);
        a.localnet = Some(1);
        p.retain_retired(a);
    }
    assert_eq!(p.retired.len(), MAX_RETIRED_SHARED_REWRITE_ATTACHMENTS);
    assert_eq!(p.retired[0].interface_index, 4);
}

/// D4, D14: :129-182, :238-249, :407-416
#[test]
fn d4_d14_events_in_order_after_commit() {
    let (mut k, mut p, log) = setup(&[("eth1", 6), ("eth0", 5)]);
    p.reconcile(&mut k, &names(&["eth1", "eth0"]), &host()).unwrap();
    let l = take(&log);
    let hooks: Vec<&String> = l.iter().filter(|s| s.starts_with("hook:")).collect();
    assert_eq!(hooks, vec!["hook:ready:eth0(clsact),eth1(clsact)", "hook:purge"]);
    assert!(l.contains(&"enable".to_string()) && l.contains(&"host:1".to_string()));
    assert!(p.is_enabled());
    // Nothing changed: no event; Ready only once.
    p.reconcile(&mut k, &names(&["eth1", "eth0"]), &host()).unwrap();
    assert!(take(&log).iter().all(|s| !s.starts_with("hook:")));
}

/// D5: :235-237
#[test]
fn d5_closed_runtime() {
    let (mut k, mut p, log) = setup(&[("eth0", 5)]);
    p.close(&mut k).unwrap();
    take(&log);
    assert_eq!(
        p.reconcile(&mut k, &names(&["eth0"]), &host()).unwrap_err().message,
        "shared packet-rewrite runtime is closed"
    );
    assert!(take(&log).is_empty());
}

/// D6: :251-267
#[test]
fn d6_desired_interfaces() {
    let (mut k, mut p, _) = setup(&[("eth0", 5)]);
    p.reconcile(&mut k, &names(&["missing"]), &host()).unwrap();
    assert!(p.backend.is_none(), "a missing link is skipped");
    k.lookup_err = Some("eth0".into());
    assert_eq!(
        p.reconcile(&mut k, &names(&["eth0"]), &host()).unwrap_err().message,
        "find shared packet-rewrite interface eth0: lookup failed"
    );
    k.lookup_err = None;
    k.links.insert("tun0".into(), LinkInfo { index: 9, encap_type: "none".into(), hardware_addr_len: 0 });
    assert_eq!(
        p.reconcile(&mut k, &names(&["tun0"]), &host()).unwrap_err().message,
        "shared packet-rewrite interface tun0 must use Ethernet framing"
    );
    k.links.insert("odd".into(), LinkInfo { index: 10, encap_type: "infiniband".into(), hardware_addr_len: 0 });
    assert!(p
        .reconcile(&mut k, &names(&["odd"]), &host())
        .unwrap_err()
        .message
        .contains("unsupported link encapsulation"));
}

/// D7: :269-282
#[test]
fn d7_backend_factory() {
    let (mut k, mut p, log) = setup(&[("eth0", 5)]);
    with_hooks(&mut p, &log, None, false, false);
    assert_eq!(
        p.reconcile(&mut k, &names(&["eth0"]), &host()).unwrap_err().message,
        "shared packet-rewrite backend factory is unavailable"
    );
    with_hooks(&mut p, &log, Some(Err("no memory")), false, false);
    assert_eq!(
        p.reconcile(&mut k, &names(&["eth0"]), &host()).unwrap_err().message,
        "initialize shared packet-rewrite backend: no memory"
    );
    take(&log);
    p.reconcile(&mut k, &[], &host()).unwrap();
    assert!(!take(&log).contains(&"prepare".to_string()), "nothing wanted, nothing prepared");
}

/// D8: :283-294
#[test]
fn d8_host_addresses() {
    let (mut k, mut p, log) = setup(&[("eth0", 5)]);
    with_hooks(&mut p, &log, Some(Ok(())), false, true);
    let e = p.reconcile(&mut k, &names(&["eth0"]), &host()).unwrap_err();
    assert_eq!(e.message, "update shared packet-rewrite host addresses: map");
    assert!(take(&log).contains(&"backend-close".to_string()), "the new backend is closed");
    assert!(p.backend.is_none());
    with_hooks(&mut p, &log, Some(Ok(())), false, false);
    p.reconcile(&mut k, &names(&["eth0"]), &host()).unwrap();
    p.backend.as_mut().unwrap().fail_host = true;
    let e = p.reconcile(&mut k, &names(&["eth0"]), &[]).unwrap_err();
    assert_eq!(e.message, "update shared packet-rewrite host addresses: map");
    assert!(!take(&log).contains(&"backend-close".to_string()), "an existing backend stays");
    assert_eq!(p.host_addresses, host());
}

/// D9: :325-339
#[test]
fn d9_existing_attachment_kept() {
    let (mut k, mut p, log) = setup(&[("eth0", 5)]);
    p.reconcile(&mut k, &names(&["eth0"]), &host()).unwrap();
    k.localnet.insert("eth0".into(), "0".into());
    take(&log);
    p.reconcile(&mut k, &names(&["eth0"]), &host()).unwrap();
    assert_eq!(k.localnet["eth0"], "1", "route_localnet repaired");
    assert!(take(&log).iter().all(|s| !s.starts_with("attach")), "a healthy attachment is kept");
    k.fail_claim = true;
    let e = p.reconcile(&mut k, &names(&["eth0"]), &host()).unwrap_err();
    assert_eq!(e.message, "repair route_localnet for eth0: sysctl");
    assert!(p.attachments.contains_key("eth0"), "the committed attachment stays");
}

/// D10, D13: :340-358, :378-405
#[test]
fn d10_d13_replacement_under_shared_lock() {
    let (mut k, mut p, log) = setup(&[("eth0", 5)]);
    p.reconcile(&mut k, &names(&["eth0"]), &host()).unwrap();
    let ingress = p.attachments["eth0"].ingress.name.clone();
    k.attached.retain(|f| f.2 != ingress); // a filter went missing
    take(&log);
    p.reconcile(&mut k, &names(&["eth0"]), &host()).unwrap();
    let a = &p.attachments["eth0"];
    assert_eq!((a.slot, a.generation), (0, 1), "same slot, a new generation");
    assert_eq!(a.localnet, Some(2), "the replacement holds a lease of its own (:695 claim)");
    let l = take(&log);
    assert!(l.contains(&"purge:5:4096".to_string()));
    assert!(!l.iter().any(|s| s.starts_with("unlock")), "the slot is still held by the replacement");
    assert!(l.contains(&"release:eth0:1".to_string()), "the replaced lease is released after the commit");
    assert_eq!(k.next_slot, 1, "no new lock acquired");
    // A detach that fails keeps the old attachment retired; the reconcile still commits.
    let ingress = p.attachments["eth0"].ingress.name.clone();
    k.attached.retain(|f| f.2 != ingress);
    k.fail_detach = true;
    let e = p.reconcile(&mut k, &names(&["eth0"]), &host()).unwrap_err();
    assert!(e.message.contains("detach shared packet-rewrite interface eth0: detach failed"), "{}", e.message);
    assert_eq!(p.attachments["eth0"].generation, 0);
    assert_eq!(p.retired.len(), 1);
    // A new interface: an attach error is caused by its step.
    k.fail_detach = false;
    p.close(&mut k).unwrap();
    let (mut k, mut p, _) = setup(&[("eth0", 5)]);
    k.fail_lock_acquire = true;
    assert_eq!(
        p.reconcile(&mut k, &names(&["eth0"]), &host()).unwrap_err().message,
        "attach shared packet-rewrite interface eth0: lock busy"
    );
}

/// D11, D12: :303-323, :364-376
#[test]
fn d11_d12_enable_failure_rolls_back() {
    let (mut k, mut p, log) = setup(&[("eth0", 5), ("eth1", 6)]);
    p.reconcile(&mut k, &names(&["eth0"]), &host()).unwrap();
    p.reconcile(&mut k, &[], &host()).unwrap();
    assert!(!p.is_enabled() && take(&log).contains(&"disable".to_string()));
    p.backend.as_mut().unwrap().fail_enable = true;
    let e = p.reconcile(&mut k, &names(&["eth0", "eth1"]), &[]).unwrap_err();
    assert_eq!(e.message, "enable failed");
    let l = take(&log);
    let detaches: Vec<&String> = l.iter().filter(|s| s.starts_with("detach")).collect();
    assert!(detaches[0].starts_with("detach:6"), "newest first: {l:?}");
    assert!(l.contains(&"host:1".to_string()), "host addresses rolled back");
    assert!(l.contains(&"hook:purge".to_string()), "a change was made before the failure");
    assert!(p.attachments.is_empty() && !p.is_enabled());
    assert!(p.backend.is_some(), "an existing backend stays");
    // A backend made in this call is closed by the rollback.
    let (mut k, mut p, log) = setup(&[("eth0", 5)]);
    k.fail_attach = Some(tc_slot_filter(0, 0, TcFilterRole::RewriteIngress).name);
    assert!(p
        .reconcile(&mut k, &names(&["eth0"]), &host())
        .unwrap_err()
        .message
        .starts_with("attach shared packet-rewrite interface eth0: attach failed"));
    assert!(take(&log).contains(&"backend-close".to_string()));
    assert!(p.backend.is_none());
}

/// D15: :496-503
#[test]
fn d15_detach_purges_flows() {
    let (mut k, mut p, log) = setup(&[("eth0", 5)]);
    p.reconcile(&mut k, &names(&["eth0"]), &host()).unwrap();
    p.backend.as_mut().unwrap().fail_purge = true;
    take(&log);
    p.reconcile(&mut k, &[], &host()).unwrap();
    let l = take(&log);
    assert!(l.contains(&"hook:warn:eth0:purge failed".to_string()));
    assert!(l.iter().any(|s| s == "release:eth0:1"), "the attachment is still closed: {l:?}");
}

/// D16: :436-494
#[test]
fn d16_health_check() {
    let (mut k, mut p, _) = setup(&[("eth0", 5)]);
    let n = names(&["eth0"]);
    assert!(!p.health_check(&mut k, &n, &host()).unwrap(), "nothing attached yet");
    assert!(p.health_check(&mut k, &[], &host()).unwrap());
    p.reconcile(&mut k, &n, &host()).unwrap();
    assert!(p.health_check(&mut k, &n, &host()).unwrap());
    assert!(!p.health_check(&mut k, &n, &[]).unwrap(), "host addresses differ");
    k.localnet.insert("eth0".into(), "0".into());
    assert!(!p.health_check(&mut k, &n, &host()).unwrap());
    k.localnet.remove("eth0");
    assert!(!p.health_check(&mut k, &n, &host()).unwrap(), "missing route_localnet");
    k.localnet.insert("eth0".into(), "1".into());
    p.backend.as_mut().unwrap().rebuild = true;
    assert!(!p.health_check(&mut k, &n, &host()).unwrap());
    p.backend.as_mut().unwrap().rebuild = false;
    k.links.insert("eth0".into(), ether(8));
    assert!(!p.health_check(&mut k, &n, &host()).unwrap(), "index changed");
    k.links.insert("eth0".into(), LinkInfo { index: 5, encap_type: "none".into(), hardware_addr_len: 0 });
    assert!(!p.health_check(&mut k, &n, &host()).unwrap(), "non-Ethernet is only unhealthy");
    k.links.insert("eth0".into(), ether(5));
    k.lookup_err = Some("eth0".into());
    assert!(p.health_check(&mut k, &n, &host()).is_err());
    k.lookup_err = None;
    p.retired.push({
        let mut r = SharedRewriteAttachment::new("old", 1);
        r.localnet = Some(7);
        r
    });
    assert!(!p.health_check(&mut k, &n, &host()).unwrap(), "retired work pending");
}

/// D17, D18: :627-753
#[test]
fn d17_d18_attach_filters_and_icmp() {
    let (mut k, mut p, log) = setup(&[("eth0", 5)]);
    with_hooks(&mut p, &log, Some(Ok(())), true, false);
    p.reconcile(&mut k, &names(&["eth0"]), &host()).unwrap();
    let l = take(&log);
    let a = &p.attachments["eth0"];
    let e = tc_slot_filter(0, 0, TcFilterRole::RewriteEgress);
    let i = tc_slot_filter(0, 0, TcFilterRole::RewriteIngress);
    let c = tc_slot_filter(0, 0, TcFilterRole::RewriteIcmp);
    let attaches: Vec<&String> = l.iter().filter(|s| s.starts_with("attach") || s.starts_with("clsact")).collect();
    assert_eq!(
        attaches,
        vec![
            "clsact:5",
            &format!("attach:5:{}:{}:12", e.name, e.handle),
            &format!("attach:5:{}:{}:11", i.name, i.handle),
            &format!("attach:5:{}:{}:13", c.name, c.handle),
        ]
    );
    assert_eq!(
        (a.attachment_type.as_str(), a.selection.selected.as_str(), a.selection.verified),
        ("clsact", "clsact", true)
    );
    assert!(p.health_check(&mut k, &names(&["eth0"]), &host()).unwrap());
    k.attached.remove(&(5, HANDLE_MIN_INGRESS, c.name.clone()));
    assert!(!p.health_check(&mut k, &names(&["eth0"]), &host()).unwrap(), "ICMP filter checked when enabled");
    // Without ICMP the ICMP filter is not looked at.
    let (mut k, mut p, _) = setup(&[("eth0", 5)]);
    p.reconcile(&mut k, &names(&["eth0"]), &host()).unwrap();
    assert!(p.attachments["eth0"].icmp_filter.is_none());
    assert!(p.health_check(&mut k, &names(&["eth0"]), &host()).unwrap());
}

/// D18: a failed attach closes what it made and joins that close
#[test]
fn d18_failed_attach_closes() {
    let (mut k, _, log) = setup(&[("eth0", 5)]);
    let i = tc_slot_filter(0, 0, TcFilterRole::RewriteIngress);
    k.fail_attach = Some(i.name.clone());
    let be = Be::default();
    let r = attach_shared_rewrite_interface(&mut k, "eth0", 5, &be, 1, AttachOptions { lock: None, generation: 0 });
    assert_eq!(r.err().unwrap().message, "attach failed");
    let l = take(&log);
    assert!(l.iter().any(|s| s.starts_with("detach:5")), "egress detached: {l:?}");
    assert!(l.contains(&"release:eth0:1".to_string()) && l.contains(&"unlock:0".to_string()));
}

/// D19: :754-798
#[test]
fn d19_attachment_close_order() {
    let (mut k, _, log) = setup(&[("eth0", 5)]);
    let be = Be::default();
    let mut a = attach_shared_rewrite_interface(&mut k, "eth0", 5, &be, 1, AttachOptions { lock: None, generation: 0 })
        .unwrap();
    take(&log);
    k.fail_detach = true;
    assert!(a.close(&mut k).is_err());
    assert!(!a.is_closed() && a.localnet.is_some() && a.lock.is_some(), "nothing else released");
    k.fail_detach = false;
    a.close(&mut k).unwrap();
    let l = take(&log);
    assert_eq!(&l[l.len() - 2..], &["release:eth0:1".to_string(), "unlock:0".to_string()]);
    assert!(a.is_closed());
}

/// D20: :562-609
#[test]
fn d20_close() {
    let (mut k, mut p, log) = setup(&[("eth0", 5)]);
    p.reconcile(&mut k, &names(&["eth0"]), &host()).unwrap();
    take(&log);
    k.fail_detach = true;
    assert!(p.close(&mut k).is_err());
    assert!(!p.closed && p.attachments.len() == 1, "an attachment left keeps the runtime open");
    assert!(take(&log).contains(&"disable".to_string()));
    k.fail_detach = false;
    p.close(&mut k).unwrap();
    assert!(p.closed && p.backend.is_none());
    let l = take(&log);
    assert!(l.contains(&"backend-close".to_string()) && !l.contains(&"disable".to_string()));
    p.close(&mut k).unwrap();
    assert!(take(&log).is_empty(), "closing twice does nothing");
}

/// D21: :505-560
#[test]
fn d21_descriptions_and_diagnostics() {
    let (mut k, mut p, _) = setup(&[("wlan0", 7), ("eth0", 5)]);
    p.reconcile(&mut k, &names(&["wlan0", "eth0"]), &host()).unwrap();
    assert_eq!(p.attachment_descriptions(), vec!["eth0(clsact)", "wlan0(clsact)"]);
    let d = p.attachment_diagnostics();
    assert_eq!(d.iter().map(|a| a.interface_name.as_str()).collect::<Vec<_>>(), vec!["eth0", "wlan0"]);
    let a = &d[0];
    assert_eq!((a.role.as_str(), a.framing.as_str(), a.mechanism.as_str()), ("shared", "ethernet", "clsact"));
    assert_eq!((a.interface_index, a.slot, a.icmp_echo_reply), (5, 0, false));
    assert_eq!(d[1].slot, 1);
    let s = &a.selections["attachment"];
    assert_eq!(
        (s.requested.as_str(), s.selected.as_str(), s.stage.as_str(), s.verified),
        ("tcx", "clsact", "attach", true)
    );
    let f = &a.selections["framing"];
    assert_eq!(
        (f.requested.as_str(), f.selected.as_str(), f.stage.as_str()),
        ("ethernet", "ethernet", "interface_classification")
    );
}

/// D22: :800-845
#[test]
fn d22_localnet_files() {
    let root = std::env::temp_dir().join(format!("ck-localnet-{}", std::process::id()));
    let path = shared_rewrite_localnet_path(&root, "eth0");
    assert!(path.ends_with("proc/sys/net/ipv4/conf/eth0/route_localnet"));
    assert!(ensure_shared_rewrite_localnet(&root, "eth0")
        .unwrap_err()
        .message
        .starts_with("read route_localnet for eth0: "));
    restore_shared_rewrite_localnet(&root, "eth0").unwrap();
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, "0\n").unwrap();
    assert!(ensure_shared_rewrite_localnet(&root, "eth0").unwrap());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "1");
    assert!(!ensure_shared_rewrite_localnet(&root, "eth0").unwrap());
    restore_shared_rewrite_localnet(&root, "eth0").unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "0");
    std::fs::write(&path, "2").unwrap();
    assert_eq!(
        ensure_shared_rewrite_localnet(&root, "eth0").unwrap_err().message,
        "unexpected route_localnet value for eth0"
    );
    restore_shared_rewrite_localnet(&root, "eth0").unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "2");
    std::fs::remove_dir_all(&root).unwrap();
}

/// D23: :847-852, and the SharedDataPlaneOps state it feeds
#[test]
fn d23_backend_state() {
    let (mut k, mut p, _) = setup(&[("eth0", 5)]);
    assert_eq!(p.backend_state(), (false, false));
    p.reconcile(&mut k, &names(&["eth0"]), &host()).unwrap();
    p.backend.as_mut().unwrap().rebuild = true;
    assert_eq!(p.backend_state(), (false, true));
    let rt = SharedRewriteRuntime { kernel: k, plane: p };
    assert_eq!(rt.state(), (false, true));
    assert_eq!(rt.attachment_diagnostics().unwrap().len(), 1);
}

/// SH3 — diagnostics_api.go:90-92 `shared.sharedBackendInstance()`; runtime_resources.go:112-114:
/// the data plane reports its backend's resources, and nothing while it has no backend (Go's nil
/// owner) or after close drops it.
#[test]
fn sh3_plane_reports_its_backend_resources() {
    use crate::runtime_resources::{RuntimeProgram, RuntimeResources};
    use crate::shared_rewrite::SharedKernelRuntime;
    let (mut k, mut p, _) = setup(&[("eth0", 5)]);
    let marker = RuntimeResources {
        programs: vec![RuntimeProgram { id: 7, name: "sb_share_in".into(), program_type: 3, map_ids: vec![] }],
        ..Default::default()
    };
    let rt = SharedRewriteRuntime { kernel: k, plane: p };
    assert_eq!(SharedKernelRuntime::runtime_resources(&rt), RuntimeResources::default(), "no backend yet");
    let SharedRewriteRuntime { kernel, plane } = rt;
    (k, p) = (kernel, plane);
    p.reconcile(&mut k, &names(&["eth0"]), &host()).unwrap();
    p.backend.as_mut().unwrap().resources = marker.clone();
    let mut rt = SharedRewriteRuntime { kernel: k, plane: p };
    assert_eq!(SharedKernelRuntime::runtime_resources(&rt), marker);
    SharedKernelRuntime::close(&mut rt).unwrap();
    assert_eq!(SharedKernelRuntime::runtime_resources(&rt), RuntimeResources::default(), "closed");
}
