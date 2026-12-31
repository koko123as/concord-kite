//! P1-P4, `shared_dataplane_prod.rs` (sing-ebpf @57b271b runtime/shared_rewrite_dataplane.go).

use core_ebpf_config::tc_cleanup::{NetlinkError, TcFilter};

use super::*;
use crate::dataplane_attach::InterfaceLock;
use crate::localnet_lease::LeaseValue;

#[derive(Default)]
struct Nl {
    log: Vec<String>,
}

impl TcLinkOps for Nl {
    type Filter = AttachedFilter;
    fn link_index(&mut self, name: &str) -> Result<i32, TcError> {
        self.log.push(format!("index {name}"));
        Ok(7)
    }
    fn ensure_clsact(&mut self, ifindex: i32) -> Result<(), TcError> {
        self.log.push(format!("clsact {ifindex}"));
        Ok(())
    }
    fn attach_filter(&mut self, ifindex: i32, spec: &FilterSpec) -> Result<AttachedFilter, TcError> {
        self.log.push(format!("attach {ifindex} {}", spec.name));
        Ok(AttachedFilter {
            ifindex,
            parent: spec.parent,
            handle: spec.handle,
            priority: spec.priority,
            name: spec.name.clone(),
        })
    }
    fn detach_filter(&mut self, filter: &AttachedFilter) -> Result<(), TcError> {
        self.log.push(format!("detach {}", filter.name));
        Ok(())
    }
}

impl TcFilterQuery for Nl {
    fn link_lookup(&mut self, name: &str) -> Result<Option<LinkInfo>, TcError> {
        self.log.push(format!("lookup {name}"));
        Ok(Some(LinkInfo { index: 7, encap_type: "ether".into(), hardware_addr_len: 6 }))
    }
    fn filter_attached(&mut self, ifindex: i32, parent: u32, name: &str, h: u16, p: u16) -> Result<bool, TcError> {
        self.log.push(format!("attached? {ifindex} {parent:#x} {name} {h} {p}"));
        Ok(true)
    }
}

impl ReclaimNetlink for Nl {
    fn link_exists(&mut self, _index: i32) -> Result<bool, NetlinkError> {
        Ok(true)
    }
    fn filter_list(&mut self, index: i32, parent: u32) -> Result<Vec<TcFilter>, NetlinkError> {
        self.log.push(format!("list {index} {parent:#x}"));
        Ok(Vec::new())
    }
    fn filter_del(&mut self, _filter: &TcFilter) -> Result<(), NetlinkError> {
        Ok(())
    }
}

struct L(String);
impl LeaseValue for L {
    fn value(&self) -> &str {
        &self.0
    }
}

#[derive(Default)]
struct Sys {
    log: Vec<String>,
}

impl LocalnetLeaseSys for Sys {
    type Mutex = ();
    type Lease = L;
    fn lock(&mut self, key: &str) -> Result<(), TcError> {
        self.log.push(format!("lock {key}"));
        Ok(())
    }
    fn acquire_lease(&mut self, _key: &str, value: &str) -> Result<L, TcError> {
        self.log.push(format!("acquire {value}"));
        Ok(L(value.into()))
    }
    fn close_lease(&mut self, lease: &mut L) -> Result<(), TcError> {
        self.log.push(format!("close {}", lease.0));
        Ok(())
    }
    fn lease_values(&mut self, _key: &str, _own: Option<&L>) -> Option<Vec<String>> {
        Some(Vec::new())
    }
    fn read_localnet(&mut self, _name: &str) -> Result<String, TcError> {
        Ok("0".into())
    }
    fn ensure_localnet(&mut self, _name: &str) -> Result<bool, TcError> {
        self.log.push("write 1".into());
        Ok(true)
    }
    fn restore_localnet(&mut self, _name: &str) -> Result<(), TcError> {
        self.log.push("write 0".into());
        Ok(())
    }
    fn record_restore(&mut self, _name: &str) -> Result<(), TcError> {
        self.log.push("record".into());
        Ok(())
    }
    fn restore_recorded(&mut self, _name: &str) -> Result<bool, TcError> {
        Ok(false)
    }
    fn forget_restore(&mut self, _name: &str) -> Result<(), TcError> {
        self.log.push("forget".into());
        Ok(())
    }
}

fn kernel(root: PathBuf) -> ProdSharedRewriteKernel<Nl, Sys> {
    ProdSharedRewriteKernel { netlink: Nl::default(), lease: Sys::default(), root }
}

/// P1 (shared_rewrite_dataplane.go:695-753): filters and queries go to the netlink side
#[test]
fn p1_filters_are_the_netlink_ones() {
    let mut k = kernel("/".into());
    assert_eq!(k.link_lookup("eth0").unwrap().unwrap().index, 7);
    k.ensure_clsact(7).unwrap();
    let spec = FilterSpec { parent: 0xFFFF_FFF2, name: "n".into(), handle: 3, priority: 9, program_fd: 5 };
    let f = k.attach_filter(7, &spec).unwrap();
    assert!(k.filter_attached(7, 0xFFFF_FFF2, "n", 3, 9).unwrap());
    k.detach_filter(&f).unwrap();
    assert_eq!(k.link_index("eth0").unwrap(), 7);
    assert_eq!(
        k.netlink.log,
        ["lookup eth0", "clsact 7", "attach 7 n", "attached? 7 0xfffffff2 n 3 9", "detach n", "index eth0"]
    );
}

/// P2 (shared_rewrite_dataplane.go:640-645): acquireTCInterfaceLock, reclaiming the slot
#[test]
fn p2_lock_is_the_tc_interface_lock() {
    let mut k = kernel("/".into());
    // an index no other test (or process) uses, so slot 0 is free
    let mut lock = k.acquire_lock("p2test0", 987_654).unwrap();
    assert_eq!(lock.slot(), 0);
    assert!(k.netlink.log.iter().any(|l| l.starts_with("list 987654")), "stale filters of the slot reclaimed");
    let second = k.acquire_lock("p2test0", 987_654).unwrap();
    assert_eq!(second.slot(), 1, "a held slot is not handed out twice");
    lock.close().unwrap();
}

/// P3 (shared_rewrite_dataplane.go:651, 789): claim / release through the lease logic
#[test]
fn p3_claim_and_release_use_the_lease() {
    let mut k = kernel("/".into());
    let mut lease = None;
    k.claim_localnet("eth0", &mut lease).unwrap();
    assert_eq!(lease.as_ref().unwrap().0, "0");
    k.release_localnet("eth0", &mut lease).unwrap();
    assert!(lease.is_none());
    let key = crate::localnet_lease::lease_key("eth0");
    assert_eq!(
        k.lease.log,
        [
            format!("lock {key}"),
            "write 1".into(),
            "record".into(),
            "acquire 0".into(),
            format!("lock {key}"),
            "write 0".into(),
            "forget".into(),
            "close 0".into(),
        ]
    );
}

/// P4 (shared_rewrite_dataplane.go:478-487): trimmed text, missing is None
#[test]
fn p4_read_localnet() {
    let root = std::env::temp_dir().join(format!("ck-p4-{}", std::process::id()));
    let dir = root.join("proc/sys/net/ipv4/conf/eth0");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("route_localnet"), "1\n").unwrap();
    let mut k = kernel(root.clone());
    assert_eq!(k.read_localnet("eth0").unwrap().as_deref(), Some("1"));
    assert_eq!(k.read_localnet("eth1").unwrap(), None);
    // a directory where the file should be is another error
    std::fs::create_dir_all(root.join("proc/sys/net/ipv4/conf/eth2/route_localnet")).unwrap();
    assert!(k.read_localnet("eth2").is_err());
    std::fs::remove_dir_all(&root).unwrap();
}

/// P3 + L4 / L8 / R3-R7 over the real kernel (`#[ignore]`d, run by the core-ebpf-privileged-tc
/// job with `KITE_EBPF_PRIV=1`, root): in a throwaway network namespace, a claim enables
/// route_localnet on a veth end and records the restore; a release restores it and forgets the
/// record; a lease dropped without release (a crashed runtime) is reclaimed by
/// `ReclaimSharedRewriteLocalnet` (sysctl_lease.go:102-172, localnet_restore.go:61-174).
#[test]
#[ignore]
fn p3_localnet_lease_over_the_kernel() {
    use crate::delivery_hook_prod::tests::{isolated, privileged};
    use crate::localnet_lease::{reclaim_shared_rewrite_localnet, restore_recorded, ProdRestoreNetlink};
    if !privileged() {
        return;
    }
    isolated(|| {
        let sh = |args: &[&str]| {
            let out = std::process::Command::new(args[0]).args(&args[1..]).output().unwrap();
            assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
        };
        sh(&["ip", "link", "add", "sbl0a", "type", "veth", "peer", "name", "sbl0b"]);
        let path = "/proc/sys/net/ipv4/conf/sbl0a/route_localnet";
        let read = || std::fs::read_to_string(path).unwrap().trim().to_string();
        assert_eq!(read(), "0");
        let mut k = ProdSharedRewriteKernel::default();
        let mut lease = None;
        k.claim_localnet("sbl0a", &mut lease).unwrap();
        assert_eq!(read(), "1");
        assert_eq!(lease.as_ref().unwrap().value(), "0");
        assert!(restore_recorded(&mut ProdRestoreNetlink, "sbl0a").unwrap());
        assert_eq!(k.read_localnet("sbl0a").unwrap().as_deref(), Some("1"));
        // a second holder (another runtime) inherits "0" and keeps the setting when the first leaves
        let mut second = None;
        k.claim_localnet("sbl0a", &mut second).unwrap();
        assert_eq!(second.as_ref().unwrap().value(), "0");
        k.release_localnet("sbl0a", &mut lease).unwrap();
        assert_eq!(read(), "1");
        k.release_localnet("sbl0a", &mut second).unwrap();
        assert_eq!(read(), "0");
        assert!(!restore_recorded(&mut ProdRestoreNetlink, "sbl0a").unwrap());
        // crash: the lease socket goes away without a release
        let mut crashed = None;
        k.claim_localnet("sbl0a", &mut crashed).unwrap();
        drop(crashed);
        assert_eq!(read(), "1");
        reclaim_shared_rewrite_localnet(&mut ProdRestoreNetlink, &mut ProdLocalnetLeaseSys::default()).unwrap();
        assert_eq!(read(), "0");
        assert!(!restore_recorded(&mut ProdRestoreNetlink, "sbl0a").unwrap());
    });
}

struct Hooks;
impl SharedRewriteHooks<FBackend> for Hooks {
    fn prepare_backend(&mut self) -> Option<Result<FBackend, TcError>> {
        Some(Ok(FBackend::default()))
    }
}

#[derive(Default)]
struct FBackend {
    closed: bool,
    rebuild: bool,
    enabled: bool,
}

impl SharedRewriteBackendOps for FBackend {
    fn update_host_addresses(&mut self, _host: &[std::net::IpAddr]) -> Result<(), TcError> {
        Ok(())
    }
    fn enable(&mut self) -> Result<(), TcError> {
        self.enabled = true;
        Ok(())
    }
    fn disable(&mut self) -> Result<(), TcError> {
        self.enabled = false;
        Ok(())
    }
    fn close(&mut self) -> Result<(), TcError> {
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
        false
    }
    fn purge_interface_flows(&mut self, _ifindex: u32, _limit: u32) -> Result<(), TcError> {
        Ok(())
    }
    fn proxy_capacity(&self) -> u32 {
        1
    }
    fn ingress_program_fd(&self) -> i32 {
        3
    }
    fn egress_program_fd(&self) -> i32 {
        4
    }
    fn icmp_program_fd(&self) -> i32 {
        -1
    }
}

/// P5 (api.go:301-309)
#[test]
fn p5_new_runtime_default_priority() {
    let r = new_shared_packet_rewrite_runtime(kernel("/".into()), Box::new(Hooks), 0);
    assert_eq!(r.plane.priority, DEFAULT_TC_PRIORITY);
    assert_eq!(r.runtime_state(), SharedPacketRewriteState::default());
    assert!(r.backend().is_none());
    let r = new_shared_packet_rewrite_runtime(kernel("/".into()), Box::new(Hooks), 7);
    assert_eq!(r.plane.priority, 7);
}

/// P6 (api.go:273-281, 311-318, 332-357)
#[test]
fn p6_state() {
    let mut r = new_shared_packet_rewrite_runtime(kernel("/".into()), Box::new(Hooks), 0);
    r.plane.backend = Some(FBackend { rebuild: true, ..Default::default() });
    r.plane.enabled = true;
    assert_eq!(
        r.runtime_state(),
        SharedPacketRewriteState { enabled: true, closed: false, backend_closed: false, requires_rebuild: true }
    );
    assert!(r.backend().is_some());
    r.plane.backend.as_mut().unwrap().closed = true;
    assert!(r.runtime_state().backend_closed);
    // Close: disable, close the backend, closed afterwards
    r.plane.backend.as_mut().unwrap().closed = false;
    r.close().unwrap();
    assert!(r.is_closed());
    assert_eq!(
        r.runtime_state(),
        SharedPacketRewriteState { enabled: false, closed: true, backend_closed: true, requires_rebuild: false }
    );
    assert!(r.backend().is_none());
}

/// P7 (api.go:283-294, shared_rewrite_dataplane.go:129-182, 269-275)
#[test]
fn p7_hook_functions() {
    use std::sync::{Arc, Mutex};
    let mut none: SharedPacketRewriteHookFns<FBackend> = SharedPacketRewriteHookFns::default();
    assert!(none.prepare_backend().is_none(), "no factory");
    none.purge_userspace_flow();
    none.ready(vec!["eth0(clsact)".into()]);
    none.warn_flow_purge("eth0", &TcError::kernel("x"));
    let log = Arc::new(Mutex::new(Vec::<String>::new()));
    let (l1, l2, l3, l4) = (log.clone(), log.clone(), log.clone(), log.clone());
    let mut hooks = SharedPacketRewriteHookFns {
        prepare_backend: Some(Box::new(move || {
            l1.lock().unwrap().push("prepare".into());
            Ok(FBackend::default())
        })),
        purge_userspace_flow: Some(Box::new(move || l2.lock().unwrap().push("purge".into()))),
        ready: Some(Box::new(move |a| l3.lock().unwrap().push(format!("ready {a:?}")))),
        warn_flow_purge: Some(Box::new(move |n, e| l4.lock().unwrap().push(format!("warn {n}: {e}")))),
    };
    assert!(hooks.prepare_backend().unwrap().is_ok());
    hooks.purge_userspace_flow();
    hooks.ready(vec!["eth0(clsact)".into()]);
    hooks.warn_flow_purge("eth0", &TcError::kernel("gone"));
    assert_eq!(*log.lock().unwrap(), ["prepare", "purge", "ready [\"eth0(clsact)\"]", "warn eth0: gone"]);
}

/// P8 (cgroup_abi.go:22-24, 123-135; shared_rewrite.go:47-78)
#[test]
fn p8_map_capacity() {
    assert_eq!(shared_map_capacity(false, true), SharedMapCapacity { proxy: 32768, bypass: 16384 });
    assert_eq!(shared_map_capacity(true, true), SharedMapCapacity { proxy: 32768, bypass: 8192 });
    assert_eq!(shared_map_capacity(true, false), SharedMapCapacity { proxy: 32768, bypass: 1 });
    assert_eq!(shared_map_capacity(false, false), SharedMapCapacity { proxy: 32768, bypass: 1 });
}
