//! BO1-BO5 of [`super`] (sing-ebpf @57b271b `internal/core/shared_network_flow.go`,
//! `shared_network_backend.go`, `map.go`).

use std::collections::BTreeMap;

use core_ebpf_abi::shared_network::SharedControl;
use core_ebpf_config::policy::{CompiledPortDecision, MacAddress};
use core_ebpf_config::ruleset::{PrefixMapError, PrefixSetMap};
use core_ebpf_config::Prefix;

use super::*;
use crate::populate::PolicyPopulateMaps;
use crate::populate::{TcCidrMap, TcMacMap, TcPortMap};
use crate::shared_backend::SharedControlWriter;
use crate::shared_dataplane_prod::SharedMapCapacity;
use crate::shared_network::FlowHandle;

#[derive(Default)]
struct NoTrie;

impl PrefixSetMap for NoTrie {
    fn capacity(&self) -> u32 {
        0
    }
    fn insert(&mut self, _: &Prefix, _: bool) -> Result<(), PrefixMapError> {
        Ok(())
    }
    fn delete(&mut self, _: &Prefix) -> Result<(), PrefixMapError> {
        Ok(())
    }
}

struct NoTargets;

impl PolicyPopulateMaps for NoTargets {
    fn uid(&mut self, _: &[core_ebpf_config::policy::UidLpmKey]) -> Option<Result<(), String>> {
        None
    }
    fn ports(&mut self, _: TcPortMap, _: &[CompiledPortDecision]) -> Option<Result<(), String>> {
        None
    }
    fn cidr(&mut self, _: TcCidrMap) -> Option<&mut dyn PrefixSetMap> {
        None
    }
    fn macs(&mut self, _: TcMacMap, _: &[MacAddress]) -> Option<Result<(), String>> {
        None
    }
}

struct Control(std::sync::Arc<std::sync::Mutex<Vec<u32>>>);

impl SharedControlWriter for Control {
    fn write_control(&mut self, control: &SharedControl) -> Result<(), KernelError> {
        self.0.lock().unwrap().push(control.enabled);
        Ok(())
    }
}

/// In-memory flow maps: the original map ordered by (ifindex, client port).
#[derive(Default)]
struct Flows {
    original: BTreeMap<(u32, u16), (OriginalKey, SharedTokenValue)>,
    token: BTreeMap<(u16, [u8; 16], u16), SharedOriginalValue>,
    deleted: Vec<u16>,
    /// JB5: `shared_stats` summed per index; `None` is a runtime without the map.
    stats: Option<[u64; 4]>,
}

fn tk(k: &SharedListenerKey) -> (u16, [u8; 16], u16) {
    (k.listener_port, k.token_addr, k.client_port)
}

impl Flows {
    fn add(&mut self, n: u16, ifindex: u32, port: u16) {
        let key =
            OriginalKey { ifindex, family: 2, protocol: 6, client_port: n, original_port: 443, ..Default::default() };
        let mut token = [0u8; 16];
        token[..4].copy_from_slice(&[198, 18, 0, n as u8]);
        let flow = FlowHandle::from_original(key, token, port, n as u64 + 100);
        self.original.insert(
            (ifindex, n),
            (key, SharedTokenValue { token_addr: token, generation: flow.generation, last_seen_ns: 1, reserved: 0 }),
        );
        self.token.insert(
            tk(&flow.listener_key()),
            SharedOriginalValue { generation: flow.generation, ..Default::default() },
        );
    }
}

impl SharedFlowMaps for Flows {
    fn lookup_token(&self, key: &SharedListenerKey) -> Result<SharedOriginalValue, KernelError> {
        self.token.get(&tk(key)).copied().ok_or_else(|| KernelError::errno(libc::ENOENT))
    }
    /// `BPF_NOEXIST`
    fn insert_token(&mut self, key: &SharedListenerKey, value: &SharedOriginalValue) -> Result<(), KernelError> {
        if self.token.contains_key(&tk(key)) {
            return Err(KernelError::errno(libc::EEXIST));
        }
        self.token.insert(tk(key), *value);
        Ok(())
    }
    fn delete_token(&mut self, key: &SharedListenerKey) -> Result<(), KernelError> {
        self.token.remove(&tk(key)).map(drop).ok_or_else(|| KernelError::errno(libc::ENOENT))
    }
    fn lookup_original(&self, key: &OriginalKey) -> Result<SharedTokenValue, KernelError> {
        self.original
            .get(&(key.ifindex, key.client_port))
            .map(|(_, v)| *v)
            .ok_or_else(|| KernelError::errno(libc::ENOENT))
    }
    /// `BPF_NOEXIST`
    fn insert_original(&mut self, key: &OriginalKey, value: &SharedTokenValue) -> Result<(), KernelError> {
        if self.original.contains_key(&(key.ifindex, key.client_port)) {
            return Err(KernelError::errno(libc::EEXIST));
        }
        self.original.insert((key.ifindex, key.client_port), (*key, *value));
        Ok(())
    }
    fn delete_original(&mut self, key: &OriginalKey) -> Result<(), KernelError> {
        self.deleted.push(key.client_port);
        self.original.remove(&(key.ifindex, key.client_port)).map(drop).ok_or_else(|| KernelError::errno(libc::ENOENT))
    }
}

impl ScanSource<OriginalKey, SharedTokenValue> for Flows {
    /// one batch of everything, then the end (ENOENT with the count valid)
    fn batch_lookup(
        &self,
        cursor: &mut BatchCursor,
        keys: &mut [OriginalKey],
        values: &mut [SharedTokenValue],
    ) -> (u32, Result<(), Errno>) {
        if cursor.token.is_some() {
            return (0, Err(Errno(libc::ENOENT)));
        }
        let n = keys.len().min(values.len()).min(self.original.len());
        for (i, (k, v)) in self.original.values().take(n).enumerate() {
            keys[i] = *k;
            values[i] = *v;
        }
        cursor.token = Some(vec![0; 8]);
        (n as u32, Err(Errno(libc::ENOENT)))
    }
    fn next_key(&self, _: Option<&OriginalKey>, _: &mut OriginalKey) -> Result<(), Errno> {
        Err(Errno(libc::ENOENT))
    }
    fn lookup(&self, key: &OriginalKey, value: &mut SharedTokenValue) -> Result<(), Errno> {
        *value = self.lookup_original(key).map_err(|e| Errno(e.errno.unwrap_or(libc::EIO)))?;
        Ok(())
    }
}

struct Runtime {
    control: Control,
    tries: [NoTrie; 2],
    targets: NoTargets,
    flows: Flows,
    /// SH1: the kernel objects the runtime reports.
    objects: crate::owner_resources::OwnerInfos,
    metadata: BTreeMap<String, core_ebpf_loader::plan::MapMetadata>,
}

impl crate::owner_resources::RuntimeInfos for Runtime {
    fn runtime_infos(&self) -> crate::owner_resources::OwnerInfos {
        self.objects.clone()
    }
    fn map_metadata(&self) -> BTreeMap<String, core_ebpf_loader::plan::MapMetadata> {
        self.metadata.clone()
    }
}

impl SharedLoadedRuntime for Runtime {
    fn control(&mut self) -> &mut dyn SharedControlWriter {
        &mut self.control
    }
    fn source_cidr(&mut self, _: bool) -> (&mut dyn PrefixSetMap, &mut dyn PrefixSetMap) {
        let [a, b] = &mut self.tries;
        (a, b)
    }
    fn source_macs(&mut self, _: bool, _: &[MacAddress]) -> Result<(), String> {
        Ok(())
    }
    fn policy_targets(&mut self) -> &mut dyn PolicyPopulateMaps {
        &mut self.targets
    }
    fn policy_tries(&mut self, _: bool) -> (&mut dyn PrefixSetMap, &mut dyn PrefixSetMap) {
        let [a, b] = &mut self.tries;
        (a, b)
    }
    fn program_fd(&self, ingress: bool) -> i32 {
        if ingress {
            11
        } else {
            12
        }
    }
}

impl SharedFlowRuntime for Runtime {
    type Maps = Flows;
    fn flow_maps(&mut self) -> &mut Flows {
        &mut self.flows
    }
    fn shared_stat(&mut self, index: u32) -> Result<u64, TcError> {
        let Some(stats) = self.flows.stats else {
            return Err(TcError::closed().with_errno(Some(libc::EBADF)));
        };
        stats.get(index as usize).copied().ok_or_else(|| TcError::kernel(format!("shared stat {index} out of range")))
    }
}

fn backend(flows: Flows) -> (SharedRewriteBackend<Runtime>, std::sync::Arc<std::sync::Mutex<Vec<u32>>>) {
    let writes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let control = SharedControl { listener_port: 7895, ..Default::default() };
    let runtime = Runtime {
        control: Control(writes.clone()),
        tries: Default::default(),
        targets: NoTargets,
        flows,
        objects: Default::default(),
        metadata: Default::default(),
    };
    let b = SharedRewriteBackend::for_tests(control, SharedMapCapacity { proxy: 64, bypass: 1 }, runtime);
    (b, writes)
}

/// BO3 — shared_network_flow.go:421-470; map.go:417 `errBackendClosed = syscall.EBADF`
#[test]
fn bo3_purge_checks_then_deletes_the_interface_flows() {
    let mut flows = Flows::default();
    for n in 1..=3 {
        flows.add(n, 7, 7895);
    }
    flows.add(9, 8, 7895);
    let (mut b, _) = backend(flows);
    // :425-427: EINVAL before anything else
    let (_, _, e) = purge_interface_flows(&mut b, 0, 10).unwrap_err();
    assert!(e.is_errno(libc::EINVAL));
    let (_, _, e) = purge_interface_flows(&mut b, 7, 0).unwrap_err();
    assert!(e.is_errno(libc::EINVAL));
    // :441-469: the flows of interface 7 with the control's listener port (the token entry is
    // found under that port, so both maps lose the flow)
    assert_eq!(purge_interface_flows(&mut b, 7, 100).ok(), Some((3, true)));
    let flows = &mut b.runtime().expect("open").flows;
    assert_eq!(flows.deleted, vec![1, 2, 3]);
    assert_eq!(flows.original.len(), 1);
    assert_eq!(flows.token.len(), 1);
    // :432-434: closed is EBADF, after the argument check
    b.close().expect("close");
    let (_, _, e) = purge_interface_flows(&mut b, 8, 100).unwrap_err();
    assert!(e.is_errno(libc::EBADF));
    assert_eq!(e.to_string(), "bad file descriptor");
    let (_, _, e) = purge_interface_flows(&mut b, 0, 100).unwrap_err();
    assert!(e.is_errno(libc::EINVAL));
}

/// BO4 — shared_network_backend.go:371-387, 407-459, 473-478, 505-572; shared_rewrite_dataplane.go:496-503
#[test]
fn bo4_the_ops_are_the_backends_own() {
    let mut flows = Flows::default();
    flows.add(1, 5, 7895);
    let (mut b, writes) = backend(flows);
    let ops: &mut dyn SharedRewriteBackendOps = &mut b;
    assert_eq!(ops.proxy_capacity(), 64);
    assert_eq!((ops.ingress_program_fd(), ops.egress_program_fd()), (11, 12));
    assert!(!ops.is_closed() && !ops.requires_rebuild());
    ops.enable().expect("enable");
    ops.disable().expect("disable");
    assert_eq!(*writes.lock().unwrap(), vec![1, 0]);
    // the data plane's purge: limit = proxy capacity, the counts dropped
    let cap = ops.proxy_capacity();
    ops.purge_interface_flows(5, cap).expect("purge");
    ops.close().expect("close");
    assert!(ops.is_closed());
    assert_eq!((ops.ingress_program_fd(), ops.egress_program_fd()), (-1, -1));
    assert!(ops.purge_interface_flows(5, cap).unwrap_err().is_errno(libc::EBADF));
    assert_eq!(ops.proxy_capacity(), 64);
}

/// A stand-in responder (`b.icmpEchoReply`): shared reply fds 53 (Ethernet) / 54 (raw IP), counters
/// 300 + index, a close counter, and one runtime-resources error naming it.
#[derive(Clone, Default)]
struct Icmp(std::sync::Arc<std::sync::Mutex<usize>>);

impl crate::icmp_echo_reply_prod::IcmpPrograms for Icmp {
    fn local_reply_program_fd(&self, _: crate::icmp_echo_reply::LinkFraming) -> i32 {
        -1
    }
    fn shared_reply_program_fd(&self, framing: crate::icmp_echo_reply::LinkFraming) -> i32 {
        use crate::icmp_echo_reply::LinkFraming as F;
        match framing {
            F::Ethernet => 53,
            F::RawIp => 54,
            F::Other => -1,
        }
    }
    fn stat(&self, index: u32) -> Result<u64, TcError> {
        Ok(300 + u64::from(index))
    }
    fn close(&self) -> Result<(), TcError> {
        *self.0.lock().unwrap() += 1;
        Ok(())
    }
    fn runtime_resources(&self) -> crate::runtime_resources::RuntimeResources {
        let mut r = crate::runtime_resources::RuntimeResources::default();
        r.errors.push("icmp responder".into());
        r
    }
}

/// BO5 — shared_network_backend.go:578-595; icmp_echo_reply_backend.go:187-196; sing-box
/// runtime/shared_rewrite_dataplane.go:717: without the responder not enabled and -1; with it
/// enabled and the plane's ICMP program is its shared reply program for Ethernet framing; closed,
/// gone again.
#[test]
fn bo5_icmp_echo_reply_follows_the_responder() {
    let (mut b, _) = backend(Flows::default());
    {
        let ops: &dyn SharedRewriteBackendOps = &b;
        assert!(!ops.icmp_echo_reply_enabled());
        assert_eq!(ops.icmp_program_fd(), -1);
    }
    let icmp = Icmp::default();
    b.icmp_echo_reply = Some(Box::new(icmp.clone()));
    {
        let ops: &dyn SharedRewriteBackendOps = &b;
        assert!(ops.icmp_echo_reply_enabled());
        assert_eq!(ops.icmp_program_fd(), 53);
    }
    SharedRewriteBackendOps::close(&mut b).expect("close");
    assert_eq!(*icmp.0.lock().unwrap(), 1);
    assert!(!SharedRewriteBackendOps::icmp_echo_reply_enabled(&b));
    assert_eq!(SharedRewriteBackendOps::icmp_program_fd(&b), -1);
}

/// SI9 — shared_network_backend.go:578-585, 607-630; sing-box diagnostics_snapshot.go:412-413:
/// the listeners' handle (the plane's `flow_backend()`) answers the responder's enabled flag and
/// counters; a nil backend (the trait's defaults) is not enabled and its counts are
/// `errBackendClosed`.
#[test]
fn si9_icmp_through_the_listeners_handle() {
    let (mut b, _) = backend(Flows::default());
    b.icmp_echo_reply = Some(Box::new(Icmp::default()));
    let plane = SharedBackendRef::new(b);
    let flows = SharedRewriteBackendOps::flow_backend(&plane).expect("the listeners' handle");
    assert!(flows.icmp_echo_reply_enabled());
    assert_eq!(flows.icmp_echo_reply_count(), Ok(300 + u64::from(core_ebpf_abi::icmp::STAT_REPLY)));
    assert_eq!(flows.icmp_echo_pass_through_count(), Ok(300 + u64::from(core_ebpf_abi::icmp::STAT_PASS_THROUGH)));
    assert_eq!(flows.icmp_echo_rewrite_failure_count(), Ok(300 + u64::from(core_ebpf_abi::icmp::STAT_REWRITE_FAILURE)));

    struct Nil;
    impl SharedFlowBackend for Nil {
        fn lookup_flow(
            &self,
            _: u8,
            _: std::net::SocketAddr,
            _: std::net::SocketAddr,
        ) -> Result<(std::net::SocketAddr, Vec<u8>, FlowHandle), TcError> {
            Err(TcError::kernel("unused"))
        }
        fn release_flow(&self, _: &FlowHandle) {}
    }
    assert!(!Nil.icmp_echo_reply_enabled());
    for r in [Nil.icmp_echo_reply_count(), Nil.icmp_echo_pass_through_count(), Nil.icmp_echo_rewrite_failure_count()] {
        assert_eq!(r.unwrap_err().kind, crate::TcErrorKind::Closed);
    }
}

/// SI7 — shared_network_backend.go:578-595, 607-630 (each under `b.access.RLock()`): through the
/// plane's handle ([`SharedBackendRef`], BO9) the same enabled flag, program and counters, and the
/// handle's close closes the responder.
#[test]
fn si7_icmp_through_the_planes_handle() {
    let (mut b, _) = backend(Flows::default());
    let icmp = Icmp::default();
    b.icmp_echo_reply = Some(Box::new(icmp.clone()));
    let mut plane = SharedBackendRef::new(b);
    assert!(SharedRewriteBackendOps::icmp_echo_reply_enabled(&plane));
    assert_eq!(SharedRewriteBackendOps::icmp_program_fd(&plane), 53);
    assert_eq!(plane.icmp_echo_stat(core_ebpf_abi::icmp::STAT_REWRITE_FAILURE), Ok(302));
    SharedRewriteBackendOps::close(&mut plane).expect("close");
    assert_eq!(*icmp.0.lock().unwrap(), 1);
    assert!(!SharedRewriteBackendOps::icmp_echo_reply_enabled(&plane));
    assert_eq!(plane.icmp_echo_stat(core_ebpf_abi::icmp::STAT_REPLY).unwrap_err().kind, crate::TcErrorKind::Closed);
}

/// BO1/BO2 in the kernel — map.go:67-115; shared_network_flow.go:97-158, 421-470: the flow maps
/// by fd in their ABI layouts (NOEXIST inserts, bare errnos), the scan of the original map and a
/// purge over them.
#[test]
#[ignore = "needs bpf(2): run with sudo"]
fn bo1_bo2_privileged_flow_maps_over_real_maps() {
    use core_ebpf_maps::sys::BPF_MAP_TYPE_HASH;
    const NO_PREALLOC: u32 = 1;
    let mut maps = FdSharedFlowMaps {
        token: MapFd::create(BPF_MAP_TYPE_HASH, 40, 40, 64, NO_PREALLOC).expect("token map"),
        original: MapFd::create(BPF_MAP_TYPE_HASH, 44, 40, 64, NO_PREALLOC).expect("original map"),
    };
    let key =
        OriginalKey { ifindex: 7, family: 2, protocol: 6, client_port: 1000, original_port: 443, ..Default::default() };
    let mut token = [0u8; 16];
    token[..4].copy_from_slice(&[198, 18, 0, 1]);
    let flow = FlowHandle::from_original(key, token, 7895, 101);
    let tv = SharedTokenValue { token_addr: token, generation: 101, last_seen_ns: 5, reserved: 0 };
    let ov =
        SharedOriginalValue { family: 2, protocol: 6, port: 443, ifindex: 7, generation: 101, ..Default::default() };
    maps.insert_original(&key, &tv).expect("insert original");
    maps.insert_token(&flow.listener_key(), &ov).expect("insert token");
    // BO1: NOEXIST
    assert_eq!(maps.insert_original(&key, &tv).unwrap_err().errno, Some(libc::EEXIST));
    assert_eq!(maps.insert_token(&flow.listener_key(), &ov).unwrap_err().errno, Some(libc::EEXIST));
    assert_eq!(maps.lookup_original(&key).expect("lookup"), tv);
    assert_eq!(maps.lookup_token(&flow.listener_key()).expect("lookup"), ov);
    // BO2: the scan sees the key as stored
    let mut first = OriginalKey::default();
    ScanSource::next_key(&maps, None, &mut first).expect("first key");
    assert_eq!(first, key);
    let mut keys = vec![OriginalKey::default(); 4];
    let mut values = vec![SharedTokenValue::default(); 4];
    let (n, _) = ScanSource::batch_lookup(&maps, &mut BatchCursor::default(), &mut keys, &mut values);
    if n > 0 {
        assert_eq!((keys[0], values[0]), (key, tv));
    }
    // the purge over the real maps removes both entries
    let mut sweeps = crate::shared_flow_sweep::FlowSweeps::default();
    let (removed, complete, err) = sweeps.purge_interface_flows(&mut maps, 7895, 64, 7, 64);
    assert_eq!((removed, complete, err), (1, true, None));
    assert_eq!(maps.lookup_original(&key).unwrap_err().errno, Some(libc::ENOENT));
    assert_eq!(maps.lookup_token(&flow.listener_key()).unwrap_err().errno, Some(libc::ENOENT));
    assert_eq!(maps.delete_original(&key).unwrap_err().errno, Some(libc::ENOENT));
}

/// A TCP flow of client 10.0.0.2:`n` redirected to 198.18.0.1:7895 from 93.184.216.34:443 on
/// interface 4, in both maps.
fn add_redirect(flows: &mut Flows, n: u16) -> (std::net::SocketAddr, std::net::SocketAddr) {
    let client: std::net::SocketAddr = format!("10.0.0.2:{n}").parse().unwrap();
    let token: std::net::SocketAddr = "198.18.0.1:7895".parse().unwrap();
    let key = crate::shared_network::make_listener_key(6, client, token).unwrap();
    let mut addr = [0u8; 16];
    addr[..4].copy_from_slice(&[93, 184, 216, 34]);
    let value = SharedOriginalValue {
        family: key.family,
        protocol: 6,
        port: 443,
        addr,
        ifindex: 4,
        generation: 77,
        source_mac: [2, 0, 0, 0, 0, 9],
        reserved2: [0; 2],
    };
    let flow = FlowHandle::from_listener(&key, &value);
    flows.token.insert(tk(&key), value);
    flows.original.insert(
        (flow.original_key.ifindex, flow.original_key.client_port),
        (
            flow.original_key,
            SharedTokenValue { token_addr: flow.token_addr, generation: 77, last_seen_ns: 1, reserved: 0 },
        ),
    );
    (client, token)
}

/// BO6 — shared_network_flow.go:17-57
#[test]
fn bo6_lookup_flow_retains_the_handle() {
    let mut flows = Flows::default();
    let (client, token) = add_redirect(&mut flows, 40000);
    let (mut b, _) = backend(flows);
    let (original, mac, flow) = b.lookup_flow(6, client, token).expect("lookup");
    assert_eq!(original, "93.184.216.34:443".parse().unwrap());
    assert_eq!(mac, vec![2, 0, 0, 0, 0, 9]);
    assert_eq!(b.book.state(&flow).map(|s| s.references), Some(1));
    // F1: a missing flow keeps its errno under the cause
    let e = b.lookup_flow(6, "10.0.0.2:1".parse().unwrap(), token).unwrap_err();
    assert!(e.is_errno(libc::ENOENT));
    assert!(e.to_string().starts_with("lookup shared-network original destination: "));
    b.close().expect("close");
    // :26-29 the key's error comes before the closed check (:31-33)
    let e = b.lookup_flow(6, "[fd00::2]:1".parse().unwrap(), token).unwrap_err();
    assert_eq!(e.to_string(), "shared-network client and redirect address families do not match");
    assert!(b.lookup_flow(6, client, token).unwrap_err().is_errno(libc::EBADF));
}

/// BO7 — shared_network_flow_release.go:134-150, 177-188, 232-247
#[test]
fn bo7_release_defers_the_last_reference_and_wakes() {
    let mut flows = Flows::default();
    let (client, token) = add_redirect(&mut flows, 40001);
    let (mut b, _) = backend(flows);
    let (_, _, flow) = b.lookup_flow(6, client, token).expect("first");
    b.lookup_flow(6, client, token).expect("second");
    // SF7: the first flow raised known usage a step (proxy 64: step 1), which woke once
    assert!(b.wake.wait(std::time::Duration::ZERO));
    assert!(!b.wake.wait(std::time::Duration::ZERO));
    b.release_flow(&flow);
    assert_eq!((b.book.queued(), b.book.state(&flow).map(|s| s.references)), (0, Some(1)));
    b.release_flow(&flow);
    assert_eq!(b.book.queued(), 1);
    assert!(b.book.state(&flow).is_some_and(|s| s.references == 0 && s.released_ns != 0));
    // one signal, taken once
    assert!(b.wake.wait(std::time::Duration::ZERO));
    assert!(!b.wake.wait(std::time::Duration::ZERO));
    // a closed backend does nothing
    b.close().expect("close");
    b.release_flow(&flow);
    assert_eq!(b.book.queued(), 0);
}

/// BO8 — shared_network_backend.go:536-549
#[test]
fn bo8_close_forgets_the_flows() {
    let mut flows = Flows::default();
    let (client, token) = add_redirect(&mut flows, 40002);
    let (mut b, _) = backend(flows);
    let (_, _, flow) = b.lookup_flow(6, client, token).expect("lookup");
    assert_eq!(b.book.len(), 1);
    b.close().expect("close");
    assert!(b.book.is_empty() && b.book.state(&flow).is_none());
    assert_eq!(b.book.peak(), 0);
}

/// BO9 — shared_network_backend.go:47-85; sing-box shared_rewrite.go:228-234: the plane's backend
/// and the listeners' are one: a flow looked up through the listeners' view is released into the
/// same book, and closing through the plane closes what the listeners see.
#[test]
fn bo9_the_plane_and_the_listeners_share_one_backend() {
    let mut flows = Flows::default();
    let (client, token) = add_redirect(&mut flows, 40003);
    let (b, writes) = backend(flows);
    let mut plane = SharedBackendRef::new(b);
    let listeners = SharedRewriteBackendOps::flow_backend(&plane).expect("reachable");
    let (original, _, flow) = listeners.lookup_flow(6, client, token).expect("lookup");
    assert_eq!(original, "93.184.216.34:443".parse().unwrap());
    assert_eq!(plane.0.lock().unwrap().book.state(&flow).map(|s| s.references), Some(1));
    listeners.release_flow(&flow);
    assert_eq!(plane.0.lock().unwrap().book.queued(), 1);
    SharedRewriteBackendOps::enable(&mut plane).expect("enable");
    assert_eq!(*writes.lock().unwrap(), vec![1]);
    assert_eq!((plane.ingress_program_fd(), plane.proxy_capacity()), (11, 64));
    SharedRewriteBackendOps::close(&mut plane).expect("close");
    assert!(SharedRewriteBackendOps::is_closed(&plane));
    assert!(listeners.lookup_flow(6, client, token).unwrap_err().is_errno(libc::EBADF));
}

/// JB1 — sing-ebpf shared_network_flow_release.go:271-314 `FlushReleasedFlows`
#[test]
fn jb1_flush_released_flows() {
    use crate::shared_flow_janitor::flush_released_flows;
    let mut flows = Flows::default();
    let (client, token) = add_redirect(&mut flows, 40004);
    let (mut b, _) = backend(flows);
    let (_, _, flow) = b.lookup_flow(6, client, token).expect("lookup");
    b.release_flow(&flow);
    assert!(flush_released_flows(&mut b, 0, 0).1.unwrap().is_errno(libc::EINVAL));
    // not due yet: nothing flushed
    assert_eq!(flush_released_flows(&mut b, 1, 10).0, 0);
    let (removed, err) = flush_released_flows(&mut b, u64::MAX / 2, 10);
    assert_eq!((removed, err), (1, None));
    assert_eq!(b.runtime().expect("open").flows.deleted, vec![40004]);
    assert_eq!(b.book.queued(), 0);
    b.close().expect("close");
    assert!(flush_released_flows(&mut b, u64::MAX / 2, 10).1.unwrap().is_errno(libc::EBADF));
    assert!(flush_released_flows(&mut b, u64::MAX / 2, 0).1.unwrap().is_errno(libc::EINVAL));
}

/// JB2 — sing-ebpf shared_network_flow.go:327-419 `SweepOrphanedFlows`
#[test]
fn jb2_sweep_orphaned_flows() {
    use crate::shared_flow_janitor::sweep_orphaned_flows;
    use std::time::Duration;
    let mut flows = Flows::default();
    flows.add(1, 7, 7895);
    let (mut b, _) = backend(flows);
    let (_, e) = sweep_orphaned_flows(&mut b, 1 << 40, Duration::ZERO, 10);
    assert!(e.unwrap().is_errno(libc::EINVAL));
    let (_, e) = sweep_orphaned_flows(&mut b, 1 << 40, Duration::from_secs(1), 0);
    assert!(e.unwrap().is_errno(libc::EINVAL));
    // :346-350: the clock not past max idle
    let (r, e) = sweep_orphaned_flows(&mut b, 5, Duration::from_secs(1), 10);
    assert!(e.is_none() && r.complete && r.usage_known);
    assert_eq!(r.usage, core_ebpf_config::maintenance::MapUsage { entries: 0, capacity: 64 });
    // the stale, unreferenced flow goes, with the control's listener port
    let (r, e) = sweep_orphaned_flows(&mut b, 1 << 40, Duration::from_secs(1), 10);
    assert!(e.is_none());
    assert_eq!((r.removed, r.complete, r.usage.entries), (1, true, 0));
    assert_eq!(b.runtime().expect("open").flows.token.len(), 0);
    b.close().expect("close");
    let (r, e) = sweep_orphaned_flows(&mut b, 1 << 40, Duration::from_secs(1), 10);
    assert_eq!(r.failure, crate::shared_network::sweep_failure::CLOSED);
    assert!(e.unwrap().is_errno(libc::EBADF));
}

/// JB3 — sing-ebpf shared_network_backend.go:484-494; shared_network_flow_release.go:241-269
#[test]
fn jb3_known_usage_release_delay_and_wake() {
    let mut flows = Flows::default();
    let (client, token) = add_redirect(&mut flows, 40005);
    let (b, _) = backend(flows);
    let shared = std::sync::Mutex::new(b);
    assert!(SharedFlowBackend::next_flow_release_delay(&shared).is_none());
    let (_, _, flow) = shared.lookup_flow(6, client, token).expect("lookup");
    assert_eq!(shared.known_flow_usage(), core_ebpf_config::maintenance::MapUsage { entries: 1, capacity: 64 });
    let wake = shared.flow_wake().expect("the backend's wake");
    assert!(wake.wait(std::time::Duration::ZERO), "the usage step woke");
    shared.release_flow(&flow);
    let delay = shared.next_flow_release_delay().expect("queued");
    assert!(delay <= crate::shared_network::FLOW_RELEASE_GRACE);
    assert!(wake.wait(std::time::Duration::ZERO), "the first queued release woke");
}

/// JB4 — sing-ebpf shared_network_flow.go:521-566: a runtime without `shared_stats` and a closed
/// backend are EBADF (the per-CPU read itself needs bpf(2))
#[test]
fn jb4_token_reservation_failures_without_the_map() {
    use crate::shared_flow_janitor::token_reservation_failures;
    let (mut b, _) = backend(Flows::default());
    assert!(token_reservation_failures(&mut b).unwrap_err().is_errno(libc::EBADF));
    b.close().expect("close");
    assert!(token_reservation_failures(&mut b).unwrap_err().is_errno(libc::EBADF));
}

/// JB5 — sing-ebpf shared_network_flow.go:521-566 (`TokenReservationFailures`,
/// `RewriteFailures`, `IngressFragmentPasses`, `EgressFragmentPasses` all `sharedStat(index)`):
/// the listeners' view reads each `shared_stats` index of the runtime; a runtime without the map,
/// a closed backend and a nil backend (the trait's default) are EBADF.
#[test]
fn jb5_shared_stat_reads_each_index_through_the_listener_view() {
    use crate::shared_flow_sweep::{
        STAT_EGRESS_FRAGMENT_PASS, STAT_INGRESS_FRAGMENT_PASS, STAT_REWRITE_FAILURE, STAT_TOKEN_RESERVATION_FAILURE,
    };
    let (b, _) = backend(Flows { stats: Some([1, 2, 3, 4]), ..Default::default() });
    let shared = std::sync::Mutex::new(b);
    let view: &dyn SharedFlowBackend = &shared;
    assert_eq!(view.shared_stat(STAT_TOKEN_RESERVATION_FAILURE).unwrap(), 1);
    assert_eq!(view.token_reservation_failures().unwrap(), 1);
    assert_eq!(view.shared_stat(STAT_REWRITE_FAILURE).unwrap(), 2);
    assert_eq!(view.shared_stat(STAT_INGRESS_FRAGMENT_PASS).unwrap(), 3);
    assert_eq!(view.shared_stat(STAT_EGRESS_FRAGMENT_PASS).unwrap(), 4);
    assert!(view.shared_stat(4).is_err());
    shared.lock().unwrap().close().expect("close");
    assert!(view.shared_stat(STAT_REWRITE_FAILURE).unwrap_err().is_errno(libc::EBADF));

    let (b, _) = backend(Flows::default());
    let shared = std::sync::Mutex::new(b);
    assert!((&shared as &dyn SharedFlowBackend).shared_stat(STAT_REWRITE_FAILURE).unwrap_err().is_errno(libc::EBADF));

    struct Nil;
    impl SharedFlowBackend for Nil {
        fn lookup_flow(
            &self,
            _: u8,
            _: std::net::SocketAddr,
            _: std::net::SocketAddr,
        ) -> Result<(std::net::SocketAddr, Vec<u8>, FlowHandle), TcError> {
            Err(TcError::closed())
        }
        fn release_flow(&self, _: &FlowHandle) {}
    }
    assert!(Nil.shared_stat(STAT_EGRESS_FRAGMENT_PASS).unwrap_err().is_errno(libc::EBADF));
}

/// BO10 — shared_network_flow.go:59-96; sing-ebpf api.go:588-590: the base / source checks come
/// before the closed check; an open backend reserves a reply token from the control's IPv4 prefix
/// (F11) and retains the flow; the same destination again returns the reserved flow (F10); the
/// listeners' view reaches the same backend; a nil backend (the trait's default) is EBADF.
#[test]
fn bo10_reserve_udp_reply_flow() {
    let writes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let control = SharedControl {
        listener_port: 7895,
        flags: core_ebpf_abi::shared_network::flag::IPV4,
        token_ipv4_prefix: [198, 19, 0, 0],
        token_ipv4_prefix_bits: 16,
        ..Default::default()
    };
    let runtime = Runtime {
        control: Control(writes),
        tries: Default::default(),
        targets: NoTargets,
        flows: Flows::default(),
        objects: Default::default(),
        metadata: Default::default(),
    };
    let b = SharedRewriteBackend::for_tests(control, SharedMapCapacity { proxy: 64, bypass: 1 }, runtime);
    let mut client_addr = [0u8; 16];
    client_addr[..4].copy_from_slice(&[10, 0, 0, 2]);
    let mut original_addr = [0u8; 16];
    original_addr[..4].copy_from_slice(&[1, 1, 1, 1]);
    let key = OriginalKey {
        ifindex: 4,
        family: 2,
        protocol: 17,
        client_port: 5353,
        original_port: 53,
        client_addr,
        original_addr,
    };
    let mut token = [0u8; 16];
    token[..4].copy_from_slice(&[198, 18, 0, 1]);
    let base = FlowHandle::from_original(key, token, 7895, 9);
    let mut tcp = base;
    tcp.original_key.protocol = 6;
    let plane = SharedBackendRef::new(b);
    let listeners = SharedRewriteBackendOps::flow_backend(&plane).expect("reachable");
    let reply: std::net::SocketAddr = "8.8.8.8:53".parse().unwrap();
    // F9 before anything else
    let e = listeners.reserve_udp_reply_flow(Some(&tcp), reply, &[]).unwrap_err();
    assert_eq!(e.to_string(), "missing shared-network UDP base flow");
    let (address, flow) = listeners.reserve_udp_reply_flow(Some(&base), reply, &[2, 0, 0, 0, 0, 7]).expect("reserve");
    let std::net::IpAddr::V4(v4) = address else { panic!("IPv4 token") };
    assert_eq!(&v4.octets()[..2], &[198, 19]);
    assert_eq!((flow.original_key.original_port, flow.listener_port), (53, 7895));
    assert_eq!(plane.0.lock().unwrap().book.state(&flow).map(|s| s.references), Some(1));
    assert_eq!(plane.0.lock().unwrap().reply_token_sequence, 1);
    // F10: the reserved flow again, retained once more
    let (again, same) = listeners.reserve_udp_reply_flow(Some(&base), reply, &[]).expect("again");
    assert_eq!((again, same), (address, flow));
    assert_eq!(plane.0.lock().unwrap().book.state(&flow).map(|s| s.references), Some(2));
    // closed: the checks first, then EBADF
    let mut closing = plane.clone();
    SharedRewriteBackendOps::close(&mut closing).expect("close");
    let e = listeners.reserve_udp_reply_flow(None, reply, &[]).unwrap_err();
    assert_eq!(e.to_string(), "missing shared-network UDP base flow");
    let e = listeners.reserve_udp_reply_flow(Some(&base), "0.0.0.0:53".parse().unwrap(), &[]).unwrap_err();
    assert_eq!(e.to_string(), "invalid shared-network UDP reply source: 0.0.0.0:53");
    assert!(listeners.reserve_udp_reply_flow(Some(&base), reply, &[]).unwrap_err().is_errno(libc::EBADF));
    // the trait's default: a nil backend
    struct Nil;
    impl SharedFlowBackend for Nil {
        fn lookup_flow(
            &self,
            _: u8,
            _: std::net::SocketAddr,
            _: std::net::SocketAddr,
        ) -> Result<(std::net::SocketAddr, Vec<u8>, FlowHandle), TcError> {
            unreachable!()
        }
        fn release_flow(&self, _: &FlowHandle) {}
    }
    assert!(Nil.reserve_udp_reply_flow(Some(&base), reply, &[]).unwrap_err().is_errno(libc::EBADF));
}

// ---- SH (crate::owner_resources) ----

fn shared_objects(b: &mut SharedRewriteBackend<Runtime>) {
    use crate::runtime_resources::{RuntimeMapInfo, RuntimeProgram};
    use core_ebpf_loader::plan::MapMetadata;
    let rt = b.runtime().expect("open");
    let prog = |id: u32| Ok(Some(RuntimeProgram { id, name: format!("sb_sh_{id}"), program_type: 3, map_ids: vec![] }));
    let map = |id: u32| {
        let info = RuntimeMapInfo {
            name: format!("sb_m{id}"),
            map_type: 1,
            key_size: 4,
            value_size: 4,
            max_entries: 8,
            flags: 0,
        };
        Ok(Some((id, info)))
    };
    rt.objects.programs = vec![prog(1), prog(2)];
    rt.objects.maps = vec![
        ("shared_flow_by_token".into(), map(10)),
        ("shared_bypass_ipv4".into(), map(11)),
        ("shared_unclassified".into(), map(12)),
        ("shared_broken".into(), Err("get map info: bad file descriptor".into())),
    ];
    rt.metadata = BTreeMap::from([
        ("shared_flow_by_token".to_owned(), MapMetadata::CRITICAL_RUNTIME),
        ("shared_bypass_ipv4".to_owned(), MapMetadata::CONFIGURED_POLICY),
    ]);
}

/// SH1 — runtime_resources.go:111-122 (add :118; the ICMP echo-reply merge :120 is SI6);
/// shared_network_backend.go:287, 355: through the plane's handle (under the backend's lock) the runtime's programs and maps, each map with its metadata (an unclassified name the
/// zero metadata), a failing info joined and skipped.
#[test]
fn sh1_shared_runtime_programs_and_maps_with_their_metadata() {
    use core_ebpf_loader::plan::MapMetadata;
    let (mut b, _) = backend(Flows::default());
    shared_objects(&mut b);
    let plane = SharedBackendRef::new(b);
    let r = SharedRewriteBackendOps::runtime_resources(&plane);
    let progs: Vec<u32> = r.programs.iter().map(|p| p.id).collect();
    let maps: Vec<(u32, MapMetadata)> = r.maps.iter().map(|m| (m.id, m.metadata())).collect();
    assert_eq!(progs, vec![1, 2]);
    assert_eq!(
        maps,
        vec![(10, MapMetadata::CRITICAL_RUNTIME), (11, MapMetadata::CONFIGURED_POLICY), (12, MapMetadata::UNKNOWN)]
    );
    assert_eq!(r.errors, vec!["get map info: bad file descriptor"]);
}

/// SI6 — runtime_resources.go:111-122 (:120 `r.merge(b.icmpEchoReply.RuntimeResources())`): the
/// responder's resources merged after the runtime's; once closed nothing (the responder dropped).
#[test]
fn si6_shared_runtime_resources_merge_the_responder() {
    let (mut b, _) = backend(Flows::default());
    shared_objects(&mut b);
    b.icmp_echo_reply = Some(Box::new(Icmp::default()));
    let mut plane = SharedBackendRef::new(b);
    let r = SharedRewriteBackendOps::runtime_resources(&plane);
    assert_eq!(r.programs.iter().map(|p| p.id).collect::<Vec<_>>(), vec![1, 2]);
    assert_eq!(r.errors, vec!["get map info: bad file descriptor".to_owned(), "icmp responder".to_owned()]);
    SharedRewriteBackendOps::close(&mut plane).expect("close");
    assert_eq!(
        SharedRewriteBackendOps::runtime_resources(&plane),
        crate::runtime_resources::RuntimeResources::default()
    );
}

/// SH2 — runtime_resources.go:117: once closed (`b.runtime == nil`) nothing, no error.
#[test]
fn sh2_closed_shared_backend_reports_nothing() {
    let (mut b, _) = backend(Flows::default());
    shared_objects(&mut b);
    let mut plane = SharedBackendRef::new(b);
    assert!(!SharedRewriteBackendOps::runtime_resources(&plane).programs.is_empty());
    SharedRewriteBackendOps::close(&mut plane).expect("close");
    assert_eq!(
        SharedRewriteBackendOps::runtime_resources(&plane),
        crate::runtime_resources::RuntimeResources::default()
    );
}
