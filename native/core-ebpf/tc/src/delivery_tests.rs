//! D1-D22 of [`crate::delivery`] over a fake kernel, backend and hook half.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use super::*;

#[derive(Default)]
struct FakeKernel {
    host: BTreeMap<String, DeliveryLinkInfo>,
    ns: BTreeMap<String, DeliveryLinkInfo>,
    in_ns: bool,
    ns_closed: bool,
    enter_err: Option<TcError>,
    pid: u32,
    seq: u32,
    random: Option<[u8; 6]>,
    log: Vec<String>,
    /// op name -> error
    fail: BTreeMap<String, KernelError>,
    files: BTreeMap<String, String>,
    file_err: BTreeMap<String, KernelError>,
    addrs: BTreeMap<(i32, Family), Vec<LinkAddress>>,
    neighs: BTreeMap<(i32, Family), Vec<Neighbor>>,
    main_routes: BTreeMap<Family, Vec<DeliveryRoute>>,
    iface_routes: BTreeMap<(i32, Family), Vec<DeliveryRoute>>,
    /// the kinds `add_pair` creates (host, peer); default the requested kind
    created_kind: Option<(String, String)>,
    /// the peer address `add_pair` creates, overriding the requested one
    peer_mac: Option<Vec<u8>>,
    next_index: i32,
}

impl FakeKernel {
    fn new() -> Self {
        let mut k = FakeKernel { pid: 0x1_2345, random: Some([0xff; 6]), next_index: 10, ..Default::default() };
        k.ns.insert("lo".into(), DeliveryLinkInfo { index: 1, kind: "device".into(), up: true, ..Default::default() });
        k
    }
    fn where_(&self) -> &'static str {
        if self.in_ns {
            "ns"
        } else {
            "host"
        }
    }
    fn op(&mut self, op: &str, arg: impl std::fmt::Display) -> Result<(), KernelError> {
        self.log.push(format!("{op}:{arg}@{}", self.where_()));
        match self.fail.get(op) {
            Some(e) => Err(e.clone()),
            None => Ok(()),
        }
    }
    fn links(&mut self) -> &mut BTreeMap<String, DeliveryLinkInfo> {
        if self.in_ns {
            &mut self.ns
        } else {
            &mut self.host
        }
    }
    fn set_link(&mut self, ns: bool, index: i32, f: impl FnOnce(&mut DeliveryLinkInfo)) {
        let links = if ns { &mut self.ns } else { &mut self.host };
        if let Some(l) = links.values_mut().find(|l| l.index == index) {
            f(l)
        }
    }
    fn healthy_peer_state(&mut self, name: &str, delivery: i32, host_mac: &[u8], mtu: i32, v6: bool) {
        for (path, v) in [
            (tc_interface_sysctl_path("all", "rp_filter"), "0"),
            (tc_interface_sysctl_path("default", "rp_filter"), "0"),
            (tc_interface_sysctl_path(name, "rp_filter"), "0"),
            (tc_interface_sysctl_path(name, "accept_local"), "1"),
            (tc_interface_sysctl_path(name, "route_localnet"), "1"),
            (TC_NAMESPACE_TIME_WAIT_PATH.to_owned(), "0\n"),
        ] {
            self.files.insert(path, v.into());
        }
        let mut families = vec![Family::V4];
        if v6 {
            families.push(Family::V6);
        }
        for f in families {
            let (a, gw) = family_settings(f);
            self.addrs.insert((delivery, f), vec![a]);
            self.neighs.insert(
                (delivery, f),
                vec![Neighbor { link_index: delivery, ip: gw, permanent: true, hardware_addr: host_mac.to_vec() }],
            );
            self.main_routes.insert(
                f,
                vec![DeliveryRoute {
                    family: f,
                    link_index: delivery,
                    dst: None,
                    gateway: Some(gw),
                    table: 254,
                    unicast: true,
                    onlink: true,
                    mtu,
                    extra: Default::default(),
                }],
            );
        }
    }
}

impl DeliveryKernel for FakeKernel {
    fn link_by_name(&mut self, name: &str) -> Result<Option<DeliveryLinkInfo>, KernelError> {
        self.op("link_by_name", name)?;
        Ok(self.links().get(name).cloned())
    }
    fn pid(&self) -> u32 {
        self.pid
    }
    fn next_sequence(&mut self) -> u32 {
        self.seq += 1;
        self.seq
    }
    fn random_bytes(&mut self) -> Result<[u8; 6], KernelError> {
        self.random.ok_or_else(|| KernelError::other("no entropy"))
    }
    fn udev_begin(&mut self, name: &str) {
        self.log.push(format!("udev_begin:{name}"));
    }
    fn udev_wait(&mut self) {
        self.log.push("udev_wait".into());
    }
    fn udev_close(&mut self) {
        self.log.push("udev_close".into());
    }
    fn add_pair(&mut self, request: &PairRequest) -> Result<bool, KernelError> {
        self.op("add_pair", request.kind.as_str())?;
        if self.ns_closed {
            return Ok(false);
        }
        let (hk, pk) =
            self.created_kind.clone().unwrap_or((request.kind.as_str().into(), request.kind.as_str().into()));
        let (hi, pi) = (self.next_index, self.next_index + 1);
        self.next_index += 2;
        let hm = request.host_mac.map_or(vec![2, 0, 0, 0, 0, 1], |m| m.to_vec());
        let pm = self.peer_mac.clone().unwrap_or(request.peer_mac.map_or(vec![2, 0, 0, 0, 0, 2], |m| m.to_vec()));
        self.host.insert(
            request.host_name.clone(),
            DeliveryLinkInfo { index: hi, kind: hk, hardware_addr: hm, mtu: 65535, ..Default::default() },
        );
        self.ns.insert(
            request.peer_name.clone(),
            DeliveryLinkInfo { index: pi, kind: pk, hardware_addr: pm, mtu: 65535, ..Default::default() },
        );
        Ok(true)
    }
    fn set_dormant(&mut self, index: i32) -> Result<(), KernelError> {
        self.op("set_dormant", index)
    }
    fn link_set_up(&mut self, index: i32) -> Result<(), KernelError> {
        self.op("link_set_up", index)?;
        let ns = self.in_ns;
        self.set_link(ns, index, |l| l.up = true);
        Ok(())
    }
    fn link_del(&mut self, index: i32) -> Result<(), KernelError> {
        self.op("link_del", index)?;
        self.host.retain(|_, l| l.index != index);
        Ok(())
    }
    fn enter_namespace(&mut self) -> Result<(), TcError> {
        if let Some(e) = self.enter_err.clone() {
            return Err(e);
        }
        assert!(!self.in_ns, "nested namespace entry");
        self.in_ns = true;
        Ok(())
    }
    fn leave_namespace(&mut self) {
        self.in_ns = false;
    }
    fn read_file(&mut self, path: &str) -> Result<String, KernelError> {
        if let Some(e) = self.file_err.get(path) {
            return Err(e.clone());
        }
        self.files.get(path).cloned().ok_or(KernelError::errno(libc::ENOENT))
    }
    fn write_file(&mut self, path: &str, value: &str) -> Result<(), KernelError> {
        self.op("write", path)?;
        if let Some(e) = self.file_err.get(&format!("w:{path}")) {
            return Err(e.clone());
        }
        self.files.insert(path.into(), value.into());
        Ok(())
    }
    fn addr_list(&mut self, index: i32, family: Family) -> Result<Vec<LinkAddress>, KernelError> {
        self.op("addr_list", format!("{index}/{family:?}"))?;
        Ok(self.addrs.get(&(index, family)).cloned().unwrap_or_default())
    }
    fn addr_add(&mut self, index: i32, address: LinkAddress) -> Result<(), KernelError> {
        self.op("addr_add", format!("{index}/{}/{}/{}", address.addr, address.bits, address.nodad))
    }
    fn addr_del(&mut self, index: i32, address: LinkAddress) -> Result<(), KernelError> {
        self.op("addr_del", format!("{index}/{}", address.addr))
    }
    fn neigh_list(&mut self, index: i32, family: Family) -> Result<Vec<Neighbor>, KernelError> {
        self.op("neigh_list", format!("{index}/{family:?}"))?;
        Ok(self.neighs.get(&(index, family)).cloned().unwrap_or_default())
    }
    fn neigh_set(&mut self, n: &Neighbor) -> Result<(), KernelError> {
        self.op("neigh_set", format!("{}/{}/{}/{:?}", n.link_index, n.ip, n.permanent, n.hardware_addr))
    }
    fn route_list_main(&mut self, family: Family) -> Result<Vec<DeliveryRoute>, KernelError> {
        self.op("route_list_main", format!("{family:?}"))?;
        Ok(self.main_routes.get(&family).cloned().unwrap_or_default())
    }
    fn route_replace(&mut self, r: &DeliveryRoute) -> Result<(), KernelError> {
        self.op(
            "route_replace",
            format!(
                "{:?}/{}/{:?}/{:?}/{}/{}/{}/{}",
                r.family, r.link_index, r.dst, r.gateway, r.table, r.unicast, r.onlink, r.mtu
            ),
        )
    }
    fn interface_routes(&mut self, index: i32, family: Family) -> Result<Vec<DeliveryRoute>, KernelError> {
        self.op("interface_routes", format!("{index}/{family:?}"))?;
        Ok(self.iface_routes.get(&(index, family)).cloned().unwrap_or_default())
    }
    fn route_del(&mut self, r: &DeliveryRoute) -> Result<(), KernelError> {
        self.op("route_del", format!("{:?}", r.dst))
    }
}

struct FakeBackend {
    return_program: bool,
    udp: bool,
    sk_program: bool,
    sk_ready: bool,
    generation: u32,
    targets: Vec<(u32, [u8; 6], bool, bool)>,
    target_err: Option<TcError>,
}

impl Default for FakeBackend {
    fn default() -> Self {
        FakeBackend {
            return_program: true,
            udp: false,
            sk_program: true,
            sk_ready: true,
            generation: 1,
            targets: Vec::new(),
            target_err: None,
        }
    }
}

impl DeliveryBackend for FakeBackend {
    fn isolated_return_program_available(&self) -> bool {
        self.return_program
    }
    fn udp_enabled(&self) -> bool {
        self.udp
    }
    fn udp_sk_lookup_program_available(&self) -> bool {
        self.sk_program
    }
    fn udp_sk_lookup_ready(&self) -> bool {
        self.sk_ready
    }
    fn udp_listener_lookup_mode(&self) -> String {
        "sockmap".into()
    }
    fn network_generation(&self) -> u32 {
        self.generation
    }
    fn set_delivery_target(&mut self, i: u32, mac: [u8; 6], peer: bool, private: bool) -> Result<(), TcError> {
        if let Some(e) = self.target_err.clone() {
            return Err(e);
        }
        self.targets.push((i, mac, peer, private));
        Ok(())
    }
}

#[derive(Default, Debug)]
struct FakeHooks {
    log: Vec<String>,
    clsact: bool,
    peer: bool,
    private_lookup: bool,
    private_gen: Option<u32>,
    native_healthy: Option<Result<bool, TcError>>,
    return_attached: bool,
    delivery_attached: bool,
    udp: bool,
    udp_info_err: bool,
    udp_attach_err: bool,
    select_err: Option<TcError>,
    attach_err: Option<TcError>,
    close_err: Option<TcError>,
    hooks_owned: bool,
    return_owned: bool,
    delivery_owned: bool,
}

impl FakeHooks {
    fn healthy_native() -> Self {
        FakeHooks { native_healthy: Some(Ok(true)), ..Default::default() }
    }
}

impl DeliveryHooks<FakeKernel, FakeBackend> for FakeHooks {
    fn attach_udp_lookup(&mut self, k: &mut FakeKernel, _: &FakeBackend) -> Result<(), KernelError> {
        self.log.push(format!("attach_udp_lookup@{}", k.where_()));
        if self.udp_attach_err {
            return Err(KernelError::errno(libc::EPERM));
        }
        self.udp = true;
        Ok(())
    }
    fn udp_lookup_attached(&self) -> bool {
        self.udp
    }
    fn udp_lookup_info(&mut self) -> Result<(), KernelError> {
        if self.udp_info_err {
            return Err(KernelError::errno(libc::EBADF));
        }
        Ok(())
    }
    fn close_udp_lookup(&mut self) -> Result<(), KernelError> {
        self.log.push("close_udp_lookup".into());
        self.udp = false;
        Ok(())
    }
    fn select_shared_redirect(&mut self, _: &PairView, k: &mut FakeKernel, _: &mut FakeBackend) -> Result<(), TcError> {
        self.log.push(format!("select_shared_redirect@{}", k.where_()));
        self.select_err.clone().map_or(Ok(()), Err)
    }
    fn peer_redirect(&self) -> bool {
        self.peer
    }
    fn attach_isolated_hooks(&mut self, v: &PairView, k: &mut FakeKernel, _: &mut FakeBackend) -> Result<(), TcError> {
        self.log.push(format!("attach_isolated_hooks:{}@{}", v.redirect.as_ref().unwrap().index, k.where_()));
        self.hooks_owned = true;
        self.attach_err.clone().map_or(Ok(()), Err)
    }
    fn clsact(&self) -> bool {
        self.clsact
    }
    fn private_lookup_attached(&self) -> bool {
        self.private_lookup
    }
    fn private_generation(&self) -> Option<u32> {
        self.private_gen
    }
    fn native_hooks_healthy(&mut self, _: &PairView, _: &mut FakeKernel) -> Result<bool, TcError> {
        self.log.push("native_hooks_healthy".into());
        self.native_healthy.clone().unwrap_or(Ok(false))
    }
    fn return_filter_attached(&mut self, _: &PairView, k: &mut FakeKernel) -> Result<bool, TcError> {
        self.log.push(format!("return_filter_attached@{}", k.where_()));
        Ok(self.return_attached)
    }
    fn delivery_filter_attached(&mut self, _: &PairView, k: &mut FakeKernel) -> Result<bool, TcError> {
        self.log.push(format!("delivery_filter_attached@{}", k.where_()));
        Ok(self.delivery_attached)
    }
    fn attach_return_filter(&mut self, _: &PairView, k: &mut FakeKernel, _: &mut FakeBackend) -> Result<(), TcError> {
        self.log.push(format!("attach_return_filter@{}", k.where_()));
        self.return_attached = true;
        Ok(())
    }
    fn attach_delivery_filter(&mut self, _: &PairView, k: &mut FakeKernel, _: &mut FakeBackend) -> Result<(), TcError> {
        self.log.push(format!("attach_delivery_filter:udp={}@{}", self.udp, k.where_()));
        self.delivery_attached = true;
        Ok(())
    }
    fn close_delivery_hooks(&mut self) -> Result<(), TcError> {
        self.log.push("close_delivery_hooks".into());
        if let Some(e) = self.close_err.clone() {
            return Err(e);
        }
        self.hooks_owned = false;
        Ok(())
    }
    fn detach_return_filter(&mut self, k: &mut FakeKernel) -> Result<(), TcError> {
        self.log.push(format!("detach_return_filter@{}", k.where_()));
        self.return_owned = false;
        Ok(())
    }
    fn delivery_filter_owned(&self) -> bool {
        self.delivery_owned
    }
    fn detach_delivery_filter(&mut self, k: &mut FakeKernel) -> Result<(), TcError> {
        self.log.push(format!("detach_delivery_filter@{}", k.where_()));
        self.delivery_owned = false;
        Ok(())
    }
    fn is_closed(&self) -> bool {
        !self.hooks_owned && !self.return_owned && !self.delivery_owned && !self.udp
    }
}

type Link = TcDeliveryLink<FakeHooks>;
const CFG: CandidateConfig = CandidateConfig { enable_ipv6: false, reply_mtu: 1400 };

fn create(k: &mut FakeKernel, b: &mut FakeBackend, kind: PairKind) -> (Option<Link>, Result<(), TcError>) {
    create_isolated_tc_delivery_candidate(k, b, CFG, kind, FakeHooks::healthy_native)
}

/// A started veth pair (the first one: host 10, peer 11) with a healthy namespace.
fn started(k: &mut FakeKernel, b: &mut FakeBackend) -> Link {
    let name = format!("sbd{:04x}{:04x}", k.pid & 0xffff, (k.seq + 1) & 0xffff);
    let index = k.next_index + 1;
    k.healthy_peer_state(&name, index, &[0xfe, 0xff, 0xff, 0xff, 0xff, 0xff], 1400, false);
    let (l, r) = create(k, b, PairKind::Veth);
    r.unwrap();
    k.log.clear();
    l.unwrap()
}

fn kernel_err(e: i32) -> KernelError {
    KernelError::errno(e)
}

/// tc_delivery.go:28-35
#[test]
fn d1_hardware_address_is_local_unicast() {
    let mut k = FakeKernel::new();
    for b in [0x00, 0x01, 0xff, 0xfd] {
        k.random = Some([b, 9, 9, 9, 9, 9]);
        let a = new_tc_delivery_hardware_address(&mut k).unwrap();
        assert_eq!((a[0] & 1, a[0] & 2), (0, 2));
        assert_eq!(a[0] & 0xfc, b & 0xfc);
        assert_eq!(&a[1..], &[9; 5]);
    }
    k.random = None;
    assert!(new_tc_delivery_hardware_address(&mut k).is_err());
}

/// tc_delivery.go:37-45
#[test]
fn d2_delivery_mac_needs_six_bytes() {
    let l = |a: Vec<u8>| DeliveryLinkInfo { hardware_addr: a, ..Default::default() };
    assert_eq!(tc_delivery_mac_address(&l(vec![1, 2, 3, 4, 5, 6])), Some([1, 2, 3, 4, 5, 6]));
    assert_eq!(tc_delivery_mac_address(&l(vec![])), None);
    assert_eq!(tc_delivery_mac_address(&l(vec![0; 20])), None);
}

/// tc_delivery.go:57-79
#[test]
fn d3_names_skip_taken_and_stop_on_errors() {
    let mut k = FakeKernel::new();
    assert_eq!(next_tc_delivery_names(&mut k).unwrap(), ("sbt23450001".into(), "sbd23450001".into()));
    // the peer name taken (it is looked up in the current namespace, as Go does)
    k.host.insert("sbd23450002".into(), DeliveryLinkInfo::default());
    k.host.insert("sbt23450003".into(), DeliveryLinkInfo::default());
    assert_eq!(next_tc_delivery_names(&mut k).unwrap().0, "sbt23450004");
    k.fail.insert("link_by_name".into(), kernel_err(libc::EPERM));
    assert_eq!(next_tc_delivery_names(&mut k).unwrap_err().message, "Operation not permitted (os error 1)");
    k.fail.clear();
    k.seq = 0xffff_0000;
    // the sequence wraps at 16 bits
    assert_eq!(next_tc_delivery_names(&mut k).unwrap().0, "sbt23450001");
    let mut full = FakeKernel::new();
    for s in 0..=0xffffu32 {
        full.host.insert(format!("sbt2345{s:04x}"), DeliveryLinkInfo::default());
    }
    assert_eq!(next_tc_delivery_names(&mut full).unwrap_err().message, "unable to allocate TC eBPF delivery link name");
    assert_eq!(full.seq, 1024);
}

/// tc_delivery_host.go:153-163
#[test]
fn d4_delivery_interface_names() {
    assert!(is_tc_delivery_interface("sbt0123abcd"));
    for n in ["sbt0123abc", "sbt0123abcde", "sbt0123ABCD", "sbd0123abcd", "sbt0123abcg", "eth0", "sbt"] {
        assert!(!is_tc_delivery_interface(n), "{n}");
    }
    // the probe's implementation agrees with the names this module allocates (D3)
    let suffix = "0".repeat(TC_DELIVERY_NAME_SUFFIX_LENGTH);
    assert!(is_tc_delivery_interface(&format!("{TC_REDIRECT_NAME_PREFIX}{suffix}")));
    assert!(!is_tc_delivery_interface(&format!("{TC_REDIRECT_NAME_PREFIX}{suffix}0")));
}

/// tc_delivery.go:87-90
#[test]
fn d5_optional_sysctl_errors() {
    for e in [libc::ENOENT, libc::EACCES, libc::EPERM, libc::EROFS] {
        assert!(tc_optional_sysctl_unavailable(&kernel_err(e)), "{e}");
    }
    for e in [libc::EINVAL, libc::EIO] {
        assert!(!tc_optional_sysctl_unavailable(&kernel_err(e)), "{e}");
    }
    assert!(!tc_optional_sysctl_unavailable(&KernelError::other("x")));
}

/// tc_delivery.go:96-108
#[test]
fn d6_set_sysctl_writes_only_changes() {
    let mut k = FakeKernel::new();
    k.files.insert("/p".into(), "1\n".into());
    assert!(!set_tc_sysctl(&mut k, "/p", "1").unwrap());
    assert!(k.log.is_empty());
    assert!(set_tc_sysctl(&mut k, "/p", "0").unwrap());
    assert_eq!(k.files["/p"], "0");
    assert_eq!(set_tc_sysctl(&mut k, "/missing", "0").unwrap_err().errno, Some(libc::ENOENT));
}

/// tc_netkit_linux.go:26-50; checked against the Go encoder's bytes.
#[test]
fn d7_netkit_request() {
    let b = netkit_pair_request("sbt1", "sbd1", 7, 0);
    let mut want = vec![0u8; 16];
    let attr = |t: u16, d: &[u8]| {
        let mut v = ((4 + d.len()) as u16).to_ne_bytes().to_vec();
        v.extend_from_slice(&t.to_ne_bytes());
        v.extend_from_slice(d);
        v.resize((v.len() + 3) & !3, 0);
        v
    };
    let nest = |t: u16, body: Vec<u8>| {
        let mut v = ((4 + body.len()) as u16).to_ne_bytes().to_vec();
        v.extend_from_slice(&t.to_ne_bytes());
        v.extend(body);
        v
    };
    let mtu = 65535u32.to_ne_bytes();
    want.extend(attr(3, b"sbt1"));
    want.extend(attr(4, &mtu));
    let mut peer = vec![0u8; 16];
    peer.extend(attr(3, b"sbd1"));
    peer.extend(attr(4, &mtu));
    peer.extend(attr(28, &7u32.to_ne_bytes()));
    let mut data = attr(5, &0u32.to_ne_bytes());
    data.extend(nest(0x8001, peer.clone()));
    let mut info = attr(1, b"netkit");
    info.extend(nest(2, data));
    want.extend(nest(18, info));
    assert_eq!(b, want);
    // headroom only when non-zero, after the mode
    let h = netkit_pair_request("sbt1", "sbd1", 7, 32);
    let mut data = attr(5, &0u32.to_ne_bytes());
    data.extend(attr(8, &32u16.to_ne_bytes()));
    data.extend(nest(0x8001, peer));
    let mut info = attr(1, b"netkit");
    info.extend(nest(2, data));
    assert_eq!(&h[16 + 8 + 8..], nest(18, info).as_slice());
    // golden bytes from the Go encoder (sagernet/netlink b006b90 nl.NetlinkRequest.Serialize
    // after the nlmsghdr, little-endian; reference program kept outside the repository)
    if cfg!(target_endian = "little") {
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        assert_eq!(
            hex(&netkit_pair_request("sbt1", "sbd1", 7, 0)),
            "00000000000000000000000000000000080003007362743108000400ffff0000480012000a0001006e65746b697400003800020008000500000000002c00018000000000000000000000000000000000080003007362643108000400ffff000008001c0007000000"
        );
        assert_eq!(
            hex(&netkit_pair_request("sbt23450001", "sbd23450001", 12, 32)),
            "000000000000000000000000000000000f00030073627432333435303030310008000400ffff0000580012000a0001006e65746b69740000480002000800050000000000060008002000000034000180000000000000000000000000000000000f00030073626432333435303030310008000400ffff000008001c000c000000"
        );
    }
    let (t, f) = netkit_request_type();
    assert_eq!((t, f), (16, 0x1 | 0x400 | 0x200 | 0x4));
    assert_eq!(
        netkit_pair_error(&kernel_err(libc::EOPNOTSUPP)).message,
        "create netkit L2 pair: Operation not supported (os error 95)"
    );
}

/// tc_isolated_delivery.go:60-86
#[test]
fn d8_netkit_then_veth_selection() {
    let mut k = FakeKernel::new();
    let mut b = FakeBackend::default();
    let ok = |k: &mut FakeKernel| Link {
        delivery_selection: BackendSelection::default(),
        udp_lookup: UdpLookupState::default(),
        enable_ipv6: false,
        reply_mtu: 0,
        pair: PairView::default(),
        delivery_mac: [0; 6],
        hooks: {
            k.log.push("made".into());
            FakeHooks::default()
        },
    };
    // netkit works
    let (l, r) = select_tc_delivery_link(&mut k, &mut b, |k, _, kind| {
        assert_eq!(kind, PairKind::Netkit);
        (Some(ok(k)), Ok(()))
    });
    r.unwrap();
    let s = l.unwrap().delivery_selection;
    assert_eq!(
        (s.requested.as_str(), s.probed.as_str(), s.selected.as_str(), s.stage.as_str(), s.verified),
        ("netkit", "pass", "netkit", "setup", true)
    );
    // netkit fails with a leftover that closes; veth is selected
    let mut kinds = Vec::new();
    let (l, r) = select_tc_delivery_link(&mut k, &mut b, |k, _, kind| {
        kinds.push(kind);
        match kind {
            PairKind::Netkit => (Some(ok(k)), Err(TcError::kernel("no netkit"))),
            PairKind::Veth => (Some(ok(k)), Ok(())),
        }
    });
    r.unwrap();
    assert_eq!(kinds, [PairKind::Netkit, PairKind::Veth]);
    let s = l.unwrap().delivery_selection;
    assert_eq!(
        (s.requested.as_str(), s.probed.as_str(), s.selected.as_str(), s.stage.as_str()),
        ("netkit", "fail", "veth", "fallback")
    );
    assert_eq!(s.fallback_reason, "netkit_unavailable");
    assert_eq!(s.fallback_attempts.len(), 1);
    assert_eq!(
        (
            s.fallback_attempts[0].candidate.as_str(),
            s.fallback_attempts[0].stage.as_str(),
            s.fallback_attempts[0].detail.as_str()
        ),
        ("netkit", "setup", "no netkit")
    );
    // the netkit leftover does not close: it is returned with both errors, veth never tried
    let mut kinds = Vec::new();
    let (l, r) = select_tc_delivery_link(&mut k, &mut b, |k, _, kind| {
        kinds.push(kind);
        let mut l = ok(k);
        l.hooks.close_err = Some(TcError::kernel("busy"));
        (Some(l), Err(TcError::kernel("no netkit")))
    });
    assert!(l.is_some());
    assert_eq!(r.unwrap_err().message, "(no netkit | busy)");
    assert_eq!(kinds, [PairKind::Netkit]);
    // both fail; the veth leftover closes, so nothing is returned
    let (l, r) = select_tc_delivery_link(&mut k, &mut b, |k, _, kind| match kind {
        PairKind::Netkit => (None, Err(TcError::kernel("a"))),
        PairKind::Veth => (Some(ok(k)), Err(TcError::kernel("b"))),
    });
    assert!(l.is_none());
    assert_eq!(r.unwrap_err().message, "(a | b)");
    // the veth leftover does not close: returned, errors joined
    let (l, r) = select_tc_delivery_link(&mut k, &mut b, |k, _, kind| match kind {
        PairKind::Netkit => (None, Err(TcError::kernel("a"))),
        PairKind::Veth => {
            let mut l = ok(k);
            l.hooks.hooks_owned = true;
            l.hooks.close_err = Some(TcError::kernel("c"));
            (Some(l), Err(TcError::kernel("b")))
        }
    });
    assert!(l.is_some());
    assert_eq!(r.unwrap_err().message, "(a | b | c)");
}

/// tc_isolated_delivery.go:90-127
#[test]
fn d9_candidate_creation_errors_own_nothing() {
    let mut b = FakeBackend::default();
    let mut k = FakeKernel::new();
    k.random = None;
    let (l, r) = create(&mut k, &mut b, PairKind::Veth);
    assert!(l.is_none());
    assert_eq!(r.unwrap_err().message, "generate TC eBPF redirect link address: no entropy");
    // netkit needs no address
    let mut k = FakeKernel::new();
    k.random = None;
    k.fail.insert("add_pair".into(), kernel_err(libc::EOPNOTSUPP));
    let (l, r) = create(&mut k, &mut b, PairKind::Netkit);
    assert!(l.is_none());
    assert_eq!(r.unwrap_err().message, "create isolated TC netkit pair: Operation not supported (os error 95)");
    assert_eq!(k.log[k.log.len() - 3..], ["udev_begin:sbt23450001", "add_pair:netkit@host", "udev_close"]);
    let mut k = FakeKernel::new();
    k.ns_closed = true;
    let (l, r) = create(&mut k, &mut b, PairKind::Veth);
    assert!(l.is_none());
    assert_eq!(r.unwrap_err().message, "file already closed");
    assert_eq!(k.log.last().unwrap(), "udev_close");
}

/// tc_isolated_delivery.go:128-150
#[test]
fn d10_candidate_owns_the_pair_after_creation() {
    let mut b = FakeBackend::default();
    // netkit that came back as veth
    let mut k = FakeKernel::new();
    k.created_kind = Some(("veth".into(), "veth".into()));
    let (l2, r) = create(&mut k, &mut b, PairKind::Netkit);
    assert_eq!(r.unwrap_err().message, "netkit candidate created link type veth");
    let mut l2 = l2.unwrap();
    // as in Go the device stays the requested one (index 0) until the type check passed, so the
    // close deletes the link by name
    assert_eq!(l2.pair.redirect.as_ref().unwrap().index, 0);
    l2.close::<_, FakeBackend>(&mut k).unwrap();
    assert!(k.host.is_empty(), "the created host link is deleted");
    // no return program: refused before dormant / up
    let mut k = FakeKernel::new();
    let mut nb = FakeBackend { return_program: false, ..Default::default() };
    let (l3, r) = create(&mut k, &mut nb, PairKind::Veth);
    assert_eq!(r.unwrap_err().message, "TC eBPF program is unavailable");
    assert!(l3.is_some());
    assert!(!k.log.iter().any(|e| e.starts_with("set_dormant") || e.starts_with("link_set_up")));
    // dormant failure ignored, up failure returned; udev waited first
    let mut k = FakeKernel::new();
    k.fail.insert("set_dormant".into(), kernel_err(libc::EPERM));
    k.fail.insert("link_set_up".into(), kernel_err(libc::EBUSY));
    let (l4, r) = create(&mut k, &mut b, PairKind::Veth);
    assert_eq!(r.unwrap_err().message, "Device or resource busy (os error 16)");
    assert!(l4.is_some());
    let i = |s: &str| k.log.iter().rposition(|e| e.starts_with(s)).unwrap();
    assert!(i("udev_wait") < i("link_by_name:sbt") && i("set_dormant:10") < i("link_set_up:10"));
}

/// tc_isolated_delivery.go:151-195
#[test]
fn d11_namespace_configuration_and_udp_lookup() {
    // TCP-only: no UDP lookup state
    let mut k = FakeKernel::new();
    let mut b = FakeBackend::default();
    let l = started(&mut k, &mut b);
    assert_eq!(l.udp_lookup, UdpLookupState::default());
    // no program / not ready
    for (sk_program, sk_ready, fallback) in
        [(false, true, "sk_lookup_program_unavailable"), (true, false, "sk_lookup_listener_unavailable")]
    {
        let mut k = FakeKernel::new();
        let mut b = FakeBackend { udp: true, sk_program, sk_ready, ..Default::default() };
        let l = started(&mut k, &mut b);
        assert_eq!((l.udp_lookup.mode.as_str(), l.udp_lookup.fallback.as_str()), ("sockmap", fallback));
        assert!(l.udp_lookup.selection.is_none());
    }
    // attached inside the namespace
    let mut k = FakeKernel::new();
    let mut b = FakeBackend { udp: true, ..Default::default() };
    let l = started(&mut k, &mut b);
    assert_eq!(l.udp_lookup.mode, "sk_lookup");
    assert!(l.hooks.log.contains(&"attach_udp_lookup@ns".to_owned()));
    // attach failure: rejected, the backend's mode kept and verified
    let mut k = FakeKernel::new();
    k.healthy_peer_state("sbd23450001", 11, &[0xfe, 0xff, 0xff, 0xff, 0xff, 0xff], 1400, false);
    let (l, r) = create_isolated_tc_delivery_candidate(&mut k, &mut b, CFG, PairKind::Veth, || FakeHooks {
        udp_attach_err: true,
        ..Default::default()
    });
    r.unwrap();
    let u = l.unwrap().udp_lookup;
    assert_eq!((u.mode.as_str(), u.fallback.as_str()), ("sockmap", "sk_lookup_attach_failed"));
    let s = u.selection.unwrap();
    assert_eq!(
        (s.requested.as_str(), s.selected.as_str(), s.stage.as_str(), s.fallback_reason.as_str()),
        ("sk_lookup", "sockmap", "attach", "sk_lookup_attach_failed")
    );
    // a namespace error is worded
    let mut k = FakeKernel::new();
    k.enter_err = Some(TcError::closed_namespace());
    let (l, r) = create(&mut k, &mut b, PairKind::Veth);
    assert!(l.is_some());
    assert_eq!(r.unwrap_err().message, "configure TC namespace: file already closed");
    // netkit peer of another type
    let mut k = FakeKernel::new();
    k.created_kind = Some(("netkit".into(), "veth".into()));
    let (_, r) = create(&mut k, &mut b, PairKind::Netkit);
    assert_eq!(r.unwrap_err().message, "configure TC namespace: netkit candidate peer has link type veth");
}

/// tc_isolated_delivery.go:196-210
#[test]
fn d12_hooks_then_delivery_target() {
    let mut k = FakeKernel::new();
    let mut b = FakeBackend::default();
    k.healthy_peer_state("sbd23450001", 11, &[0xfe, 0xff, 0xff, 0xff, 0xff, 0xff], 1400, false);
    let (l, r) = create_isolated_tc_delivery_candidate(&mut k, &mut b, CFG, PairKind::Veth, || FakeHooks {
        peer: true,
        private_lookup: true,
        ..Default::default()
    });
    r.unwrap();
    let l = l.unwrap();
    assert_eq!(l.hooks.log, ["select_shared_redirect@host", "attach_isolated_hooks:10@host"]);
    assert_eq!(b.targets, [(10, [0xfe, 0xff, 0xff, 0xff, 0xff, 0xff], true, true)]);
    assert_eq!(l.delivery_mac, [0xfe, 0xff, 0xff, 0xff, 0xff, 0xff]);
    // hook errors return as they are, before the target
    for which in 0..2 {
        let mut k = FakeKernel::new();
        k.healthy_peer_state("sbd23450001", 11, &[0xfe, 0xff, 0xff, 0xff, 0xff, 0xff], 1400, false);
        let mut b = FakeBackend::default();
        let (l, r) = create_isolated_tc_delivery_candidate(&mut k, &mut b, CFG, PairKind::Veth, || {
            let mut h = FakeHooks::default();
            if which == 0 {
                h.select_err = Some(TcError::kernel("probe"));
            } else {
                h.attach_err = Some(TcError::kernel("attach"));
            }
            h
        });
        assert_eq!(r.unwrap_err().message, ["probe", "attach"][which]);
        assert!(l.is_some() && b.targets.is_empty());
    }
    // an invalid peer MAC
    let mut k = FakeKernel::new();
    k.healthy_peer_state("sbd23450001", 11, &[0xfe, 0xff, 0xff, 0xff, 0xff, 0xff], 1400, false);
    let mut nb = FakeBackend::default();
    k.peer_mac = Some(vec![1, 2, 3]);
    let (l, r) = create(&mut k, &mut nb, PairKind::Veth);
    assert_eq!(r.unwrap_err().message, "invalid TC namespace peer MAC");
    assert!(l.is_some() && nb.targets.is_empty());
}

/// tc_isolated_delivery.go:215-351
#[test]
fn d13_configure_isolated_peer() {
    let mut k = FakeKernel::new();
    let mut l = Link {
        delivery_selection: BackendSelection::default(),
        udp_lookup: UdpLookupState::default(),
        enable_ipv6: true,
        reply_mtu: 1400,
        pair: PairView {
            redirect_name: "sbt00010000".into(),
            delivery_name: "sbd00010000".into(),
            redirect: Some(DeliveryLinkInfo { index: 10, hardware_addr: vec![2, 0, 0, 0, 0, 1], ..Default::default() }),
            delivery: Some(DeliveryLinkInfo { index: 11, ..Default::default() }),
        },
        delivery_mac: [0; 6],
        hooks: FakeHooks::default(),
    };
    k.ns.get_mut("lo").unwrap().up = false;
    for p in ["all", "default", "sbd00010000"] {
        k.files.insert(tc_interface_sysctl_path(p, "rp_filter"), "1".into());
    }
    k.files.insert(tc_interface_sysctl_path("sbd00010000", "accept_local"), "0".into());
    k.files.insert(tc_interface_sysctl_path("sbd00010000", "route_localnet"), "0".into());
    // tcp_max_tw_buckets missing: optional
    k.in_ns = true;
    // report only
    assert!(!l.configure_isolated_peer(&mut k, false).unwrap());
    assert!(!k.log.iter().any(|e| e.starts_with("link_set_up")
        || e.starts_with("write")
        || e.contains("_add")
        || e.contains("_set")
        || e.contains("replace")));
    k.log.clear();
    assert!(!l.configure_isolated_peer(&mut k, true).unwrap());
    let changes: Vec<&String> =
        k.log.iter().filter(|e| !e.contains("list") && !e.starts_with("link_by_name")).collect();
    assert_eq!(
        changes,
        [
            "link_set_up:1@ns",
            "link_set_up:11@ns",
            "write:/proc/sys/net/ipv4/conf/all/rp_filter@ns",
            "write:/proc/sys/net/ipv4/conf/default/rp_filter@ns",
            "write:/proc/sys/net/ipv4/conf/sbd00010000/rp_filter@ns",
            "write:/proc/sys/net/ipv4/conf/sbd00010000/accept_local@ns",
            "write:/proc/sys/net/ipv4/conf/sbd00010000/route_localnet@ns",
            "addr_add:11/169.254.0.2/32/true@ns",
            "neigh_set:11/169.254.0.1/true/[2, 0, 0, 0, 0, 1]@ns",
            "route_replace:V4/11/None/Some(169.254.0.1)/254/true/true/1400@ns",
            "addr_add:11/fe80::2/128/true@ns",
            "neigh_set:11/fe80::1/true/[2, 0, 0, 0, 0, 1]@ns",
            "route_replace:V6/11/None/Some(fe80::1)/254/true/true/1400@ns",
        ]
        .map(String::from)
        .iter()
        .collect::<Vec<_>>()
    );
    // healthy once everything is there; a route of another MTU is not, a default with /0 dst is
    k.ns.get_mut("lo").unwrap().up = true;
    l.pair.delivery.as_mut().unwrap().up = true;
    k.healthy_peer_state("sbd00010000", 11, &[2, 0, 0, 0, 0, 1], 1400, true);
    assert!(l.configure_isolated_peer(&mut k, false).unwrap());
    k.main_routes.get_mut(&Family::V4).unwrap()[0].dst = Some((IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
    assert!(l.configure_isolated_peer(&mut k, false).unwrap());
    k.main_routes.get_mut(&Family::V4).unwrap()[0].mtu = 1500;
    assert!(!l.configure_isolated_peer(&mut k, false).unwrap());
    k.healthy_peer_state("sbd00010000", 11, &[2, 0, 0, 0, 0, 1], 1400, true);
    // a neighbour that is not permanent / an address of another length
    k.neighs.get_mut(&(11, Family::V6)).unwrap()[0].permanent = false;
    assert!(!l.configure_isolated_peer(&mut k, false).unwrap());
    k.healthy_peer_state("sbd00010000", 11, &[2, 0, 0, 0, 0, 1], 1400, true);
    k.addrs.get_mut(&(11, Family::V4)).unwrap()[0].bits = 24;
    assert!(!l.configure_isolated_peer(&mut k, false).unwrap());
    // IPv6 off: never looked at
    k.healthy_peer_state("sbd00010000", 11, &[2, 0, 0, 0, 0, 1], 1400, true);
    k.addrs.remove(&(11, Family::V6));
    l.enable_ipv6 = false;
    assert!(l.configure_isolated_peer(&mut k, false).unwrap());
    // optional sysctl: EACCES on write skipped, a mandatory one returned, EINVAL on read returned
    k.files.insert(TC_NAMESPACE_TIME_WAIT_PATH.into(), "4096".into());
    k.file_err.insert(format!("w:{TC_NAMESPACE_TIME_WAIT_PATH}"), kernel_err(libc::EACCES));
    assert!(!l.configure_isolated_peer(&mut k, true).unwrap());
    k.file_err.insert(TC_NAMESPACE_TIME_WAIT_PATH.into(), kernel_err(libc::EINVAL));
    assert!(l.configure_isolated_peer(&mut k, true).is_err());
    k.file_err.clear();
    k.files.remove(&tc_interface_sysctl_path("all", "rp_filter"));
    assert_eq!(l.configure_isolated_peer(&mut k, true).unwrap_err().message, "No such file or directory (os error 2)");
}

fn health_ready(k: &mut FakeKernel, l: &mut Link) {
    k.set_link(false, 10, |h| h.up = true);
    k.set_link(true, 11, |p| p.up = true);
    l.pair.redirect.as_mut().unwrap().up = true;
    l.pair.delivery.as_mut().unwrap().up = true;
}

/// tc_isolated_delivery.go:353-380
#[test]
fn d14_inspect_isolated_links() {
    let mut k = FakeKernel::new();
    let mut b = FakeBackend::default();
    let mut l = started(&mut k, &mut b);
    k.set_link(false, 10, |h| h.mtu = 9000);
    assert!(l.inspect_isolated_links(&mut k).unwrap());
    assert_eq!(l.pair.redirect.as_ref().unwrap().mtu, 9000, "refreshed");
    assert!(k.log.contains(&"link_by_name:sbd23450001@ns".to_owned()));
    k.set_link(true, 11, |p| p.index = 99);
    assert!(!l.inspect_isolated_links(&mut k).unwrap());
    k.set_link(true, 99, |p| p.index = 11);
    k.host.clear();
    assert!(!l.inspect_isolated_links(&mut k).unwrap());
    k.fail.insert("link_by_name".into(), kernel_err(libc::EPERM));
    assert!(l.inspect_isolated_links(&mut k).is_err());
    l.pair.delivery = None;
    assert!(!l.inspect_isolated_links(&mut k).unwrap());
}

/// tc_isolated_delivery.go:382-422
#[test]
fn d15_healthy_isolated() {
    let mut k = FakeKernel::new();
    let mut b = FakeBackend { udp: true, ..Default::default() };
    let mut l = started(&mut k, &mut b);
    // host down
    k.set_link(false, 10, |h| h.up = false);
    assert!(!l.healthy_isolated::<_, FakeBackend>(&mut k).unwrap());
    health_ready(&mut k, &mut l);
    assert!(l.healthy_isolated::<_, FakeBackend>(&mut k).unwrap());
    // the host running, or carrying an address, is not clean
    k.set_link(false, 10, |h| h.running = true);
    assert!(!l.healthy_isolated::<_, FakeBackend>(&mut k).unwrap());
    k.set_link(false, 10, |h| h.running = false);
    k.addrs.insert((10, Family::V6), vec![LinkAddress { addr: "fe80::9".parse().unwrap(), bits: 64, nodad: false }]);
    assert!(!l.healthy_isolated::<_, FakeBackend>(&mut k).unwrap());
    k.addrs.remove(&(10, Family::V6));
    // another MAC
    let mac = l.delivery_mac;
    l.delivery_mac = [0; 6];
    assert!(!l.healthy_isolated::<_, FakeBackend>(&mut k).unwrap());
    l.delivery_mac = mac;
    // native hooks unhealthy / erroring
    l.hooks.native_healthy = Some(Ok(false));
    assert!(!l.healthy_isolated::<_, FakeBackend>(&mut k).unwrap());
    l.hooks.native_healthy = Some(Err(TcError::kernel("info")));
    assert_eq!(l.healthy_isolated::<_, FakeBackend>(&mut k).unwrap_err().message, "info");
    // clsact: return filter on the host, delivery filter in the namespace
    l.hooks.clsact = true;
    l.hooks.return_attached = true;
    l.hooks.log.clear();
    assert!(!l.healthy_isolated::<_, FakeBackend>(&mut k).unwrap());
    assert_eq!(l.hooks.log, ["return_filter_attached@host", "delivery_filter_attached@ns"]);
    l.hooks.delivery_attached = true;
    assert!(l.healthy_isolated::<_, FakeBackend>(&mut k).unwrap());
    // the peer configuration drifted
    k.files.insert(tc_interface_sysctl_path("all", "rp_filter"), "1".into());
    assert!(!l.healthy_isolated::<_, FakeBackend>(&mut k).unwrap());
    k.files.insert(tc_interface_sysctl_path("all", "rp_filter"), "0".into());
    // a dead UDP lookup link is an error
    l.hooks.udp_info_err = true;
    assert!(l.healthy_isolated::<_, FakeBackend>(&mut k).is_err());
}

/// tc_isolated_delivery.go:424-445
#[test]
fn d16_repair_isolated_replacement_cases() {
    let mut k = FakeKernel::new();
    let mut b = FakeBackend { udp: true, ..Default::default() };
    let mut l = started(&mut k, &mut b);
    health_ready(&mut k, &mut l);
    // healthy: nothing changes
    let (c, rep, r) = l.repair_isolated(&mut k, &mut b);
    assert_eq!((c, rep), (false, false));
    r.unwrap();
    l.hooks.udp_info_err = true;
    assert!(matches!(l.repair_isolated(&mut k, &mut b), (false, true, Ok(()))));
    l.hooks.udp_info_err = false;
    l.hooks.private_gen = Some(0);
    assert!(matches!(l.repair_isolated(&mut k, &mut b), (false, true, Ok(()))));
    l.hooks.private_gen = Some(1);
    l.hooks.native_healthy = Some(Err(TcError::kernel("x")));
    assert!(matches!(l.repair_isolated(&mut k, &mut b), (false, true, Err(_))));
    l.hooks.native_healthy = Some(Ok(false));
    assert!(matches!(l.repair_isolated(&mut k, &mut b), (false, true, Ok(()))));
    // clsact skips the native checks; the host is cleaned and the errors joined
    l.hooks.clsact = true;
    l.hooks.return_attached = true;
    l.hooks.delivery_attached = true;
    k.set_link(false, 10, |h| h.running = true);
    k.fail.insert("set_dormant".into(), kernel_err(libc::EPERM));
    k.files.remove(&tc_interface_sysctl_path("all", "rp_filter"));
    let (c, rep, r) = l.repair_isolated(&mut k, &mut b);
    // a peer configuration that failed counts as changed (`changed || !healthy`, iso:496-497)
    assert_eq!((c, rep), (true, false));
    assert_eq!(
        r.unwrap_err().message,
        "(keep TC eBPF redirect link dormant: Operation not permitted (os error 1) | No such file or directory (os error 2))"
    );
    // a dead pair
    k.host.clear();
    assert!(matches!(l.repair_isolated(&mut k, &mut b), (false, true, Ok(()))));
}

/// tc_isolated_delivery.go:425-428 with 352-380: an inspectIsolatedLinks error returns live == false,
/// so `return false, !live, err` asks for a replacement together with the error (review §71/§72, B7-1).
#[test]
fn d16_repair_isolated_inspect_error_asks_for_replacement() {
    let mut k = FakeKernel::new();
    let mut b = FakeBackend { udp: true, ..Default::default() };
    let mut l = started(&mut k, &mut b);
    health_ready(&mut k, &mut l);
    // the host link lookup fails (iso:356-362)
    k.fail.insert("link_by_name".into(), kernel_err(libc::EPERM));
    let (c, rep, r) = l.repair_isolated(&mut k, &mut b);
    assert_eq!((c, rep), (false, true));
    assert!(r.is_err());
    k.fail.clear();
    // the peer lookup inside the namespace fails (iso:368-374)
    k.enter_err = Some(TcError::kernel("file already closed"));
    let (c, rep, r) = l.repair_isolated(&mut k, &mut b);
    k.enter_err = None;
    assert_eq!((c, rep), (false, true));
    assert_eq!(r.unwrap_err().message, "file already closed");
}

/// tc_isolated_delivery.go:447-508
#[test]
fn d17_repair_isolated_pair() {
    let mut k = FakeKernel::new();
    let mut b = FakeBackend { udp: true, ..Default::default() };
    let mut l = started(&mut k, &mut b);
    l.hooks.peer = true;
    // a changed MAC is reprogrammed; the host brought up; native: only the peer
    l.delivery_mac = [9; 6];
    let (c, rep, r) = l.repair_isolated_pair(&mut k, &mut b);
    r.unwrap();
    assert_eq!((c, rep), (true, false));
    assert_eq!(b.targets.last().unwrap(), &(10, [0xfe, 0xff, 0xff, 0xff, 0xff, 0xff], true, false));
    assert!(k.log.contains(&"link_set_up:10@host".to_owned()));
    assert!(!l.hooks.log.iter().any(|e| e.contains("filter")));
    b.target_err = Some(TcError::kernel("map"));
    l.delivery_mac = [9; 6];
    let (c, rep, r) = l.repair_isolated_pair(&mut k, &mut b);
    assert_eq!((c, rep, r.unwrap_err().message.as_str()), (false, false, "update TC eBPF delivery address: map"));
    b.target_err = None;
    l.delivery_mac = [0xfe, 0xff, 0xff, 0xff, 0xff, 0xff];
    // clsact: the missing filters are re-attached, the delivery one in the namespace with the UDP lookup
    health_ready(&mut k, &mut l);
    l.hooks.clsact = true;
    l.hooks.log.clear();
    let (c, _, r) = l.repair_isolated_pair(&mut k, &mut b);
    r.unwrap();
    assert!(c);
    assert_eq!(
        l.hooks.log,
        [
            "return_filter_attached@host",
            "attach_return_filter@host",
            "delivery_filter_attached@ns",
            "attach_delivery_filter:udp=true@ns"
        ]
    );
    // nothing missing: unchanged
    let (c, _, r) = l.repair_isolated_pair(&mut k, &mut b);
    r.unwrap();
    assert!(!c);
    // an invalid MAC asks for a replacement
    l.pair.delivery.as_mut().unwrap().hardware_addr.clear();
    assert!(matches!(l.repair_isolated_pair(&mut k, &mut b), (false, true, Ok(()))));
}

/// tc_isolated_delivery.go:510-542, tc_delivery.go:110-119
#[test]
fn d18_d19_close_isolated() {
    let mut k = FakeKernel::new();
    let mut b = FakeBackend { udp: true, ..Default::default() };
    let mut l = started(&mut k, &mut b);
    l.hooks.return_owned = true;
    l.hooks.delivery_owned = true;
    assert!(!l.is_closed::<FakeKernel, FakeBackend>());
    l.close::<_, FakeBackend>(&mut k).unwrap();
    assert_eq!(
        l.hooks.log[3..],
        ["close_delivery_hooks", "detach_return_filter@host", "detach_delivery_filter@ns", "close_udp_lookup"]
    );
    assert_eq!(k.log.last().unwrap(), "link_del:10@host");
    assert!(l.is_closed::<FakeKernel, FakeBackend>());
    // closing again is a no-op
    k.log.clear();
    l.close::<_, FakeBackend>(&mut k).unwrap();
    assert!(k.log.is_empty());
    // a renumbered host link is not ours; ENODEV is fine; other errors keep the pair
    let mut l = started(&mut k, &mut b);
    let own = l.pair.redirect.as_ref().unwrap().index;
    k.set_link(false, own, |h| h.index = 50);
    k.log.clear();
    l.close::<_, FakeBackend>(&mut k).unwrap();
    assert!(!k.log.iter().any(|e| e.starts_with("link_del")));
    let mut l = started(&mut k, &mut b);
    k.fail.insert("link_del".into(), kernel_err(libc::ENODEV));
    l.close::<_, FakeBackend>(&mut k).unwrap();
    let mut l = started(&mut k, &mut b);
    k.fail.insert("link_del".into(), kernel_err(libc::EBUSY));
    assert!(l.close::<_, FakeBackend>(&mut k).is_err());
    assert!(l.pair.redirect.is_some());
    // an index never learnt (0) deletes by name
    l.pair.redirect.as_mut().unwrap().index = 0;
    k.fail.clear();
    l.close::<_, FakeBackend>(&mut k).unwrap();
    // a hook close error stops everything
    let mut l = started(&mut k, &mut b);
    l.hooks.close_err = Some(TcError::kernel("hook"));
    k.log.clear();
    assert_eq!(l.close::<_, FakeBackend>(&mut k).unwrap_err().message, "hook");
    assert!(k.log.is_empty() && l.pair.redirect.is_some());
}

/// tc_delivery_host.go:64-76
#[test]
fn d20_host_link_clean() {
    let mut k = FakeKernel::new();
    let mut b = FakeBackend::default();
    let mut l = started(&mut k, &mut b);
    assert!(l.host_link_clean(&mut k).unwrap());
    k.iface_routes.insert((10, Family::V4), vec![route(Family::V4, None)]);
    assert!(!l.host_link_clean(&mut k).unwrap());
    k.iface_routes.clear();
    l.pair.redirect.as_mut().unwrap().running = true;
    k.log.clear();
    assert!(!l.host_link_clean(&mut k).unwrap());
    assert!(k.log.is_empty(), "running answers without listing");
}

fn route(family: Family, dst: Option<(IpAddr, u8)>) -> DeliveryRoute {
    DeliveryRoute {
        family,
        link_index: 10,
        dst,
        gateway: None,
        table: 254,
        unicast: true,
        onlink: false,
        mtu: 0,
        extra: Default::default(),
    }
}

/// tc_delivery_host.go:80-151
#[test]
fn d21_clean_host_link() {
    let mut k = FakeKernel::new();
    let mut b = FakeBackend::default();
    let mut l = started(&mut k, &mut b);
    l.pair.redirect.as_mut().unwrap().running = true;
    k.addrs
        .insert((10, Family::V4), vec![LinkAddress { addr: "169.254.7.7".parse().unwrap(), bits: 16, nodad: false }]);
    k.addrs.insert((10, Family::V6), vec![LinkAddress { addr: "fe80::9".parse().unwrap(), bits: 64, nodad: false }]);
    k.iface_routes.insert((10, Family::V4), vec![route(Family::V6, None)]);
    k.iface_routes.insert((10, Family::V6), vec![route(Family::V6, Some(("ff00::".parse().unwrap(), 8)))]);
    let (changed, r) = l.clean_host_link(&mut k);
    r.unwrap();
    assert!(changed);
    let ops: Vec<&String> =
        k.log.iter().filter(|e| !e.contains("list") && !e.starts_with("interface_routes")).collect();
    assert_eq!(
        ops,
        [
            "set_dormant:10@host",
            "addr_del:10/169.254.7.7@host",
            // the family is the listing's: a v4 default route gets 0.0.0.0/0
            "route_del:Some((0.0.0.0, 0))@host",
            "addr_del:10/fe80::9@host",
            "route_del:Some((ff00::, 8))@host",
        ]
        .map(String::from)
        .iter()
        .collect::<Vec<_>>()
    );
    // gone already: ignored, not a change
    l.pair.redirect.as_mut().unwrap().running = false;
    k.iface_routes.clear();
    k.addrs.remove(&(10, Family::V6));
    for e in [libc::EADDRNOTAVAIL, libc::ENOENT, libc::ESRCH] {
        k.fail.insert("addr_del".into(), kernel_err(e));
        let (changed, r) = l.clean_host_link(&mut k);
        assert!(!changed && r.is_ok());
    }
    // other errors are worded and joined with list errors; the walk goes on
    k.fail.insert("addr_del".into(), kernel_err(libc::EPERM));
    k.fail.insert("interface_routes".into(), kernel_err(libc::EIO));
    let (changed, r) = l.clean_host_link(&mut k);
    assert!(!changed);
    assert_eq!(
        r.unwrap_err().message,
        "(remove foreign network configuration from TC eBPF redirect link: Operation not permitted (os error 1) | list routes of TC eBPF redirect link: Input/output error (os error 5))"
    );
    k.fail.clear();
    k.fail.insert("addr_list".into(), kernel_err(libc::EIO));
    assert_eq!(
        l.clean_host_link(&mut k).1.unwrap_err().message,
        "list addresses of TC eBPF redirect link: Input/output error (os error 5)"
    );
}

/// tc_isolated_delivery.go:26-47
#[test]
fn d22_isolated_reply_mtu() {
    let mtus: BTreeMap<&str, i32> = [("a", 9000), ("b", 1420), ("z", 0)].into();
    let lookup = |n: &str| Ok(mtus.get(n).copied());
    assert_eq!(isolated_reply_mtu("a", &["b".into(), "gone".into()], lookup).unwrap(), 1420);
    assert_eq!(isolated_reply_mtu("", &[], lookup).unwrap(), 1500);
    assert_eq!(isolated_reply_mtu("gone", &["z".into()], lookup).unwrap(), 1500);
    let big: BTreeMap<&str, i32> = [("a", 65535)].into();
    assert_eq!(isolated_reply_mtu("a", &[], |n| Ok(big.get(n).copied())).unwrap(), 1500);
    assert_eq!(isolated_reply_mtu("a", &[], |_| Err(TcError::kernel("e"))).unwrap_err().message, "e");
    let _: BTreeSet<u8> = BTreeSet::new();
}

/// D23: tc_delivery.go:110-119, tc_isolated_delivery.go:215/382/424, tc_health.go:51-65
#[test]
fn d23_owned_delivery_is_the_planes_delivery() {
    use crate::dataplane_close::Closable;
    use crate::dataplane_health::DeliveryHealth;
    use crate::dataplane_reconcile::DeliveryOps;
    let mut k = FakeKernel::new();
    let mut b = FakeBackend::default();
    let mut l = started(&mut k, &mut b);
    health_ready(&mut k, &mut l);
    l.hooks.private_gen = Some(4);
    let mut d = OwnedDelivery { link: l, kernel: k, backend: b };
    assert_eq!(DeliveryOps::reply_mtu(&d), 1400);
    d.set_reply_mtu(1280);
    assert_eq!((DeliveryHealth::reply_mtu(&d), d.link.reply_mtu), (1280, 1280));
    assert_eq!(d.private_generation(), Some(4));
    // the route of the old MTU no longer matches: unhealthy, the peer is reconfigured in place
    assert!(!d.healthy().unwrap());
    d.kernel.in_ns = true;
    d.configure_isolated_peer().unwrap();
    d.kernel.in_ns = false;
    assert!(d.kernel.log.iter().any(|e| e.starts_with("route_replace:") && e.ends_with("/1280@ns")));
    d.link.reply_mtu = 1400;
    assert!(d.healthy().unwrap());
    // generation 4 against the backend's 1: a native link asks for a replacement
    assert!(matches!(d.repair(), (false, true, Ok(()))));
    assert!(!d.is_closed());
    d.close().unwrap();
    assert!(d.is_closed());
}

struct Source {
    kernel: Option<FakeKernel>,
    hooks_made: usize,
}

impl DeliveryHandles for Source {
    type Kernel = FakeKernel;
    type Backend = FakeBackend;
    type Hooks = FakeHooks;
    fn candidate_config(&self) -> CandidateConfig {
        CFG
    }
    fn handles(&mut self) -> Result<(FakeKernel, FakeBackend), TcError> {
        self.kernel.take().map(|k| (k, FakeBackend::default())).ok_or_else(|| TcError::kernel("no handle"))
    }
    fn new_hooks(&mut self) -> FakeHooks {
        self.hooks_made += 1;
        FakeHooks::healthy_native()
    }
}

/// D24: tc_isolated_delivery.go:56-58 (tc_dataplane.go:260, tc_reconcile.go:578)
#[test]
fn d24_create_isolated_delivery_link_keeps_its_handles() {
    use crate::dataplane_reconcile::DeliveryFactory;
    // netkit works: one candidate, one hook half, the link kept with the kernel it was made on
    let mut k = FakeKernel::new();
    let name = format!("sbd{:04x}{:04x}", k.pid & 0xffff, (k.seq + 1) & 0xffff);
    let index = k.next_index + 1;
    k.healthy_peer_state(&name, index, &[2, 0, 0, 0, 0, 1], 1400, false);
    let mut f = IsolatedDeliveryFactory(Source { kernel: Some(k), hooks_made: 0 });
    let (d, r) = f.create_delivery();
    r.unwrap();
    let d = d.unwrap();
    assert_eq!(f.0.hooks_made, 1);
    let s = &d.link.delivery_selection;
    assert_eq!((s.selected.as_str(), s.stage.as_str(), s.verified), ("netkit", "setup", true));
    assert_eq!(d.link.reply_mtu, 1400);
    assert!(d.kernel.host.contains_key(&d.link.pair.redirect_name));
    // both kinds fail at the add: nothing kept, both errors joined, a hook half per candidate only
    // when the candidate got that far (none here)
    let mut k = FakeKernel::new();
    k.fail.insert("add_pair".into(), kernel_err(libc::EOPNOTSUPP));
    let mut s = Source { kernel: Some(k), hooks_made: 0 };
    let (d, r) = create_isolated_tc_delivery_link(&mut s);
    assert!(d.is_none());
    assert_eq!(
        r.unwrap_err().message,
        "(create isolated TC netkit pair: Operation not supported (os error 95) | create isolated TC veth pair: Operation not supported (os error 95))"
    );
    // no handles: nothing created
    let (d, r) = create_isolated_tc_delivery_link(&mut s);
    assert!(d.is_none());
    assert_eq!(r.unwrap_err().message, "no handle");
}
