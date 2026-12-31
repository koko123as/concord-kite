//! The isolated delivery link (b.2 B2c-3, part 2): the host / private pair that carries
//! redirected frames into the private listener namespace and their replies back, created as
//! netkit and falling back to veth, kept dormant and clean on the host side, configured and
//! repaired inside the namespace, checked by the watchdog and closed only while it is still ours.
//!
//! sing-ebpf @57b271b `runtime/tc_isolated_delivery.go` (all of it), `tc_delivery.go` (all of
//! it), `tc_delivery_host.go` (all of it) and `tc_netkit_linux.go` (all of it). The hook half
//! (`tc_delivery_hooks.go`, `tc_redirect_peer_probe.go`) sits behind [`DeliveryHooks`]; its
//! port is [`crate::delivery_hooks`]. The kernel (rtnetlink, sysctl files, udev settle, the namespace switch) sits
//! behind [`DeliveryKernel`], the backend behind [`DeliveryBackend`]; the decisions, their order
//! and the error texts are here and tested over fakes (`delivery_tests.rs`).
//!
//! Behaviour list (one test each, in `delivery_tests.rs`; `iso` = tc_isolated_delivery.go,
//! `del` = tc_delivery.go, `host` = tc_delivery_host.go, `nk` = tc_netkit_linux.go):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | D1 | a generated hardware address is locally administered unicast (bit 0 cleared, bit 1 set) | del:28-35 |
//! | D2 | a link's delivery MAC is valid only with exactly 6 bytes | del:37-45 |
//! | D3 | names: `sbt` / `sbd` + 4 hex of pid + 4 hex of the sequence; a name taken on either side tries the next sequence; a lookup error other than not-found is returned; 1024 tries then `unable to allocate TC eBPF delivery link name` | del:47-79 |
//! | D4 | `IsTCDeliveryInterface`: `sbt` + exactly 8 lowercase hex digits | host:153-163 |
//! | D5 | an optional sysctl is skipped for ENOENT / EACCES / EPERM / EROFS (os.ErrNotExist, ErrPermission, unix.EROFS); EINVAL is not (os.ErrInvalid is never an errno) | del:87-90 |
//! | D6 | `setTCSysctl`: the value is compared trimmed and written only when it differs | del:96-108 |
//! | D7 | the netkit request: RTM_NEWLINK create/excl/ack, ifname + MTU 65535, linkinfo kind `netkit`, data mode L2 (0), headroom (attr 8) only when non-zero, nested peer info with ifinfomsg, ifname, MTU 65535 and the namespace fd; a failure is `create netkit L2 pair: <e>` | nk:18-50 |
//! | D8 | selection: netkit first (`Requested netkit, Probed pass`, verified `netkit`/`setup`); on failure its leftover is closed (a close error returns that link with both errors) and veth is tried; veth selected as `Probed fail`, rejected `netkit`/`setup`/`netkit_unavailable`, verified `veth`/`fallback`; a failed veth leftover is closed and returned only when still not closed; both errors joined | iso:56-86 |
//! | D9 | candidate: names first; veth gets two generated addresses (`generate TC eBPF redirect/delivery link address: <e>`); udev settle begins before the add; a closed namespace is os.ErrClosed with nothing created; an add failure is `create isolated TC <kind> pair: <e>` and owns nothing | iso:90-127 |
//! | D10 | after creation the candidate owns the pair on every error: udev waited; the host link looked up (`find TC eBPF redirect link: <e>`; a netkit candidate that came back as another type is refused); no isolated return program refuses; dormant (its error ignored) then up | iso:128-150 |
//! | D11 | in the namespace: the peer looked up (netkit type checked), the peer configured with repair, the UDP lookup chosen (TCP-only none; no program `sk_lookup_program_unavailable`; not ready `sk_lookup_listener_unavailable`; attach failure rejected `sk_lookup`/`attach`/`sk_lookup_attach_failed` and the backend mode kept; success `sk_lookup`); a namespace error is `configure TC namespace: <e>` | iso:151-195 |
//! | D12 | then shared redirect, hooks, the peer MAC (`invalid TC namespace peer MAC`), `SetDeliveryTarget(redirect index, mac, peer, privateLookup)` and the MAC recorded | iso:196-210 |
//! | D13 | `configureIsolatedPeer`: lo and the peer up; rp_filter all/default/peer 0, accept_local 1, route_localnet 1, tcp_max_tw_buckets 0 (optional); per family 169.254.0.2/32 (fe80::2/128) NODAD, a permanent neighbour of the gateway at the host MAC, a main-table onlink default route with the reply MTU; without repair it only reports; IPv6 only when enabled | iso:215-351 |
//! | D14 | `inspectIsolatedLinks`: no pair, a missing or renumbered link on either side is not live; lookup errors returned; a live pair is refreshed | iso:353-380 |
//! | D15 | `healthyIsolated`: live, host up, host clean, MAC unchanged, the hooks (clsact: the return filter), the peer configuration (and the delivery filter for clsact) and the UDP lookup link | iso:382-422 |
//! | D16 | `repairIsolated`: a dead pair, a dead UDP lookup link, a private lookup of another generation or unhealthy native hooks ask for a replacement; otherwise the host is cleaned and the pair repaired, the errors joined | iso:424-445 |
//! | D17 | `repairIsolatedPair`: an invalid MAC asks for a replacement; a changed MAC is reprogrammed (`update TC eBPF delivery address: <e>`); the host is brought up; native hooks only reconfigure the peer; clsact re-attaches a missing return / delivery filter (the sk_lookup program with a UDP lookup link) | iso:447-508 |
//! | D18 | `closeIsolated`: hooks, return filter, delivery filter (in the namespace), UDP lookup link, then the host link deleted only when it is still the same index (or the index was never known); ENODEV ignored; any error stops the close with the pair kept | iso:510-542 |
//! | D19 | `IsClosed` / `Close`: nothing owned is closed; Close on nothing is a no-op | del:110-119 |
//! | D20 | host clean: a running host link is not clean; any address or route on it is not clean | host:64-76 |
//! | D21 | host clean-up: a running link made dormant (`keep TC eBPF redirect link dormant: <e>`); addresses then routes per family, v4 then v6, removed; EADDRNOTAVAIL / ENOENT / ESRCH ignored; other errors `remove foreign network configuration from TC eBPF redirect link: <e>`; list errors `list addresses / routes of TC eBPF redirect link: <e>`; a default route is deleted with an all-zero destination of its family | host:80-151 |
//! | D22 | `isolatedReplyMTU`: the smallest MTU of the local and shared links found (missing ones skipped, errors returned), 1500 when none lowered it below 65535 | iso:26-47 |
//! | D24 | `createIsolatedTCDeliveryLink`: [`select_tc_delivery_link`] over [`create_isolated_tc_delivery_candidate`] with fresh hooks per candidate and the plane's current IPv6 / reply MTU; the link (also a leftover returned with its error) is kept with the handles it acts through; a handle error creates nothing. [`IsolatedDeliveryFactory`] is the reconcile's `DeliveryFactory`, and `StartSteps::create_delivery` calls the same function | iso:56-58, tc_dataplane.go:260, tc_reconcile.go:578 |
//! | D23 | [`OwnedDelivery`]: the data plane's `Closable` / `DeliveryOps` / `DeliveryHealth` are the link's `Close` / `IsClosed`, `replyMTU`, `configureIsolatedPeer(true)`, `repairIsolated`, `privateGeneration`, `healthyIsolated` | del:110-119, iso:215, 382, 424; tc_health.go:51-65 |
//!
//! Divergences (inferred):
//! - The namespace switch is [`DeliveryKernel::enter_namespace`] / `leave_namespace` around the
//!   block, as `TCNamespace.with` does (locked thread + setns); its error is the block's error.
//! - The namespace's read lock around the pair add (iso:112-123) is the kernel's: `add_pair`
//!   answers `Ok(false)` for a closed namespace.
//! - `IFA_F_NODAD` is part of the wanted address but, as in Go (`Addr.Equal` compares only the
//!   prefix), not of the comparison.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use core_ebpf_selfbypass::selection::BackendSelection;

use crate::error::{join, KernelError};
use crate::TcError;

/// tc_delivery.go:51-55
pub const TC_REDIRECT_NAME_PREFIX: &str = "sbt";
pub const TC_DELIVERY_NAME_PREFIX: &str = "sbd";
pub const TC_DELIVERY_NAME_SUFFIX_LENGTH: usize = 8;
/// tc_isolated_delivery.go:19
pub const TC_RETURN_FILTER_HANDLE: u16 = 0x5349;
/// tc_delivery.go:85
pub const TC_NAMESPACE_TIME_WAIT_PATH: &str = "/proc/sys/net/ipv4/tcp_max_tw_buckets";

/// A link as the delivery code reads it (`netlink.Link.Attrs()`, `Type()`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeliveryLinkInfo {
    pub index: i32,
    /// `Type()`: `veth`, `netkit`, …
    pub kind: String,
    pub hardware_addr: Vec<u8>,
    /// `Flags & net.FlagUp`
    pub up: bool,
    /// `RawFlags & IFF_RUNNING`
    pub running: bool,
    pub mtu: i32,
}

/// The pair kinds a candidate tries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairKind {
    Netkit,
    Veth,
}

impl PairKind {
    pub fn as_str(self) -> &'static str {
        match self {
            PairKind::Netkit => "netkit",
            PairKind::Veth => "veth",
        }
    }
}

/// What `LinkAdd` / `createTCNetkitPair` is asked to create; the peer goes into the namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairRequest {
    pub kind: PairKind,
    pub host_name: String,
    pub peer_name: String,
    /// veth only: the explicit addresses (tc_delivery.go:19-27)
    pub host_mac: Option<[u8; 6]>,
    pub peer_mac: Option<[u8; 6]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Family {
    V4,
    V6,
}

/// An address on a link (`netlink.Addr`): prefix and length; `nodad` is `IFA_F_NODAD`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkAddress {
    pub addr: IpAddr,
    pub bits: u8,
    pub nodad: bool,
}

/// A neighbour entry (`netlink.Neigh`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Neighbor {
    pub link_index: i32,
    pub ip: IpAddr,
    pub permanent: bool,
    pub hardware_addr: Vec<u8>,
}

/// A route (`netlink.Route`) with what the delivery code reads and writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryRoute {
    pub family: Family,
    pub link_index: i32,
    /// `Dst`; `None` is how netlink reads a default route back.
    pub dst: Option<(IpAddr, u8)>,
    pub gateway: Option<IpAddr>,
    pub table: u32,
    pub unicast: bool,
    pub onlink: bool,
    pub mtu: i32,
    /// The rest of what `RouteListFiltered` reads back and `RouteDel` / `RouteReplace` send
    /// (route_linux.go:727-1000, 1117-1160).
    pub extra: RouteExtra,
}

/// `netlink.Route` fields beyond those the delivery code compares: kept so a listed route is
/// deleted with what was listed (tc_delivery_host.go:115-126 `RouteDel(&route)`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteExtra {
    /// `Protocol` (rtm_protocol)
    pub protocol: u8,
    /// `Scope` (rtm_scope)
    pub scope: u8,
    /// `Type` as read (`unicast` is `Type == RTN_UNICAST`); 0 when the route was built here
    pub route_type: u8,
    pub tos: u8,
    /// `Flags` other than RTNH_F_ONLINK (`onlink`)
    pub flags: u32,
    /// `Priority` (RTA_PRIORITY)
    pub priority: u32,
    /// `Realm` (RTA_FLOW)
    pub realm: u32,
    /// `Src` (RTA_PREFSRC, rtm_src_len)
    pub src: Option<(IpAddr, u8)>,
}

/// The kernel side of the delivery link. Errors carry their errno where Go branches on it.
pub trait DeliveryKernel {
    /// `netlink.LinkByName` in the current namespace; `Ok(None)` is `tcLinkNotFound`.
    fn link_by_name(&mut self, name: &str) -> Result<Option<DeliveryLinkInfo>, KernelError>;
    fn pid(&self) -> u32;
    /// `tcVethSequence.Add(1)`
    fn next_sequence(&mut self) -> u32;
    /// 6 random bytes (`crypto/rand`)
    fn random_bytes(&mut self) -> Result<[u8; 6], KernelError>;
    /// `beginTCUdevSettle(name)`
    fn udev_begin(&mut self, name: &str);
    /// `udevSettle.wait(tcUdevSettleTimeout)`
    fn udev_wait(&mut self);
    /// `udevSettle.close()`
    fn udev_close(&mut self);
    /// `LinkAdd` / `createTCNetkitPair` under the namespace's read lock: `Ok(false)` when the
    /// namespace is closed (nothing created).
    fn add_pair(&mut self, request: &PairRequest) -> Result<bool, KernelError>;
    /// `setTCDeliveryHostLinkDormant`
    fn set_dormant(&mut self, index: i32) -> Result<(), KernelError>;
    /// `LinkSetUp` (current namespace)
    fn link_set_up(&mut self, index: i32) -> Result<(), KernelError>;
    /// `LinkDel` (current namespace)
    fn link_del(&mut self, index: i32) -> Result<(), KernelError>;
    /// `TCNamespace.with`: enter; `leave_namespace` always follows a successful enter.
    fn enter_namespace(&mut self) -> Result<(), TcError>;
    fn leave_namespace(&mut self);
    fn read_file(&mut self, path: &str) -> Result<String, KernelError>;
    fn write_file(&mut self, path: &str, value: &str) -> Result<(), KernelError>;
    /// `netlink.AddrList(link, family)` (the namespace peer's addresses)
    fn addr_list(&mut self, index: i32, family: Family) -> Result<Vec<LinkAddress>, KernelError>;
    /// `core.InterfaceAddresses(family, index)` (the host end's addresses, tc_delivery_host.go:132):
    /// the local address with the message's prefix length.
    fn interface_addresses(&mut self, index: i32, family: Family) -> Result<Vec<LinkAddress>, KernelError> {
        self.addr_list(index, family)
    }
    fn addr_add(&mut self, index: i32, address: LinkAddress) -> Result<(), KernelError>;
    fn addr_del(&mut self, index: i32, address: LinkAddress) -> Result<(), KernelError>;
    fn neigh_list(&mut self, index: i32, family: Family) -> Result<Vec<Neighbor>, KernelError>;
    fn neigh_set(&mut self, neighbor: &Neighbor) -> Result<(), KernelError>;
    /// `RouteListFiltered(family, {Table: main}, RT_FILTER_TABLE)`
    fn route_list_main(&mut self, family: Family) -> Result<Vec<DeliveryRoute>, KernelError>;
    fn route_replace(&mut self, route: &DeliveryRoute) -> Result<(), KernelError>;
    /// `core.ListInterfaceRoutes(family, index)`
    fn interface_routes(&mut self, index: i32, family: Family) -> Result<Vec<DeliveryRoute>, KernelError>;
    fn route_del(&mut self, route: &DeliveryRoute) -> Result<(), KernelError>;
}

/// The backend calls the delivery link makes (`rawTCBackend(backend)`).
pub trait DeliveryBackend {
    /// `IsolatedReturnProgramFD() >= 0`
    fn isolated_return_program_available(&self) -> bool;
    fn udp_enabled(&self) -> bool;
    /// `UDPSKLookupProgram() != nil`
    fn udp_sk_lookup_program_available(&self) -> bool;
    fn udp_sk_lookup_ready(&self) -> bool;
    /// `UDPListenerLookupMode()`
    fn udp_listener_lookup_mode(&self) -> String;
    fn network_generation(&self) -> u32;
    fn set_delivery_target(
        &mut self,
        interface_index: u32,
        mac: [u8; 6],
        peer: bool,
        private_lookup: bool,
    ) -> Result<(), TcError>;
}

/// The hook half of the link (tc_delivery_hooks.go, tc_redirect_peer_probe.go; part 3).
pub trait DeliveryHooks<K, B> {
    /// `link.AttachNetNs(namespace, UDPSKLookupProgram)`; the implementation enters nothing
    /// (called inside the namespace).
    fn attach_udp_lookup(&mut self, kernel: &mut K, backend: &B) -> Result<(), KernelError>;
    /// `udpLookupLink != nil`
    fn udp_lookup_attached(&self) -> bool;
    /// `udpLookupLink.Info()`
    fn udp_lookup_info(&mut self) -> Result<(), KernelError>;
    /// `udpLookupLink.Close()`; nil afterwards.
    fn close_udp_lookup(&mut self) -> Result<(), KernelError>;
    /// `selectSharedRedirect(backend, priority)`
    fn select_shared_redirect(&mut self, link: &PairView, kernel: &mut K, backend: &mut B) -> Result<(), TcError>;
    /// `sharedRedirect.Selected == "bpf_redirect_peer"`
    fn peer_redirect(&self) -> bool;
    /// The hooks took UDP over with the private lookup (tc_delivery_hooks.go:154-158): the link
    /// then has no UDP lookup selection, mode `private_sk_lookup` and no fallback.
    fn private_udp_lookup(&self) -> bool {
        false
    }
    /// `attachIsolatedHooks(backend, priority)`
    fn attach_isolated_hooks(&mut self, link: &PairView, kernel: &mut K, backend: &mut B) -> Result<(), TcError>;
    /// `hookSelection.Selected == "clsact"`
    fn clsact(&self) -> bool;
    /// `privateLookupLink != nil`
    fn private_lookup_attached(&self) -> bool;
    /// `privateGeneration` while `privateLookup != nil`
    fn private_generation(&self) -> Option<u32>;
    /// `isolatedHooksHealthy()`
    fn native_hooks_healthy(&mut self, link: &PairView, kernel: &mut K) -> Result<bool, TcError>;
    /// `tcFilterAttached(redirect, ingress, "sb_tc_return", tcReturnFilterHandle, priority)`
    fn return_filter_attached(&mut self, link: &PairView, kernel: &mut K) -> Result<bool, TcError>;
    /// the same for `sb_tc_deliver` on the peer; called inside the namespace.
    fn delivery_filter_attached(&mut self, link: &PairView, kernel: &mut K) -> Result<bool, TcError>;
    /// `ensureTCClsact` + `attachTCFilter` of the return filter.
    fn attach_return_filter(&mut self, link: &PairView, kernel: &mut K, backend: &mut B) -> Result<(), TcError>;
    /// the same for the delivery filter (the sk_lookup program with a UDP lookup link); inside
    /// the namespace.
    fn attach_delivery_filter(&mut self, link: &PairView, kernel: &mut K, backend: &mut B) -> Result<(), TcError>;
    /// `closeDeliveryHooks()`
    fn close_delivery_hooks(&mut self) -> Result<(), TcError>;
    /// `detachTCFilterOwned(&returnFilter)`
    fn detach_return_filter(&mut self, kernel: &mut K) -> Result<(), TcError>;
    /// `filter != nil`
    fn delivery_filter_owned(&self) -> bool;
    /// `detachTCFilterOwned(&filter)`; inside the namespace.
    fn detach_delivery_filter(&mut self, kernel: &mut K) -> Result<(), TcError>;
    /// nothing hook-side owned (`filter`, `returnFilter`, the hooks, netkit programs, private
    /// lookup and its link, the UDP lookup link all nil)
    fn is_closed(&self) -> bool;
}

/// The pair as the hooks read it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PairView {
    pub redirect_name: String,
    pub delivery_name: String,
    pub redirect: Option<DeliveryLinkInfo>,
    pub delivery: Option<DeliveryLinkInfo>,
}

/// UDP listener lookup state (`udpLookupSelection`, `udpLookupMode`, `udpLookupFallback`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UdpLookupState {
    pub selection: Option<BackendSelection>,
    pub mode: String,
    pub fallback: String,
}

/// `tcDeliveryLink` (the hook half is `H`).
#[derive(Debug)]
pub struct TcDeliveryLink<H> {
    pub delivery_selection: BackendSelection,
    pub udp_lookup: UdpLookupState,
    pub enable_ipv6: bool,
    pub reply_mtu: i32,
    pub pair: PairView,
    pub delivery_mac: [u8; 6],
    pub hooks: H,
}

fn kerr(e: KernelError) -> TcError {
    TcError::kernel(e.message)
}

fn sel_err(e: &TcError) -> std::io::Error {
    std::io::Error::other(e.message.clone())
}

/// `TCNamespace.with(block)`
pub fn in_namespace<K: DeliveryKernel, T>(
    kernel: &mut K,
    block: impl FnOnce(&mut K) -> Result<T, TcError>,
) -> Result<T, TcError> {
    kernel.enter_namespace()?;
    let r = block(kernel);
    kernel.leave_namespace();
    r
}

/// D1: tc_delivery.go:28-35 `newTCDeliveryHardwareAddress`.
pub fn new_tc_delivery_hardware_address<K: DeliveryKernel>(kernel: &mut K) -> Result<[u8; 6], KernelError> {
    let mut address = kernel.random_bytes()?;
    address[0] = address[0] & !0x01 | 0x02;
    Ok(address)
}

/// D2: tc_delivery.go:37-45 `tcDeliveryMACAddress`.
pub fn tc_delivery_mac_address(link: &DeliveryLinkInfo) -> Option<[u8; 6]> {
    link.hardware_addr.as_slice().try_into().ok()
}

/// D3: tc_delivery.go:57-79 `nextTCDeliveryNames`.
pub fn next_tc_delivery_names<K: DeliveryKernel>(kernel: &mut K) -> Result<(String, String), TcError> {
    for _ in 0..1024 {
        let sequence = kernel.next_sequence();
        let suffix = format!("{:04x}{:04x}", kernel.pid() & 0xffff, sequence & 0xffff);
        let redirect_name = format!("{TC_REDIRECT_NAME_PREFIX}{suffix}");
        let delivery_name = format!("{TC_DELIVERY_NAME_PREFIX}{suffix}");
        if redirect_name.len() > 15 || delivery_name.len() > 15 {
            return Err(TcError::invalid("TC eBPF delivery link name exceeds Linux limit"));
        }
        let redirect = kernel.link_by_name(&redirect_name);
        let delivery = kernel.link_by_name(&delivery_name);
        match (&redirect, &delivery) {
            (Ok(None), Ok(None)) => return Ok((redirect_name, delivery_name)),
            (Err(e), _) | (_, Err(e)) => return Err(kerr(e.clone())),
            _ => {}
        }
    }
    Err(TcError::kernel("unable to allocate TC eBPF delivery link name"))
}

/// D4: tc_delivery_host.go:153-163 `IsTCDeliveryInterface`, the one implementation in
/// `core_ebpf_probe::default_iface` (shared with the default-interface finder, review §71/§72 B7-2).
pub use core_ebpf_probe::default_iface::is_tc_delivery_interface;

/// D5: tc_delivery.go:87-90 `tcOptionalSysctlUnavailable`.
pub fn tc_optional_sysctl_unavailable(err: &KernelError) -> bool {
    matches!(err.errno, Some(libc::ENOENT | libc::EACCES | libc::EPERM | libc::EROFS))
}

/// tc_delivery.go:92-94 `tcInterfaceSysctlPath`.
pub fn tc_interface_sysctl_path(interface_name: &str, setting: &str) -> String {
    format!("/proc/sys/net/ipv4/conf/{interface_name}/{setting}")
}

/// D6: tc_delivery.go:96-108 `setTCSysctl`.
pub fn set_tc_sysctl<K: DeliveryKernel>(kernel: &mut K, path: &str, value: &str) -> Result<bool, KernelError> {
    let current = kernel.read_file(path)?;
    if current.trim() == value {
        return Ok(false);
    }
    kernel.write_file(path, value)?;
    Ok(true)
}

// D7: tc_netkit_linux.go
const RTM_NEWLINK: u16 = 16;
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_LINKINFO: u16 = 18;
const IFLA_NET_NS_FD: u16 = 28;
const IFLA_INFO_KIND: u16 = 1;
const IFLA_INFO_DATA: u16 = 2;
const IFLA_NETKIT_PEER_INFO: u16 = 1;
const IFLA_NETKIT_MODE: u16 = 5;
/// tc_netkit_linux.go:24 `netkitHeadroomAttr`
const NETKIT_HEADROOM_ATTR: u16 = 8;
const NETKIT_L2: u32 = 0;
const NLA_F_NESTED: u16 = 0x8000;
const IFINFOMSG_LEN: usize = 16;

/// `nl.RtAttr` with children: data first, then the children, each 4-aligned.
pub(crate) struct Attr {
    pub(crate) kind: u16,
    pub(crate) data: Vec<u8>,
    pub(crate) children: Vec<Attr>,
}

impl Attr {
    pub(crate) fn leaf(kind: u16, data: impl Into<Vec<u8>>) -> Self {
        Attr { kind, data: data.into(), children: Vec::new() }
    }
    pub(crate) fn serialize(&self, out: &mut Vec<u8>) {
        let start = out.len();
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&self.data);
        out.resize((out.len() + 3) & !3, 0);
        for c in &self.children {
            c.serialize(out);
        }
        let len = (out.len() - start) as u16;
        let unpadded = if self.children.is_empty() { 4 + self.data.len() as u16 } else { len };
        out[start..start + 2].copy_from_slice(&unpadded.to_ne_bytes());
        out[start + 2..start + 4].copy_from_slice(&self.kind.to_ne_bytes());
    }
}

/// D7: tc_netkit_linux.go:26-50 `addTCNetkitPairWithHeadroom`: the RTM_NEWLINK body after the
/// `nlmsghdr` (type [`netkit_request_type`], flags `NLM_F_REQUEST|CREATE|EXCL|ACK`).
pub fn netkit_pair_request(host_name: &str, peer_name: &str, peer_namespace: i32, headroom: u16) -> Vec<u8> {
    let mtu = 65535u32.to_ne_bytes();
    let mut data = Attr::leaf(IFLA_INFO_DATA, Vec::new());
    data.children.push(Attr::leaf(IFLA_NETKIT_MODE, NETKIT_L2.to_ne_bytes()));
    if headroom != 0 {
        data.children.push(Attr::leaf(NETKIT_HEADROOM_ATTR, headroom.to_ne_bytes()));
    }
    let mut peer = Attr::leaf(IFLA_NETKIT_PEER_INFO | NLA_F_NESTED, vec![0; IFINFOMSG_LEN]);
    peer.children.push(Attr::leaf(IFLA_IFNAME, peer_name.as_bytes()));
    peer.children.push(Attr::leaf(IFLA_MTU, mtu));
    peer.children.push(Attr::leaf(IFLA_NET_NS_FD, (peer_namespace as u32).to_ne_bytes()));
    data.children.push(peer);
    let mut link_info = Attr::leaf(IFLA_LINKINFO, Vec::new());
    link_info.children.push(Attr::leaf(IFLA_INFO_KIND, "netkit".as_bytes()));
    link_info.children.push(data);
    let mut out = vec![0u8; IFINFOMSG_LEN];
    Attr::leaf(IFLA_IFNAME, host_name.as_bytes()).serialize(&mut out);
    Attr::leaf(IFLA_MTU, mtu).serialize(&mut out);
    link_info.serialize(&mut out);
    out
}

/// The netlink message type and flags of the netkit request.
pub fn netkit_request_type() -> (u16, u16) {
    let flags = (libc::NLM_F_REQUEST | libc::NLM_F_CREATE | libc::NLM_F_EXCL | libc::NLM_F_ACK) as u16;
    (RTM_NEWLINK, flags)
}

/// D7: the error wording of a failed netkit request.
pub fn netkit_pair_error(err: &KernelError) -> KernelError {
    KernelError { errno: err.errno, message: format!("create netkit L2 pair: {}", err.message) }
}

/// D8: tc_isolated_delivery.go:60-86 `selectTCDeliveryLink`. A candidate returns what it owns
/// also on error.
pub fn select_tc_delivery_link<H, K, B>(
    kernel: &mut K,
    backend: &mut B,
    mut candidate: impl FnMut(&mut K, &mut B, PairKind) -> (Option<TcDeliveryLink<H>>, Result<(), TcError>),
) -> (Option<TcDeliveryLink<H>>, Result<(), TcError>)
where
    H: DeliveryHooks<K, B>,
    K: DeliveryKernel,
{
    let (preferred, preferred_result) = candidate(kernel, backend, PairKind::Netkit);
    let preferred_err = match (preferred, preferred_result) {
        (Some(mut link), Ok(())) => {
            link.delivery_selection =
                BackendSelection { requested: "netkit".into(), probed: "pass".into(), ..Default::default() };
            link.delivery_selection.verify("netkit", "setup");
            return (Some(link), Ok(()));
        }
        (None, Ok(())) => unreachable!("a candidate without error returns its link"),
        (Some(mut link), Err(e)) => {
            if let Err(close) = link.close(kernel) {
                return (Some(link), Err(join([Some(e), Some(close)]).unwrap()));
            }
            e
        }
        (None, Err(e)) => e,
    };
    let (fallback, fallback_result) = candidate(kernel, backend, PairKind::Veth);
    match (fallback, fallback_result) {
        (Some(mut link), Ok(())) => {
            link.delivery_selection =
                BackendSelection { requested: "netkit".into(), probed: "fail".into(), ..Default::default() };
            link.delivery_selection.reject("netkit", "setup", "netkit_unavailable", Some(&sel_err(&preferred_err)));
            link.delivery_selection.verify("veth", "fallback");
            (Some(link), Ok(()))
        }
        (None, Ok(())) => unreachable!("a candidate without error returns its link"),
        (Some(mut link), Err(e)) => {
            // E.Errors flattens: (preferred | fallback | close)
            let both = join([Some(preferred_err), Some(e), link.close(kernel).err()]).unwrap();
            if !link.is_closed() {
                return (Some(link), Err(both));
            }
            (None, Err(both))
        }
        (None, Err(e)) => (None, Err(join([Some(preferred_err), Some(e)]).unwrap())),
    }
}

/// What a candidate is created with (`tcDataPlane.{enableIPv6, replyMTU}`).
#[derive(Debug, Clone, Copy)]
pub struct CandidateConfig {
    pub enable_ipv6: bool,
    pub reply_mtu: i32,
}

/// D9-D12: tc_isolated_delivery.go:90-211 `createIsolatedTCDeliveryCandidate`. `new_hooks`
/// makes the empty hook half.
pub fn create_isolated_tc_delivery_candidate<H, K, B>(
    kernel: &mut K,
    backend: &mut B,
    config: CandidateConfig,
    kind: PairKind,
    new_hooks: impl FnOnce() -> H,
) -> (Option<TcDeliveryLink<H>>, Result<(), TcError>)
where
    H: DeliveryHooks<K, B>,
    K: DeliveryKernel,
    B: DeliveryBackend,
{
    let (host_name, peer_name) = match next_tc_delivery_names(kernel) {
        Ok(names) => names,
        Err(e) => return (None, Err(e)),
    };
    let mut request = PairRequest {
        kind,
        host_name: host_name.clone(),
        peer_name: peer_name.clone(),
        host_mac: None,
        peer_mac: None,
    };
    if kind == PairKind::Veth {
        match new_tc_delivery_hardware_address(kernel) {
            Ok(a) => request.host_mac = Some(a),
            Err(e) => return (None, Err(kerr(e).cause("generate TC eBPF redirect link address"))),
        }
        match new_tc_delivery_hardware_address(kernel) {
            Ok(a) => request.peer_mac = Some(a),
            Err(e) => return (None, Err(kerr(e).cause("generate TC eBPF delivery link address"))),
        }
    }
    kernel.udev_begin(&host_name);
    match kernel.add_pair(&request) {
        Ok(true) => {}
        Ok(false) => {
            kernel.udev_close();
            // os.ErrClosed
            return (None, Err(TcError::closed_namespace()));
        }
        Err(e) => {
            kernel.udev_close();
            return (None, Err(kerr(e).cause(format!("create isolated TC {} pair", kind.as_str()))));
        }
    }
    let mut owner = TcDeliveryLink {
        delivery_selection: BackendSelection::default(),
        udp_lookup: UdpLookupState::default(),
        enable_ipv6: config.enable_ipv6,
        reply_mtu: config.reply_mtu,
        pair: PairView {
            redirect_name: host_name.clone(),
            delivery_name: peer_name.clone(),
            // the device as requested: index 0 until looked up
            redirect: Some(DeliveryLinkInfo { kind: kind.as_str().into(), ..Default::default() }),
            delivery: None,
        },
        delivery_mac: [0; 6],
        hooks: new_hooks(),
    };
    let r = finish_candidate(&mut owner, kernel, backend, kind);
    (Some(owner), r)
}

fn finish_candidate<H, K, B>(
    owner: &mut TcDeliveryLink<H>,
    kernel: &mut K,
    backend: &mut B,
    kind: PairKind,
) -> Result<(), TcError>
where
    H: DeliveryHooks<K, B>,
    K: DeliveryKernel,
    B: DeliveryBackend,
{
    kernel.udev_wait();
    let host = match kernel.link_by_name(&owner.pair.redirect_name) {
        Ok(Some(l)) => l,
        Ok(None) => return Err(TcError::kernel("Link not found").cause("find TC eBPF redirect link")),
        Err(e) => return Err(kerr(e).cause("find TC eBPF redirect link")),
    };
    if kind == PairKind::Netkit && host.kind != "netkit" {
        return Err(TcError::kernel(format!("netkit candidate created link type {}", host.kind)));
    }
    let host_index = host.index;
    owner.pair.redirect = Some(host);
    if !backend.isolated_return_program_available() {
        return Err(TcError::kernel("TC eBPF program is unavailable"));
    }
    let _ = kernel.set_dormant(host_index);
    kernel.link_set_up(host_index).map_err(kerr)?;
    let peer_name = owner.pair.delivery_name.clone();
    in_namespace(kernel, |k| {
        let peer = match k.link_by_name(&peer_name) {
            Ok(Some(l)) => l,
            Ok(None) => return Err(TcError::kernel("Link not found")),
            Err(e) => return Err(kerr(e)),
        };
        if kind == PairKind::Netkit && peer.kind != "netkit" {
            return Err(TcError::kernel(format!("netkit candidate peer has link type {}", peer.kind)));
        }
        owner.pair.delivery = Some(peer);
        owner.configure_isolated_peer(k, true)?;
        let udp_enabled = backend.udp_enabled();
        if !udp_enabled {
            // TCP-only runtimes do not have a UDP listener path to optimize.
        } else if !backend.udp_sk_lookup_program_available() {
            owner.udp_lookup.fallback = "sk_lookup_program_unavailable".into();
        } else if !backend.udp_sk_lookup_ready() {
            owner.udp_lookup.fallback = "sk_lookup_listener_unavailable".into();
        } else if let Err(e) = owner.hooks.attach_udp_lookup(k, backend) {
            let mut selection = BackendSelection {
                requested: "sk_lookup".into(),
                probed: "unknown".into(),
                stage: "attach".into(),
                ..Default::default()
            };
            selection.reject("sk_lookup", "attach", "sk_lookup_attach_failed", Some(&std::io::Error::other(e.message)));
            owner.udp_lookup.selection = Some(selection);
            owner.udp_lookup.fallback = "sk_lookup_attach_failed".into();
        } else {
            owner.udp_lookup.mode = "sk_lookup".into();
        }
        if udp_enabled && owner.udp_lookup.mode.is_empty() {
            owner.udp_lookup.mode = backend.udp_listener_lookup_mode();
        }
        if let Some(s) = owner.udp_lookup.selection.as_mut() {
            s.verify(&owner.udp_lookup.mode, "attach");
        }
        Ok(())
    })
    .map_err(|e| e.cause("configure TC namespace"))?;
    let view = owner.pair.clone();
    owner.hooks.select_shared_redirect(&view, kernel, backend)?;
    owner.hooks.attach_isolated_hooks(&view, kernel, backend)?;
    if owner.hooks.private_udp_lookup() {
        owner.udp_lookup =
            UdpLookupState { selection: None, mode: "private_sk_lookup".into(), fallback: String::new() };
    }
    let mac = owner
        .pair
        .delivery
        .as_ref()
        .and_then(tc_delivery_mac_address)
        .ok_or_else(|| TcError::kernel("invalid TC namespace peer MAC"))?;
    backend.set_delivery_target(
        host_index as u32,
        mac,
        owner.hooks.peer_redirect(),
        owner.hooks.private_lookup_attached(),
    )?;
    owner.delivery_mac = mac;
    Ok(())
}

impl TcError {
    /// os.ErrClosed
    pub fn closed_namespace() -> Self {
        TcError::kernel("file already closed")
    }
}

fn family_settings(family: Family) -> (LinkAddress, IpAddr) {
    match family {
        Family::V4 => (
            LinkAddress { addr: IpAddr::V4(Ipv4Addr::new(169, 254, 0, 2)), bits: 32, nodad: true },
            IpAddr::V4(Ipv4Addr::new(169, 254, 0, 1)),
        ),
        Family::V6 => (
            LinkAddress { addr: IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2)), bits: 128, nodad: true },
            IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
        ),
    }
}

/// D20/D21: tc_delivery_host.go:128-151 `eachTCDeliveryHostLinkState`.
fn each_host_link_state<K: DeliveryKernel>(
    kernel: &mut K,
    index: i32,
    mut visit: impl FnMut(&mut K, Option<LinkAddress>, Option<DeliveryRoute>) -> Result<(), TcError>,
) -> Vec<Option<TcError>> {
    let mut errs = Vec::new();
    for family in [Family::V4, Family::V6] {
        match kernel.interface_addresses(index, family) {
            Err(e) => {
                errs.push(Some(kerr(e).cause("list addresses of TC eBPF redirect link")));
                continue;
            }
            Ok(addresses) => {
                for a in addresses {
                    errs.push(visit(kernel, Some(a), None).err());
                }
            }
        }
        match kernel.interface_routes(index, family) {
            Err(e) => errs.push(Some(kerr(e).cause("list routes of TC eBPF redirect link"))),
            Ok(routes) => {
                for mut r in routes {
                    r.family = family;
                    errs.push(visit(kernel, None, Some(r)).err());
                }
            }
        }
    }
    errs
}

/// D21: tc_delivery_host.go:115-126 `deleteTCDeliveryHostRoute`.
pub fn delete_tc_delivery_host_route<K: DeliveryKernel>(
    kernel: &mut K,
    mut route: DeliveryRoute,
) -> Result<(), KernelError> {
    if route.dst.is_none() {
        route.dst = Some(match route.family {
            Family::V4 => (IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            Family::V6 => (IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        });
    }
    kernel.route_del(&route)
}

impl<H> TcDeliveryLink<H> {
    fn redirect_index(&self) -> i32 {
        self.pair.redirect.as_ref().map_or(0, |l| l.index)
    }

    /// D13: tc_isolated_delivery.go:215-351 `configureIsolatedPeer`; the caller is inside the
    /// namespace.
    pub fn configure_isolated_peer<K: DeliveryKernel>(
        &mut self,
        kernel: &mut K,
        repair: bool,
    ) -> Result<bool, TcError> {
        let mut healthy = true;
        let loopback = match kernel.link_by_name("lo").map_err(kerr)? {
            Some(l) => l,
            None => return Err(TcError::kernel("Link not found")),
        };
        let delivery = self.pair.delivery.clone().unwrap_or_default();
        for link in [&loopback, &delivery] {
            if link.up {
                continue;
            }
            healthy = false;
            if repair {
                kernel.link_set_up(link.index).map_err(kerr)?;
            }
        }
        let name = &self.pair.delivery_name;
        let settings = [
            (tc_interface_sysctl_path("all", "rp_filter"), "0", false),
            (tc_interface_sysctl_path("default", "rp_filter"), "0", false),
            (tc_interface_sysctl_path(name, "rp_filter"), "0", false),
            (tc_interface_sysctl_path(name, "accept_local"), "1", false),
            (tc_interface_sysctl_path(name, "route_localnet"), "1", false),
            (TC_NAMESPACE_TIME_WAIT_PATH.to_owned(), "0", true),
        ];
        for (path, value, optional) in settings {
            let current = match kernel.read_file(&path) {
                Ok(v) => v,
                Err(e) if optional && tc_optional_sysctl_unavailable(&e) => continue,
                Err(e) => return Err(kerr(e)),
            };
            if current.trim() == value {
                continue;
            }
            healthy = false;
            if repair {
                if let Err(e) = set_tc_sysctl(kernel, &path, value) {
                    if optional && tc_optional_sysctl_unavailable(&e) {
                        continue;
                    }
                    return Err(kerr(e));
                }
            }
        }
        let mut families = vec![Family::V4];
        if self.enable_ipv6 {
            families.push(Family::V6);
        }
        let host_mac = self.pair.redirect.as_ref().map(|l| l.hardware_addr.clone()).unwrap_or_default();
        for family in families {
            let (want_address, gateway) = family_settings(family);
            let addresses = kernel.addr_list(delivery.index, family).map_err(kerr)?;
            if !addresses.iter().any(|a| a.addr == want_address.addr && a.bits == want_address.bits) {
                healthy = false;
                if repair {
                    kernel.addr_add(delivery.index, want_address).map_err(kerr)?;
                }
            }
            let want_neighbor =
                Neighbor { link_index: delivery.index, ip: gateway, permanent: true, hardware_addr: host_mac.clone() };
            let neighbors = kernel.neigh_list(delivery.index, family).map_err(kerr)?;
            if !neighbors.iter().any(|n| n.ip == gateway && n.permanent && n.hardware_addr == host_mac) {
                healthy = false;
                if repair {
                    kernel.neigh_set(&want_neighbor).map_err(kerr)?;
                }
            }
            let want_route = DeliveryRoute {
                family,
                link_index: delivery.index,
                dst: None,
                gateway: Some(gateway),
                table: libc::RT_TABLE_MAIN as u32,
                unicast: true,
                onlink: true,
                mtu: self.reply_mtu,
                // iso:327-329: Scope SCOPE_UNIVERSE (0), Protocol RTPROT_STATIC
                extra: RouteExtra { protocol: libc::RTPROT_STATIC, ..Default::default() },
            };
            let routes = kernel.route_list_main(family).map_err(kerr)?;
            if !routes.iter().any(|r| {
                r.link_index == want_route.link_index
                    && r.gateway == Some(gateway)
                    && r.dst.is_none_or(|(_, bits)| bits == 0)
                    && r.unicast
                    && r.mtu == want_route.mtu
            }) {
                healthy = false;
                if repair {
                    kernel.route_replace(&want_route).map_err(kerr)?;
                }
            }
        }
        Ok(healthy)
    }

    /// D14: tc_isolated_delivery.go:353-380 `inspectIsolatedLinks`.
    pub fn inspect_isolated_links<K: DeliveryKernel>(&mut self, kernel: &mut K) -> Result<bool, TcError> {
        let (Some(redirect), Some(delivery)) = (self.pair.redirect.as_ref(), self.pair.delivery.as_ref()) else {
            return Ok(false);
        };
        let (redirect_index, delivery_index) = (redirect.index, delivery.index);
        let host = match kernel.link_by_name(&self.pair.redirect_name).map_err(kerr)? {
            None => return Ok(false),
            Some(h) => h,
        };
        if host.index != redirect_index {
            return Ok(false);
        }
        let name = self.pair.delivery_name.clone();
        let peer = match in_namespace(kernel, |k| k.link_by_name(&name).map_err(kerr))? {
            None => return Ok(false),
            Some(p) => p,
        };
        if peer.index != delivery_index {
            return Ok(false);
        }
        self.pair.redirect = Some(host);
        self.pair.delivery = Some(peer);
        Ok(true)
    }

    /// D20: tc_delivery_host.go:64-76 `hostLinkClean`.
    pub fn host_link_clean<K: DeliveryKernel>(&self, kernel: &mut K) -> Result<bool, TcError> {
        if self.pair.redirect.as_ref().is_some_and(|l| l.running) {
            return Ok(false);
        }
        let mut clean = true;
        let errs = each_host_link_state(kernel, self.redirect_index(), |_, _, _| {
            clean = false;
            Ok(())
        });
        join(errs).map_or(Ok(clean), Err)
    }

    /// D21: tc_delivery_host.go:80-113 `cleanHostLink`.
    pub fn clean_host_link<K: DeliveryKernel>(&self, kernel: &mut K) -> (bool, Result<(), TcError>) {
        let (changed, errs) = self.clean_host_link_errors(kernel);
        (changed, join(errs).map_or(Ok(()), Err))
    }

    /// `cleanHostLink` with its errors unjoined, for a caller that joins them with its own
    /// (`E.Errors` expands nested multi-errors).
    fn clean_host_link_errors<K: DeliveryKernel>(&self, kernel: &mut K) -> (bool, Vec<Option<TcError>>) {
        let mut changed = false;
        let mut errs = Vec::new();
        let index = self.redirect_index();
        if self.pair.redirect.as_ref().is_some_and(|l| l.running) {
            match kernel.set_dormant(index) {
                Err(e) => errs.push(Some(kerr(e).cause("keep TC eBPF redirect link dormant"))),
                Ok(()) => changed = true,
            }
        }
        let walk = each_host_link_state(kernel, index, |k, address, route| {
            let r = match (address, route) {
                (Some(a), _) => k.addr_del(index, a),
                (None, Some(r)) => delete_tc_delivery_host_route(k, r),
                (None, None) => Ok(()),
            };
            match r {
                Ok(()) => changed = true,
                Err(e) if matches!(e.errno, Some(libc::EADDRNOTAVAIL | libc::ENOENT | libc::ESRCH)) => {
                    // It went away together with something removed before it.
                }
                Err(e) => return Err(kerr(e).cause("remove foreign network configuration from TC eBPF redirect link")),
            }
            Ok(())
        });
        errs.extend(walk);
        (changed, errs)
    }
}

impl<H> TcDeliveryLink<H> {
    /// D15: tc_isolated_delivery.go:382-422 `healthyIsolated`.
    pub fn healthy_isolated<K: DeliveryKernel, B>(&mut self, kernel: &mut K) -> Result<bool, TcError>
    where
        H: DeliveryHooks<K, B>,
    {
        if !self.inspect_isolated_links(kernel)? {
            return Ok(false);
        }
        if !self.pair.redirect.as_ref().is_some_and(|l| l.up) {
            return Ok(false);
        }
        if !self.host_link_clean(kernel)? {
            return Ok(false);
        }
        if self.pair.delivery.as_ref().and_then(tc_delivery_mac_address) != Some(self.delivery_mac) {
            return Ok(false);
        }
        let view = self.pair.clone();
        let live = if self.hooks.clsact() {
            self.hooks.return_filter_attached(&view, kernel)?
        } else {
            self.hooks.native_hooks_healthy(&view, kernel)?
        };
        if !live {
            return Ok(false);
        }
        let live = in_namespace(kernel, |k| {
            if !self.configure_isolated_peer(k, false)? {
                return Ok(false);
            }
            if self.hooks.clsact() {
                return self.hooks.delivery_filter_attached(&view, k);
            }
            Ok(true)
        })?;
        if self.hooks.udp_lookup_attached() {
            self.hooks.udp_lookup_info().map_err(kerr)?;
        }
        Ok(live)
    }

    /// D16: tc_isolated_delivery.go:424-445 `repairIsolated`: (changed, replace, error).
    pub fn repair_isolated<K: DeliveryKernel, B: DeliveryBackend>(
        &mut self,
        kernel: &mut K,
        backend: &mut B,
    ) -> (bool, bool, Result<(), TcError>)
    where
        H: DeliveryHooks<K, B>,
    {
        // iso:425-428: `return false, !live, err`; every error return of
        // inspectIsolatedLinks (iso:352-380) carries live == false, so an error asks for a replacement.
        match self.inspect_isolated_links(kernel) {
            Err(e) => return (false, true, Err(e)),
            Ok(false) => return (false, true, Ok(())),
            Ok(true) => {}
        }
        if self.hooks.udp_lookup_attached() && self.hooks.udp_lookup_info().is_err() {
            return (false, true, Ok(()));
        }
        if !self.hooks.clsact() {
            if self.hooks.private_generation().is_some_and(|g| g != backend.network_generation()) {
                return (false, true, Ok(()));
            }
            let view = self.pair.clone();
            match self.hooks.native_hooks_healthy(&view, kernel) {
                Err(e) => return (false, true, Err(e)),
                Ok(false) => return (false, true, Ok(())),
                Ok(true) => {}
            }
        }
        let (cleaned, mut errs) = self.clean_host_link_errors(kernel);
        let (changed, replace, result) = self.repair_isolated_pair(kernel, backend);
        errs.push(result.err());
        (cleaned || changed, replace, join(errs).map_or(Ok(()), Err))
    }

    /// D17: tc_isolated_delivery.go:447-508 `repairIsolatedPair`.
    pub fn repair_isolated_pair<K: DeliveryKernel, B: DeliveryBackend>(
        &mut self,
        kernel: &mut K,
        backend: &mut B,
    ) -> (bool, bool, Result<(), TcError>)
    where
        H: DeliveryHooks<K, B>,
    {
        let mut changed = false;
        let Some(mac) = self.pair.delivery.as_ref().and_then(tc_delivery_mac_address) else {
            return (false, true, Ok(()));
        };
        if mac != self.delivery_mac {
            if let Err(e) = backend.set_delivery_target(
                self.redirect_index() as u32,
                mac,
                self.hooks.peer_redirect(),
                self.hooks.private_lookup_attached(),
            ) {
                return (false, false, Err(e.cause("update TC eBPF delivery address")));
            }
            self.delivery_mac = mac;
            changed = true;
        }
        if !self.pair.redirect.as_ref().is_some_and(|l| l.up) {
            if let Err(e) = kernel.link_set_up(self.redirect_index()) {
                return (false, false, Err(kerr(e)));
            }
            changed = true;
        }
        if !self.hooks.clsact() {
            let r = in_namespace(kernel, |k| {
                let healthy = self.configure_isolated_peer(k, true);
                changed = changed || !matches!(healthy, Ok(true));
                healthy.map(|_| ())
            });
            return (changed, false, r);
        }
        let view = self.pair.clone();
        let r = (|| {
            if !self.hooks.return_filter_attached(&view, kernel)? {
                self.hooks.attach_return_filter(&view, kernel, backend)?;
                changed = true;
            }
            Ok(())
        })();
        if let Err(e) = r {
            return (changed, false, Err(e));
        }
        let r = in_namespace(kernel, |k| {
            let healthy = self.configure_isolated_peer(k, true);
            changed = changed || !matches!(healthy, Ok(true));
            healthy?;
            if !self.hooks.delivery_filter_attached(&view, k)? {
                self.hooks.attach_delivery_filter(&view, k, backend)?;
                changed = true;
            }
            Ok(())
        });
        (changed, false, r)
    }

    /// D18: tc_isolated_delivery.go:510-542 `closeIsolated` (`Close`, tc_delivery.go:114-119).
    pub fn close<K: DeliveryKernel, B>(&mut self, kernel: &mut K) -> Result<(), TcError>
    where
        H: DeliveryHooks<K, B>,
    {
        self.hooks.close_delivery_hooks()?;
        self.hooks.detach_return_filter(kernel)?;
        if self.hooks.delivery_filter_owned() {
            in_namespace(kernel, |k| self.hooks.detach_delivery_filter(k))?;
        }
        if self.hooks.udp_lookup_attached() {
            self.hooks.close_udp_lookup().map_err(kerr)?;
        }
        if let Some(redirect) = self.pair.redirect.as_ref() {
            // A replaced interface with the same name/index is never ours to delete.
            if let Some(current) = kernel.link_by_name(&self.pair.redirect_name).map_err(kerr)? {
                if redirect.index == 0 || current.index == redirect.index {
                    match kernel.link_del(current.index) {
                        Ok(()) => {}
                        Err(e) if e.errno == Some(libc::ENODEV) => {}
                        Err(e) => return Err(kerr(e)),
                    }
                }
            }
        }
        self.pair.redirect = None;
        self.pair.delivery = None;
        Ok(())
    }

    /// D19: tc_delivery.go:110-112 `IsClosed`.
    pub fn is_closed<K, B>(&self) -> bool
    where
        H: DeliveryHooks<K, B>,
    {
        self.hooks.is_closed() && self.pair.redirect.is_none() && self.pair.delivery.is_none()
    }
}

/// A delivery link with the kernel and backend handles it acts through: what the data plane
/// keeps (`tcDataPlane.delivery`), so the plane's close / reconcile / health traits apply (B2).
pub struct OwnedDelivery<K, B, H> {
    pub link: TcDeliveryLink<H>,
    pub kernel: K,
    pub backend: B,
}

impl<K: DeliveryKernel, B: DeliveryBackend, H: DeliveryHooks<K, B>> crate::dataplane_close::Closable
    for OwnedDelivery<K, B, H>
{
    /// tc_delivery.go:114-119 `Close`
    fn close(&mut self) -> Result<(), TcError> {
        self.link.close::<K, B>(&mut self.kernel)
    }
    /// tc_delivery.go:110-112 `IsClosed`
    fn is_closed(&self) -> bool {
        self.link.is_closed::<K, B>()
    }
}

impl<K: DeliveryKernel, B: DeliveryBackend, H: DeliveryHooks<K, B>> crate::dataplane_reconcile::DeliveryOps
    for OwnedDelivery<K, B, H>
{
    fn reply_mtu(&self) -> i32 {
        self.link.reply_mtu
    }
    fn set_reply_mtu(&mut self, mtu: i32) {
        self.link.reply_mtu = mtu;
    }
    /// `configureIsolatedPeer(true)`: the reconcile already runs it inside the namespace
    /// (tc_reconcile.go:35-47), so the kernel handle acts in the current namespace.
    fn configure_isolated_peer(&mut self) -> Result<(), TcError> {
        self.link.configure_isolated_peer(&mut self.kernel, true).map(|_| ())
    }
    /// `repairIsolated(backend, priority)`
    fn repair(&mut self) -> (bool, bool, Result<(), TcError>) {
        self.link.repair_isolated(&mut self.kernel, &mut self.backend)
    }
}

impl<K: DeliveryKernel, B: DeliveryBackend, H: DeliveryHooks<K, B>> crate::dataplane_health::DeliveryHealth
    for OwnedDelivery<K, B, H>
{
    fn private_generation(&self) -> Option<u32> {
        self.link.hooks.private_generation()
    }
    fn reply_mtu(&self) -> i32 {
        self.link.reply_mtu
    }
    /// `healthy(priority)` → `healthyIsolated`
    fn healthy(&mut self) -> Result<bool, TcError> {
        self.link.healthy_isolated::<K, B>(&mut self.kernel)
    }
}

/// Where the delivery link's handles come from: the plane's kernel / backend handles, its
/// current candidate configuration and an empty hook half per candidate.
pub trait DeliveryHandles {
    type Kernel: DeliveryKernel;
    type Backend: DeliveryBackend;
    type Hooks: DeliveryHooks<Self::Kernel, Self::Backend>;
    /// `tcDataPlane.{enableIPv6, replyMTU}` as they are now (reconcile may have changed the MTU).
    fn candidate_config(&self) -> CandidateConfig;
    /// The kernel and backend handles the new link acts through.
    fn handles(&mut self) -> Result<(Self::Kernel, Self::Backend), TcError>;
    fn new_hooks(&mut self) -> Self::Hooks;
}

/// The delivery link a [`DeliveryHandles`] makes.
pub type OwnedDeliveryOf<S> =
    OwnedDelivery<<S as DeliveryHandles>::Kernel, <S as DeliveryHandles>::Backend, <S as DeliveryHandles>::Hooks>;

/// D24: tc_isolated_delivery.go:56-58 `createIsolatedTCDeliveryLink` (called by
/// tc_dataplane.go:260 at start and tc_reconcile.go:578 on replacement).
pub fn create_isolated_tc_delivery_link<S: DeliveryHandles>(
    source: &mut S,
) -> (Option<OwnedDeliveryOf<S>>, Result<(), TcError>) {
    let config = source.candidate_config();
    let (mut kernel, mut backend) = match source.handles() {
        Ok(h) => h,
        Err(e) => return (None, Err(e)),
    };
    let (link, result) = select_tc_delivery_link(&mut kernel, &mut backend, |k, b, kind| {
        create_isolated_tc_delivery_candidate(k, b, config, kind, || source.new_hooks())
    });
    (link.map(|link| OwnedDelivery { link, kernel, backend }), result)
}

/// D24: the reconcile's `DeliveryFactory` (tc_reconcile.go:578).
pub struct IsolatedDeliveryFactory<S>(pub S);

impl<S: DeliveryHandles> crate::dataplane_reconcile::DeliveryFactory<OwnedDeliveryOf<S>>
    for IsolatedDeliveryFactory<S>
{
    fn create_delivery(&mut self) -> (Option<OwnedDeliveryOf<S>>, Result<(), TcError>) {
        create_isolated_tc_delivery_link(&mut self.0)
    }
}

/// D22: tc_isolated_delivery.go:26-47 `isolatedReplyMTU` over a link lookup.
pub fn isolated_reply_mtu(
    local: &str,
    shared: &[String],
    mut link_mtu: impl FnMut(&str) -> Result<Option<i32>, TcError>,
) -> Result<i32, TcError> {
    let mut mtu = 65535;
    for name in std::iter::once(local).chain(shared.iter().map(String::as_str)) {
        if name.is_empty() {
            continue;
        }
        match link_mtu(name)? {
            None => continue,
            Some(m) if m > 0 => mtu = mtu.min(m),
            Some(_) => {}
        }
    }
    if mtu == 65535 {
        mtu = 1500;
    }
    Ok(mtu)
}

#[cfg(test)]
#[path = "delivery_tests.rs"]
mod tests;
