//! The production [`crate::delivery::DeliveryKernel`] (b.2 B2, part 4): the rtnetlink requests
//! and dumps of the pair, its addresses, neighbours and routes, each sent through N5f's
//! `default_iface::execute` (sagernet/netlink `NetlinkRequest.Execute`).
//!
//! Behaviour list (one test each, in `delivery_netlink_tests.rs`; `nl` = sagernet/netlink
//! @b006b90, `iso` / `host` / `netkit` = sing-ebpf @57b271b runtime/tc_isolated_delivery.go /
//! tc_delivery_host.go / tc_netkit_linux.go, `core` = sing-ebpf internal/core/netlink_dump.go):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | DK6 | veth pair = `LinkAdd(&Veth{…})`: RTM_NEWLINK CREATE\|EXCL\|ACK, zero ifinfomsg, IFLA_IFNAME (NUL), IFLA_MTU 65535, IFLA_TXQLEN 0 (a literal `LinkAttrs` has TxQLen 0), IFLA_ADDRESS, IFLA_LINKINFO { KIND "veth", DATA { VETH_INFO_PEER { ifinfomsg, IFNAME (NUL), TXQLEN 0, MTU 65535, ADDRESS, NET_NS_FD } } }; netkit = `addTCNetkitPair` (headroom 0) with its "create netkit L2 pair: " wording | iso:93-120; nl link_linux.go:1211-1597; netkit:18-50 |
//! | DK7 | address add / delete = `addrHandle`: ifaddrmsg (family of the IP, prefix length, IFA_F_NODAD in the header flags, index), IFA_LOCAL, IFA_ADDRESS, v4 below /31 IFA_BROADCAST; add CREATE\|EXCL\|ACK, delete ACK | nl addr_linux.go:30-33, 71-165 |
//! | DK8 | `AddrList(link, family)`: RTM_GETADDR dump of an ifaddrmsg with only the family (index 0), messages of other links or families skipped, IPNet = IFA_LOCAL (full mask) unless v4 and equal to IFA_ADDRESS (then IFA_ADDRESS with the prefix); a parse error ends the list with it | nl addr_linux.go:177-276 |
//! | DK9 | `core.InterfaceAddresses(family, index)` over core's `netlinkDump` ([`netlink_dump`]: strict check, retried while NLM_F_DUMP_INTR): the local address (IFA_LOCAL, else IFA_ADDRESS) with the message's prefix length; ENODEV is an empty list | core:57-163, 300-345, 427-436 |
//! | DK10 | `NeighSet`: RTM_NEWNEIGH CREATE\|REPLACE\|ACK, ndmsg (family, index, state), NDA_DST (To4 else To16), NDA_LLADDR; `NeighList`: RTM_GETNEIGH dump of ndmsg {family, index}, other links / families skipped, an entry that does not parse skipped, a 4-byte NDA_LLADDR is no hardware address, a 16-byte one is the IP on a `tunnel6` link (`LinkByIndex`) and the hardware address otherwise | nl neigh_linux.go:106-185, 247-340 |
//! | DK11 | route replace / delete = `routeHandle`: rtmsg (NewRtMsg: main, universe, boot, unicast / NewRtDelMsg: main, nowhere), RTA_DST, RTA_PREFSRC, RTA_GATEWAY (family by `GetIPFamily`: a v4-mapped address is v4, sent as 4 bytes), table (≥ 256 as RTA_TABLE), RTA_PRIORITY, RTA_FLOW, tos / protocol / type when set, RTA_METRICS { RTAX_MTU } (replace only: a delete carries no metrics / next hops, decision in `route_request`), flags, scope, family, RTA_OIF; mixed families and a route with no Dst / Src / Gw are errors | nl route_linux.go:698-717, 727-995; iso:327-329 |
//! | DK12 | `RouteListFiltered(family, {Table: main}, RT_FILTER_TABLE)` and `core.ListInterfaceRoutes`: RTM_GETROUTE dump (rtmsg family, table main / RTA_OIF), RTM_F_CLONED skipped, filtered by table / link index, route fields as `deserializeRoute`, a parse error fails the dump; ENOENT / ENODEV and a family other than the asked one drop out of the interface list, which is read on a strict-checking socket (`SetStrictCheck(true)`) | nl route_linux.go:1049-1160, handle_linux.go:110-123; core:393-425 |

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use core_ebpf_probe::default_iface::{execute, execute_strict, parse_route_attr, GoBytes, Malformed};
use core_ebpf_probe::netlink::NlError;

use crate::delivery::{
    netkit_pair_error, netkit_pair_request, netkit_request_type, Attr, DeliveryRoute, Family, LinkAddress, Neighbor,
    PairKind, PairRequest, RouteExtra,
};
use crate::error::KernelError;

#[path = "netlink_dump.rs"]
pub mod netlink_dump;

const NLM_F_REQUEST: u16 = libc::NLM_F_REQUEST as u16;
const NLM_F_ACK: u16 = libc::NLM_F_ACK as u16;
const NLM_F_CREATE: u16 = libc::NLM_F_CREATE as u16;
const NLM_F_EXCL: u16 = libc::NLM_F_EXCL as u16;
const NLM_F_REPLACE: u16 = libc::NLM_F_REPLACE as u16;
const NLM_F_DUMP: u16 = libc::NLM_F_DUMP as u16;

const RTM_NEWLINK: u16 = 16;
const RTM_NEWADDR: u16 = 20;
const RTM_DELADDR: u16 = 21;
const RTM_GETADDR: u16 = 22;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;
const RTM_NEWNEIGH: u16 = 28;
const RTM_GETNEIGH: u16 = 30;

const IFINFOMSG_LEN: usize = 16;
const IFADDRMSG_LEN: usize = 8;
const NDMSG_LEN: usize = 12;
const RTMSG_LEN: usize = 12;

const IFLA_ADDRESS: u16 = 1;
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_TXQLEN: u16 = 13;
const IFLA_LINKINFO: u16 = 18;
const IFLA_NET_NS_FD: u16 = 28;
const IFLA_INFO_KIND: u16 = 1;
const IFLA_INFO_DATA: u16 = 2;
const VETH_INFO_PEER: u16 = 1;

const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_BROADCAST: u16 = 4;
const IFA_FLAGS: u16 = 8;
const IFA_F_NODAD: u32 = 0x02;

const NDA_DST: u16 = 1;
const NDA_LLADDR: u16 = 2;
pub const NUD_PERMANENT: u16 = 0x80;

const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
const RTA_PREFSRC: u16 = 7;
const RTA_METRICS: u16 = 8;
const RTA_FLOW: u16 = 11;
const RTA_TABLE: u16 = 15;
const RTAX_MTU: u16 = 2;
const RTM_F_CLONED: u32 = 0x200;
const RTNH_F_ONLINK: u32 = 4;
const RTN_UNICAST: u8 = 1;
const RTPROT_BOOT: u8 = 3;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_SCOPE_NOWHERE: u8 = 255;
const RT_TABLE_MAIN: u8 = 254;

/// One request as `Execute` sends it: type, flags (with NLM_F_REQUEST), the fixed header and its
/// top-level attributes already serialized after it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NlRequest {
    pub msg_type: u16,
    pub flags: u16,
    pub body: Vec<u8>,
}

fn nl_err(e: NlError) -> KernelError {
    KernelError { errno: e.errno, message: e.message }
}

fn malformed(e: Malformed) -> KernelError {
    match e {
        Malformed::Einval => KernelError { errno: Some(libc::EINVAL), message: "invalid argument".into() },
        Malformed::Text(t) => KernelError { errno: None, message: t },
        Malformed::GoPanic(t) => KernelError { errno: None, message: t.into() },
    }
}

/// `Execute(NETLINK_ROUTE, resType)` in the calling thread's namespace: each collected payload.
pub fn send(request: &NlRequest, res_type: u16) -> Result<Vec<Vec<u8>>, KernelError> {
    execute(request.msg_type, request.flags, &request.body, &[], res_type)
        .map(|m| m.into_iter().map(|(_, p)| p).collect())
        .map_err(nl_err)
}

fn push_attr(body: &mut Vec<u8>, kind: u16, data: &[u8]) {
    Attr::leaf(kind, data.to_vec()).serialize(body);
}

fn zero_terminated(s: &str) -> Vec<u8> {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    v
}

/// `nl.GetIPFamily` and the bytes `To4()` / `To16()` give: a v4-mapped IPv6 address is v4.
pub fn go_ip_family(ip: IpAddr) -> (Family, Vec<u8>) {
    match ip {
        IpAddr::V4(v4) => (Family::V4, v4.octets().to_vec()),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => (Family::V4, v4.octets().to_vec()),
            None => (Family::V6, v6.octets().to_vec()),
        },
    }
}

fn af(family: Family) -> u8 {
    match family {
        Family::V4 => libc::AF_INET as u8,
        Family::V6 => libc::AF_INET6 as u8,
    }
}

fn ip_from(value: &[u8]) -> Option<IpAddr> {
    match value.len() {
        4 => Some(IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(value).ok()?))),
        16 => Some(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(value).ok()?))),
        _ => None,
    }
}

fn u32_at(value: &[u8]) -> Result<u32, KernelError> {
    // Go reads `Value[0:4]`; a shorter value panics there (decision Q-J: the dump fails).
    value
        .get(..4)
        .map(|b| u32::from_ne_bytes(b.try_into().unwrap()))
        .ok_or_else(|| malformed(Malformed::GoPanic("slice bounds out of range")))
}

/// DK6: the pair request; `peer_namespace` is the namespace's fd (`n.handle`).
pub fn pair_request(request: &PairRequest, peer_namespace: i32) -> NlRequest {
    if request.kind == PairKind::Netkit {
        let (msg_type, flags) = netkit_request_type();
        let body = netkit_pair_request(&request.host_name, &request.peer_name, peer_namespace, 0);
        return NlRequest { msg_type, flags, body };
    }
    let mtu = 65535u32.to_ne_bytes();
    let txqlen = 0u32.to_ne_bytes();
    let mut peer = Attr::leaf(VETH_INFO_PEER, vec![0u8; IFINFOMSG_LEN]);
    peer.children.push(Attr::leaf(IFLA_IFNAME, zero_terminated(&request.peer_name)));
    peer.children.push(Attr::leaf(IFLA_TXQLEN, txqlen));
    peer.children.push(Attr::leaf(IFLA_MTU, mtu));
    if let Some(mac) = request.peer_mac {
        peer.children.push(Attr::leaf(IFLA_ADDRESS, mac));
    }
    peer.children.push(Attr::leaf(IFLA_NET_NS_FD, (peer_namespace as u32).to_ne_bytes()));
    let mut data = Attr::leaf(IFLA_INFO_DATA, Vec::new());
    data.children.push(peer);
    let mut link_info = Attr::leaf(IFLA_LINKINFO, Vec::new());
    link_info.children.push(Attr::leaf(IFLA_INFO_KIND, "veth".as_bytes()));
    link_info.children.push(data);
    let mut body = vec![0u8; IFINFOMSG_LEN];
    push_attr(&mut body, IFLA_IFNAME, &zero_terminated(&request.host_name));
    push_attr(&mut body, IFLA_MTU, &mtu);
    push_attr(&mut body, IFLA_TXQLEN, &txqlen);
    if let Some(mac) = request.host_mac {
        push_attr(&mut body, IFLA_ADDRESS, &mac);
    }
    link_info.serialize(&mut body);
    NlRequest { msg_type: RTM_NEWLINK, flags: NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK, body }
}

/// DK6: send the pair request; a netkit error carries `addTCNetkitPair`'s wording.
pub fn add_pair_with(
    request: &PairRequest,
    peer_namespace: i32,
    send: impl FnOnce(&NlRequest) -> Result<Vec<Vec<u8>>, KernelError>,
) -> Result<(), KernelError> {
    match send(&pair_request(request, peer_namespace)) {
        Ok(_) => Ok(()),
        Err(e) if request.kind == PairKind::Netkit => Err(netkit_pair_error(&e)),
        Err(e) => Err(e),
    }
}

/// DK7: `AddrAdd` (`add`) / `AddrDel` of `address` on link `index`.
pub fn addr_request(index: i32, address: LinkAddress, add: bool) -> NlRequest {
    let (family, local) = go_ip_family(address.addr);
    let mut body = vec![0u8; IFADDRMSG_LEN];
    body[0] = af(family);
    body[1] = address.bits;
    body[4..8].copy_from_slice(&(index as u32).to_ne_bytes());
    let flags = if address.nodad { IFA_F_NODAD } else { 0 };
    // flags <= 0xff go into the header (addr_linux.go:119-128)
    body[2] = flags as u8;
    push_attr(&mut body, IFA_LOCAL, &local);
    push_attr(&mut body, IFA_ADDRESS, &local);
    if family == Family::V4 && address.bits < 31 {
        let mask = u32::MAX.checked_shl(32 - address.bits as u32).unwrap_or(0).to_be_bytes();
        let broadcast: Vec<u8> = local.iter().zip(mask).map(|(l, m)| l | !m).collect();
        push_attr(&mut body, IFA_BROADCAST, &broadcast);
    }
    let flags = if add { NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK } else { NLM_F_ACK };
    NlRequest { msg_type: if add { RTM_NEWADDR } else { RTM_DELADDR }, flags: NLM_F_REQUEST | flags, body }
}

/// DK8: `AddrList`'s dump request: `nl.NewIfAddrmsg(family)` only, the index left 0 (nl
/// addr_linux.go:187-190); the link is picked out of the replies.
pub fn addr_list_request(family: Family) -> NlRequest {
    let mut body = vec![0u8; IFADDRMSG_LEN];
    body[0] = af(family);
    NlRequest { msg_type: RTM_GETADDR, flags: NLM_F_REQUEST | NLM_F_DUMP, body }
}

/// DK9: `dumpAddresses`' ifaddrmsg: family and index (core:301-303).
pub fn interface_addresses_header(index: i32, family: Family) -> [u8; IFADDRMSG_LEN] {
    let mut header = [0u8; IFADDRMSG_LEN];
    header[0] = af(family);
    header[4..8].copy_from_slice(&(index as u32).to_ne_bytes());
    header
}

/// DK8: `AddrList(link, family)` over the dump's payloads.
pub fn parse_addr_list(payloads: &[Vec<u8>], index: i32, family: Family) -> Result<Vec<LinkAddress>, KernelError> {
    let mut out = Vec::new();
    for m in payloads {
        if m.len() < IFADDRMSG_LEN {
            return Err(malformed(Malformed::GoPanic("slice bounds out of range")));
        }
        let attrs = parse_route_attr(GoBytes::new(&m[IFADDRMSG_LEN..])).map_err(malformed)?;
        let (msg_family, prefix, header_flags) = (m[0], m[1], m[2] as u32);
        let link_index = u32::from_ne_bytes(m[4..8].try_into().unwrap()) as i32;
        let (mut local, mut dst, mut flags) = (None, None, header_flags);
        for (t, v) in &attrs {
            match *t {
                IFA_ADDRESS => dst = Some((ip_from(v.bytes()), prefix)),
                IFA_LOCAL => local = Some((ip_from(v.bytes()), (v.len() * 8) as u8)),
                IFA_FLAGS => flags = u32_at(v.bytes())?,
                _ => {}
            }
        }
        let ipnet = match local {
            Some(l) if msg_family == libc::AF_INET as u8 && dst.is_some_and(|d| d.0 == l.0) => dst,
            Some(l) => Some(l),
            None => dst,
        };
        if link_index != index || msg_family != af(family) {
            continue;
        }
        if let Some((Some(addr), bits)) = ipnet {
            out.push(LinkAddress { addr, bits, nodad: flags & IFA_F_NODAD != 0 });
        }
    }
    Ok(out)
}

/// DK9: `core.InterfaceAddresses(family, index)` over the dump's payloads.
pub fn parse_interface_addresses(payloads: &[Vec<u8>], index: i32, family: Family) -> Vec<LinkAddress> {
    payloads.iter().filter_map(|m| interface_address(m, index, family)).collect()
}

/// DK9: one payload of `dumpAddresses` (core:304-338).
pub fn interface_address(m: &[u8], index: i32, family: Family) -> Option<LinkAddress> {
    if m.len() < IFADDRMSG_LEN || m[0] != af(family) {
        return None;
    }
    let link_index = u32::from_ne_bytes(m[4..8].try_into().unwrap()) as i32;
    if index != 0 && link_index != index {
        return None;
    }
    let (mut address, mut local, mut flags) = (None, None, m[2] as u32);
    each_netlink_attribute(&m[IFADDRMSG_LEN..], |t, v| match t {
        IFA_ADDRESS => address = ip_from(v),
        IFA_LOCAL => local = ip_from(v),
        IFA_FLAGS => flags = v.get(..4).map_or(0, |b| u32::from_ne_bytes(b.try_into().unwrap())),
        _ => {}
    });
    let address = address.or(local);
    let local = local.or(address);
    match (address, local) {
        (Some(_), Some(local)) => Some(LinkAddress { addr: local, bits: m[1], nodad: flags & IFA_F_NODAD != 0 }),
        _ => None,
    }
}

/// core netlink_dump.go:167-176 `eachNetlinkAttribute`: the type without its NLA_F_* bits.
fn each_netlink_attribute(mut data: &[u8], mut visit: impl FnMut(u16, &[u8])) {
    while data.len() >= 4 {
        let length = u16::from_ne_bytes([data[0], data[1]]) as usize;
        if length < 4 || length > data.len() {
            return;
        }
        visit(u16::from_ne_bytes([data[2], data[3]]) & 0x3fff, &data[4..length]);
        data = &data[((length + 3) & !3).min(data.len())..];
    }
}

/// DK10: `NeighSet(&neighbor)` (family from the IP, as the delivery code's `Family: family`).
pub fn neigh_set_request(neighbor: &Neighbor) -> NlRequest {
    let (family, ip) = go_ip_family(neighbor.ip);
    let mut body = vec![0u8; NDMSG_LEN];
    body[0] = af(family);
    body[4..8].copy_from_slice(&(neighbor.link_index as u32).to_ne_bytes());
    let state = if neighbor.permanent { NUD_PERMANENT } else { 0 };
    body[8..10].copy_from_slice(&state.to_ne_bytes());
    push_attr(&mut body, NDA_DST, &ip);
    if !neighbor.hardware_addr.is_empty() {
        push_attr(&mut body, NDA_LLADDR, &neighbor.hardware_addr);
    }
    NlRequest { msg_type: RTM_NEWNEIGH, flags: NLM_F_REQUEST | NLM_F_CREATE | NLM_F_REPLACE | NLM_F_ACK, body }
}

fn neigh_dump_request(index: i32, family: Family) -> NlRequest {
    let mut body = vec![0u8; NDMSG_LEN];
    body[0] = af(family);
    body[4..8].copy_from_slice(&(index as u32).to_ne_bytes());
    NlRequest { msg_type: RTM_GETNEIGH, flags: NLM_F_REQUEST | NLM_F_DUMP, body }
}

/// DK10: `NeighList(index, family)` over the dump's payloads, every link lookup failing (a 16-byte
/// NDA_LLADDR is then a hardware address).
pub fn parse_neigh_list(payloads: &[Vec<u8>], index: i32, family: Family) -> Vec<Neighbor> {
    parse_neigh_list_with(payloads, index, family, |_| None)
}

/// DK10: `NeighList(index, family)` with `LinkByIndex(index).Attrs().EncapType` given (`None` when
/// the lookup fails): a 16-byte NDA_LLADDR is the neighbour's IP on a `tunnel6` link, else its
/// hardware address (nl neigh_linux.go:307-322).
pub fn parse_neigh_list_with(
    payloads: &[Vec<u8>],
    index: i32,
    family: Family,
    mut encap_type: impl FnMut(i32) -> Option<String>,
) -> Vec<Neighbor> {
    let mut out = Vec::new();
    for m in payloads {
        if m.len() < NDMSG_LEN {
            continue;
        }
        let link_index = u32::from_ne_bytes(m[4..8].try_into().unwrap()) as i32;
        if (index != 0 && link_index != index) || m[0] != af(family) {
            continue;
        }
        let state = u16::from_ne_bytes([m[8], m[9]]);
        let Ok(attrs) = parse_route_attr(GoBytes::new(&m[NDMSG_LEN..])) else {
            continue;
        };
        let (mut ip, mut hardware_addr) = (None, Vec::new());
        for (t, v) in &attrs {
            match *t {
                NDA_DST => ip = ip_from(v.bytes()),
                // a 4-byte link-layer address is LLIPAddr (no hardware address)
                NDA_LLADDR if v.len() == 4 => {}
                NDA_LLADDR if v.len() == 16 && encap_type(link_index).as_deref() == Some("tunnel6") => {
                    ip = ip_from(v.bytes())
                }
                NDA_LLADDR => hardware_addr = v.bytes().to_vec(),
                _ => {}
            }
        }
        let ip = ip.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        out.push(Neighbor { link_index, ip, permanent: state == NUD_PERMANENT, hardware_addr });
    }
    out
}

/// DK11: `RouteReplace` (`replace`) / `RouteDel` of `route`.
pub fn route_request(route: &DeliveryRoute, replace: bool) -> Result<NlRequest, KernelError> {
    let x = &route.extra;
    if route.dst.is_none() && x.src.is_none() && route.gateway.is_none() {
        return Err(KernelError::other("Either Dst.IP, Src.IP or Gw must be set"));
    }
    let mut msg = [0u8; RTMSG_LEN];
    msg[4] = RT_TABLE_MAIN;
    if replace {
        (msg[5], msg[6], msg[7]) = (RTPROT_BOOT, RT_SCOPE_UNIVERSE, RTN_UNICAST);
    } else {
        msg[6] = RT_SCOPE_NOWHERE;
    }
    let mut family: Option<Family> = None;
    let mut attrs: Vec<Attr> = Vec::new();
    if let Some((dst, bits)) = route.dst {
        let (f, data) = go_ip_family(dst);
        msg[1] = bits;
        family = Some(f);
        attrs.push(Attr::leaf(RTA_DST, data));
    }
    if let Some((src, bits)) = x.src {
        let (f, data) = go_ip_family(src);
        if family.is_some_and(|g| g != f) {
            return Err(KernelError::other("source and destination ip are not the same IP family"));
        }
        family = Some(f);
        msg[2] = bits;
        attrs.push(Attr::leaf(RTA_PREFSRC, data));
    }
    if let Some(gw) = route.gateway {
        let (f, data) = go_ip_family(gw);
        if family.is_some_and(|g| g != f) {
            return Err(KernelError::other("gateway, source, and destination ip are not the same IP family"));
        }
        family = Some(f);
        attrs.push(Attr::leaf(RTA_GATEWAY, data));
    }
    if route.table > 0 {
        if route.table >= 256 {
            msg[4] = 0;
            attrs.push(Attr::leaf(RTA_TABLE, route.table.to_ne_bytes()));
        } else {
            msg[4] = route.table as u8;
        }
    }
    if x.priority > 0 {
        attrs.push(Attr::leaf(RTA_PRIORITY, x.priority.to_ne_bytes()));
    }
    if x.realm > 0 {
        attrs.push(Attr::leaf(RTA_FLOW, x.realm.to_ne_bytes()));
    }
    if x.tos > 0 {
        msg[3] = x.tos;
    }
    if x.protocol > 0 {
        msg[5] = x.protocol;
    }
    let route_type = if x.route_type != 0 {
        x.route_type
    } else if route.unicast {
        RTN_UNICAST
    } else {
        0
    };
    if route_type > 0 {
        msg[7] = route_type;
    }
    // Decision (DK11 RouteDel): a delete carries no RTA_METRICS (and, as before, no
    // RTA_MULTIPATH). Go resends every metric and next hop `deserializeRoute` read back
    // (route_linux.go:795-950); only RTAX_MTU is kept here, and a partial set would make the
    // delete depend on what happened to be kept. The kernel's delete match compares only the
    // metrics a request carries (IPv4 fib_table_delete -> fib_metrics_match; IPv6 ip6_route_del
    // none), so a request without them matches the listed route as Go's full set does. NetProxy
    // @dfa0788 deletes no routes itself (its worker only watches them), so it gives no other rule.
    if replace && route.mtu > 0 {
        let mut metrics = Attr::leaf(RTA_METRICS, Vec::new());
        metrics.children.push(Attr::leaf(RTAX_MTU, (route.mtu as u32).to_ne_bytes()));
        attrs.push(metrics);
    }
    let flags = x.flags | if route.onlink { RTNH_F_ONLINK } else { 0 };
    msg[8..12].copy_from_slice(&flags.to_ne_bytes());
    msg[6] = x.scope;
    msg[0] = family.map_or(0, af);
    let mut body = msg.to_vec();
    for a in &attrs {
        a.serialize(&mut body);
    }
    push_attr(&mut body, RTA_OIF, &(route.link_index as u32).to_ne_bytes());
    Ok(if replace {
        NlRequest { msg_type: RTM_NEWROUTE, flags: NLM_F_REQUEST | NLM_F_CREATE | NLM_F_REPLACE | NLM_F_ACK, body }
    } else {
        NlRequest { msg_type: RTM_DELROUTE, flags: NLM_F_REQUEST | NLM_F_ACK, body }
    })
}

/// DK12: the dump request of `RouteListFiltered(family, filter, …)`: rtmsg family, the filter's
/// table in the header, RTA_OIF for a filter link index.
pub fn route_dump_request(family: Family, table: u32, link_index: i32) -> NlRequest {
    let mut body = vec![0u8; RTMSG_LEN];
    body[0] = af(family);
    if table > 0 && table < 256 {
        body[4] = table as u8;
    }
    if table >= 256 {
        push_attr(&mut body, RTA_TABLE, &table.to_ne_bytes());
    }
    if link_index > 0 {
        push_attr(&mut body, RTA_OIF, &(link_index as u32).to_ne_bytes());
    }
    NlRequest { msg_type: RTM_GETROUTE, flags: NLM_F_REQUEST | NLM_F_DUMP, body }
}

/// DK12: `deserializeRoute` into the fields [`DeliveryRoute`] keeps.
pub fn parse_delivery_route(m: &[u8], asked: Family) -> Result<DeliveryRoute, KernelError> {
    if m.len() < RTMSG_LEN {
        return Err(malformed(Malformed::GoPanic("slice bounds out of range")));
    }
    let attrs = parse_route_attr(GoBytes::new(&m[RTMSG_LEN..])).map_err(malformed)?;
    let flags = u32::from_ne_bytes(m[8..12].try_into().unwrap());
    let family = match m[0] as i32 {
        libc::AF_INET => Family::V4,
        libc::AF_INET6 => Family::V6,
        _ => asked,
    };
    let mut route = DeliveryRoute {
        family,
        link_index: 0,
        dst: None,
        gateway: None,
        table: m[4] as u32,
        unicast: m[7] == RTN_UNICAST,
        onlink: flags & RTNH_F_ONLINK != 0,
        mtu: 0,
        extra: RouteExtra {
            protocol: m[5],
            scope: m[6],
            route_type: m[7],
            tos: m[3],
            flags: flags & !RTNH_F_ONLINK,
            ..Default::default()
        },
    };
    for (t, v) in &attrs {
        let v = v.bytes();
        match *t {
            RTA_GATEWAY => route.gateway = ip_from(v),
            RTA_PREFSRC => route.extra.src = ip_from(v).map(|ip| (ip, m[2])),
            RTA_DST => route.dst = ip_from(v).map(|ip| (ip, m[1])),
            RTA_OIF => route.link_index = u32_at(v)? as i32,
            RTA_PRIORITY => route.extra.priority = u32_at(v)?,
            RTA_FLOW => route.extra.realm = u32_at(v)?,
            RTA_TABLE => route.table = u32_at(v)?,
            RTA_METRICS => {
                for (mt, mv) in parse_route_attr(GoBytes::new(v)).map_err(malformed)? {
                    if mt == RTAX_MTU {
                        route.mtu = u32_at(mv.bytes())? as i32;
                    }
                }
            }
            _ => {}
        }
    }
    Ok(route)
}

/// DK12: `RouteListFiltered` over the dump's payloads with a table (0 = any) and link index
/// (0 = any) filter.
pub fn parse_route_list(
    payloads: &[Vec<u8>],
    asked: Family,
    table: u32,
    link_index: i32,
) -> Result<Vec<DeliveryRoute>, KernelError> {
    let mut out = Vec::new();
    for m in payloads {
        if m.len() >= RTMSG_LEN && u32::from_ne_bytes(m[8..12].try_into().unwrap()) & RTM_F_CLONED != 0 {
            continue;
        }
        let route = parse_delivery_route(m, asked)?;
        if table != 0 && route.table != table {
            continue;
        }
        if link_index != 0 && route.link_index != link_index {
            continue;
        }
        out.push(route);
    }
    Ok(out)
}

fn not_found(e: &KernelError) -> bool {
    matches!(e.errno, Some(libc::ENOENT | libc::ENODEV))
}

/// DK8 in the calling thread's namespace.
pub fn addr_list(index: i32, family: Family) -> Result<Vec<LinkAddress>, KernelError> {
    parse_addr_list(&send(&addr_list_request(family), RTM_NEWADDR)?, index, family)
}

/// DK9 in the calling thread's namespace, over core's `netlinkDump` (strict check, retried while
/// NLM_F_DUMP_INTR, core:77-87): an interrupted attempt's addresses are dropped (`begin`).
pub fn interface_addresses(index: i32, family: Family) -> Result<Vec<LinkAddress>, KernelError> {
    let header = interface_addresses_header(index, family);
    let collected = std::cell::RefCell::new(Vec::new());
    let r = netlink_dump::netlink_dump(
        RTM_GETADDR,
        &header,
        &[],
        || collected.borrow_mut().clear(),
        |m| {
            collected.borrow_mut().extend(interface_address(m, index, family));
            true
        },
    );
    match r {
        Ok(()) => Ok(collected.into_inner()),
        Err(e) if index != 0 && e.errno == Some(libc::ENODEV) => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

/// DK7 in the calling thread's namespace.
pub fn addr_change(index: i32, address: LinkAddress, add: bool) -> Result<(), KernelError> {
    send(&addr_request(index, address, add), 0).map(|_| ())
}

/// DK10 in the calling thread's namespace.
pub fn neigh_list(index: i32, family: Family) -> Result<Vec<Neighbor>, KernelError> {
    let payloads = send(&neigh_dump_request(index, family), RTM_NEWNEIGH)?;
    Ok(parse_neigh_list_with(&payloads, index, family, |link| core_ebpf_probe::tc::link_encap_type_by_index(link).ok()))
}

/// DK10 in the calling thread's namespace.
pub fn neigh_set(neighbor: &Neighbor) -> Result<(), KernelError> {
    send(&neigh_set_request(neighbor), 0).map(|_| ())
}

/// DK11 in the calling thread's namespace.
pub fn route_change(route: &DeliveryRoute, replace: bool) -> Result<(), KernelError> {
    send(&route_request(route, replace)?, 0).map(|_| ())
}

/// DK12: `RouteListFiltered(family, {Table: main}, RT_FILTER_TABLE)` in the calling thread's
/// namespace.
pub fn route_list_main(family: Family) -> Result<Vec<DeliveryRoute>, KernelError> {
    let main = RT_TABLE_MAIN as u32;
    parse_route_list(&send(&route_dump_request(family, main, 0), 0)?, family, main, 0)
}

/// DK12: `core.ListInterfaceRoutes(family, index)` in the calling thread's namespace, on a
/// strict-checking handle (core:401-412 `SetStrictCheck(true)`): the kernel picks the interface's
/// routes, the same filter still runs here for a kernel without strict checking.
pub fn interface_routes(index: i32, family: Family) -> Result<Vec<DeliveryRoute>, KernelError> {
    let request = route_dump_request(family, 0, index);
    let sent = execute_strict(request.msg_type, request.flags, &request.body, &[], 0)
        .map(|m| m.into_iter().map(|(_, p)| p).collect::<Vec<_>>())
        .map_err(nl_err);
    let payloads = match sent {
        Err(e) if not_found(&e) => return Ok(Vec::new()),
        r => r?,
    };
    let mut routes = parse_route_list(&payloads, family, 0, index)?;
    // the family read back is the message's; `Family == 0 || Family == family` (core:418-423)
    routes.retain(|r| r.family == family);
    Ok(routes)
}

#[cfg(test)]
#[path = "delivery_netlink_tests.rs"]
mod tests;
