//! The host's default interface, looked up by the listener itself.
//!
//! sing-box `protocol/ebpf/interface_events.go::startTCInterfaceMonitor` reads the default interface
//! from the core's monitor when there is one and otherwise creates its own
//! (`tun.NewDefaultInterfaceMonitor`, "defaultInterfaceOwned"). concord's extension API has no such
//! monitor, so the eBPF listener always takes the owned path; this module is the lookup of that
//! monitor, ported from reF1nd/sing-tun @ 561a769:
//!
//! - `monitor_android.go::checkUpdate`: the first rule (IPv4, then IPv6) with fwmark mask `0xffff`
//!   names the default network's table (a VPN's `0x20000` UID-range rule is skipped: sing-box's
//!   `overrideAndroidVPN` is off); the first route of that table is the default interface.
//! - `monitor_linux_default.go::checkDefaultRoute`: the first unicast route of the main table with no
//!   destination (or its first live multipath next hop).
//!
//! The core runs as a static musl binary on Android, so the Android variant is chosen at run time
//! ([`is_android`]) instead of by build tag. A name of a socket_assign delivery pair
//! (sing-ebpf `runtime.IsTCDeliveryInterface`) is never reported (`hostDefaultInterfaceName`).

use crate::netlink::{attributes, request_datagrams, request_messages, NlError};

const NLM_F_REQUEST: u16 = 1;
const NLM_F_DUMP: u16 = 0x300;
const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const RTM_NEWROUTE: u16 = 24;
const RTM_GETROUTE: u16 = 26;
const RTM_NEWRULE: u16 = 32;
const RTM_GETRULE: u16 = 34;
const IFLA_IFNAME: u16 = 3;
const IFINFOMSG_LEN: usize = 16;
const RTMSG_LEN: usize = 12;
const FIB_RULE_HDR_LEN: usize = 12;
const RTA_DST: u16 = 1;
const RTA_IIF: u16 = 3;
const RTA_OIF: u16 = 4;
const RTA_PRIORITY: u16 = 6;
const RTA_METRICS: u16 = 8;
const RTA_MULTIPATH: u16 = 9;
const RTA_FLOW: u16 = 11;
const RTA_TABLE: u16 = 15;
const RTA_VIA: u16 = 18;
const RTA_NEWDST: u16 = 19;
const RTA_ENCAP_TYPE: u16 = 21;
const RTA_ENCAP: u16 = 22;
/// linux/rtnetlink.h RTAX_*: the metrics deserializeRoute reads as u32 (all but RTAX_CC_ALGO, 16).
const RTAX_U32: [u16; 15] = [2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 17];
/// RTAX_CC_ALGO: the congestion control name, read as a NUL-terminated string.
const RTAX_CC_ALGO: u16 = 16;
/// linux/fib_rules.h (sagernet/netlink @b006b90 nl/syscall.go:5-30).
const FRA_IIFNAME: u16 = 3;
const FRA_GOTO: u16 = 4;
const FRA_PRIORITY: u16 = 6;
const FRA_FWMARK: u16 = 10;
const FRA_FLOW: u16 = 11;
const FRA_TUN_ID: u16 = 12;
const FRA_SUPPRESS_IFGROUP: u16 = 13;
const FRA_SUPPRESS_PREFIXLEN: u16 = 14;
const FRA_TABLE: u16 = 15;
const FRA_FWMASK: u16 = 16;
const FRA_OIFNAME: u16 = 17;
const FRA_UID_RANGE: u16 = 20;
const FRA_IP_PROTO: u16 = 22;
const FRA_SPORT_RANGE: u16 = 23;
const FRA_DPORT_RANGE: u16 = 24;
const AF_MPLS: u8 = 28;
const RTN_UNICAST: u8 = 1;
const RTM_F_CLONED: u32 = 0x200;
const RTNH_F_DEAD: u8 = 1;
const RTNH_LEN: usize = 8;
/// linux/rtnetlink.h `RT_TABLE_MAIN`.
pub const RT_TABLE_MAIN: u32 = 254;

/// Android's default-network rule: `fwmark 0x0/0xffff iif lo lookup <table>` (netd).
const ANDROID_DEFAULT_MASK: u32 = 0xffff;
/// A VPN's UID-range rule (netd's explicit-network mark bit).
const ANDROID_VPN_MASK: u32 = 0x20000;

/// sing-ebpf `runtime/tc_delivery.go`: `tcRedirectNamePrefix`, `tcDeliveryNameSuffixLength`.
const TC_DELIVERY_PREFIX: &str = "sbt";
const TC_DELIVERY_SUFFIX_LEN: usize = 8;

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// The fields of one RTM_NEWRULE the lookup reads.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuleEntry {
    /// `Rule.Table`: `FRA_TABLE`, `-1` without one (netlink rule.go:50-60 `NewRule`).
    pub table: i64,
    pub fwmask: u32,
    pub uid_range: bool,
}

/// The fields of one RTM_NEWROUTE the lookup reads.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RouteEntry {
    pub table: u32,
    pub route_type: u8,
    pub cloned: bool,
    pub has_dst: bool,
    pub link_index: u32,
    /// (ifindex, rtnh_flags) of each `RTA_MULTIPATH` next hop.
    pub multipath: Vec<(u32, u8)>,
}

/// Why a rule or route dump failed to decode (docs/open-questions.md Q-J).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Malformed {
    /// `ParseRouteAttr`'s `unix.EINVAL` (nl/nl_linux.go:914-918).
    Einval,
    /// An error deserializeRoute returns, with Go's text ("lack of bytes", "decoding failed: ...").
    Text(String),
    /// Where Go panics (a slice past its capacity, a nil `Destination`): the core process dies.
    /// Decision Q-J: the dump fails instead, so the check logs "check interface", keeps the old
    /// default and re-checks a second later.
    GoPanic(&'static str),
}

impl Malformed {
    fn into_nl(self) -> NlError {
        match self {
            Malformed::Einval => NlError { errno: Some(libc::EINVAL), message: "invalid argument".into() },
            Malformed::Text(message) => NlError { errno: None, message },
            Malformed::GoPanic(what) => NlError { errno: None, message: format!("malformed netlink message: {what}") },
        }
    }
}

/// A Go byte slice into one receive buffer: `len` bytes from `start`, its capacity running to the
/// buffer's end. syscall.ParseNetlinkMessage slices each message's `Data` out of one copy of the
/// datagram (nl/nl_linux.go:808-810), so Go's `v[0:4]` on a short value reads the bytes after it
/// and only panics past the datagram.
#[derive(Clone, Copy, Debug)]
pub struct GoBytes<'a> {
    buf: &'a [u8],
    start: usize,
    len: usize,
}

impl<'a> GoBytes<'a> {
    /// The whole buffer as a slice.
    pub fn new(buf: &'a [u8]) -> Self {
        GoBytes { buf, start: 0, len: buf.len() }
    }
    /// `len` bytes from `start` of `buf` (capacity to the end of `buf`).
    pub fn within(buf: &'a [u8], start: usize, len: usize) -> Self {
        debug_assert!(start + len <= buf.len());
        GoBytes { buf, start, len }
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn bytes(&self) -> &'a [u8] {
        &self.buf[self.start..self.start + self.len]
    }
    fn cap(&self) -> usize {
        self.buf.len() - self.start
    }
    /// Go `s[lo:hi]`: `hi` may pass `len` up to `cap`; past `cap` or `lo > hi` panics.
    fn slice(&self, lo: usize, hi: usize, what: &'static str) -> Result<GoBytes<'a>, Malformed> {
        if lo > hi || hi > self.cap() {
            return Err(Malformed::GoPanic(what));
        }
        Ok(GoBytes { buf: self.buf, start: self.start + lo, len: hi - lo })
    }
    /// Go `s[lo:]`: `lo` past `len` panics.
    fn from(&self, lo: usize, what: &'static str) -> Result<GoBytes<'a>, Malformed> {
        if lo > self.len {
            return Err(Malformed::GoPanic(what));
        }
        Ok(GoBytes { buf: self.buf, start: self.start + lo, len: self.len - lo })
    }
    /// `native.Uint32(v[0:4])`.
    fn u32(&self, what: &'static str) -> Result<u32, Malformed> {
        Ok(u32::from_ne_bytes(self.slice(0, 4, what)?.bytes().try_into().unwrap()))
    }
    /// `native.Uint16(v[lo:lo+2])`.
    fn u16_at(&self, lo: usize, what: &'static str) -> Result<u16, Malformed> {
        Ok(u16::from_ne_bytes(self.slice(lo, lo + 2, what)?.bytes().try_into().unwrap()))
    }
}

/// sagernet/netlink @b006b90 `nl.ParseRouteAttr` (nl/nl_linux.go:900-920): attributes while 4 bytes
/// are left; a length below 4 or past what is left is `EINVAL`; the next attribute starts at the
/// 4-aligned length, and Go's `b = b[alen:]` panics when that passes the end (an unaligned last
/// attribute). The type is not masked (NLA_F_* flags make it match nothing).
pub fn parse_route_attr(b: GoBytes<'_>) -> Result<Vec<(u16, GoBytes<'_>)>, Malformed> {
    let mut b = b;
    let mut out = Vec::new();
    while b.len() >= 4 {
        let head = b.bytes();
        let len = u16::from_ne_bytes([head[0], head[1]]) as usize;
        let t = u16::from_ne_bytes([head[2], head[3]]);
        if len < 4 || len > b.len() {
            return Err(Malformed::Einval);
        }
        out.push((t, b.slice(4, len, "attribute value")?));
        b = b.from(align4(len), "attribute padding past the message")?;
    }
    Ok(out)
}

/// netlink route_linux.go:629-645 `(*Via).Decode`.
fn via_decode(v: GoBytes<'_>) -> Result<(), Malformed> {
    if v.len() < 6 {
        return Err(Malformed::Text(format!("decoding failed: buffer too small ({} bytes)", v.len())));
    }
    match v.u16_at(0, "RTA_VIA family")? as i32 {
        libc::AF_INET => Ok(()),
        libc::AF_INET6 if v.len() < 18 => {
            Err(Malformed::Text(format!("decoding failed: buffer too small ({} bytes)", v.len())))
        }
        libc::AF_INET6 => Ok(()),
        family => Err(Malformed::Text(format!("decoding failed: address family {family} unknown"))),
    }
}

/// `encapType.Value[0:2]` when both `RTA_ENCAP` and `RTA_ENCAP_TYPE` are non-empty
/// (route_linux.go:1212-1213, :1293-1294). The MPLS/SEG6/SEG6_LOCAL/BPF decoders that follow are
/// not ported (docs/open-questions.md Q-J).
fn encap_type(encap: Option<GoBytes<'_>>, encap_type: Option<GoBytes<'_>>) -> Result<(), Malformed> {
    if let (Some(e), Some(t)) = (encap, encap_type) {
        if !e.is_empty() && !t.is_empty() {
            t.u16_at(0, "RTA_ENCAP_TYPE value")?;
        }
    }
    Ok(())
}

/// route_linux.go:1162-1234: the next hops of `RTA_MULTIPATH`, in Go's order of checks.
fn parse_multipath(family: u8, value: GoBytes<'_>, out: &mut Vec<(u32, u8)>) -> Result<(), Malformed> {
    let mut rest = value;
    while !rest.is_empty() {
        // :1163-1170: rtnexthop is 8 bytes; its length may not pass what is left
        if rest.len() < RTNH_LEN {
            return Err(Malformed::Text("lack of bytes".into()));
        }
        let b = rest.bytes();
        let len = u16::from_ne_bytes([b[0], b[1]]) as usize;
        let flags = b[2];
        let ifindex = u32::from_ne_bytes([b[4], b[5], b[6], b[7]]);
        if rest.len() < len {
            return Err(Malformed::Text("lack of bytes".into()));
        }
        // :1180 `value[8:Len]`: a length below 8 panics
        let nested = rest.slice(RTNH_LEN, len, "rtnexthop shorter than its header")?;
        let (mut encap, mut etype) = (None, None);
        for (t, v) in parse_route_attr(nested)? {
            match t {
                RTA_NEWDST if family != AF_MPLS => return Err(Malformed::GoPanic("RTA_NEWDST without MPLS")),
                RTA_VIA => via_decode(v)?,
                RTA_ENCAP_TYPE => etype = Some(v),
                RTA_ENCAP => encap = Some(v),
                _ => {}
            }
        }
        encap_type(encap, etype)?;
        out.push((ifindex, flags));
        // :1224 `value[Len:]`: the next hop follows at the unaligned length
        rest = rest.from(len, "rtnexthop")?;
    }
    Ok(())
}

/// One RTM_NEWRULE of `RuleListFiltered(family, nil, 0)` (rule_linux.go:213-276): the rtmsg is read
/// first (`msgs[i][12:]` panics on a shorter payload), an attribute error fails the whole list, and
/// each attribute read like Go's `Value[0:n]`.
pub fn parse_rule_message(m: GoBytes<'_>) -> Result<RuleEntry, Malformed> {
    m.slice(0, FIB_RULE_HDR_LEN, "rtmsg past the datagram")?;
    let attrs = parse_route_attr(m.from(FIB_RULE_HDR_LEN, "rule shorter than rtmsg")?)?;
    let mut rule = RuleEntry { table: -1, ..Default::default() };
    for (t, v) in attrs {
        match t {
            FRA_TABLE => rule.table = v.u32("FRA_TABLE")? as i64,
            FRA_FWMASK => rule.fwmask = v.u32("FRA_FWMASK")?,
            FRA_UID_RANGE => {
                v.slice(0, 8, "FRA_UID_RANGE")?;
                rule.uid_range = true;
            }
            FRA_FWMARK | FRA_SUPPRESS_PREFIXLEN | FRA_SUPPRESS_IFGROUP | FRA_FLOW | FRA_GOTO | FRA_PRIORITY => {
                v.u32("rule u32 attribute")?;
            }
            FRA_TUN_ID => {
                v.slice(0, 8, "FRA_TUN_ID")?;
            }
            FRA_SPORT_RANGE | FRA_DPORT_RANGE => {
                v.slice(0, 4, "rule port range")?;
            }
            FRA_IIFNAME | FRA_OIFNAME if v.is_empty() => return Err(Malformed::GoPanic("empty rule interface name")),
            FRA_IP_PROTO if v.is_empty() => return Err(Malformed::GoPanic("empty FRA_IP_PROTO")),
            _ => {}
        }
    }
    Ok(rule)
}

/// [`parse_rule_message`] over a lone payload (capacity = the payload).
pub fn parse_rule(payload: &[u8]) -> Option<RuleEntry> {
    parse_rule_message(GoBytes::new(payload)).ok()
}

/// One RTM_NEWROUTE of `RouteListFiltered(FAMILY_ALL, {Table}, RT_FILTER_TABLE)`
/// (route_linux.go:1060-1075 then `deserializeRoute` :1115-1310). `Ok(None)`: a cloned route,
/// passed over on the rtmsg alone before any attribute is parsed (:1061-1064). With the table
/// filter no other route is passed over before decoding (:1065-1070), so any malformed one fails
/// the whole list (:1071-1074).
pub fn parse_route_message(m: GoBytes<'_>) -> Result<Option<RouteEntry>, Malformed> {
    // nl.DeserializeRtMsg reads the 12-byte rtmsg through the slice's capacity
    let hdr = m.slice(0, RTMSG_LEN, "rtmsg past the datagram")?.bytes();
    let family = hdr[0];
    if u32::from_ne_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) & RTM_F_CLONED != 0 {
        return Ok(None);
    }
    let attrs = parse_route_attr(m.from(RTMSG_LEN, "route shorter than rtmsg")?)?;
    let mut route = RouteEntry { table: hdr[4] as u32, route_type: hdr[7], ..Default::default() };
    let (mut encap, mut etype) = (None, None);
    for (t, v) in attrs {
        match t {
            RTA_DST => route.has_dst = true,
            RTA_OIF => route.link_index = v.u32("RTA_OIF")?,
            RTA_IIF | RTA_PRIORITY | RTA_FLOW => {
                v.u32("route u32 attribute")?;
            }
            RTA_TABLE => route.table = v.u32("RTA_TABLE")?,
            RTA_MULTIPATH => parse_multipath(family, v, &mut route.multipath)?,
            RTA_NEWDST if family != AF_MPLS => return Err(Malformed::GoPanic("RTA_NEWDST without MPLS")),
            RTA_VIA => via_decode(v)?,
            RTA_ENCAP_TYPE => etype = Some(v),
            RTA_ENCAP => encap = Some(v),
            RTA_METRICS => {
                for (mt, mv) in parse_route_attr(v)? {
                    if RTAX_U32.contains(&mt) {
                        mv.u32("route metric")?;
                    } else if mt == RTAX_CC_ALGO && !mv.bytes().contains(&0) {
                        // route_linux.go:1291-1292 nl.BytesToString (nl/nl_linux.go:870-873):
                        // `b[:bytes.Index(b, {0})]` panics on a value without a NUL
                        return Err(Malformed::GoPanic("RTAX_CC_ALGO without a NUL"));
                    }
                }
            }
            _ => {}
        }
    }
    encap_type(encap, etype)?;
    Ok(Some(route))
}

/// [`parse_route_message`] over a lone payload (capacity = the payload); a cloned route comes back
/// with `cloned` set. For tests and callers without the datagram.
pub fn parse_route_entry(payload: &[u8]) -> Option<RouteEntry> {
    let m = GoBytes::new(payload);
    match parse_route_message(m) {
        Ok(Some(route)) => Some(route),
        Ok(None) => {
            Some(RouteEntry { table: payload[4] as u32, route_type: payload[7], cloned: true, ..Default::default() })
        }
        Err(_) => None,
    }
}

/// monitor_android.go: the table of the first `0xffff`-mask rule; 0x20000 UID-range (VPN) rules are
/// passed over (overrideAndroidVPN off). `None` is sing-tun's `ErrNoRoute`.
pub fn android_default_table(rules: &[RuleEntry]) -> Option<i64> {
    rules
        .iter()
        .filter(|r| !(r.fwmask == ANDROID_VPN_MASK && r.uid_range))
        .find(|r| r.fwmask == ANDROID_DEFAULT_MASK)
        .map(|r| r.table)
        .filter(|&t| t != 0)
}

/// monitor_android.go: the first route of the default table (`routes[0].LinkIndex`; RouteListFiltered
/// drops cloned routes and those of other tables). `None` is "no route in default table"
/// (`ErrNoRoute`). A first route without an output interface gives `Some(0)`: like Go's
/// `LinkByIndex(0)` (monitor_android.go:48-51) the name lookup then fails, so the monitor logs
/// "check interface", re-checks a second later and keeps the previous default (review D2).
pub fn android_default_link(routes: &[RouteEntry], table: i64) -> Option<u32> {
    routes.iter().filter(|r| !r.cloned && r.table as i64 == table).map(|r| r.link_index).next()
}

/// monitor_linux_default.go::checkDefaultRoute: the first unicast destination-less route of the main
/// table, or the first next hop of a multipath one that is not dead.
pub fn main_default_link(routes: &[RouteEntry]) -> Option<u32> {
    for r in routes.iter().filter(|r| !r.cloned && r.table == RT_TABLE_MAIN) {
        if r.has_dst || r.route_type != RTN_UNICAST {
            continue;
        }
        let index = if r.multipath.is_empty() {
            r.link_index
        } else {
            r.multipath.iter().find(|(_, flags)| flags & RTNH_F_DEAD == 0).map_or(0, |(i, _)| *i)
        };
        if index != 0 {
            return Some(index);
        }
    }
    None
}

/// sing-ebpf `runtime.IsTCDeliveryInterface`: the host end of a socket_assign delivery pair.
pub fn is_tc_delivery_interface(name: &str) -> bool {
    name.strip_prefix(TC_DELIVERY_PREFIX)
        .is_some_and(|s| s.len() == TC_DELIVERY_SUFFIX_LEN && s.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')))
}

/// sing-box `interface_events.go::hostDefaultInterfaceName`.
pub fn host_default_interface_name(name: &str) -> &str {
    if is_tc_delivery_interface(name) {
        ""
    } else {
        name
    }
}

/// Whether the core runs on Android (sing-tun's `android` build tag; the core is a linux-musl binary).
pub fn is_android() -> bool {
    std::path::Path::new("/system/build.prop").exists()
}

fn dump(msg_type: u16, reply: u16, fixed: &[u8]) -> Result<Vec<Vec<u8>>, NlError> {
    Ok(request_messages(msg_type, NLM_F_REQUEST | NLM_F_DUMP, fixed, &[])?
        .into_iter()
        .filter(|(t, _)| *t == reply)
        .map(|(_, p)| p)
        .collect())
}

/// A dump whose `reply` messages are decoded straight out of each received datagram, so a value
/// read past its attribute sees the datagram's following bytes as Go's does (Q-J). Framing is
/// [`crate::netlink::parse_messages`]'s; the first decode error ends the dump with that error
/// (route_linux.go:1071-1074 `parseErr`, rule_linux.go:215-218).
fn dump_decoded<T>(
    msg_type: u16,
    reply: u16,
    fixed: &[u8],
    mut decode: impl FnMut(GoBytes<'_>) -> Result<Option<T>, Malformed>,
) -> Result<Vec<T>, NlError> {
    let mut out = Vec::new();
    let mut failed = None;
    request_datagrams(msg_type, NLM_F_REQUEST | NLM_F_DUMP, fixed, &[], |buf| {
        decode_datagram(buf, reply, &mut out, &mut failed, &mut decode)
    })?;
    match failed {
        Some(e) => Err(e.into_nl()),
        None => Ok(out),
    }
}

/// One received datagram of [`dump_decoded`]: its `reply` messages decoded in order; the first
/// decode error is kept in `failed` and ends the dump. `Ok(true)` once the dump is over.
fn decode_datagram<T>(
    buf: &[u8],
    reply: u16,
    out: &mut Vec<T>,
    failed: &mut Option<Malformed>,
    decode: &mut impl FnMut(GoBytes<'_>) -> Result<Option<T>, Malformed>,
) -> Result<bool, NlError> {
    let (done, messages) = split_datagram(buf)?;
    for (t, start, end) in messages {
        if t != reply {
            continue;
        }
        match decode(GoBytes::within(buf, start, end - start)) {
            Ok(Some(v)) => out.push(v),
            Ok(None) => {}
            Err(e) => {
                *failed = Some(e);
                return Ok(true);
            }
        }
    }
    Ok(done)
}

/// [`dump_decoded`] over datagrams already received (in order), for the Q-J differential test
/// (probe/tests/goref_qj.rs): the same framing, filtering and decoding, no socket. Datagrams after
/// the dump ended are not read.
pub fn decode_dump<T>(
    datagrams: &[Vec<u8>],
    reply: u16,
    mut decode: impl FnMut(GoBytes<'_>) -> Result<Option<T>, Malformed>,
) -> Result<Vec<T>, NlError> {
    let mut out = Vec::new();
    let mut failed = None;
    for buf in datagrams {
        if decode_datagram(buf, reply, &mut out, &mut failed, &mut decode)? {
            break;
        }
    }
    match failed {
        Some(e) => Err(e.into_nl()),
        None => Ok(out),
    }
}

/// The (type, payload start, payload end) of each message of one dump datagram, and whether
/// NLMSG_DONE was seen: [`crate::netlink::parse_messages`] with offsets instead of copies.
fn split_datagram(buf: &[u8]) -> Result<(bool, Vec<(u16, usize, usize)>), NlError> {
    const NLMSG_HDRLEN: usize = 16;
    const NLMSG_ERROR: u16 = 2;
    const NLMSG_DONE: u16 = 3;
    let mut off = 0;
    let mut done = false;
    let mut out = Vec::new();
    while off + NLMSG_HDRLEN <= buf.len() {
        let len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
        let t = u16::from_ne_bytes(buf[off + 4..off + 6].try_into().unwrap());
        if len < NLMSG_HDRLEN || off + len > buf.len() {
            return Err(NlError { errno: None, message: "netlink message truncated".into() });
        }
        let (start, end) = (off + NLMSG_HDRLEN, off + len);
        match t {
            NLMSG_DONE => return Ok((true, out)),
            NLMSG_ERROR => {
                let code = buf[start..end].get(..4).map(|b| i32::from_ne_bytes(b.try_into().unwrap())).unwrap_or(0);
                if code != 0 {
                    return Err(NlError { errno: Some(-code), message: crate::bpf::errno_text(-code) });
                }
                done = true;
            }
            _ => out.push((t, start, end)),
        }
        off += align4(len);
    }
    Ok((done, out))
}

/// netlink `RuleList(FAMILY_ALL)`: IPv4 rules, then IPv6.
pub fn rule_list() -> Result<Vec<RuleEntry>, NlError> {
    let mut out = Vec::new();
    for family in [libc::AF_INET, libc::AF_INET6] {
        let mut fixed = [0u8; FIB_RULE_HDR_LEN];
        fixed[0] = family as u8;
        out.extend(dump_decoded(RTM_GETRULE, RTM_NEWRULE, &fixed, |m| parse_rule_message(m).map(Some))?);
    }
    Ok(out)
}

/// netlink `RouteListFiltered(FAMILY_ALL, {Table}, RT_FILTER_TABLE)`: every route of both families
/// but the cloned ones; the selection filters the table.
pub fn route_list() -> Result<Vec<RouteEntry>, NlError> {
    let mut out = Vec::new();
    for family in [libc::AF_INET, libc::AF_INET6] {
        let mut fixed = [0u8; RTMSG_LEN];
        fixed[0] = family as u8;
        out.extend(dump_decoded(RTM_GETROUTE, RTM_NEWROUTE, &fixed, parse_route_message)?);
    }
    Ok(out)
}

/// netlink `LinkByIndex(index)`: the link's (index, name) from the RTM_NEWLINK reply.
pub fn link_by_index(index: u32) -> Result<(u32, String), NlError> {
    let mut fixed = [0u8; IFINFOMSG_LEN];
    fixed[4..8].copy_from_slice(&(index as i32).to_ne_bytes());
    let messages = request_messages(RTM_GETLINK, NLM_F_REQUEST, &fixed, &[])?;
    messages
        .iter()
        .filter(|(t, _)| *t == RTM_NEWLINK)
        .find_map(|(_, p)| parse_link_name(p))
        .ok_or(NlError { errno: Some(libc::ENODEV), message: "Link not found".into() })
}

/// netlink `LinkByIndex(index).Attrs().Name`.
pub fn link_name(index: u32) -> Result<String, NlError> {
    link_by_index(index).map(|(_, name)| name)
}

/// The (ifi_index, IFLA_IFNAME) of one RTM_NEWLINK payload.
fn parse_link_name(payload: &[u8]) -> Option<(u32, String)> {
    let index = i32::from_ne_bytes(payload.get(4..8)?.try_into().ok()?) as u32;
    attributes(payload, IFINFOMSG_LEN).into_iter().find(|(t, _)| *t == IFLA_IFNAME).map(|(_, d)| {
        let end = d.iter().position(|&b| b == 0).unwrap_or(d.len());
        (index, String::from_utf8_lossy(&d[..end]).into_owned())
    })
}

/// sing `control.Interfaces()` on Linux (`net.Interfaces`, an RTM_GETLINK dump): each link's
/// (index, name). Addresses are not read (Go's `InterfaceFromNet` also dumps them; inferred
/// difference: only an address-dump failure would differ, docs/open-questions.md Q-D2).
pub fn interface_list() -> Result<Vec<(u32, String)>, NlError> {
    let fixed = [0u8; IFINFOMSG_LEN];
    Ok(dump(RTM_GETLINK, RTM_NEWLINK, &fixed)?.iter().filter_map(|p| parse_link_name(p)).collect())
}

/// sing `control.DefaultInterfaceFinder.lookup` (bind_finder_default.go:100-117) for `ByIndex`
/// (:96), over a freshly `load`ed list: concord keeps no finder cache, so the cached pass (:101-105)
/// and `postCheckUpdate`'s `interfaceFinder.Update()` (monitor_shared.go:96-101) have nothing to
/// read (inferred, docs/open-questions.md Q-D2). A load error is returned as is (:106-109); no
/// match is the `net.OpError` text of :116.
pub fn finder_by_index(
    index: u32,
    load: impl FnOnce() -> Result<Vec<(u32, String)>, String>,
) -> Result<(u32, String), String> {
    load()?.into_iter().find(|(i, _)| *i == index).ok_or_else(|| "route ip+net : no such network interface".to_string())
}

/// The netlink calls of one default-interface check, in the order sing-tun makes them.
pub trait DefaultRouteSource {
    /// `netlink.RuleList(FAMILY_ALL)`.
    fn rule_list(&mut self) -> Result<Vec<RuleEntry>, NlError>;
    /// `netlink.RouteListFiltered(FAMILY_ALL, {Table}, RT_FILTER_TABLE)` (the table is filtered by
    /// the selection functions).
    fn route_list(&mut self) -> Result<Vec<RouteEntry>, NlError>;
    /// `netlink.LinkByIndex(index)`: (Attrs().Index, Attrs().Name).
    fn link_by_index(&mut self, index: u32) -> Result<(u32, String), NlError>;
    /// `m.interfaceFinder.ByIndex(index)`: the interface the monitor stores.
    fn interface_by_index(&mut self, index: u32) -> Result<(u32, String), String>;
}

/// One default-interface check: sing-tun `monitor_android.go::checkUpdate` (Android) or
/// `monitor_linux_default.go::checkDefaultRoute`, up to the interface the monitor stores.
/// `Ok(None)` is `ErrNoRoute`; an `Err` carries Go's `E.Cause` text and makes `postCheckUpdate`
/// log "check interface: " and re-check a second later, keeping the previous default
/// (monitor_shared.go:109-111).
///
/// Android: rules are listed first (:9-12, "list rules"); without a default table the routes are
/// not listed (:35-37); then the table's routes (:39-42, "list routes"), an empty table being
/// `ErrNoRoute` (:44-45), `LinkByIndex(routes[0].LinkIndex)` (:48-52, "find link by index") and
/// `ByIndex(link.Attrs().Index)` (:54-57, "find updated interface: <name>").
pub fn check_default_interface(
    android: bool,
    src: &mut dyn DefaultRouteSource,
) -> Result<Option<(u32, String)>, String> {
    let index = if android {
        let rules = src.rule_list().map_err(|e| format!("list rules: {}", e.message))?;
        let Some(table) = android_default_table(&rules) else { return Ok(None) };
        let routes = src.route_list().map_err(|e| format!("list routes: {}", e.message))?;
        let Some(index) = android_default_link(&routes, table) else { return Ok(None) };
        index
    } else {
        // monitor_linux_default.go:19-37
        let routes = src.route_list().map_err(|e| format!("list routes: {}", e.message))?;
        let Some(index) = main_default_link(&routes) else { return Ok(None) };
        index
    };
    let (link_index, link_name) = src.link_by_index(index).map_err(|e| format!("find link by index: {}", e.message))?;
    let interface =
        src.interface_by_index(link_index).map_err(|e| format!("find updated interface: {link_name}: {e}"))?;
    Ok(Some(interface))
}

/// [`DefaultRouteSource`] over this host's rtnetlink.
pub struct SystemRoutes;

impl DefaultRouteSource for SystemRoutes {
    fn rule_list(&mut self) -> Result<Vec<RuleEntry>, NlError> {
        rule_list()
    }
    fn route_list(&mut self) -> Result<Vec<RouteEntry>, NlError> {
        route_list()
    }
    fn link_by_index(&mut self, index: u32) -> Result<(u32, String), NlError> {
        link_by_index(index)
    }
    fn interface_by_index(&mut self, index: u32) -> Result<(u32, String), String> {
        finder_by_index(index, || interface_list().map_err(|e| e.message))
    }
}

/// The owned monitor's lookup on this host: [`check_default_interface`] over [`SystemRoutes`].
pub fn system_default_interface(android: bool) -> Result<Option<(u32, String)>, String> {
    check_default_interface(android, &mut SystemRoutes)
}

/// The host's default interface name from one check (`hostDefaultInterfaceName`): empty when
/// there is no default route or it is a delivery pair's host end.
pub fn default_interface_name() -> Result<String, String> {
    let Some((_, name)) = system_default_interface(is_android())? else { return Ok(String::new()) };
    Ok(host_default_interface_name(&name).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attr(t: u16, data: &[u8]) -> Vec<u8> {
        let mut v = ((4 + data.len()) as u16).to_ne_bytes().to_vec();
        v.extend_from_slice(&t.to_ne_bytes());
        v.extend_from_slice(data);
        v.resize(align4(v.len()), 0);
        v
    }

    fn rule_payload(table: u32, mask: Option<u32>, uid: bool) -> Vec<u8> {
        let mut p = vec![libc::AF_INET as u8, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        p.extend(attr(FRA_TABLE, &table.to_ne_bytes()));
        if let Some(m) = mask {
            p.extend(attr(FRA_FWMASK, &m.to_ne_bytes()));
        }
        if uid {
            p.extend(attr(FRA_UID_RANGE, &[0u8; 8]));
        }
        p
    }

    fn route_payload(table: u32, rtype: u8, dst: bool, oif: Option<u32>, mp: &[(u32, u8)]) -> Vec<u8> {
        let mut p = vec![libc::AF_INET as u8, if dst { 24 } else { 0 }, 0, 0, 0, 3, 0, rtype, 0, 0, 0, 0];
        p.extend(attr(RTA_TABLE, &table.to_ne_bytes()));
        if dst {
            p.extend(attr(RTA_DST, &[10, 0, 0, 0]));
        }
        if let Some(o) = oif {
            p.extend(attr(RTA_OIF, &o.to_ne_bytes()));
        }
        if !mp.is_empty() {
            let mut hops = Vec::new();
            for (i, f) in mp {
                hops.extend_from_slice(&(RTNH_LEN as u16).to_ne_bytes());
                hops.push(*f);
                hops.push(0);
                hops.extend_from_slice(&i.to_ne_bytes());
            }
            p.extend(attr(RTA_MULTIPATH, &hops));
        }
        p
    }

    #[test]
    fn parses_rule_and_route_payloads() {
        let r = parse_rule(&rule_payload(1021, Some(0xffff), false)).unwrap();
        assert_eq!(r, RuleEntry { table: 1021, fwmask: 0xffff, uid_range: false });
        let r = parse_rule(&rule_payload(1050, Some(0x20000), true)).unwrap();
        assert!(r.uid_range);
        let route = parse_route_entry(&route_payload(254, 1, false, Some(7), &[])).unwrap();
        assert_eq!(route.table, 254);
        assert_eq!(route.link_index, 7);
        assert!(!route.has_dst);
        let route = parse_route_entry(&route_payload(254, 1, false, None, &[(3, 1), (4, 0)])).unwrap();
        assert_eq!(route.multipath, vec![(3, 1), (4, 0)]);
        assert!(parse_rule(&[0; 4]).is_none());
    }

    // ---- Q-J: malformed rule/route dumps, sagernet/netlink @b006b90 (lines below are that tree's) ----

    fn raw_attr(len: u16, t: u16, data: &[u8]) -> Vec<u8> {
        let mut v = len.to_ne_bytes().to_vec();
        v.extend_from_slice(&t.to_ne_bytes());
        v.extend_from_slice(data);
        v
    }

    fn rtmsg(flags: u32) -> Vec<u8> {
        let mut p = vec![libc::AF_INET as u8, 0, 0, 0, 254, 3, 0, RTN_UNICAST];
        p.extend_from_slice(&flags.to_ne_bytes());
        p
    }

    fn qroute(payload: &[u8]) -> Result<Option<RouteEntry>, Malformed> {
        parse_route_message(GoBytes::new(payload))
    }

    // nl/nl_linux.go:916-918: an attribute length below 4 is EINVAL for the whole list.
    #[test]
    fn qj_attribute_length_below_four_is_einval() {
        let mut p = rtmsg(0);
        p.extend(raw_attr(3, RTA_OIF, &[0; 4]));
        assert_eq!(qroute(&p), Err(Malformed::Einval));
        assert_eq!(Malformed::Einval.into_nl().message, "invalid argument");
    }

    // nl/nl_linux.go:916-918: an attribute length past what is left is EINVAL (not a truncated list).
    #[test]
    fn qj_attribute_length_past_the_message_is_einval() {
        let mut p = rtmsg(0);
        p.extend(attr(RTA_OIF, &7u32.to_ne_bytes()));
        p.extend(raw_attr(12, RTA_TABLE, &[0; 4]));
        assert_eq!(qroute(&p), Err(Malformed::Einval));
    }

    // nl/nl_linux.go:901 `for len(b) >= SizeofRtAttr`: fewer than 4 trailing bytes are ignored.
    #[test]
    fn qj_trailing_bytes_below_an_attribute_header_are_ignored() {
        let mut p = rtmsg(0);
        p.extend(attr(RTA_OIF, &7u32.to_ne_bytes()));
        p.extend([1, 2, 3]);
        assert_eq!(qroute(&p).unwrap().unwrap().link_index, 7);
    }

    // nl/nl_linux.go:909 `b = b[alen:]`: the last attribute's aligned length past the end panics in
    // Go (the slice's low bound is checked against len, not cap); decision Q-J: the dump fails.
    #[test]
    fn qj_unaligned_last_attribute_is_a_go_panic_not_a_read_past_the_end() {
        let mut p = rtmsg(0);
        p.extend(raw_attr(5, RTA_DST, &[10]));
        // more bytes in the datagram after the message do not help: Go still panics
        let mut datagram = p.clone();
        datagram.extend([0; 16]);
        assert_eq!(
            parse_route_message(GoBytes::within(&datagram, 0, p.len())),
            Err(Malformed::GoPanic("attribute padding past the message"))
        );
        assert!(parse_route_entry(&p).is_none());
        // aligned within the message it is fine
        let mut ok = rtmsg(0);
        ok.extend(raw_attr(5, RTA_DST, &[10, 0, 0, 0]));
        assert!(qroute(&ok).unwrap().unwrap().has_dst);
    }

    // route_linux.go:1061-1064: a cloned route is passed over on its rtmsg before the attributes are
    // parsed, so its malformed attributes fail nothing.
    #[test]
    fn qj_cloned_route_is_skipped_before_its_attributes() {
        let mut p = rtmsg(RTM_F_CLONED);
        p.extend(raw_attr(2, RTA_OIF, &[]));
        assert_eq!(qroute(&p), Ok(None));
    }

    // route_linux.go:1065-1074: with RT_FILTER_TABLE no other table is passed over before decoding;
    // a malformed route of any table fails the whole list.
    #[test]
    fn qj_other_table_route_still_fails_the_list() {
        let mut p = rtmsg(0);
        p[4] = 100;
        p.extend(raw_attr(3, RTA_PRIORITY, &[]));
        assert_eq!(qroute(&p), Err(Malformed::Einval));
    }

    // route_linux.go:1119 `m[msg.Len():]` and the rtmsg read: a payload shorter than 12 panics in Go.
    #[test]
    fn qj_route_shorter_than_rtmsg_is_a_go_panic() {
        assert_eq!(qroute(&[2, 0, 0, 0]), Err(Malformed::GoPanic("rtmsg past the datagram")));
        // the rtmsg read goes through the capacity; the m[12:] slice does not
        let datagram = rtmsg(0);
        assert_eq!(
            parse_route_message(GoBytes::within(&datagram, 0, 8)),
            Err(Malformed::GoPanic("route shorter than rtmsg"))
        );
    }

    // route_linux.go:1157 `attr.Value[0:4]` with nl_linux.go:808-810: a short RTA_OIF reads the bytes
    // after it in the same datagram (the slice's capacity) ...
    #[test]
    fn qj_short_oif_reads_the_following_datagram_bytes() {
        let mut p = rtmsg(0);
        p.extend(raw_attr(4, RTA_OIF, &[]));
        let mut datagram = p.clone();
        datagram.extend(9u32.to_ne_bytes());
        let r = parse_route_message(GoBytes::within(&datagram, 0, p.len())).unwrap().unwrap();
        assert_eq!(r.link_index, 9);
    }

    // ... and the padding and next attribute inside the message.
    #[test]
    fn qj_short_table_reads_its_padding_and_the_next_attribute() {
        let mut p = rtmsg(0);
        p.extend(raw_attr(6, RTA_TABLE, &[0x10, 0x20, 0x30, 0x40]));
        p.extend(attr(RTA_OIF, &3u32.to_ne_bytes()));
        let r = qroute(&p).unwrap().unwrap();
        assert_eq!(r.table, u32::from_ne_bytes([0x10, 0x20, 0x30, 0x40]));
        assert_eq!(r.link_index, 3);
    }

    // route_linux.go:1157: past the end of the datagram Go panics; decision Q-J: the dump fails.
    #[test]
    fn qj_short_oif_at_the_datagram_end_is_a_go_panic() {
        let mut p = rtmsg(0);
        p.extend(raw_attr(4, RTA_OIF, &[]));
        assert_eq!(qroute(&p), Err(Malformed::GoPanic("RTA_OIF")));
    }

    // route_linux.go:1158-1163: RTA_IIF/RTA_PRIORITY/RTA_FLOW are read the same way.
    #[test]
    fn qj_short_priority_at_the_datagram_end_is_a_go_panic() {
        let mut p = rtmsg(0);
        p.extend(raw_attr(4, RTA_PRIORITY, &[]));
        assert_eq!(qroute(&p), Err(Malformed::GoPanic("route u32 attribute")));
    }

    fn nexthop(len: u16, flags: u8, ifindex: u32, tail: &[u8]) -> Vec<u8> {
        let mut v = len.to_ne_bytes().to_vec();
        v.push(flags);
        v.push(0);
        v.extend_from_slice(&ifindex.to_ne_bytes());
        v.extend_from_slice(tail);
        v
    }

    // route_linux.go:1167-1170: fewer than 8 bytes left for a next hop is "lack of bytes".
    #[test]
    fn qj_multipath_short_next_hop_is_lack_of_bytes() {
        let mut p = rtmsg(0);
        let mut hops = nexthop(8, 0, 5, &[]);
        hops.extend([0; 4]);
        p.extend(attr(RTA_MULTIPATH, &hops));
        assert_eq!(qroute(&p), Err(Malformed::Text("lack of bytes".into())));
        assert_eq!(Malformed::Text("lack of bytes".into()).into_nl().message, "lack of bytes");
    }

    // route_linux.go:1172-1174: a next hop length past what is left is "lack of bytes".
    #[test]
    fn qj_multipath_next_hop_length_past_the_attribute_is_lack_of_bytes() {
        let mut p = rtmsg(0);
        p.extend(attr(RTA_MULTIPATH, &nexthop(16, 0, 5, &[])));
        assert_eq!(qroute(&p), Err(Malformed::Text("lack of bytes".into())));
    }

    // route_linux.go:1180 `value[8:Len]`: a next hop length below 8 panics in Go.
    #[test]
    fn qj_multipath_next_hop_length_below_header_is_a_go_panic() {
        let mut p = rtmsg(0);
        p.extend(attr(RTA_MULTIPATH, &nexthop(4, 0, 5, &[])));
        assert_eq!(qroute(&p), Err(Malformed::GoPanic("rtnexthop shorter than its header")));
    }

    // route_linux.go:1225 `value[Len:]`: the next hop follows at the unaligned length.
    #[test]
    fn qj_multipath_next_hops_follow_at_the_unaligned_length() {
        let mut p = rtmsg(0);
        // first hop: 8-byte header + 2 trailing bytes (too few for an attribute, ignored)
        let mut hops = nexthop(10, 0, 5, &[0xaa, 0xbb]);
        hops.extend(nexthop(8, RTNH_F_DEAD, 6, &[]));
        p.extend(attr(RTA_MULTIPATH, &hops));
        assert_eq!(qroute(&p).unwrap().unwrap().multipath, vec![(5, 0), (6, RTNH_F_DEAD)]);
    }

    // route_linux.go:1180-1183: a next hop's own attributes go through ParseRouteAttr (EINVAL).
    #[test]
    fn qj_multipath_nested_attribute_error_is_einval() {
        let mut p = rtmsg(0);
        p.extend(attr(RTA_MULTIPATH, &nexthop(12, 0, 5, &raw_attr(2, 5, &[]))));
        assert_eq!(qroute(&p), Err(Malformed::Einval));
    }

    // route_linux.go:1236-1244 (and :1189-1197 in a next hop): RTA_NEWDST outside AF_MPLS calls
    // Decode on a nil Destination, a Go panic.
    #[test]
    fn qj_newdst_outside_mpls_is_a_go_panic() {
        let mut p = rtmsg(0);
        p.extend(attr(RTA_NEWDST, &[0; 4]));
        assert_eq!(qroute(&p), Err(Malformed::GoPanic("RTA_NEWDST without MPLS")));
        let mut q = rtmsg(0);
        q.extend(attr(RTA_MULTIPATH, &nexthop(16, 0, 5, &attr(RTA_NEWDST, &[0; 4]))));
        assert_eq!(qroute(&q), Err(Malformed::GoPanic("RTA_NEWDST without MPLS")));
    }

    // route_linux.go:1246-1251 with :629-645 `(*Via).Decode`: its errors fail the list with Go's text.
    #[test]
    fn qj_via_decode_errors() {
        let via = |data: &[u8]| {
            let mut p = rtmsg(0);
            p.extend(attr(RTA_VIA, data));
            qroute(&p)
        };
        assert_eq!(via(&[2, 0, 1]), Err(Malformed::Text("decoding failed: buffer too small (3 bytes)".into())));
        let mut v6 = (libc::AF_INET6 as u16).to_ne_bytes().to_vec();
        v6.extend([0; 8]);
        assert_eq!(via(&v6), Err(Malformed::Text("decoding failed: buffer too small (10 bytes)".into())));
        let mut odd = 7u16.to_ne_bytes().to_vec();
        odd.extend([0; 4]);
        assert_eq!(via(&odd), Err(Malformed::Text("decoding failed: address family 7 unknown".into())));
        let mut v4 = (libc::AF_INET as u16).to_ne_bytes().to_vec();
        v4.extend([10, 0, 0, 1]);
        assert!(via(&v4).unwrap().is_some());
    }

    // route_linux.go:1256-1260: RTA_METRICS goes through ParseRouteAttr; :1262 metric Value[0:4].
    #[test]
    fn qj_metrics_errors() {
        let mut p = rtmsg(0);
        p.extend(attr(RTA_METRICS, &raw_attr(2, 2, &[])));
        assert_eq!(qroute(&p), Err(Malformed::Einval));
        let mut q = rtmsg(0);
        q.extend(attr(RTA_METRICS, &raw_attr(4, 2, &[])));
        assert_eq!(qroute(&q), Err(Malformed::GoPanic("route metric")));
        // RTAX_CC_ALGO (16) is a string cut at its first NUL (route_linux.go:1291-1292,
        // nl/nl_linux.go:870-873): found by the Q-J differential (probe/tests/goref_qj.rs)
        let mut r = rtmsg(0);
        r.extend(attr(RTA_METRICS, &raw_attr(12, 16, b"cubic\0\0\0")));
        assert!(qroute(&r).unwrap().is_some());
        let mut e = rtmsg(0);
        e.extend(attr(RTA_METRICS, &raw_attr(4, 16, &[])));
        assert_eq!(qroute(&e), Err(Malformed::GoPanic("RTAX_CC_ALGO without a NUL")));
        let mut n = rtmsg(0);
        n.extend(attr(RTA_METRICS, &raw_attr(8, 16, b"bbr2")));
        assert_eq!(qroute(&n), Err(Malformed::GoPanic("RTAX_CC_ALGO without a NUL")));
    }

    // route_linux.go:1300-1301: with both RTA_ENCAP and RTA_ENCAP_TYPE set, `encapType.Value[0:2]`.
    #[test]
    fn qj_encap_type_read_through_the_capacity() {
        let mut p = rtmsg(0);
        p.extend(attr(RTA_ENCAP, &[1, 2, 3, 4]));
        p.extend(raw_attr(5, RTA_ENCAP_TYPE, &[1]));
        // unaligned last attribute: ParseRouteAttr panics first
        assert_eq!(qroute(&p), Err(Malformed::GoPanic("attribute padding past the message")));
        let mut q = rtmsg(0);
        q.extend(raw_attr(5, RTA_ENCAP_TYPE, &[1, 0, 0, 0]));
        q.extend(attr(RTA_ENCAP, &[1, 2, 3, 4]));
        assert!(qroute(&q).unwrap().is_some());
    }

    fn qrule(payload: &[u8]) -> Result<RuleEntry, Malformed> {
        parse_rule_message(GoBytes::new(payload))
    }

    fn fib_hdr() -> Vec<u8> {
        vec![libc::AF_INET as u8, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]
    }

    // nl/syscall.go:5-30: FRA_FWMASK is 16 (11 is FRA_FLOW); netd's 0x0/0xffff rule must be read.
    #[test]
    fn qj_fwmask_is_attribute_16() {
        let mut p = fib_hdr();
        p.extend(attr(16, &0xffffu32.to_ne_bytes()));
        p.extend(attr(11, &0x1234u32.to_ne_bytes()));
        p.extend(attr(15, &1021u32.to_ne_bytes()));
        assert_eq!(qrule(&p).unwrap(), RuleEntry { table: 1021, fwmask: 0xffff, uid_range: false });
    }

    // rule_linux.go:214-218: an attribute error fails the whole rule list.
    #[test]
    fn qj_rule_attribute_error_is_einval() {
        let mut p = fib_hdr();
        p.extend(raw_attr(40, FRA_TABLE, &[0; 4]));
        assert_eq!(qrule(&p), Err(Malformed::Einval));
    }

    // rule.go:50-60 NewRule: without FRA_TABLE the table is -1 (not the header byte), so netd's
    // mask rule names table -1 and its route list is empty (monitor_android.go:35-46 ErrNoRoute).
    #[test]
    fn qj_rule_without_table_attribute_is_minus_one() {
        let mut p = fib_hdr();
        p[4] = 97;
        p.extend(attr(FRA_FWMASK, &0xffffu32.to_ne_bytes()));
        let r = qrule(&p).unwrap();
        assert_eq!(r.table, -1);
        assert_eq!(android_default_table(&[r]), Some(-1));
        let routes = vec![parse_route_entry(&route_payload(97, 1, false, Some(3), &[])).unwrap()];
        assert_eq!(android_default_link(&routes, -1), None);
    }

    // rule_linux.go:226-229, :242-245, :272-273: short values read through the capacity; past the
    // datagram Go panics.
    #[test]
    fn qj_rule_short_values() {
        let mut p = fib_hdr();
        p.extend(raw_attr(4, FRA_UID_RANGE, &[]));
        let mut datagram = p.clone();
        datagram.extend([0; 4]);
        // 4 datagram bytes follow the empty FRA_UID_RANGE: Value[0:8] passes the datagram
        assert_eq!(
            parse_rule_message(GoBytes::within(&datagram, 0, p.len())),
            Err(Malformed::GoPanic("FRA_UID_RANGE"))
        );
        let mut q = fib_hdr();
        q.extend(raw_attr(4, FRA_TABLE, &[]));
        q.extend(attr(FRA_FWMASK, &0xffffu32.to_ne_bytes()));
        // the empty FRA_TABLE reads the next attribute's header as its value
        let r = qrule(&q).unwrap();
        assert_eq!(r.table, u32::from_ne_bytes([8, 0, 16, 0]) as i64);
        assert_eq!(r.fwmask, 0xffff);
    }

    // rule_linux.go:246-249, :266-267: an empty interface name or IP protocol panics in Go.
    #[test]
    fn qj_rule_empty_name_or_proto_is_a_go_panic() {
        let mut p = fib_hdr();
        p.extend(raw_attr(4, FRA_IIFNAME, &[]));
        assert_eq!(qrule(&p), Err(Malformed::GoPanic("empty rule interface name")));
        let mut q = fib_hdr();
        q.extend(raw_attr(4, FRA_IP_PROTO, &[]));
        assert_eq!(qrule(&q), Err(Malformed::GoPanic("empty FRA_IP_PROTO")));
    }

    // monitor_android.go:39-42: a failed route list is "list routes: <err>", the "check interface"
    // path (keep the old default, re-check in a second).
    #[test]
    fn qj_einval_reaches_check_interface_as_list_routes() {
        let mut fake = Fake {
            rules: Some(Ok(vec![RuleEntry { table: 1021, fwmask: 0xffff, uid_range: false }])),
            routes: Some(Err(Malformed::Einval.into_nl())),
            ..Default::default()
        };
        assert_eq!(check_default_interface(true, &mut fake), Err("list routes: invalid argument".to_string()));
    }

    // sing-tun monitor_android.go: netd's default-network rule wins; a VPN UID-range rule ahead of it
    // is passed over (overrideAndroidVPN off); no such rule is ErrNoRoute.
    #[test]
    fn android_picks_the_default_network_table() {
        let rules = vec![
            RuleEntry { table: 255, fwmask: 0, uid_range: false },
            RuleEntry { table: 1050, fwmask: ANDROID_VPN_MASK, uid_range: true },
            RuleEntry { table: 97, fwmask: 0x1ffff, uid_range: false },
            RuleEntry { table: 1021, fwmask: 0xffff, uid_range: false },
            RuleEntry { table: 1030, fwmask: 0xffff, uid_range: false },
        ];
        assert_eq!(android_default_table(&rules), Some(1021));
        assert_eq!(android_default_table(&rules[..3]), None);
        let routes = vec![
            parse_route_entry(&route_payload(1030, 1, false, Some(9), &[])).unwrap(),
            parse_route_entry(&route_payload(1021, 1, true, Some(12), &[])).unwrap(),
            parse_route_entry(&route_payload(1021, 1, false, Some(13), &[])).unwrap(),
        ];
        // routes[0] of the table: the first one, whatever its destination
        assert_eq!(android_default_link(&routes, 1021), Some(12));
        assert_eq!(android_default_link(&routes, 1040), None);
    }

    // sing-tun monitor_android.go:44-51: only an empty table is ErrNoRoute; a first route with
    // LinkIndex 0 (a multipath route, no RTA_OIF) goes to LinkByIndex(0), which fails, so
    // monitor_shared.go:102-110 logs "check interface" and re-checks after a second with the old
    // default kept (review D2). It must not read as "no default interface".
    #[test]
    fn android_first_route_without_oif_is_an_error_not_no_route() {
        let routes = vec![
            parse_route_entry(&route_payload(1021, 1, false, None, &[(12, 0), (13, 0)])).unwrap(),
            parse_route_entry(&route_payload(1021, 1, false, Some(13), &[])).unwrap(),
        ];
        assert_eq!(android_default_link(&routes, 1021), Some(0));
        // netlink LinkByIndex(0): the kernel refuses an RTM_GETLINK with neither index nor name
        assert!(link_name(0).is_err());
    }

    // sing-tun monitor_linux_default.go: only destination-less unicast routes of main count; a
    // multipath route gives its first live next hop.
    #[test]
    fn linux_picks_the_main_default_route() {
        let p = |t, ty, d, o, mp: &[(u32, u8)]| parse_route_entry(&route_payload(t, ty, d, o, mp)).unwrap();
        let routes = vec![
            p(255, 1, false, Some(1), &[]),
            p(254, 1, true, Some(2), &[]),
            p(254, 2, false, Some(3), &[]),
            p(254, 1, false, Some(4), &[]),
        ];
        assert_eq!(main_default_link(&routes), Some(4));
        let mp = vec![p(254, 1, false, None, &[(5, RTNH_F_DEAD), (6, 0)])];
        assert_eq!(main_default_link(&mp), Some(6));
        let dead = vec![p(254, 1, false, None, &[(5, RTNH_F_DEAD)])];
        assert_eq!(main_default_link(&dead), None);
        let mut cloned = p(254, 1, false, Some(8), &[]);
        cloned.cloned = true;
        assert_eq!(main_default_link(&[cloned]), None);
    }

    #[test]
    fn delivery_pair_names_are_not_the_default_interface() {
        assert!(is_tc_delivery_interface("sbt0123abcd"));
        assert!(!is_tc_delivery_interface("sbt0123abc"));
        assert!(!is_tc_delivery_interface("sbt0123ABCD"));
        assert!(!is_tc_delivery_interface("wlan0"));
        assert_eq!(host_default_interface_name("sbt0123abcd"), "");
        assert_eq!(host_default_interface_name("rmnet_data1"), "rmnet_data1");
    }

    fn nl(message: &str) -> NlError {
        NlError { errno: Some(libc::EINVAL), message: message.into() }
    }

    /// A scripted [`DefaultRouteSource`] that records the calls in order.
    #[derive(Default)]
    struct Fake {
        rules: Option<Result<Vec<RuleEntry>, NlError>>,
        routes: Option<Result<Vec<RouteEntry>, NlError>>,
        links: Vec<(u32, String)>,
        interfaces: Vec<(u32, String)>,
        load_error: Option<String>,
        calls: Vec<String>,
    }

    impl DefaultRouteSource for Fake {
        fn rule_list(&mut self) -> Result<Vec<RuleEntry>, NlError> {
            self.calls.push("rules".into());
            self.rules.clone().unwrap_or(Ok(vec![]))
        }
        fn route_list(&mut self) -> Result<Vec<RouteEntry>, NlError> {
            self.calls.push("routes".into());
            self.routes.clone().unwrap_or(Ok(vec![]))
        }
        fn link_by_index(&mut self, index: u32) -> Result<(u32, String), NlError> {
            self.calls.push(format!("link {index}"));
            self.links.iter().find(|(i, _)| *i == index).cloned().ok_or_else(|| nl("invalid argument"))
        }
        fn interface_by_index(&mut self, index: u32) -> Result<(u32, String), String> {
            self.calls.push(format!("finder {index}"));
            let (interfaces, error) = (self.interfaces.clone(), self.load_error.clone());
            finder_by_index(index, move || error.map_or(Ok(interfaces), Err))
        }
    }

    fn android_rules() -> Vec<RuleEntry> {
        vec![RuleEntry { table: 1021, fwmask: ANDROID_DEFAULT_MASK, uid_range: false }]
    }

    fn route(table: u32, oif: u32) -> RouteEntry {
        RouteEntry { table, route_type: RTN_UNICAST, link_index: oif, ..Default::default() }
    }

    // monitor_android.go:9-12 then :39: rules are listed before routes; a rule-list failure is
    // "list rules: <err>" and no route list is made.
    #[test]
    fn android_lists_rules_first_and_a_rule_failure_says_list_rules() {
        let mut f = Fake { rules: Some(Err(nl("operation not permitted"))), ..Default::default() };
        assert_eq!(check_default_interface(true, &mut f), Err("list rules: operation not permitted".into()));
        assert_eq!(f.calls, vec!["rules"]);

        let mut f = Fake {
            rules: Some(Ok(android_rules())),
            routes: Some(Ok(vec![route(1021, 12)])),
            links: vec![(12, "wlan0".into())],
            interfaces: vec![(1, "lo".into()), (12, "wlan0".into())],
            ..Default::default()
        };
        assert_eq!(check_default_interface(true, &mut f), Ok(Some((12, "wlan0".into()))));
        assert_eq!(f.calls, vec!["rules", "routes", "link 12", "finder 12"]);
    }

    // monitor_android.go:35-37: without a default table it is ErrNoRoute and the routes are not listed.
    #[test]
    fn android_without_default_table_is_no_route_without_listing_routes() {
        let rules = vec![RuleEntry { table: 1050, fwmask: ANDROID_VPN_MASK, uid_range: true }];
        let mut f = Fake { rules: Some(Ok(rules)), routes: Some(Err(nl("boom"))), ..Default::default() };
        assert_eq!(check_default_interface(true, &mut f), Ok(None));
        assert_eq!(f.calls, vec!["rules"]);
    }

    // monitor_android.go:39-46: a route-list failure is "list routes: <err>"; an empty default
    // table is ErrNoRoute ("no route in default table"), with no link lookup.
    #[test]
    fn android_route_failure_and_empty_table() {
        let mut f = Fake {
            rules: Some(Ok(android_rules())),
            routes: Some(Err(nl("no buffer space available"))),
            ..Default::default()
        };
        assert_eq!(check_default_interface(true, &mut f), Err("list routes: no buffer space available".into()));
        assert_eq!(f.calls, vec!["rules", "routes"]);
        let mut f =
            Fake { rules: Some(Ok(android_rules())), routes: Some(Ok(vec![route(1030, 9)])), ..Default::default() };
        assert_eq!(check_default_interface(true, &mut f), Ok(None));
        assert_eq!(f.calls, vec!["rules", "routes"]);
    }

    // monitor_android.go:48-52 with review D2: routes[0] without RTA_OIF goes to LinkByIndex(0) and
    // fails as "find link by index: <err>" (an error, not ErrNoRoute).
    #[test]
    fn android_link_lookup_failure_says_find_link_by_index() {
        let mut f = Fake {
            rules: Some(Ok(android_rules())),
            routes: Some(Ok(vec![route(1021, 0), route(1021, 13)])),
            links: vec![(13, "rmnet_data1".into())],
            ..Default::default()
        };
        assert_eq!(check_default_interface(true, &mut f), Err("find link by index: invalid argument".into()));
        assert_eq!(f.calls, vec!["rules", "routes", "link 0"]);
    }

    // monitor_android.go:54-57 / monitor_linux_default.go:44-47: after LinkByIndex the interface is
    // looked up again with interfaceFinder.ByIndex(link.Attrs().Index); the finder's interface is
    // what the monitor stores. Not found is the net.OpError text of bind_finder_default.go:116; a
    // load error is returned unwrapped (:106-109); both under "find updated interface: <link name>".
    #[test]
    fn interface_is_looked_up_again_by_index() {
        let base = || Fake {
            rules: Some(Ok(android_rules())),
            routes: Some(Ok(vec![route(1021, 12)])),
            links: vec![(12, "wlan0".into())],
            ..Default::default()
        };
        let mut f = Fake { interfaces: vec![(12, "wlan1".into())], ..base() };
        assert_eq!(check_default_interface(true, &mut f), Ok(Some((12, "wlan1".into()))));
        let mut f = Fake { interfaces: vec![(13, "wlan0".into())], ..base() };
        assert_eq!(
            check_default_interface(true, &mut f),
            Err("find updated interface: wlan0: route ip+net : no such network interface".into())
        );
        assert_eq!(f.calls, vec!["rules", "routes", "link 12", "finder 12"]);
        let mut f = Fake { load_error: Some("netlinkrib: too many open files".into()), ..base() };
        assert_eq!(
            check_default_interface(true, &mut f),
            Err("find updated interface: wlan0: netlinkrib: too many open files".into())
        );
    }

    // monitor_linux_default.go:17-47: no rules; routes once ("list routes"); no default route is
    // ErrNoRoute; then LinkByIndex and ByIndex as on Android.
    #[test]
    fn linux_checks_main_table_only() {
        let mut f = Fake { routes: Some(Err(nl("interrupted system call"))), ..Default::default() };
        assert_eq!(check_default_interface(false, &mut f), Err("list routes: interrupted system call".into()));
        assert_eq!(f.calls, vec!["routes"]);
        let mut f = Fake { routes: Some(Ok(vec![route(255, 3)])), ..Default::default() };
        assert_eq!(check_default_interface(false, &mut f), Ok(None));
        assert_eq!(f.calls, vec!["routes"]);
        let mut f = Fake {
            routes: Some(Ok(vec![route(RT_TABLE_MAIN, 4)])),
            links: vec![(4, "eth0".into())],
            interfaces: vec![(4, "eth0".into())],
            ..Default::default()
        };
        assert_eq!(check_default_interface(false, &mut f), Ok(Some((4, "eth0".into()))));
        assert_eq!(f.calls, vec!["routes", "link 4", "finder 4"]);
    }

    // The system finder reads index and name from the RTM_GETLINK dump (net.Interfaces).
    #[test]
    fn system_interface_list_has_loopback() {
        let list = interface_list().unwrap();
        assert!(list.iter().any(|(_, n)| n == "lo"), "{list:?}");
        let (index, _) = list.iter().find(|(_, n)| n == "lo").unwrap();
        assert_eq!(link_by_index(*index).unwrap(), (*index, "lo".to_string()));
    }

    // Reads this host's tables; needs only an rtnetlink socket (`--ignored`).
    #[test]
    #[ignore]
    fn live_default_interface() {
        let name = default_interface_name().unwrap();
        eprintln!("default interface: {name:?}");
    }
}
