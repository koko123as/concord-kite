//! The read-only rtnetlink queries of the preflight: `LinkList`, `LinkByName` and `QdiscList`, as
//! sing-ebpf calls them through vishvananda/netlink (`internal/core/kernel_probe.go`), and
//! `RouteGet` for sing-box `protocol/ebpf/fakeip_icmp_route.go`. Requests only; nothing here
//! creates or changes a link, a route, a qdisc or a filter (the privileged test's setup helpers do,
//! inside a throwaway network namespace).

use crate::go_errno::go_errno_text;
use core_ebpf_config::fakeip_icmp::{self, ResolvedRoute, RouteLookup};
use core_ebpf_config::kernel_probe::{ProbeError, ProbeLink};
use core_ebpf_config::Prefix;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

const NLMSG_HDRLEN: usize = 16;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_DUMP: u16 = 0x300;
const RTM_GETLINK: u16 = 18;
const RTM_NEWLINK: u16 = 16;
const RTM_NEWROUTE: u16 = 24;
const RTM_GETROUTE: u16 = 26;
const RTM_GETQDISC: u16 = 38;
const RTM_NEWQDISC: u16 = 36;
const IFLA_ADDRESS: u16 = 1;
const IFLA_IFNAME: u16 = 3;
const TCA_KIND: u16 = 1;
const IFF_UP: u32 = 1;
const IFINFOMSG_LEN: usize = 16;
const TCMSG_LEN: usize = 20;
const RTMSG_LEN: usize = 12;
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_MULTIPATH: u16 = 9;
const RTNH_LEN: usize = 8;

/// sagernet/netlink @b006b90 `SocketTimeoutTv` (nl/nl_linux.go:40-41): the send and receive
/// timeout `ExecuteIter` sets on each socket it opens (:517-522).
///
/// Intentional deviation (N5f, review §60): Go's socket is non-blocking and read through the
/// netpoller (`getNetlinkSocket` :633-653 `SetNonblock`, `Receive` :779-800 `rawConn.Read` retrying
/// EWOULDBLOCK), so SO_RCVTIMEO never fires there and a stalled reply waits forever. The port reads
/// a blocking fd on a plain thread with no netpoller, so it keeps the 60 s timeout to fail with
/// EAGAIN instead of hanging that thread for good. NetProxy has nothing of its own here (it runs
/// sing-box's netlink as is).
pub const SOCKET_TIMEOUT: Duration = Duration::from_secs(60);

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// An rtnetlink failure: the errno when the kernel or a syscall gave one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NlError {
    pub errno: Option<i32>,
    pub message: String,
}

impl NlError {
    /// A `syscall.Errno` as sagernet/netlink returns it: the text is Go's (`Errno.Error`).
    pub(crate) fn errno(e: i32) -> Self {
        NlError { errno: Some(e), message: go_errno_text(e as i64) }
    }
    pub fn into_probe_error(self) -> ProbeError {
        match self.errno {
            Some(e) => ProbeError::errno(e, self.message),
            None => ProbeError::other(self.message),
        }
    }
}

/// One rtnetlink message: (type, payload).
pub type NlMessage = (u16, Vec<u8>);

fn last_errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// Builds one request: header + fixed part + attributes.
pub fn build_request(msg_type: u16, flags: u16, seq: u32, fixed: &[u8], attrs: &[(u16, &[u8])]) -> Vec<u8> {
    let mut body = fixed.to_vec();
    for (t, data) in attrs {
        let len = 4 + data.len();
        body.extend_from_slice(&(len as u16).to_ne_bytes());
        body.extend_from_slice(&t.to_ne_bytes());
        body.extend_from_slice(data);
        body.resize(align4(body.len()), 0);
    }
    let mut msg = Vec::with_capacity(NLMSG_HDRLEN + body.len());
    msg.extend_from_slice(&((NLMSG_HDRLEN + body.len()) as u32).to_ne_bytes());
    msg.extend_from_slice(&msg_type.to_ne_bytes());
    msg.extend_from_slice(&flags.to_ne_bytes());
    msg.extend_from_slice(&seq.to_ne_bytes());
    msg.extend_from_slice(&0u32.to_ne_bytes());
    msg.extend_from_slice(&body);
    msg
}

/// Splits a receive buffer into messages. `Ok(true)` once NLMSG_DONE (or the reply of a
/// non-dump request) was seen.
pub fn parse_messages(buf: &[u8], dump: bool, out: &mut Vec<NlMessage>) -> Result<bool, NlError> {
    let mut off = 0;
    let mut done = !dump;
    while off + NLMSG_HDRLEN <= buf.len() {
        let len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
        let t = u16::from_ne_bytes(buf[off + 4..off + 6].try_into().unwrap());
        if len < NLMSG_HDRLEN || off + len > buf.len() {
            return Err(NlError { errno: None, message: "netlink message truncated".into() });
        }
        let payload = &buf[off + NLMSG_HDRLEN..off + len];
        match t {
            NLMSG_DONE => return Ok(true),
            NLMSG_ERROR => {
                let code = payload.get(..4).map(|b| i32::from_ne_bytes(b.try_into().unwrap())).unwrap_or(0);
                if code != 0 {
                    return Err(NlError::errno(-code));
                }
                done = true;
            }
            _ => out.push((t, payload.to_vec())),
        }
        off += align4(len);
    }
    Ok(done)
}

/// Iterates the attributes of a payload after its fixed part.
pub fn attributes(payload: &[u8], fixed_len: usize) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    let mut off = fixed_len;
    while off + 4 <= payload.len() {
        let len = u16::from_ne_bytes(payload[off..off + 2].try_into().unwrap()) as usize;
        let t = u16::from_ne_bytes(payload[off + 2..off + 4].try_into().unwrap()) & 0x3fff;
        if len < 4 || off + len > payload.len() {
            break;
        }
        out.push((t, &payload[off + 4..off + len]));
        off += align4(len);
    }
    out
}

/// A NETLINK_ROUTE socket as `ExecuteIter` opens one (nl/nl_linux.go:509-522): `getNetlinkSocket`,
/// then `SetSendTimeout` and `SetReceiveTimeout` (SO_SNDTIMEO, SO_RCVTIMEO) to `timeout`; a failing
/// setsockopt is the call's error. Unlike Go's, the fd stays blocking, so the timeouts do apply
/// (see [`SOCKET_TIMEOUT`]). (Not bound: the kernel binds an unbound socket on its first send.)
pub(crate) fn route_socket(timeout: Duration) -> Result<OwnedFd, NlError> {
    // SAFETY: plain socket(2); the fd is owned below.
    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_ROUTE) };
    if fd < 0 {
        return Err(NlError::errno(last_errno()));
    }
    // SAFETY: fd is a fresh descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let tv = libc::timeval { tv_sec: timeout.as_secs() as libc::time_t, tv_usec: timeout.subsec_micros() as _ };
    for opt in [libc::SO_SNDTIMEO, libc::SO_RCVTIMEO] {
        // SAFETY: tv outlives the call and its size is passed.
        let rc = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                opt,
                (&tv as *const libc::timeval).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(NlError::errno(last_errno()));
        }
    }
    Ok(fd)
}

/// One datagram and its sender's portid (`NetlinkSocket.Receive`'s `Recvfrom`, nl/nl_linux.go:790-801).
/// EINTR is retried. Once [`SOCKET_TIMEOUT`] passes with nothing received the call fails with
/// EAGAIN, "resource temporarily unavailable" (Go's Errno text). Go itself would keep waiting
/// (netpoller, see [`SOCKET_TIMEOUT`]): an intentional deviation.
fn receive(fd: &OwnedFd, buf: &mut [u8]) -> Result<(usize, u32), NlError> {
    loop {
        // SAFETY: from is a writable sockaddr_nl of the given length.
        let mut from: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        let mut from_len = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        // SAFETY: buf is writable for its length.
        let n = unsafe {
            libc::recvfrom(
                fd.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                0,
                (&mut from as *mut libc::sockaddr_nl).cast(),
                &mut from_len,
            )
        };
        if n < 0 {
            let e = last_errno();
            if e == libc::EINTR {
                continue;
            }
            return Err(NlError::errno(e));
        }
        return Ok((n as usize, from.nl_pid));
    }
}

pub fn request_messages(
    msg_type: u16,
    flags: u16,
    fixed: &[u8],
    attrs: &[(u16, &[u8])],
) -> Result<Vec<NlMessage>, NlError> {
    let dump = flags & NLM_F_DUMP != 0;
    let mut out = Vec::new();
    request_datagrams(msg_type, flags, fixed, attrs, |datagram| parse_messages(datagram, dump, &mut out))?;
    Ok(out)
}

/// Sends one request and hands each received datagram to `take` until it returns `Ok(true)`
/// (vishvananda/netlink `NetlinkSocket.Receive` reads one datagram into one buffer,
/// sagernet/netlink @b006b90 nl/nl_linux.go:787-814).
pub fn request_datagrams(
    msg_type: u16,
    flags: u16,
    fixed: &[u8],
    attrs: &[(u16, &[u8])],
    mut take: impl FnMut(&[u8]) -> Result<bool, NlError>,
) -> Result<(), NlError> {
    let fd = route_socket(SOCKET_TIMEOUT)?;
    let msg = build_request(msg_type, flags, 1, fixed, attrs);
    // SAFETY: sockaddr_nl zeroed is the kernel as destination.
    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    // SAFETY: msg and addr outlive the call.
    let sent = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            msg.as_ptr().cast(),
            msg.len(),
            0,
            (&addr as *const libc::sockaddr_nl).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        return Err(NlError::errno(last_errno()));
    }
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let (n, _) = receive(&fd, &mut buf)?;
        if take(&buf[..n])? {
            return Ok(());
        }
    }
}

/// The request a dump's replies must answer: sagernet/netlink @b006b90 `ExecuteIter`'s `req.Seq`
/// and the socket's own portid (`GetPid`, getsockname, nl/nl_linux.go:537-540, :841-851).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DumpRequest {
    pub seq: u32,
    pub pid: u32,
}

/// [`request_datagrams`] as `ExecuteIter` runs it (nl/nl_linux.go:496-610): after the send the
/// socket's portid; each datagram comes with its sender's portid (`Recvfrom`, :790-801).
pub fn request_dump_datagrams(
    msg_type: u16,
    flags: u16,
    fixed: &[u8],
    attrs: &[(u16, &[u8])],
    take: impl FnMut(&[u8], u32, DumpRequest) -> Result<bool, NlError>,
) -> Result<(), NlError> {
    request_dump_datagrams_on(route_socket(SOCKET_TIMEOUT)?, msg_type, flags, fixed, attrs, take)
}

/// netlink `Handle.SetStrictCheck(true)` (handle_linux.go:110-123) on a route socket:
/// NETLINK_GET_STRICT_CHK = 1, its error returned (the callers ignore it, as
/// core/netlink_dump.go:409 `_ = handle.SetStrictCheck(true)`).
pub fn set_strict_check(fd: &OwnedFd) -> Result<(), NlError> {
    let one: libc::c_int = 1;
    // SAFETY: one outlives the call and its size is passed.
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_NETLINK,
            libc::NETLINK_GET_STRICT_CHK,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(NlError::errno(last_errno()));
    }
    Ok(())
}

/// [`request_dump_datagrams`] on a socket of a strict-checking handle ([`set_strict_check`],
/// its error ignored): the kernel applies the request's filter where it can.
pub fn request_dump_datagrams_strict(
    msg_type: u16,
    flags: u16,
    fixed: &[u8],
    attrs: &[(u16, &[u8])],
    take: impl FnMut(&[u8], u32, DumpRequest) -> Result<bool, NlError>,
) -> Result<(), NlError> {
    let fd = route_socket(SOCKET_TIMEOUT)?;
    let _ = set_strict_check(&fd);
    request_dump_datagrams_on(fd, msg_type, flags, fixed, attrs, take)
}

fn request_dump_datagrams_on(
    fd: OwnedFd,
    msg_type: u16,
    flags: u16,
    fixed: &[u8],
    attrs: &[(u16, &[u8])],
    mut take: impl FnMut(&[u8], u32, DumpRequest) -> Result<bool, NlError>,
) -> Result<(), NlError> {
    const SEQ: u32 = 1;
    let msg = build_request(msg_type, flags, SEQ, fixed, attrs);
    // SAFETY: sockaddr_nl zeroed is the kernel as destination.
    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    // SAFETY: msg and addr outlive the call.
    let sent = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            msg.as_ptr().cast(),
            msg.len(),
            0,
            (&addr as *const libc::sockaddr_nl).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        return Err(NlError::errno(last_errno()));
    }
    // SAFETY: local is a writable sockaddr_nl of the given length.
    let mut local: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
    if unsafe { libc::getsockname(fd.as_raw_fd(), (&mut local as *mut libc::sockaddr_nl).cast(), &mut len) } < 0 {
        return Err(NlError::errno(last_errno()));
    }
    let request = DumpRequest { seq: SEQ, pid: local.nl_pid };
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let (n, from_pid) = receive(&fd, &mut buf)?;
        if take(&buf[..n], from_pid, request)? {
            return Ok(());
        }
    }
}

/// netlink `LinkList` (RTM_GETLINK dump, `Execute(NETLINK_ROUTE, RTM_NEWLINK)`, link_linux.go:2096-2108).
pub fn link_list() -> Result<usize, NlError> {
    let fixed = [0u8; IFINFOMSG_LEN];
    Ok(crate::default_iface::execute(RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, &fixed, &[], RTM_NEWLINK)?.len())
}

/// vishvananda/netlink `encapType`: the ARPHRD value as the link's EncapType text.
pub fn encap_type(arphrd: u16) -> String {
    let s = match arphrd {
        0 => "generic",
        1 => "ether",
        2 => "eether",
        3 => "ax25",
        4 => "pronet",
        5 => "chaos",
        6 => "ieee802",
        7 => "arcnet",
        8 => "appletlk",
        15 => "dlci",
        19 => "atm",
        23 => "metricom",
        24 => "ieee1394",
        32 => "infiniband",
        256 => "slip",
        257 => "cslip",
        258 => "slip6",
        259 => "cslip6",
        260 => "rsrvd",
        264 => "adapt",
        270 => "rose",
        271 => "x25",
        272 => "hwx25",
        512 => "ppp",
        513 => "hdlc",
        516 => "lapb",
        517 => "ddcmp",
        518 => "rawhdlc",
        768 => "ipip",
        769 => "tunnel6",
        770 => "frad",
        771 => "skip",
        772 => "loopback",
        773 => "localtlk",
        774 => "fddi",
        775 => "bif",
        776 => "sit",
        777 => "ipddp",
        778 => "gre",
        779 => "pimreg",
        780 => "hippi",
        781 => "ash",
        782 => "econet",
        783 => "irda",
        784 => "fcpp",
        785 => "fcal",
        786 => "fcpl",
        787 => "fcfb_0",
        800 => "tr",
        801 => "ieee802.11",
        802 => "ieee802.11/prism",
        803 => "ieee802.11/radiotap",
        804 => "ieee802.15.4",
        805 => "ieee802.15.4/monitor",
        820 => "phonet",
        821 => "phonet_pipe",
        822 => "caif",
        823 => "ip6gre",
        824 => "netlink",
        825 => "6lowpan",
        0xFFFE => "none",
        0xFFFF => "void",
        other => return format!("unknown{other}"),
    };
    s.to_string()
}

/// The link fields the probe reads from one RTM_NEWLINK payload: (index, ProbeLink).
pub fn parse_link(payload: &[u8]) -> Option<(i32, ProbeLink)> {
    if payload.len() < IFINFOMSG_LEN {
        return None;
    }
    let ifi_type = u16::from_ne_bytes(payload[2..4].try_into().ok()?);
    let index = i32::from_ne_bytes(payload[4..8].try_into().ok()?);
    let flags = u32::from_ne_bytes(payload[8..12].try_into().ok()?);
    let hardware_addr_len =
        attributes(payload, IFINFOMSG_LEN).iter().find(|(t, _)| *t == IFLA_ADDRESS).map_or(0, |(_, d)| d.len());
    Some((index, ProbeLink { up: flags & IFF_UP != 0, encap_type: encap_type(ifi_type), hardware_addr_len }))
}

/// sagernet/netlink@b006b90 `Handle.lookupByDump` of the package handle `netlink.LinkByName`
/// uses: set for good once a kernel answered a by-name query with EINVAL (link_linux.go:1674-1679).
static LOOKUP_BY_DUMP: AtomicBool = AtomicBool::new(false);

/// Whether one RTM_NEWLINK payload is the link called `name`, as `linkByNameDump` compares
/// `link.Attrs().Name == name` (sagernet/netlink@b006b90 link_linux.go:1621-1633): the name is
/// IFLA_IFNAME with its last byte cut (`LinkDeserialize` :1955-1956); alternative names and
/// aliases are not looked at.
pub fn link_named(payload: &[u8], name: &str) -> bool {
    if payload.len() < IFINFOMSG_LEN {
        return false;
    }
    // Go keeps the last IFLA_IFNAME it sees (the attribute loop overwrites base.Name).
    // (推断: an empty IFLA_IFNAME makes Go panic on Value[:-1]; here it is just not a match.)
    attributes(payload, IFINFOMSG_LEN)
        .iter()
        .filter(|(t, _)| *t == IFLA_IFNAME)
        .last()
        .is_some_and(|(_, d)| !d.is_empty() && d[..d.len() - 1] == *name.as_bytes())
}

/// netlink `LinkByName` (sagernet/netlink@b006b90 link_linux.go:1655-1680) with the kernel calls
/// injected: an IFLA_IFNAME query (`get`, whatever the name's length) whose ENODEV, or empty
/// answer, is "Link not found" (`execGetLink` :1735-1748); on EINVAL (a kernel without by-name
/// lookup) `by_dump` is set for good and the link is looked up in a dump of every link (`dump`,
/// `linkByNameDump` :1621-1633), where a missing name is `LinkNotFoundError` "Link <name> not
/// found" — here with ENODEV, the errno callers classify as "no such link" (sing-ebpf
/// runtime/tc_netlink.go:301-307 `tcLinkNotFound`, X1). A dump interrupted by a change is not told
/// apart (Go returns its links with ErrDumpInterrupted). (推断: the request stays without
/// NLM_F_ACK / IFLA_EXT_MASK, which change neither the answer nor the error.)
pub fn link_by_name_with(
    name: &str,
    by_dump: &AtomicBool,
    get: impl FnOnce() -> Result<Vec<NlMessage>, NlError>,
    dump: impl FnOnce() -> Result<Vec<NlMessage>, NlError>,
) -> Result<(i32, ProbeLink), NlError> {
    let link_by_name_dump = |dump: &dyn Fn() -> Result<Vec<NlMessage>, NlError>| {
        dump()?
            .iter()
            .filter(|(t, p)| *t == RTM_NEWLINK && link_named(p, name))
            .find_map(|(_, p)| parse_link(p))
            .ok_or_else(|| NlError { errno: Some(libc::ENODEV), message: format!("Link {name} not found") })
    };
    let dump = std::cell::Cell::new(Some(dump));
    let run_dump = || (dump.take().expect("one dump per lookup"))();
    if by_dump.load(Ordering::Relaxed) {
        return link_by_name_dump(&run_dump);
    }
    let messages = match get() {
        Ok(m) => m,
        Err(e) if e.errno == Some(libc::EINVAL) => {
            // older kernels don't support looking up via IFLA_IFNAME
            by_dump.store(true, Ordering::Relaxed);
            return link_by_name_dump(&run_dump);
        }
        Err(e) if e.errno == Some(libc::ENODEV) => {
            return Err(NlError { errno: e.errno, message: "Link not found".into() })
        }
        Err(e) => return Err(e),
    };
    // execGetLink (:1743-1755): exactly one message, of whatever type
    let (_, payload) = crate::default_iface::exec_get_link(messages)?;
    parse_link(&payload).ok_or(NlError { errno: Some(libc::ENODEV), message: "Link not found".into() })
}

/// netlink `LinkByName`: ENODEV is vishvananda's "Link not found"; EINVAL falls back to a dump.
pub fn link_by_name(name: &str) -> Result<(i32, ProbeLink), NlError> {
    let fixed = [0u8; IFINFOMSG_LEN];
    let mut ifname = name.as_bytes().to_vec();
    ifname.push(0);
    link_by_name_with(
        name,
        &LOOKUP_BY_DUMP,
        || crate::default_iface::execute(RTM_GETLINK, NLM_F_REQUEST, &fixed, &[(IFLA_IFNAME, &ifname)], 0),
        || crate::default_iface::execute(RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, &fixed, &[], RTM_NEWLINK),
    )
}

/// The qdisc kinds of one RTM_NEWQDISC payload attached to `index`.
pub fn parse_qdisc_kind(payload: &[u8], index: i32) -> Option<String> {
    if payload.len() < TCMSG_LEN {
        return None;
    }
    let ifindex = i32::from_ne_bytes(payload[4..8].try_into().ok()?);
    if ifindex != index {
        return None;
    }
    attributes(payload, TCMSG_LEN).iter().find(|(t, _)| *t == TCA_KIND).map(|(_, d)| {
        let end = d.iter().position(|&b| b == 0).unwrap_or(d.len());
        String::from_utf8_lossy(&d[..end]).into_owned()
    })
}

/// netlink `QdiscList(link)` (a dump filtered by interface index): the kinds.
pub fn qdisc_kinds(index: i32) -> Result<Vec<String>, NlError> {
    let mut fixed = [0u8; TCMSG_LEN];
    fixed[4..8].copy_from_slice(&index.to_ne_bytes());
    Ok(request_messages(RTM_GETQDISC, NLM_F_REQUEST | NLM_F_DUMP, &fixed, &[])?
        .iter()
        .filter(|(t, _)| *t == RTM_NEWQDISC)
        .filter_map(|(_, p)| parse_qdisc_kind(p, index))
        .collect())
}

/// vishvananda/netlink `deserializeRoute`, the part `interfaceRoutesIPv6Prefix` reads: the
/// output interface (`RTA_OIF`) and the interfaces of the `RTA_MULTIPATH` next hops.
pub fn parse_route(payload: &[u8]) -> Option<ResolvedRoute> {
    if payload.len() < RTMSG_LEN {
        return None;
    }
    let mut route = ResolvedRoute::default();
    for (t, data) in attributes(payload, RTMSG_LEN) {
        match t {
            RTA_OIF if data.len() >= 4 => route.link_index = u32::from_ne_bytes(data[..4].try_into().ok()?),
            RTA_MULTIPATH => {
                // struct rtnexthop { u16 len; u8 flags; u8 hops; i32 ifindex; } + attributes
                let mut off = 0;
                while off + RTNH_LEN <= data.len() {
                    let len = u16::from_ne_bytes(data[off..off + 2].try_into().ok()?) as usize;
                    if len < RTNH_LEN || off + len > data.len() {
                        break;
                    }
                    route.multipath.push(u32::from_ne_bytes(data[off + 4..off + 8].try_into().ok()?));
                    off += align4(len);
                }
            }
            _ => {}
        }
    }
    Some(route)
}

/// The RTM_GETROUTE request vishvananda/netlink `RouteGet(destination)` sends: an `rtmsg` of the
/// destination's family with a full-length `dst_len`, and `RTA_DST`.
pub fn route_get_request_parts(destination: IpAddr) -> ([u8; RTMSG_LEN], Vec<u8>) {
    let mut fixed = [0u8; RTMSG_LEN];
    let data = match destination {
        IpAddr::V4(a) => {
            fixed[0] = libc::AF_INET as u8;
            fixed[1] = 32;
            a.octets().to_vec()
        }
        IpAddr::V6(a) => {
            fixed[0] = libc::AF_INET6 as u8;
            fixed[1] = 128;
            a.octets().to_vec()
        }
    };
    (fixed, data)
}

/// vishvananda/netlink `RouteGet(destination)`: the routes the kernel selects for one address.
pub fn route_get(destination: IpAddr) -> Result<Vec<ResolvedRoute>, NlError> {
    let (fixed, data) = route_get_request_parts(destination);
    Ok(request_messages(RTM_GETROUTE, NLM_F_REQUEST, &fixed, &[(RTA_DST, &data)])?
        .iter()
        .filter(|(t, _)| *t == RTM_NEWROUTE)
        .filter_map(|(_, p)| parse_route(p))
        .collect())
}

/// sing-box `protocol/ebpf/fakeip_icmp_route.go::interfaceRoutesIPv6Prefix`'s kernel half: resolve
/// the masked prefix address; ENETUNREACH / EHOSTUNREACH mean "no route", not an error. Whether the
/// routes leave through the interface is `fakeip_icmp::routes_leave_via`.
pub fn resolve_prefix_route(prefix: &Prefix) -> RouteLookup {
    match route_get(fakeip_icmp::route_probe_address(prefix)) {
        Ok(routes) => RouteLookup::Routes(routes),
        Err(e) if matches!(e.errno, Some(libc::ENETUNREACH) | Some(libc::EHOSTUNREACH)) => RouteLookup::Unreachable,
        Err(e) => RouteLookup::Failed(e.message),
    }
}

/// sing-box `protocol/ebpf/fakeip_icmp_route.go::interfaceRoutesIPv6Prefix(link, prefix)`.
pub fn interface_routes_ipv6_prefix(link_index: u32, prefix: &Prefix) -> Result<bool, String> {
    match resolve_prefix_route(prefix) {
        RouteLookup::Routes(routes) => Ok(fakeip_icmp::routes_leave_via(&routes, link_index)),
        RouteLookup::Unreachable => Ok(false),
        RouteLookup::Failed(e) => {
            Err(format!("resolve IPv6 route to {}: {e}", fakeip_icmp::route_probe_address(prefix)))
        }
    }
}

/// sing-box `protocol/ebpf/fakeip_icmp_route.go::warnIfLocalFakeIPICMPIPv6Unroutable`: the WARN
/// line for the inbound's interface warning limiter (`interfaceWarnings.fakeIPICMPRoute`), if any.
/// Diagnostic only: it never blocks startup or reconciliation. A local interface that cannot be
/// resolved returns None (the topology warning covers it).
pub fn local_fakeip_icmp_ipv6_route_warning(
    local_interface: &str,
    fakeip_icmp_reply: bool,
    local_ipv6: bool,
    fakeip_v6: Option<Prefix>,
) -> Option<String> {
    if !fakeip_icmp::local_ipv6_route_check_needed(local_interface, fakeip_icmp_reply, local_ipv6, fakeip_v6) {
        return None;
    }
    let prefix = fakeip_v6?;
    let (index, _) = link_by_name(local_interface).ok()?;
    let lookup = resolve_prefix_route(&prefix);
    fakeip_icmp::local_ipv6_route_warning(local_interface, &prefix, &lookup, index as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// handle_linux.go:110-123 `SetStrictCheck(true)`: NETLINK_GET_STRICT_CHK reads back 1 (Linux
    /// >= 4.20; an older kernel refuses the option, which the callers ignore)
    #[test]
    fn strict_check_sets_the_socket_option() {
        let fd = route_socket(SOCKET_TIMEOUT).unwrap();
        if let Err(e) = set_strict_check(&fd) {
            assert_eq!(e.errno, Some(libc::ENOPROTOOPT), "{e:?}");
            return;
        }
        let mut v: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: v and len outlive the call.
        let rc = unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                libc::SOL_NETLINK,
                libc::NETLINK_GET_STRICT_CHK,
                (&mut v as *mut libc::c_int).cast(),
                &mut len,
            )
        };
        assert_eq!((rc, v), (0, 1));
    }

    fn attr(t: u16, data: &[u8]) -> Vec<u8> {
        let mut v = ((4 + data.len()) as u16).to_ne_bytes().to_vec();
        v.extend_from_slice(&t.to_ne_bytes());
        v.extend_from_slice(data);
        v.resize(align4(v.len()), 0);
        v
    }

    fn message(t: u16, payload: &[u8]) -> Vec<u8> {
        let mut v = ((NLMSG_HDRLEN + payload.len()) as u32).to_ne_bytes().to_vec();
        v.extend_from_slice(&t.to_ne_bytes());
        v.extend_from_slice(&[0; 10]);
        v.extend_from_slice(payload);
        v.resize(align4(v.len()), 0);
        v
    }

    fn named_link(index: i32, name: &str) -> NlMessage {
        let mut p = vec![0u8; IFINFOMSG_LEN];
        p[4..8].copy_from_slice(&index.to_ne_bytes());
        p.extend(attr(IFLA_IFNAME, format!("{name}\0").as_bytes()));
        (RTM_NEWLINK, p)
    }

    /// IFLA_PROP_LIST (52) holding one IFLA_ALT_IFNAME (53), as a kernel with altnames sends it.
    fn with_altname((t, mut p): NlMessage, alt: &str) -> NlMessage {
        p.extend(attr(52 | 0x8000, &attr(53, format!("{alt}\0").as_bytes())));
        (t, p)
    }

    /// X1: sagernet/netlink@b006b90 link_linux.go:1674-1679 / 1621-1633 — EINVAL switches to a
    /// dump for good; the dump matches IFLA_IFNAME only (an altname is not found); a name missing
    /// from the dump is LinkNotFoundError "Link <name> not found" (ENODEV here); a failed dump is
    /// its own error.
    #[test]
    fn link_by_name_dump_fallback() {
        let by_dump = AtomicBool::new(false);
        let links =
            || Ok(vec![named_link(2, "wlan0"), with_altname(named_link(7, "rmnet_data0"), "rmnet-long-alias-0")]);
        let einval = || Err(NlError::errno(libc::EINVAL));
        assert_eq!(link_by_name_with("rmnet_data0", &by_dump, einval, links).unwrap().0, 7);
        assert!(by_dump.load(Ordering::Relaxed), "EINVAL switches to the dump for good");
        let never = || -> Result<Vec<NlMessage>, NlError> { panic!("no by-name query after the switch") };
        assert_eq!(link_by_name_with("wlan0", &by_dump, never, links).unwrap().0, 2);
        let e = link_by_name_with("rmnet-long-alias-0", &by_dump, never, links).unwrap_err();
        assert_eq!(
            e,
            NlError { errno: Some(libc::ENODEV), message: "Link rmnet-long-alias-0 not found".into() },
            "linkByNameDump compares Attrs().Name only (link_linux.go:1627-1630)"
        );
        let e = link_by_name_with("eth9", &by_dump, never, links).unwrap_err();
        assert_eq!(e, NlError { errno: Some(libc::ENODEV), message: "Link eth9 not found".into() });
        let e = link_by_name_with("eth9", &by_dump, never, || Err(NlError::errno(libc::EPERM))).unwrap_err();
        assert_eq!(e.errno, Some(libc::EPERM), "a failed dump is its own error (link_linux.go:1622-1625)");
    }

    /// X1: the dump compares `Attrs().Name`, IFLA_IFNAME minus its last byte (link_linux.go:1955-1956).
    #[test]
    fn link_named_uses_ifname_minus_last_byte() {
        let (_, p) = named_link(2, "wlan0");
        assert!(link_named(&p, "wlan0"));
        assert!(!link_named(&p, "wlan"));
        let (_, p) = with_altname(named_link(7, "rmnet_data0"), "alias0");
        assert!(!link_named(&p, "alias0"), "altnames are not matched");
        let mut p = vec![0u8; IFINFOMSG_LEN];
        p.extend(attr(IFLA_IFNAME, b"wlan0"));
        assert!(link_named(&p, "wlan"), "the last byte is cut whatever it is");
        assert!(!link_named(&p[..IFINFOMSG_LEN - 1], "wlan"));
    }

    /// X1: link_linux.go:1655-1680 — one IFLA_IFNAME query whatever the name's length (no
    /// IFLA_ALT_IFNAME query); ENODEV is "Link not found" (:1739-1740); other errors pass through
    /// and do not switch to the dump.
    #[test]
    fn link_by_name_query() {
        let by_dump = AtomicBool::new(false);
        let no_dump = || -> Result<Vec<NlMessage>, NlError> { panic!("no dump without EINVAL") };
        let got = link_by_name_with("wlan0", &by_dump, || Ok(vec![named_link(2, "wlan0")]), no_dump);
        assert_eq!(got.unwrap().0, 2);
        // a name longer than IFNAMSIZ-1 is still an IFLA_IFNAME query; the kernel's answer decides
        let got = link_by_name_with("a-sixteen-bytes!", &by_dump, || Err(NlError::errno(libc::ENODEV)), no_dump);
        assert_eq!(got.unwrap_err(), NlError { errno: Some(libc::ENODEV), message: "Link not found".into() });
        let e = link_by_name_with("eth9", &by_dump, || Ok(vec![]), no_dump).unwrap_err();
        assert_eq!(
            e,
            NlError { errno: Some(libc::ENODEV), message: "Link not found".into() },
            "len(msgs) == 0 (:1747-1748)"
        );
        let e = link_by_name_with("eth9", &by_dump, || Err(NlError::errno(libc::EPERM)), no_dump).unwrap_err();
        assert_eq!(e.errno, Some(libc::EPERM));
        assert!(!by_dump.load(Ordering::Relaxed));
    }

    #[test]
    fn request_layout() {
        let msg = build_request(RTM_GETLINK, NLM_F_REQUEST, 7, &[0; IFINFOMSG_LEN], &[(IFLA_IFNAME, b"lo\0")]);
        assert_eq!(msg.len(), 16 + 16 + 8);
        assert_eq!(u32::from_ne_bytes(msg[0..4].try_into().unwrap()), 40);
        assert_eq!(u16::from_ne_bytes(msg[4..6].try_into().unwrap()), RTM_GETLINK);
        assert_eq!(u32::from_ne_bytes(msg[8..12].try_into().unwrap()), 7);
        assert_eq!(&msg[32..36], &[7, 0, 3, 0]);
        assert_eq!(&msg[36..39], b"lo\0");
    }

    #[test]
    fn link_payload_parsing() {
        let mut p = vec![0u8; IFINFOMSG_LEN];
        p[2..4].copy_from_slice(&1u16.to_ne_bytes());
        p[4..8].copy_from_slice(&9i32.to_ne_bytes());
        p[8..12].copy_from_slice(&(IFF_UP | 0x40).to_ne_bytes());
        p.extend(attr(IFLA_IFNAME, b"wlan2\0"));
        p.extend(attr(IFLA_ADDRESS, &[2, 0, 0, 0, 0, 1]));
        let (index, link) = parse_link(&p).unwrap();
        assert_eq!(index, 9);
        assert_eq!(link, ProbeLink { up: true, encap_type: "ether".into(), hardware_addr_len: 6 });

        let mut raw = vec![0u8; IFINFOMSG_LEN];
        raw[2..4].copy_from_slice(&519u16.to_ne_bytes());
        let (_, link) = parse_link(&raw).unwrap();
        assert_eq!(link, ProbeLink { up: false, encap_type: "unknown519".into(), hardware_addr_len: 0 });
        assert_eq!(encap_type(0xFFFE), "none");
        assert_eq!(encap_type(776), "sit");
    }

    #[test]
    fn messages_done_and_errors() {
        let mut buf = message(RTM_NEWLINK, &[1, 2, 3, 4]);
        buf.extend(message(NLMSG_DONE, &[0; 4]));
        let mut out = Vec::new();
        assert_eq!(parse_messages(&buf, true, &mut out), Ok(true));
        assert_eq!(out, vec![(RTM_NEWLINK, vec![1, 2, 3, 4])]);

        let mut out = Vec::new();
        assert_eq!(parse_messages(&message(RTM_NEWLINK, &[0; 4]), true, &mut out), Ok(false));

        let err = message(NLMSG_ERROR, &(-libc::ENODEV).to_ne_bytes());
        assert_eq!(parse_messages(&err, false, &mut Vec::new()).unwrap_err().errno, Some(libc::ENODEV));
        let ack = message(NLMSG_ERROR, &0i32.to_ne_bytes());
        assert_eq!(parse_messages(&ack, false, &mut Vec::new()), Ok(true));
    }

    #[test]
    fn qdisc_payload_parsing() {
        let mut p = vec![0u8; TCMSG_LEN];
        p[4..8].copy_from_slice(&5i32.to_ne_bytes());
        p.extend(attr(TCA_KIND, b"clsact\0"));
        assert_eq!(parse_qdisc_kind(&p, 5).as_deref(), Some("clsact"));
        assert_eq!(parse_qdisc_kind(&p, 6), None);
    }

    fn route_payload(attrs: &[Vec<u8>]) -> Vec<u8> {
        let mut p = vec![0u8; RTMSG_LEN];
        p[0] = libc::AF_INET6 as u8;
        for a in attrs {
            p.extend_from_slice(a);
        }
        p
    }

    fn nexthop(ifindex: i32) -> Vec<u8> {
        let mut v = (RTNH_LEN as u16).to_ne_bytes().to_vec();
        v.extend_from_slice(&[0, 0]);
        v.extend_from_slice(&ifindex.to_ne_bytes());
        v
    }

    // vishvananda deserializeRoute: RTA_OIF is LinkIndex, RTA_MULTIPATH next hops their LinkIndex.
    #[test]
    fn route_payload_parsing() {
        let p = route_payload(&[
            attr(RTA_DST, &[0xfc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            attr(RTA_OIF, &7u32.to_ne_bytes()),
        ]);
        assert_eq!(parse_route(&p), Some(ResolvedRoute { link_index: 7, multipath: vec![] }));
        let mut mp = nexthop(3);
        mp.extend(nexthop(9));
        let p = route_payload(&[attr(RTA_MULTIPATH, &mp)]);
        assert_eq!(parse_route(&p), Some(ResolvedRoute { link_index: 0, multipath: vec![3, 9] }));
        assert_eq!(parse_route(&[0; 4]), None);
    }

    #[test]
    fn route_get_request_layout() {
        let (fixed, data) = route_get_request_parts("fc00::".parse().unwrap());
        assert_eq!((fixed[0], fixed[1]), (libc::AF_INET6 as u8, 128));
        assert_eq!(data.len(), 16);
        let (fixed, data) = route_get_request_parts("198.18.0.0".parse().unwrap());
        assert_eq!((fixed[0], fixed[1], data), (libc::AF_INET as u8, 32, vec![198, 18, 0, 0]));
        let msg = build_request(RTM_GETROUTE, NLM_F_REQUEST, 1, &fixed, &[(RTA_DST, &[198, 18, 0, 0])]);
        assert_eq!(msg.len(), 16 + 12 + 8);
    }

    /// Setup helpers of the privileged test (fakeip_icmp_route_test.go uses vishvananda/netlink
    /// LinkAdd/LinkSetUp/AddrAdd/RouteAdd/RouteDel); only ever run in a fresh network namespace.
    mod setup {
        use super::super::*;

        const NLM_F_ACK: u16 = 4;
        const NLM_F_EXCL: u16 = 0x200;
        const NLM_F_CREATE: u16 = 0x400;
        const RTM_DELROUTE: u16 = 25;
        const RTM_NEWADDR: u16 = 20;
        const IFLA_LINKINFO: u16 = 18;
        const IFLA_INFO_KIND: u16 = 1;
        const IFLA_INFO_DATA: u16 = 2;
        const VETH_INFO_PEER: u16 = 1;
        const IFA_LOCAL: u16 = 2;
        const IFA_ADDRESS: u16 = 1;
        const RTA_GATEWAY: u16 = 5;

        fn nest(t: u16, parts: &[u8]) -> Vec<u8> {
            let mut v = ((4 + parts.len()) as u16).to_ne_bytes().to_vec();
            v.extend_from_slice(&(t | 0x8000).to_ne_bytes());
            v.extend_from_slice(parts);
            v.resize(align4(v.len()), 0);
            v
        }

        fn plain(t: u16, data: &[u8]) -> Vec<u8> {
            let mut v = ((4 + data.len()) as u16).to_ne_bytes().to_vec();
            v.extend_from_slice(&t.to_ne_bytes());
            v.extend_from_slice(data);
            v.resize(align4(v.len()), 0);
            v
        }

        fn ack(msg_type: u16, flags: u16, fixed: &[u8]) -> Result<(), NlError> {
            request_messages(msg_type, NLM_F_REQUEST | NLM_F_ACK | flags, fixed, &[]).map(drop)
        }

        fn cstr(name: &str) -> Vec<u8> {
            let mut v = name.as_bytes().to_vec();
            v.push(0);
            v
        }

        /// netlink.LinkAdd(&netlink.Veth{Name: name, PeerName: peer})
        pub fn veth_add(name: &str, peer: &str) -> Result<(), NlError> {
            let mut peer_info = vec![0u8; IFINFOMSG_LEN];
            peer_info.extend(plain(IFLA_IFNAME, &cstr(peer)));
            let data = nest(IFLA_INFO_DATA, &nest(VETH_INFO_PEER, &peer_info));
            let mut info = plain(IFLA_INFO_KIND, b"veth");
            info.extend(data);
            let mut fixed = vec![0u8; IFINFOMSG_LEN];
            fixed.extend(plain(IFLA_IFNAME, &cstr(name)));
            fixed.extend(nest(IFLA_LINKINFO, &info));
            ack(RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, &fixed)
        }

        /// netlink.LinkSetUp
        pub fn link_set_up(index: i32) -> Result<(), NlError> {
            let mut fixed = vec![0u8; IFINFOMSG_LEN];
            fixed[4..8].copy_from_slice(&index.to_ne_bytes());
            fixed[8..12].copy_from_slice(&IFF_UP.to_ne_bytes());
            fixed[12..16].copy_from_slice(&IFF_UP.to_ne_bytes());
            ack(RTM_NEWLINK, 0, &fixed)
        }

        /// netlink.AddrAdd (IPv6, with IFA_F_NODAD so it is usable at once)
        pub fn addr_add_v6(index: i32, addr: std::net::Ipv6Addr, prefix_len: u8) -> Result<(), NlError> {
            let mut fixed = vec![libc::AF_INET6 as u8, prefix_len, 0x02 /* IFA_F_NODAD */, 0];
            fixed.extend_from_slice(&index.to_ne_bytes());
            fixed.extend(plain(IFA_LOCAL, &addr.octets()));
            fixed.extend(plain(IFA_ADDRESS, &addr.octets()));
            ack(RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL, &fixed)
        }

        fn route_msg(index: i32, dst: Option<(std::net::Ipv6Addr, u8)>, gw: Option<std::net::Ipv6Addr>) -> Vec<u8> {
            // rtmsg: family, dst_len, src_len, tos, table=main, protocol=boot, scope, type=unicast, flags
            let scope = if gw.is_some() {
                0
            } else {
                253 /* RT_SCOPE_LINK */
            };
            let mut fixed = vec![libc::AF_INET6 as u8, dst.map_or(0, |d| d.1), 0, 0, 254, 3, scope, 1, 0, 0, 0, 0];
            if let Some((d, _)) = dst {
                fixed.extend(plain(RTA_DST, &d.octets()));
            }
            if let Some(g) = gw {
                fixed.extend(plain(RTA_GATEWAY, &g.octets()));
            }
            fixed.extend(plain(RTA_OIF, &(index as u32).to_ne_bytes()));
            fixed
        }

        /// netlink.RouteAdd
        pub fn route_add(
            index: i32,
            dst: Option<(std::net::Ipv6Addr, u8)>,
            gw: Option<std::net::Ipv6Addr>,
        ) -> Result<(), NlError> {
            ack(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, &route_msg(index, dst, gw))
        }

        /// netlink.RouteDel
        pub fn route_del(index: i32, dst: Option<(std::net::Ipv6Addr, u8)>) -> Result<(), NlError> {
            ack(RTM_DELROUTE, 0, &route_msg(index, dst, None))
        }
    }

    /// sing-box fakeip_icmp_route_test.go::TestInterfaceRoutesIPv6Prefix: exact kernel route
    /// selection rather than inferring FakeIP reachability from unrelated addresses. Creates a
    /// veth pair in a fresh network namespace (a dedicated thread, as enterTestNetworkNamespace).
    /// Run with KITE_EBPF_PRIV=1 cargo test -p core-ebpf-probe -- --ignored.
    #[test]
    #[ignore]
    fn interface_routes_ipv6_prefix_selects_the_kernel_route() {
        if std::env::var("KITE_EBPF_PRIV").as_deref() != Ok("1") {
            eprintln!("skipped: set KITE_EBPF_PRIV=1 (needs CAP_NET_ADMIN / CAP_SYS_ADMIN)");
            return;
        }
        std::thread::spawn(|| {
            // SAFETY: unshare on this thread only; the thread ends with the test.
            assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0, "unshare(CLONE_NEWNET)");
            let fakeip = Prefix::must("fc00::/18");
            setup::veth_add("sbicmprt0", "sbicmprt1").expect("create veth pair");
            let (self_index, _) = link_by_name("sbicmprt0").expect("find veth");
            setup::link_set_up(self_index).expect("bring up veth");
            let (peer_index, _) = link_by_name("sbicmprt1").expect("find veth peer");
            setup::link_set_up(peer_index).expect("bring up veth peer");
            let me = self_index as u32;

            // only the link-local /64 the kernel installs: not routable
            assert_eq!(interface_routes_ipv6_prefix(me, &fakeip), Ok(false), "link-local only");

            setup::addr_add_v6(self_index, "2001:db8::1".parse().unwrap(), 64).expect("assign a global address");
            assert_eq!(interface_routes_ipv6_prefix(me, &fakeip), Ok(false), "unrelated global route only");

            let dst = Some(("fc00::".parse().unwrap(), 18));
            setup::route_add(peer_index, dst, None).expect("add FakeIP route through wrong interface");
            assert_eq!(interface_routes_ipv6_prefix(me, &fakeip), Ok(false), "route uses another interface");
            setup::route_del(peer_index, dst).expect("remove FakeIP route through wrong interface");

            setup::route_add(self_index, dst, None).expect("add matching FakeIP route");
            assert_eq!(interface_routes_ipv6_prefix(me, &fakeip), Ok(true), "matching route");
            setup::route_del(self_index, dst).expect("remove matching FakeIP route");

            setup::route_add(self_index, None, Some("fe80::1".parse().unwrap())).expect("add a default route");
            assert_eq!(interface_routes_ipv6_prefix(me, &fakeip), Ok(true), "default route");
        })
        .join()
        .unwrap();
    }

    /// Talks to the kernel; read-only. Run with KITE_EBPF_PRIV=1 cargo test -- --ignored.
    #[test]
    #[ignore]
    fn loopback_is_listed() {
        assert!(link_list().unwrap() >= 1);
        let (index, link) = link_by_name("lo").unwrap();
        assert!(index > 0);
        assert_eq!(link.encap_type, "loopback");
        assert_eq!(link_by_name("kite-nolink0").unwrap_err().message, "Link not found");
        qdisc_kinds(index).unwrap();
    }

    /// N5f: nl/nl_linux.go:40-41, :517-522 — every request socket carries SO_SNDTIMEO and
    /// SO_RCVTIMEO of `SocketTimeoutTv` (60 s).
    #[test]
    fn n5f_socket_timeouts() {
        assert_eq!(SOCKET_TIMEOUT, Duration::from_secs(60));
        let fd = route_socket(SOCKET_TIMEOUT).unwrap();
        for opt in [libc::SO_SNDTIMEO, libc::SO_RCVTIMEO] {
            // SAFETY: tv is writable for len bytes.
            let mut tv: libc::timeval = unsafe { std::mem::zeroed() };
            let mut len = std::mem::size_of::<libc::timeval>() as libc::socklen_t;
            let rc = unsafe {
                libc::getsockopt(
                    fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    opt,
                    (&mut tv as *mut libc::timeval).cast(),
                    &mut len,
                )
            };
            assert_eq!(rc, 0);
            assert_eq!((tv.tv_sec, tv.tv_usec), (60, 0), "option {opt}");
        }
    }

    /// N5f, intentional deviation (see SOCKET_TIMEOUT): a receive that outlasts the timeout fails
    /// the call with EAGAIN "resource temporarily unavailable" (Go's Errno text); Go's netpoller
    /// read (nl/nl_linux.go:633-653, :779-800) would keep waiting.
    #[test]
    fn n5f_receive_times_out_with_eagain() {
        let fd = route_socket(Duration::from_millis(50)).unwrap();
        let mut buf = vec![0u8; 64];
        let started = std::time::Instant::now();
        assert_eq!(
            receive(&fd, &mut buf),
            Err(NlError { errno: Some(libc::EAGAIN), message: "resource temporarily unavailable".into() })
        );
        assert!(started.elapsed() >= Duration::from_millis(40));
    }

    /// N5f: link_linux.go:1743-1755 `execGetLink` — the by-name answer must be exactly one message
    /// (Execute resType 0 keeps any type); two are "More than one link found", not a lookup by type.
    #[test]
    fn n5f_link_by_name_exec_get_link() {
        let by_dump = AtomicBool::new(false);
        let no_dump = || -> Result<Vec<NlMessage>, NlError> { panic!("no dump") };
        let two = || Ok(vec![named_link(2, "wlan0"), named_link(3, "wlan0")]);
        assert_eq!(
            link_by_name_with("wlan0", &by_dump, two, no_dump).unwrap_err(),
            NlError { errno: None, message: "More than one link found".into() }
        );
        let other_type = || Ok(vec![(99, named_link(4, "wlan0").1)]);
        assert_eq!(link_by_name_with("wlan0", &by_dump, other_type, no_dump).unwrap().0, 4);
    }

    /// N5f: LinkByIndex / LinkList / LinkByName now run through `Execute` (socket timeouts, Seq /
    /// portid checks, nl/nl_linux.go:496-610) against this host's kernel (`--ignored`).
    #[test]
    #[ignore]
    fn n5f_links_through_execute() {
        let (index, _) = link_by_name("lo").unwrap();
        assert_eq!(crate::default_iface::link_name(index as u32).unwrap(), "lo");
        assert_eq!(crate::default_iface::link_by_index(0x7fff_fff0).unwrap_err().errno, Some(libc::ENODEV));
        assert_eq!(
            crate::default_iface::execute(RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, &[0; IFINFOMSG_LEN], &[], 0)
                .unwrap()
                .len(),
            link_list().unwrap(),
            "a link dump has only RTM_NEWLINK replies"
        );
    }
}
