//! The read-only rtnetlink queries of the preflight: `LinkList`, `LinkByName` and `QdiscList`, as
//! sing-ebpf calls them through vishvananda/netlink (`internal/core/kernel_probe.go`). Requests
//! only; nothing here creates or changes a link, a qdisc or a filter.

use crate::bpf::errno_text;
use core_ebpf_config::kernel_probe::{ProbeError, ProbeLink};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

const NLMSG_HDRLEN: usize = 16;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_DUMP: u16 = 0x300;
const RTM_GETLINK: u16 = 18;
const RTM_NEWLINK: u16 = 16;
const RTM_GETQDISC: u16 = 38;
const RTM_NEWQDISC: u16 = 36;
const IFLA_ADDRESS: u16 = 1;
const IFLA_IFNAME: u16 = 3;
const TCA_KIND: u16 = 1;
const IFF_UP: u32 = 1;
const IFINFOMSG_LEN: usize = 16;
const TCMSG_LEN: usize = 20;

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
    fn errno(e: i32) -> Self {
        NlError { errno: Some(e), message: errno_text(e) }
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

pub fn request_messages(
    msg_type: u16,
    flags: u16,
    fixed: &[u8],
    attrs: &[(u16, &[u8])],
) -> Result<Vec<NlMessage>, NlError> {
    // SAFETY: plain socket(2); the fd is owned below.
    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_ROUTE) };
    if fd < 0 {
        return Err(NlError::errno(last_errno()));
    }
    // SAFETY: fd is a fresh descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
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
    let dump = flags & NLM_F_DUMP != 0;
    let mut out = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        // SAFETY: buf is writable for its length.
        let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n < 0 {
            let e = last_errno();
            if e == libc::EINTR {
                continue;
            }
            return Err(NlError::errno(e));
        }
        if parse_messages(&buf[..n as usize], dump, &mut out)? {
            return Ok(out);
        }
    }
}

/// netlink `LinkList` (RTM_GETLINK dump).
pub fn link_list() -> Result<usize, NlError> {
    let fixed = [0u8; IFINFOMSG_LEN];
    Ok(request_messages(RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, &fixed, &[])?
        .iter()
        .filter(|(t, _)| *t == RTM_NEWLINK)
        .count())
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

/// netlink `LinkByName`: ENODEV is vishvananda's "Link not found".
pub fn link_by_name(name: &str) -> Result<(i32, ProbeLink), NlError> {
    let fixed = [0u8; IFINFOMSG_LEN];
    let mut ifname = name.as_bytes().to_vec();
    ifname.push(0);
    let messages = request_messages(RTM_GETLINK, NLM_F_REQUEST, &fixed, &[(IFLA_IFNAME, &ifname)]).map_err(|e| {
        if e.errno == Some(libc::ENODEV) {
            NlError { errno: e.errno, message: "Link not found".into() }
        } else {
            e
        }
    })?;
    messages
        .iter()
        .filter(|(t, _)| *t == RTM_NEWLINK)
        .find_map(|(_, p)| parse_link(p))
        .ok_or(NlError { errno: Some(libc::ENODEV), message: "Link not found".into() })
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

    fn message(t: u16, payload: &[u8]) -> Vec<u8> {
        let mut v = ((NLMSG_HDRLEN + payload.len()) as u32).to_ne_bytes().to_vec();
        v.extend_from_slice(&t.to_ne_bytes());
        v.extend_from_slice(&[0; 10]);
        v.extend_from_slice(payload);
        v.resize(align4(v.len()), 0);
        v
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

    /// Talks to the kernel; read-only. Run with KITE_EBPF_PRIV=1 cargo test -- --ignored.
    #[test]
    #[ignore]
    fn loopback_is_listed() {
        assert!(link_list().unwrap() >= 1);
        let (index, link) = link_by_name("lo").unwrap();
        assert!(index > 0);
        assert_eq!(link.encap_type, "loopback");
        assert_eq!(link_by_name("kite-no-such-link").unwrap_err().message, "Link not found");
        qdisc_kinds(index).unwrap();
    }
}
