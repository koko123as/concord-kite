//! Minimal synchronous rtnetlink: dump links/addresses/routes/rules, add/delete the fwmark rule
//! and the `local 0.0.0.0/0 dev lo` route, list the tc filters on a clsact hook, create/delete the
//! fake IPv6 dummy link with its address and per-network default routes, and an event socket for
//! link/address/route/rule/tc changes. (Attaching tc filters and adding the clsact
//! qdisc go through aya's own netlink code.)
use std::io;
use std::mem::size_of;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

const NLMSG_HDRLEN: usize = 16;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;
const NLM_F_DUMP: u16 = 0x300;
/// The dump was interrupted by a change (inconsistent snapshot): treat it as failed and retry.
const NLM_F_DUMP_INTR: u16 = 0x10;

const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_DELADDR: u16 = 21;
const RTM_GETADDR: u16 = 22;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;
const RTM_NEWRULE: u16 = 32;
const RTM_DELRULE: u16 = 33;
const RTM_GETRULE: u16 = 34;
const RTM_GETTFILTER: u16 = 46;

const IFLA_IFNAME: u16 = 3;
const IFLA_LINKINFO: u16 = 18;
const IFLA_INFO_KIND: u16 = 1;
/// rtattr type flag of a nested attribute (strict kernels require it on IFLA_LINKINFO)
const NLA_F_NESTED: u16 = 0x8000;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_FLAGS: u16 = 8;
/// no duplicate address detection: the address is usable (and a valid prefsrc) at once
pub const IFA_F_NODAD: u32 = 0x02;
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_PRIORITY: u16 = 6;
const RTA_PREFSRC: u16 = 7;
const RTA_TABLE: u16 = 15;
const FRA_IIFNAME: u16 = 3;
const FRA_PRIORITY: u16 = 6;
const FRA_FWMARK: u16 = 10;
const FRA_TABLE: u16 = 15;
const FRA_FWMASK: u16 = 16;
const FRA_OIFNAME: u16 = 17;
const FRA_UID_RANGE: u16 = 20;
const TCA_KIND: u16 = 1;
const TCA_OPTIONS: u16 = 2;
const TCA_BPF_NAME: u16 = 7;

/// `TC_H_MAKE(TC_H_CLSACT, TC_H_MIN_INGRESS)` / `TC_H_MIN_EGRESS`: the two clsact hooks.
pub const TC_PARENT_INGRESS: u32 = 0xffff_fff2;
pub const TC_PARENT_EGRESS: u32 = 0xffff_fff3;

pub const RTN_UNICAST: u8 = 1;
const RTN_LOCAL: u8 = 2;
const RT_SCOPE_HOST: u8 = 254;
const RTPROT_STATIC: u8 = 4;
const FR_ACT_TO_TBL: u8 = 1;
pub const RT_TABLE_MAIN: u32 = 254;

/// Multicast groups for `Nl::events`.
const RTMGRP_LINK: u32 = 0x1;
/// qdisc/filter changes (someone deleting our filter or the clsact qdisc triggers a resync)
const RTMGRP_TC: u32 = 0x8;
const RTMGRP_IPV4_IFADDR: u32 = 0x10;
const RTMGRP_IPV4_ROUTE: u32 = 0x40;
const RTMGRP_IPV4_RULE: u32 = 0x80;
/// IPv6 groups (RTNLGRP_IPV6_IFADDR 9, RTNLGRP_IPV6_ROUTE 11, RTNLGRP_IPV6_RULE 19): only with
/// the IPv6 feature, so default runs see the same events as before.
const RTMGRP_IPV6_IFADDR: u32 = 0x100;
const RTMGRP_IPV6_ROUTE: u32 = 0x400;
const RTMGRP_IPV6_RULE: u32 = 1 << 18;

#[derive(Debug, Clone)]
pub struct Link {
    pub index: u32,
    pub name: String,
    /// ARPHRD_* (1 = Ethernet; 519 = raw IP; 65534 = none; 772 = loopback)
    pub hwtype: u16,
    pub up: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Route {
    pub table: u32,
    pub dst: Option<Ipv4Addr>,
    pub dst_len: u8,
    pub rtype: u8,
    pub oif: Option<u32>,
    /// RTA_PRIORITY (metric); 0 when absent
    pub metric: u32,
    /// RTA_PREFSRC of an IPv6 route (`src` in `ip -6 route`)
    pub prefsrc6: Option<Ipv6Addr>,
}

/// One entry of a tc filter dump on a clsact hook.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter {
    /// tc priority (`pref`)
    pub prio: u16,
    /// filter handle; 0 for the per-priority header entry the kernel emits before the filters
    pub handle: u32,
    /// classifier kind, e.g. "bpf", "u32", "matchall"
    pub kind: String,
    /// TCA_BPF_NAME of a bpf filter (aya and iproute2 set it to the program/section name)
    pub name: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Rule {
    pub prio: u32,
    pub table: u32,
    pub fwmark: u32,
    pub fwmask: u32,
    pub iif: Option<String>,
    pub action: u8,
    /// `oif NAME` selector (netd's per-interface rules)
    pub oif: Option<String>,
    /// `uidrange A-B` selector: the rule only applies to some apps (netd's per-app networks)
    pub uidrange: bool,
    /// `from PREFIX` / `to PREFIX` selector (non-zero src_len / dst_len)
    pub addr_selector: bool,
}

/// One of kited's fwmark rules: family, priority, mark (= mask), table, and whether it is limited
/// to `iif lo` (locally generated / looped-back packets; the downstream rule has no iif).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleSpec {
    pub family: u8,
    pub pref: u32,
    pub mark: u32,
    pub table: u32,
    pub iif_lo: bool,
}

impl RuleSpec {
    pub fn v4_lo(pref: u32, mark: u32, table: u32) -> Self {
        RuleSpec { family: libc::AF_INET as u8, pref, mark, table, iif_lo: true }
    }
    pub fn describe(&self) -> String {
        format!(
            "ip{} rule pref {} fwmark {:#x}/{:#x}{} lookup {}",
            if self.family == libc::AF_INET6 as u8 { " -6" } else { "" },
            self.pref,
            self.mark,
            self.mark,
            if self.iif_lo { " iif lo" } else { "" },
            self.table
        )
    }
    /// Is this rule among `rules` (a dump of the same family)?
    pub fn present_in(&self, rules: &[Rule]) -> bool {
        rules.iter().any(|r| {
            r.prio == self.pref
                && r.table == self.table
                && r.fwmark == self.mark
                && (r.iif.as_deref() == Some("lo")) == self.iif_lo
        })
    }
}

pub struct Nl {
    fd: OwnedFd,
    seq: u32,
}

/// What `Nl::drain` read.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Drained {
    pub msgs: usize,
    /// a non-tc message (link/address/route/rule) or a lost batch
    pub other: bool,
    /// ifindexes of RTM_NEWLINK messages with IFF_UP: a new uplink is attached right away
    pub up_links: Vec<u32>,
}

/// rtnetlink message types of the tc family: qdisc, class, filter, chain (RTM_NEWQDISC = 36 ..
/// RTM_GETTFILTER = 46, RTM_NEWCHAIN = 100 .. 102)
pub fn is_tc_msg(ty: u16) -> bool {
    (36..=47).contains(&ty) || (100..=103).contains(&ty)
}

impl Drained {
    /// Account one datagram of netlink messages.
    pub fn add(&mut self, mut b: &[u8]) {
        while b.len() >= NLMSG_HDRLEN {
            let len = u32::from_ne_bytes([b[0], b[1], b[2], b[3]]) as usize;
            let ty = u16::from_ne_bytes([b[4], b[5]]);
            if len < NLMSG_HDRLEN || len > b.len() {
                self.other = true;
                return;
            }
            self.msgs += 1;
            if !is_tc_msg(ty) {
                self.other = true;
            }
            // RTM_NEWLINK (16): ifinfomsg { family u8, pad u8, type u16, index i32, flags u32, .. }
            if ty == 16 && len >= NLMSG_HDRLEN + 16 {
                let p = &b[NLMSG_HDRLEN..];
                let index = u32::from_ne_bytes([p[4], p[5], p[6], p[7]]);
                let flags = u32::from_ne_bytes([p[8], p[9], p[10], p[11]]);
                if flags & libc::IFF_UP as u32 != 0 && !self.up_links.contains(&index) {
                    self.up_links.push(index);
                }
            }
            b = &b[align4(len).min(b.len())..];
        }
    }
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn push_attr(buf: &mut Vec<u8>, ty: u16, data: &[u8]) {
    let len = 4 + data.len();
    buf.extend_from_slice(&(len as u16).to_ne_bytes());
    buf.extend_from_slice(&ty.to_ne_bytes());
    buf.extend_from_slice(data);
    buf.resize(align4(buf.len()), 0);
}

/// Iterate `(type, payload)` over rtattrs.
fn attrs(mut b: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        if b.len() < 4 {
            return None;
        }
        let len = u16::from_ne_bytes([b[0], b[1]]) as usize;
        let ty = u16::from_ne_bytes([b[2], b[3]]) & 0x3fff; // strip NLA_F_NESTED/NET_BYTEORDER
        if len < 4 || len > b.len() {
            return None;
        }
        let data = &b[4..len];
        b = &b[align4(len).min(b.len())..];
        Some((ty, data))
    })
}

fn u32_of(d: &[u8]) -> Option<u32> {
    d.get(..4).map(|x| u32::from_ne_bytes([x[0], x[1], x[2], x[3]]))
}

fn ip_of(d: &[u8]) -> Option<Ipv4Addr> {
    d.get(..4).map(|x| Ipv4Addr::new(x[0], x[1], x[2], x[3]))
}

fn ip6_of(d: &[u8]) -> Option<Ipv6Addr> {
    let b: [u8; 16] = d.get(..16)?.try_into().ok()?;
    Some(Ipv6Addr::from(b))
}

fn str_of(d: &[u8]) -> String {
    let end = d.iter().position(|&c| c == 0).unwrap_or(d.len());
    String::from_utf8_lossy(&d[..end]).into_owned()
}

impl Nl {
    fn open_groups(groups: u32) -> io::Result<Self> {
        // SAFETY: plain syscalls on a socket we own.
        let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_ROUTE) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        sa.nl_family = libc::AF_NETLINK as u16;
        sa.nl_groups = groups;
        let rc = unsafe {
            libc::bind(fd.as_raw_fd(), &sa as *const _ as *const libc::sockaddr, size_of::<libc::sockaddr_nl>() as u32)
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { fd, seq: 1 })
    }

    pub fn open() -> io::Result<Self> {
        Self::open_groups(0)
    }

    /// Socket subscribed to link, IPv4 address, IPv4 route, IPv4 rule and tc changes (and the IPv6
    /// address/route/rule changes with `v6`).
    pub fn events(v6: bool) -> io::Result<Self> {
        let mut g = RTMGRP_LINK | RTMGRP_TC | RTMGRP_IPV4_IFADDR | RTMGRP_IPV4_ROUTE | RTMGRP_IPV4_RULE;
        if v6 {
            g |= RTMGRP_IPV6_IFADDR | RTMGRP_IPV6_ROUTE | RTMGRP_IPV6_RULE;
        }
        let s = Self::open_groups(g)?;
        // non-blocking, so drain() can empty it
        unsafe {
            let fl = libc::fcntl(s.fd.as_raw_fd(), libc::F_GETFL);
            libc::fcntl(s.fd.as_raw_fd(), libc::F_SETFL, fl | libc::O_NONBLOCK);
        }
        Ok(s)
    }

    pub fn raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Read and discard everything queued (events only matter as a "something changed" signal).
    /// Says whether anything other than tc (qdisc/filter) changes came in: kited's own attach and
    /// detach produce tc events, which must not trigger another resync right away.
    pub fn drain(&self) -> Drained {
        let mut buf = vec![0u8; 65536];
        let mut d = Drained::default();
        loop {
            let r = unsafe { libc::recv(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if r < 0 {
                // ENOBUFS (overrun): events were lost, so it may have been anything
                if std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOBUFS) {
                    d.msgs += 1;
                    d.other = true;
                    continue;
                }
                return d;
            }
            if r == 0 {
                return d;
            }
            d.add(&buf[..r as usize]);
        }
    }

    fn send(&mut self, ty: u16, flags: u16, body: &[u8]) -> io::Result<u32> {
        self.seq = self.seq.wrapping_add(1);
        let mut msg = Vec::with_capacity(NLMSG_HDRLEN + body.len());
        msg.extend_from_slice(&((NLMSG_HDRLEN + body.len()) as u32).to_ne_bytes());
        msg.extend_from_slice(&ty.to_ne_bytes());
        msg.extend_from_slice(&(flags | NLM_F_REQUEST).to_ne_bytes());
        msg.extend_from_slice(&self.seq.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());
        msg.extend_from_slice(body);
        let r = unsafe { libc::send(self.fd.as_raw_fd(), msg.as_ptr().cast(), msg.len(), 0) };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(self.seq)
    }

    /// Collect replies to `seq` until DONE (dump) or the ACK/error (request). Returns payloads
    /// (after the nlmsghdr) of data messages.
    fn collect(&self, seq: u32) -> io::Result<Vec<(u16, Vec<u8>)>> {
        let mut out = Vec::new();
        let mut intr = false;
        let mut buf = vec![0u8; 65536];
        loop {
            let r = unsafe { libc::recv(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if r < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            let mut b = &buf[..r as usize];
            while b.len() >= NLMSG_HDRLEN {
                let len = u32_of(&b[0..4]).unwrap() as usize;
                let ty = u16::from_ne_bytes([b[4], b[5]]);
                let flags = u16::from_ne_bytes([b[6], b[7]]);
                let mseq = u32_of(&b[8..12]).unwrap();
                if len < NLMSG_HDRLEN || len > b.len() {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "short netlink message"));
                }
                let payload = &b[NLMSG_HDRLEN..len];
                b = &b[align4(len).min(b.len())..];
                if mseq != seq {
                    continue;
                }
                // read the dump to its end so the next request starts clean, then fail it
                intr |= flags & NLM_F_DUMP_INTR != 0;
                match ty {
                    NLMSG_DONE if intr => {
                        return Err(io::Error::other("netlink dump interrupted by a change (NLM_F_DUMP_INTR)"))
                    }
                    NLMSG_DONE => return Ok(out),
                    NLMSG_ERROR => {
                        let err = payload.get(..4).map(|x| i32::from_ne_bytes([x[0], x[1], x[2], x[3]])).unwrap_or(0);
                        if err == 0 {
                            return Ok(out);
                        }
                        return Err(io::Error::from_raw_os_error(-err));
                    }
                    _ => out.push((ty, payload.to_vec())),
                }
            }
        }
    }

    fn dump(&mut self, ty: u16, hdr: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        let seq = self.send(ty, NLM_F_DUMP, hdr)?;
        Ok(self.collect(seq)?.into_iter().map(|(_, p)| p).collect())
    }

    fn request(&mut self, ty: u16, flags: u16, body: &[u8]) -> io::Result<()> {
        let seq = self.send(ty, flags | NLM_F_ACK, body)?;
        self.collect(seq).map(|_| ())
    }

    pub fn links(&mut self) -> io::Result<Vec<Link>> {
        let hdr = [0u8; 16]; // ifinfomsg, AF_UNSPEC
        let mut v = Vec::new();
        for p in self.dump(RTM_GETLINK, &hdr)? {
            if p.len() < 16 {
                continue;
            }
            let hwtype = u16::from_ne_bytes([p[2], p[3]]);
            let index = u32_of(&p[4..8]).unwrap();
            let flags = u32_of(&p[8..12]).unwrap();
            let name = attrs(&p[16..]).find(|(t, _)| *t == IFLA_IFNAME).map(|(_, d)| str_of(d));
            if let Some(name) = name {
                v.push(Link { index, name, hwtype, up: flags & libc::IFF_UP as u32 != 0 });
            }
        }
        Ok(v)
    }

    /// (ifindex, local address) of every IPv4 address.
    pub fn addrs4(&mut self) -> io::Result<Vec<(u32, Ipv4Addr)>> {
        let mut hdr = [0u8; 8]; // ifaddrmsg
        hdr[0] = libc::AF_INET as u8;
        let mut v = Vec::new();
        for p in self.dump(RTM_GETADDR, &hdr)? {
            if p.len() < 8 || p[0] != libc::AF_INET as u8 {
                continue;
            }
            let index = u32_of(&p[4..8]).unwrap();
            let mut local = None;
            let mut addr = None;
            for (t, d) in attrs(&p[8..]) {
                match t {
                    IFA_LOCAL => local = ip_of(d),
                    IFA_ADDRESS => addr = ip_of(d),
                    _ => {}
                }
            }
            if let Some(a) = local.or(addr) {
                v.push((index, a));
            }
        }
        Ok(v)
    }

    /// (ifindex, address) of every IPv6 address.
    pub fn addrs6(&mut self) -> io::Result<Vec<(u32, Ipv6Addr)>> {
        let mut hdr = [0u8; 8]; // ifaddrmsg
        hdr[0] = libc::AF_INET6 as u8;
        let mut v = Vec::new();
        for p in self.dump(RTM_GETADDR, &hdr)? {
            if p.len() < 8 || p[0] != libc::AF_INET6 as u8 {
                continue;
            }
            let index = u32_of(&p[4..8]).unwrap();
            let mut local = None;
            let mut addr = None;
            for (t, d) in attrs(&p[8..]) {
                match t {
                    IFA_LOCAL => local = ip6_of(d),
                    IFA_ADDRESS => addr = ip6_of(d),
                    _ => {}
                }
            }
            if let Some(a) = local.or(addr) {
                v.push((index, a));
            }
        }
        Ok(v)
    }

    /// IPv6 routes of every table (only what kited checks: table, prefix length, type).
    pub fn routes6(&mut self) -> io::Result<Vec<Route>> {
        let mut hdr = [0u8; 12]; // rtmsg
        hdr[0] = libc::AF_INET6 as u8;
        let mut v = Vec::new();
        for p in self.dump(RTM_GETROUTE, &hdr)? {
            if p.len() < 12 || p[0] != libc::AF_INET6 as u8 {
                continue;
            }
            let mut r = Route { table: p[4] as u32, dst_len: p[1], rtype: p[7], ..Default::default() };
            for (t, d) in attrs(&p[12..]) {
                match t {
                    RTA_TABLE => r.table = u32_of(d).unwrap_or(r.table),
                    RTA_OIF => r.oif = u32_of(d),
                    RTA_PRIORITY => r.metric = u32_of(d).unwrap_or(0),
                    RTA_PREFSRC => r.prefsrc6 = ip6_of(d),
                    _ => {}
                }
            }
            v.push(r);
        }
        Ok(v)
    }

    /// IPv4 routes of every table.
    pub fn routes4(&mut self) -> io::Result<Vec<Route>> {
        let mut hdr = [0u8; 12]; // rtmsg
        hdr[0] = libc::AF_INET as u8;
        let mut v = Vec::new();
        for p in self.dump(RTM_GETROUTE, &hdr)? {
            if p.len() < 12 || p[0] != libc::AF_INET as u8 {
                continue;
            }
            let mut r = Route { table: p[4] as u32, dst_len: p[1], rtype: p[7], ..Default::default() };
            for (t, d) in attrs(&p[12..]) {
                match t {
                    RTA_TABLE => r.table = u32_of(d).unwrap_or(r.table),
                    RTA_OIF => r.oif = u32_of(d),
                    RTA_PRIORITY => r.metric = u32_of(d).unwrap_or(0),
                    RTA_DST => r.dst = ip_of(d),
                    _ => {}
                }
            }
            v.push(r);
        }
        Ok(v)
    }

    pub fn rules4(&mut self) -> io::Result<Vec<Rule>> {
        self.rules(libc::AF_INET as u8)
    }

    pub fn rules6(&mut self) -> io::Result<Vec<Rule>> {
        self.rules(libc::AF_INET6 as u8)
    }

    fn rules(&mut self, family: u8) -> io::Result<Vec<Rule>> {
        let mut hdr = [0u8; 12]; // fib_rule_hdr
        hdr[0] = family;
        let mut v = Vec::new();
        for p in self.dump(RTM_GETRULE, &hdr)? {
            if p.len() < 12 || p[0] != family {
                continue;
            }
            // fib_rule_hdr: family, dst_len, src_len, tos, table, res1, res2, action, flags
            let mut r =
                Rule { table: p[4] as u32, action: p[7], addr_selector: p[1] != 0 || p[2] != 0, ..Default::default() };
            for (t, d) in attrs(&p[12..]) {
                match t {
                    FRA_PRIORITY => r.prio = u32_of(d).unwrap_or(0),
                    FRA_TABLE => r.table = u32_of(d).unwrap_or(r.table),
                    FRA_FWMARK => r.fwmark = u32_of(d).unwrap_or(0),
                    FRA_FWMASK => r.fwmask = u32_of(d).unwrap_or(0),
                    FRA_IIFNAME => r.iif = Some(str_of(d)),
                    FRA_OIFNAME => r.oif = Some(str_of(d)),
                    FRA_UID_RANGE => r.uidrange = true,
                    _ => {}
                }
            }
            v.push(r);
        }
        Ok(v)
    }

    fn rule_msg(family: u8, pref: u32, mark: u32, mask: u32, table: u32, iif: Option<&str>) -> Vec<u8> {
        let mut b = vec![0u8; 12];
        b[0] = family;
        b[4] = if table < 256 { table as u8 } else { 0 }; // RT_TABLE_UNSPEC + FRA_TABLE for big ids
        b[7] = FR_ACT_TO_TBL;
        push_attr(&mut b, FRA_PRIORITY, &pref.to_ne_bytes());
        push_attr(&mut b, FRA_FWMARK, &mark.to_ne_bytes());
        push_attr(&mut b, FRA_FWMASK, &mask.to_ne_bytes());
        push_attr(&mut b, FRA_TABLE, &table.to_ne_bytes());
        if let Some(iif) = iif {
            let mut name = iif.as_bytes().to_vec();
            name.push(0);
            push_attr(&mut b, FRA_IIFNAME, &name);
        }
        b
    }

    /// `ip rule add pref P fwmark M/M iif lo lookup T`
    pub fn add_rule(&mut self, pref: u32, mark: u32, table: u32) -> io::Result<()> {
        self.add_rule_ex(&RuleSpec::v4_lo(pref, mark, table))
    }

    pub fn del_rule(&mut self, pref: u32, mark: u32, table: u32) -> io::Result<()> {
        self.del_rule_ex(&RuleSpec::v4_lo(pref, mark, table))
    }

    /// `ip [-6] rule add pref P fwmark M/M [iif lo] lookup T`
    pub fn add_rule_ex(&mut self, r: &RuleSpec) -> io::Result<()> {
        let b = Self::rule_msg(r.family, r.pref, r.mark, r.mark, r.table, r.iif_lo.then_some("lo"));
        self.request(RTM_NEWRULE, NLM_F_CREATE | NLM_F_EXCL, &b)
    }

    pub fn del_rule_ex(&mut self, r: &RuleSpec) -> io::Result<()> {
        let b = Self::rule_msg(r.family, r.pref, r.mark, r.mark, r.table, r.iif_lo.then_some("lo"));
        self.request(RTM_DELRULE, 0, &b)
    }

    /// `ip -6 route add local ::/0 dev lo table T`
    pub fn add_local_route6(&mut self, table: u32, lo_ifindex: u32) -> io::Result<()> {
        let b = Self::local_route_msg_f(libc::AF_INET6 as u8, table, lo_ifindex);
        self.request(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, &b)
    }

    pub fn del_local_route6(&mut self, table: u32, lo_ifindex: u32) -> io::Result<()> {
        let b = Self::local_route_msg_f(libc::AF_INET6 as u8, table, lo_ifindex);
        self.request(RTM_DELROUTE, 0, &b)
    }

    fn local_route_msg(table: u32, lo_ifindex: u32) -> Vec<u8> {
        Self::local_route_msg_f(libc::AF_INET as u8, table, lo_ifindex)
    }

    fn local_route_msg_f(family: u8, table: u32, lo_ifindex: u32) -> Vec<u8> {
        let mut b = vec![0u8; 12];
        b[0] = family; // family; dst_len 0 = default
        b[4] = if table < 256 { table as u8 } else { 0 };
        b[5] = RTPROT_STATIC;
        b[6] = RT_SCOPE_HOST;
        b[7] = RTN_LOCAL;
        push_attr(&mut b, RTA_TABLE, &table.to_ne_bytes());
        push_attr(&mut b, RTA_OIF, &lo_ifindex.to_ne_bytes());
        b
    }

    /// `ip route add local 0.0.0.0/0 dev lo table T`
    pub fn add_local_route(&mut self, table: u32, lo_ifindex: u32) -> io::Result<()> {
        let b = Self::local_route_msg(table, lo_ifindex);
        self.request(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, &b)
    }

    /// `tc filter show dev <ifindex> ingress|egress`: every filter on one clsact hook, read from
    /// the kernel (not from what this process remembers). No clsact qdisc: an empty list.
    pub fn filters(&mut self, ifindex: u32, parent: u32) -> io::Result<Vec<Filter>> {
        let mut hdr = vec![0u8; 20]; // tcmsg
        hdr[4..8].copy_from_slice(&(ifindex as i32).to_ne_bytes());
        hdr[12..16].copy_from_slice(&parent.to_ne_bytes());
        let mut v = Vec::new();
        for p in self.dump(RTM_GETTFILTER, &hdr)? {
            if let Some(f) = parse_filter(&p, ifindex) {
                v.push(f);
            }
        }
        Ok(v)
    }

    pub fn del_local_route(&mut self, table: u32, lo_ifindex: u32) -> io::Result<()> {
        let b = Self::local_route_msg(table, lo_ifindex);
        self.request(RTM_DELROUTE, 0, &b)
    }

    /// `ip link add NAME type dummy` and set it up in the same request.
    pub fn add_dummy_link(&mut self, name: &str) -> io::Result<()> {
        self.request(RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, &dummy_link_msg(name))
    }

    /// `ip link set dev <ifindex> up`
    pub fn set_link_up(&mut self, ifindex: u32) -> io::Result<()> {
        self.request(RTM_NEWLINK, 0, &ifinfo_msg(ifindex, libc::IFF_UP as u32, libc::IFF_UP as u32))
    }

    /// `ip link del dev <ifindex>` (its addresses and routes go with it)
    pub fn del_link(&mut self, ifindex: u32) -> io::Result<()> {
        self.request(RTM_DELLINK, 0, &ifinfo_msg(ifindex, 0, 0))
    }

    /// `ip -6 addr add ADDR/128 dev <ifindex> nodad`
    pub fn add_addr6(&mut self, ifindex: u32, addr: Ipv6Addr) -> io::Result<()> {
        self.request(RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL, &addr6_msg(ifindex, addr))
    }

    pub fn del_addr6(&mut self, ifindex: u32, addr: Ipv6Addr) -> io::Result<()> {
        self.request(RTM_DELADDR, 0, &addr6_msg(ifindex, addr))
    }

    /// `ip -6 route add default dev <oif> src SRC metric M table T`
    pub fn add_route6_dev(&mut self, table: u32, oif: u32, src: Ipv6Addr, metric: u32) -> io::Result<()> {
        self.request(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, &route6_dev_msg(table, oif, Some(src), metric))
    }

    /// `ip -6 route del default dev <oif> metric M table T`
    pub fn del_route6_dev(&mut self, table: u32, oif: u32, metric: u32) -> io::Result<()> {
        self.request(RTM_DELROUTE, 0, &route6_dev_msg(table, oif, None, metric))
    }
}

/// ifinfomsg { family, pad, type, index, flags, change }
fn ifinfo_msg(ifindex: u32, flags: u32, change: u32) -> Vec<u8> {
    let mut b = vec![0u8; 16];
    b[4..8].copy_from_slice(&ifindex.to_ne_bytes());
    b[8..12].copy_from_slice(&flags.to_ne_bytes());
    b[12..16].copy_from_slice(&change.to_ne_bytes());
    b
}

/// RTM_NEWLINK body creating an up dummy link: ifinfomsg (IFF_UP) + IFLA_IFNAME +
/// IFLA_LINKINFO { IFLA_INFO_KIND "dummy" }.
fn dummy_link_msg(name: &str) -> Vec<u8> {
    let mut b = ifinfo_msg(0, libc::IFF_UP as u32, libc::IFF_UP as u32);
    let mut n = name.as_bytes().to_vec();
    n.push(0);
    push_attr(&mut b, IFLA_IFNAME, &n);
    let mut info = Vec::new();
    push_attr(&mut info, IFLA_INFO_KIND, b"dummy\0");
    push_attr(&mut b, IFLA_LINKINFO | NLA_F_NESTED, &info);
    b
}

/// ifaddrmsg { AF_INET6, prefixlen 128, flags NODAD, scope universe, index } + IFA_LOCAL +
/// IFA_ADDRESS + IFA_FLAGS.
fn addr6_msg(ifindex: u32, addr: Ipv6Addr) -> Vec<u8> {
    let mut b = vec![0u8; 8];
    b[0] = libc::AF_INET6 as u8;
    b[1] = 128;
    b[2] = IFA_F_NODAD as u8;
    b[4..8].copy_from_slice(&ifindex.to_ne_bytes());
    push_attr(&mut b, IFA_LOCAL, &addr.octets());
    push_attr(&mut b, IFA_ADDRESS, &addr.octets());
    push_attr(&mut b, IFA_FLAGS, &IFA_F_NODAD.to_ne_bytes());
    b
}

/// rtmsg for an IPv6 default route through a device (no gateway), optionally with a prefsrc.
fn route6_dev_msg(table: u32, oif: u32, src: Option<Ipv6Addr>, metric: u32) -> Vec<u8> {
    let mut b = vec![0u8; 12];
    b[0] = libc::AF_INET6 as u8; // dst_len 0 = default
    b[4] = if table < 256 { table as u8 } else { 0 };
    b[5] = RTPROT_STATIC;
    b[6] = 0; // RT_SCOPE_UNIVERSE
    b[7] = RTN_UNICAST;
    push_attr(&mut b, RTA_TABLE, &table.to_ne_bytes());
    push_attr(&mut b, RTA_OIF, &oif.to_ne_bytes());
    push_attr(&mut b, RTA_PRIORITY, &metric.to_ne_bytes());
    if let Some(s) = src {
        push_attr(&mut b, RTA_PREFSRC, &s.octets());
    }
    b
}

/// Decode one RTM_NEWTFILTER payload (tcmsg + attributes) that belongs to `ifindex`.
fn parse_filter(p: &[u8], ifindex: u32) -> Option<Filter> {
    if p.len() < 20 || u32_of(&p[4..8])? != ifindex {
        return None;
    }
    let handle = u32_of(&p[8..12])?;
    // tcm_info = TC_H_MAKE(prio << 16, protocol)
    let prio = (u32_of(&p[16..20])? >> 16) as u16;
    let mut f = Filter { prio, handle, ..Default::default() };
    for (t, d) in attrs(&p[20..]) {
        match t {
            TCA_KIND => f.kind = str_of(d),
            TCA_OPTIONS => {
                f.name = attrs(d).find(|(t, _)| *t == TCA_BPF_NAME).map(|(_, n)| str_of(n));
            }
            _ => {}
        }
    }
    Some(f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_dump_entry() {
        let mut p = vec![0u8; 20];
        p[4..8].copy_from_slice(&7i32.to_ne_bytes());
        p[8..12].copy_from_slice(&0x4b49u32.to_ne_bytes());
        p[12..16].copy_from_slice(&TC_PARENT_EGRESS.to_ne_bytes());
        p[16..20].copy_from_slice(&((1u32 << 16) | 0x0300).to_ne_bytes());
        push_attr(&mut p, TCA_KIND, b"bpf\0");
        let mut opts = Vec::new();
        push_attr(&mut opts, TCA_BPF_NAME, b"kited_egress_eth\0");
        push_attr(&mut p, TCA_OPTIONS, &opts);
        let f = parse_filter(&p, 7).unwrap();
        assert_eq!(f.prio, 1);
        assert_eq!(f.handle, 0x4b49);
        assert_eq!(f.kind, "bpf");
        assert_eq!(f.name.as_deref(), Some("kited_egress_eth"));
        assert!(parse_filter(&p, 8).is_none());
        assert!(parse_filter(&p[..10], 7).is_none());
    }

    #[test]
    fn attr_roundtrip() {
        let mut b = Vec::new();
        push_attr(&mut b, FRA_PRIORITY, &7990u32.to_ne_bytes());
        push_attr(&mut b, FRA_IIFNAME, b"lo\0");
        push_attr(&mut b, FRA_TABLE, &2026u32.to_ne_bytes());
        assert_eq!(b.len() % 4, 0);
        let v: Vec<_> = attrs(&b).collect();
        assert_eq!(v.len(), 3);
        assert_eq!(u32_of(v[0].1), Some(7990));
        assert_eq!(str_of(v[1].1), "lo");
        assert_eq!(u32_of(v[2].1), Some(2026));
    }

    #[test]
    fn drained_tells_tc_only_batches_apart() {
        fn msg(ty: u16) -> Vec<u8> {
            let mut m = Vec::new();
            m.extend_from_slice(&20u32.to_ne_bytes());
            m.extend_from_slice(&ty.to_ne_bytes());
            m.extend_from_slice(&[0u8; 14]);
            m
        }
        let mut d = Drained::default();
        // RTM_NEWTFILTER + RTM_DELTFILTER + RTM_NEWQDISC: what kited's own attach produces
        d.add(&[msg(44), msg(45), msg(36)].concat());
        assert_eq!(d, Drained { msgs: 3, other: false, up_links: vec![] });
        // RTM_NEWLINK, ifindex 26, IFF_UP
        let mut nl = Vec::new();
        nl.extend_from_slice(&32u32.to_ne_bytes());
        nl.extend_from_slice(&16u16.to_ne_bytes());
        nl.extend_from_slice(&[0u8; 10]); // flags, seq, pid
        nl.extend_from_slice(&[0u8; 4]); // family, pad, type
        nl.extend_from_slice(&26u32.to_ne_bytes());
        nl.extend_from_slice(&(libc::IFF_UP as u32).to_ne_bytes());
        nl.extend_from_slice(&[0u8; 4]); // change
        d.add(&nl);
        assert_eq!(d, Drained { msgs: 4, other: true, up_links: vec![26] });
        assert!(is_tc_msg(100) && !is_tc_msg(24) && !is_tc_msg(32));
    }

    #[test]
    fn dummy_link_request() {
        let b = dummy_link_msg("concord6");
        assert_eq!(u32_of(&b[8..12]), Some(libc::IFF_UP as u32));
        assert_eq!(u32_of(&b[12..16]), Some(libc::IFF_UP as u32));
        let v: Vec<_> = attrs(&b[16..]).collect();
        assert_eq!(v.len(), 2);
        assert_eq!((v[0].0, str_of(v[0].1).as_str()), (IFLA_IFNAME, "concord6"));
        // attrs() strips NLA_F_NESTED; the raw type keeps it
        assert_eq!(v[1].0, IFLA_LINKINFO);
        let raw = u16::from_ne_bytes([b[16 + 16 + 2], b[16 + 16 + 3]]);
        assert_eq!(raw, IFLA_LINKINFO | NLA_F_NESTED);
        let kind: Vec<_> = attrs(v[1].1).collect();
        assert_eq!((kind[0].0, str_of(kind[0].1).as_str()), (IFLA_INFO_KIND, "dummy"));
    }

    #[test]
    fn addr6_and_route6_requests() {
        let a: Ipv6Addr = "2001:db8:c0c0::1".parse().unwrap();
        let b = addr6_msg(42, a);
        assert_eq!((b[0], b[1], b[2] as u32, b[3]), (libc::AF_INET6 as u8, 128, IFA_F_NODAD, 0));
        assert_eq!(u32_of(&b[4..8]), Some(42));
        let v: Vec<_> = attrs(&b[8..]).collect();
        assert_eq!(ip6_of(v[0].1), Some(a));
        assert_eq!(v[2].0, IFA_FLAGS);
        assert_eq!(u32_of(v[2].1), Some(IFA_F_NODAD));

        let r = route6_dev_msg(1020, 42, Some(a), 4096);
        assert_eq!((r[0], r[1], r[4], r[7]), (libc::AF_INET6 as u8, 0, 0, RTN_UNICAST));
        let v: Vec<_> = attrs(&r[12..]).collect();
        assert_eq!(v.iter().map(|x| x.0).collect::<Vec<_>>(), vec![RTA_TABLE, RTA_OIF, RTA_PRIORITY, RTA_PREFSRC]);
        assert_eq!(u32_of(v[0].1), Some(1020));
        assert_eq!(u32_of(v[1].1), Some(42));
        assert_eq!(u32_of(v[2].1), Some(4096));
        assert_eq!(ip6_of(v[3].1), Some(a));
        // delete: same route without the prefsrc; small table ids also go in the header
        let d = route6_dev_msg(100, 42, None, 4096);
        assert_eq!(d[4], 100);
        assert_eq!(attrs(&d[12..]).count(), 3);
    }

    #[test]
    fn truncated_attrs_stop() {
        let b = [8u8, 0, 1, 0, 1, 2]; // claims 8 bytes, has 6
        assert_eq!(attrs(&b).count(), 0);
    }
}
