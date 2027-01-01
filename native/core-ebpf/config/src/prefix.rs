//! IP prefixes with Go `net/netip.Prefix` semantics, and the subset of `go4.org/netipx.IPSetBuilder`
//! the policy compiler uses (union of prefixes → canonical minimal prefix list).
//!
//! An IPv4-mapped IPv6 prefix (`::ffff:a.b.c.d/n`) stays IPv6 here exactly as in netip (`Is4In6`);
//! callers that unmap it do so explicitly (`config.go::normalizeCIDRs`, `policy.go::compileCIDRPrefixes`).
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::{Error, Result};

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct Prefix {
    addr: IpAddr,
    bits: u8,
}

impl Prefix {
    /// netip.PrefixFrom: None when bits exceed the family width (netip's invalid prefix).
    pub fn new(addr: IpAddr, bits: u8) -> Option<Self> {
        let max = if addr.is_ipv4() { 32 } else { 128 };
        (bits <= max).then_some(Prefix { addr, bits })
    }

    /// `netip.MustParsePrefix` for constants.
    pub fn must(s: &str) -> Self {
        Self::parse(s).unwrap_or_else(|e| panic!("{e}"))
    }

    /// netip.ParsePrefix: `addr/bits`, no zone, decimal bits without sign or leading zeros.
    pub fn parse(s: &str) -> Result<Self> {
        let bad = |why: &str| Error::new(format!("netip.ParsePrefix(\"{s}\"): {why}"));
        let (a, b) = s.split_once('/').ok_or_else(|| bad("no '/'"))?;
        if a.contains('%') {
            return Err(bad("IPv6 zones cannot be present in a prefix"));
        }
        let addr: IpAddr = a.parse().map_err(|_| bad("bad address"))?;
        if b.is_empty() || !b.bytes().all(|c| c.is_ascii_digit()) || (b.len() > 1 && b.starts_with('0')) {
            return Err(bad(&format!("bad bits after slash: \"{b}\"")));
        }
        let bits: u32 = b.parse().map_err(|_| bad(&format!("bad bits after slash: \"{b}\"")))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if bits > max {
            return Err(bad(&format!("prefix length out of range")));
        }
        Ok(Prefix { addr, bits: bits as u8 })
    }

    pub fn addr(&self) -> IpAddr {
        self.addr
    }
    pub fn bits(&self) -> u8 {
        self.bits
    }
    /// netip.Addr.Is4
    pub fn is_4(&self) -> bool {
        self.addr.is_ipv4()
    }
    /// netip.Addr.Is4In6
    pub fn is_4in6(&self) -> bool {
        matches!(self.addr, IpAddr::V6(a) if is_4in6(&a))
    }

    fn width(&self) -> u8 {
        if self.is_4() {
            32
        } else {
            128
        }
    }

    /// netip.Prefix.Masked
    pub fn masked(&self) -> Self {
        let w = self.width();
        let v = addr_bits(&self.addr) & mask(w, self.bits);
        Prefix { addr: bits_addr(self.is_4(), v), bits: self.bits }
    }

    /// netip.Prefix.Contains (no implicit 4in6 unmapping, as in netip)
    pub fn contains(&self, a: &IpAddr) -> bool {
        if a.is_ipv4() != self.is_4() {
            return false;
        }
        let m = mask(self.width(), self.bits);
        addr_bits(a) & m == addr_bits(&self.addr) & m
    }

    /// For an IPv4-mapped prefix with bits >= 96: the IPv4 prefix (`netip.PrefixFrom(addr.Unmap(), bits-96)`).
    pub fn unmap_4in6(&self) -> Option<Self> {
        match self.addr {
            IpAddr::V6(a) if is_4in6(&a) && self.bits >= 96 => {
                let o = a.octets();
                Some(Prefix { addr: IpAddr::V4(Ipv4Addr::new(o[12], o[13], o[14], o[15])), bits: self.bits - 96 })
            }
            _ => None,
        }
    }

    /// First and last address of the masked prefix, as integers in the family's space.
    pub(crate) fn range(&self) -> (u128, u128) {
        let w = self.width();
        let m = mask(w, self.bits);
        let start = addr_bits(&self.addr) & m;
        let host = if w == 32 { !m & 0xffff_ffff } else { !m };
        (start, start | host)
    }
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.bits)
    }
}

impl std::str::FromStr for Prefix {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        Prefix::parse(s)
    }
}

pub(crate) fn is_4in6(a: &Ipv6Addr) -> bool {
    let s = a.segments();
    s[..5].iter().all(|&x| x == 0) && s[5] == 0xffff
}

fn mask(width: u8, bits: u8) -> u128 {
    if bits == 0 {
        return 0;
    }
    let full: u128 = if width == 32 { 0xffff_ffff } else { u128::MAX };
    (full << (width - bits)) & full
}

pub(crate) fn addr_bits(a: &IpAddr) -> u128 {
    match a {
        IpAddr::V4(a) => u32::from(*a) as u128,
        IpAddr::V6(a) => u128::from(*a),
    }
}

pub(crate) fn bits_addr(v4: bool, v: u128) -> IpAddr {
    if v4 {
        IpAddr::V4(Ipv4Addr::from(v as u32))
    } else {
        IpAddr::V6(Ipv6Addr::from(v))
    }
}

/// sing-box `protocol/ebpf/prefix.go::prefixesOverlap`
pub fn prefixes_overlap(left: &Prefix, right: &Prefix) -> bool {
    if left.is_4() != right.is_4() {
        return false;
    }
    let (l, r) = (left.masked(), right.masked());
    l.contains(&r.addr()) || r.contains(&l.addr())
}

/// sing `common/network/addr.go::IsPublicAddr` (Go netip predicates; 4in6 unmapped like netip does).
pub fn is_public_addr(a: &IpAddr) -> bool {
    let a = match a {
        IpAddr::V6(v6) if is_4in6(v6) => {
            let o = v6.octets();
            IpAddr::V4(Ipv4Addr::new(o[12], o[13], o[14], o[15]))
        }
        other => *other,
    };
    let private = match a {
        IpAddr::V4(v) => {
            let o = v.octets();
            o[0] == 10 || (o[0] == 172 && o[1] & 0xf0 == 16) || (o[0] == 192 && o[1] == 168)
        }
        IpAddr::V6(v) => v.segments()[0] & 0xfe00 == 0xfc00,
    };
    let link_local = match a {
        IpAddr::V4(v) => v.octets()[0] == 169 && v.octets()[1] == 254,
        IpAddr::V6(v) => v.segments()[0] & 0xffc0 == 0xfe80,
    };
    let if_local_mc = matches!(a, IpAddr::V6(v) if v.segments()[0] & 0xff0f == 0xff01);
    !(private || a.is_loopback() || a.is_multicast() || link_local || if_local_mc || a.is_unspecified())
}

/// The part of `go4.org/netipx.IPSetBuilder` used upstream: add prefixes, then `IPSet().Prefixes()`,
/// which yields the minimal sorted prefix list covering the union (IPv4 before IPv6).
#[derive(Default, Clone, Debug)]
pub struct IpSetBuilder {
    v4: Vec<(u128, u128)>,
    v6: Vec<(u128, u128)>,
}

impl IpSetBuilder {
    pub fn new() -> Self {
        Self::default()
    }
    /// netipx.IPSetBuilder.AddPrefix (an invalid prefix cannot be built here)
    pub fn add_prefix(&mut self, p: Prefix) {
        let r = p.range();
        if p.is_4() {
            self.v4.push(r)
        } else {
            self.v6.push(r)
        }
    }
    /// netipx.IPSet.Prefixes
    pub fn prefixes(&self) -> Vec<Prefix> {
        let mut out = Vec::new();
        for (v4, ranges) in [(true, &self.v4), (false, &self.v6)] {
            for (s, e) in merge_ranges(ranges) {
                range_prefixes(v4, s, e, &mut out);
            }
        }
        out
    }
}

fn merge_ranges(ranges: &[(u128, u128)]) -> Vec<(u128, u128)> {
    let mut r = ranges.to_vec();
    r.sort();
    let mut out: Vec<(u128, u128)> = Vec::new();
    for (s, e) in r {
        if let Some(last) = out.last_mut() {
            if s <= last.1 || (last.1 != u128::MAX && s == last.1 + 1) {
                last.1 = last.1.max(e);
                continue;
            }
        }
        out.push((s, e));
    }
    out
}

/// netipx.IPRange.Prefixes: split [start, end] into the fewest aligned prefixes.
fn range_prefixes(v4: bool, start: u128, end: u128, out: &mut Vec<Prefix>) {
    let width: u32 = if v4 { 32 } else { 128 };
    let mut s = start;
    loop {
        // largest block aligned at s that does not pass end
        let mut size_log = if s == 0 { width } else { s.trailing_zeros().min(width) };
        loop {
            let last = if size_log >= 128 { u128::MAX } else { s + ((1u128 << size_log) - 1) };
            if size_log == 0 || last <= end {
                break;
            }
            size_log -= 1;
        }
        out.push(Prefix { addr: bits_addr(v4, s), bits: (width - size_log) as u8 });
        let last = if size_log >= 128 { u128::MAX } else { s + ((1u128 << size_log) - 1) };
        if last >= end {
            break;
        }
        s = last + 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_mask() {
        let p = Prefix::must("198.18.1.1/15");
        assert_eq!(p.masked(), Prefix::must("198.18.0.0/15"));
        assert_eq!(p.to_string(), "198.18.1.1/15");
        assert!(Prefix::parse("10.0.0.0/33").is_err());
        assert!(Prefix::parse("10.0.0.0").is_err());
        assert!(Prefix::parse("fe80::1%eth0/64").is_err());
        assert!(Prefix::parse("10.0.0.0/08").is_err());
        let m = Prefix::must("::ffff:100.64.0.0/104");
        assert!(m.is_4in6() && !m.is_4());
        assert_eq!(m.unmap_4in6().unwrap().masked().to_string(), "100.0.0.0/8");
    }

    #[test]
    fn overlap() {
        assert!(prefixes_overlap(&Prefix::must("127.128.0.0/9"), &Prefix::must("127.0.0.0/8")));
        assert!(!prefixes_overlap(&Prefix::must("198.18.0.0/15"), &Prefix::must("127.0.0.0/8")));
        assert!(!prefixes_overlap(&Prefix::must("0.0.0.0/0"), &Prefix::must("::/0")));
    }

    #[test]
    fn ipset_canonical() {
        let mut b = IpSetBuilder::new();
        for p in ["10.0.0.0/9", "10.128.0.0/9", "10.0.0.0/8", "2001:db8::/33", "2001:db8:8000::/33", "192.0.2.0/24"] {
            b.add_prefix(Prefix::must(p));
        }
        let got: Vec<String> = b.prefixes().iter().map(|p| p.to_string()).collect();
        assert_eq!(got, ["10.0.0.0/8", "192.0.2.0/24", "2001:db8::/32"]);
        let mut b = IpSetBuilder::new();
        b.add_prefix(Prefix::must("0.0.0.0/0"));
        b.add_prefix(Prefix::must("::/0"));
        assert_eq!(b.prefixes(), vec![Prefix::must("0.0.0.0/0"), Prefix::must("::/0")]);
    }

    #[test]
    fn public_addr() {
        for (a, public) in
            [("10.0.0.0", false), ("100.64.0.0", true), ("0.0.0.0", false), ("fc00::", false), ("8.8.8.8", true)]
        {
            assert_eq!(is_public_addr(&a.parse().unwrap()), public, "{a}");
        }
    }
}
