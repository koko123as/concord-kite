//! IPv4 CIDR parsing for the bypass list.
use std::fmt;
use std::net::Ipv4Addr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr4 {
    /// Network address with host bits cleared.
    pub addr: Ipv4Addr,
    pub len: u8,
}

impl Cidr4 {
    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let (ip, len) = match s.split_once('/') {
            Some((ip, len)) => {
                let len: u8 = len.parse().map_err(|_| format!("bad prefix length in {s:?}"))?;
                (ip, len)
            }
            None => (s, 32),
        };
        if len > 32 {
            return Err(format!("prefix length > 32 in {s:?}"));
        }
        let ip: Ipv4Addr = ip.parse().map_err(|_| format!("not an IPv4 address: {s:?}"))?;
        let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
        Ok(Self { addr: Ipv4Addr::from(u32::from(ip) & mask), len })
    }

    #[allow(dead_code)] // used by tests; kept for callers that validate CIDRs
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let mask = if self.len == 0 { 0 } else { u32::MAX << (32 - self.len) };
        u32::from(ip) & mask == u32::from(self.addr)
    }
}

impl fmt::Display for Cidr4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

/// Reserved / private ranges never sent to the proxy (same list as tproxy.sh RESERVED4).
pub const DEFAULT_BYPASS: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
];

/// Default DNS upstreams (same as the module default DNS_UPSTREAMS); the module passes its own list.
pub const DEFAULT_DNS_UPSTREAMS: &[&str] = &["223.5.5.5", "119.29.29.29", "1.12.12.12"];

/// Parse a comma/space separated list.
pub fn parse_list(s: &str) -> Result<Vec<Cidr4>, String> {
    s.split(|c: char| c == ',' || c.is_whitespace()).filter(|p| !p.is_empty()).map(Cidr4::parse).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_normalises() {
        let c = Cidr4::parse("192.168.1.77/16").unwrap();
        assert_eq!(c.addr, Ipv4Addr::new(192, 168, 0, 0));
        assert_eq!(c.len, 16);
        assert_eq!(c.to_string(), "192.168.0.0/16");
        assert_eq!(Cidr4::parse("1.2.3.4").unwrap().len, 32);
        assert_eq!(Cidr4::parse(" 0.0.0.0/0 ").unwrap().addr, Ipv4Addr::UNSPECIFIED);
    }

    #[test]
    fn rejects_garbage() {
        for bad in ["", "1.2.3", "1.2.3.4/33", "1.2.3.4/x", "::1/128", "300.1.1.1/8"] {
            assert!(Cidr4::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn contains() {
        let c = Cidr4::parse("100.64.0.0/10").unwrap();
        assert!(c.contains(Ipv4Addr::new(100, 127, 255, 255)));
        assert!(!c.contains(Ipv4Addr::new(100, 128, 0, 0)));
        assert!(Cidr4::parse("0.0.0.0/0").unwrap().contains(Ipv4Addr::new(8, 8, 8, 8)));
    }

    #[test]
    fn list_and_defaults() {
        let l = parse_list("10.0.0.0/8, 1.1.1.1  8.8.8.0/24").unwrap();
        assert_eq!(l.len(), 3);
        for s in DEFAULT_BYPASS.iter().chain(DEFAULT_DNS_UPSTREAMS) {
            Cidr4::parse(s).unwrap();
        }
        assert!(parse_list("1.1.1.1,bad").is_err());
    }
}
