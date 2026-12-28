//! Fake IPv6 (the dummy link concord6): address checks.
use std::net::Ipv6Addr;

/// A real global IPv6 address: in 2000::/3, not the fake address and not in the documentation
/// prefix 2001:db8::/32 (never a real network's address). A ULA fake address (fc00::/7) is outside
/// 2000::/3 anyway, so it never makes a network look IPv6-capable either.
pub fn is_real_global6(a: &Ipv6Addr, fake: &Ipv6Addr) -> bool {
    let s = a.segments();
    a != fake && (s[0] & 0xe000) == 0x2000 && !(s[0] == 0x2001 && s[1] == 0x0db8)
}

/// Whether `a` can be the fake source address (same rule as concordd ebpf / settings::fake6_ok): not ::/96
/// (::, ::1, IPv4-compatible), not ::ffff:0:0/96, link-local or multicast, and not a real global
/// address (2000::/3 outside 2001:db8::/32), which would hide a real network's IPv6.
pub fn fake_addr_ok(a: &Ipv6Addr) -> Result<(), &'static str> {
    let s = a.segments();
    if s[..6].iter().all(|&x| x == 0) {
        return Err("::/96 (unspecified, loopback or IPv4-compatible)");
    }
    if s[..5].iter().all(|&x| x == 0) && s[5] == 0xffff {
        return Err("an IPv4-mapped address");
    }
    if (s[0] & 0xffc0) == 0xfe80 {
        return Err("link-local");
    }
    if (s[0] & 0xff00) == 0xff00 {
        return Err("multicast");
    }
    if is_real_global6(a, &Ipv6Addr::UNSPECIFIED) {
        return Err("a real global address (2000::/3 outside 2001:db8::/32)");
    }
    Ok(())
}
