//! sing-ebpf `native/private_address.h`: the mandatory safety bypass and the IPv6 redirect token
//! marker. Pure functions, used by the BPF programs and testable on the host.

/// `SB_EBPF_IPV6_TOKEN_MARKER0`.
pub const IPV6_TOKEN_MARKER0: u8 = 0x5e;
/// `SB_EBPF_IPV6_TOKEN_MARKER1`.
pub const IPV6_TOKEN_MARKER1: u8 = 0xb6;

/// `private_address.h::sb_ebpf_ipv4_safety_bypass`: 0/8, 127/8, 224/4 and above.
#[inline(always)]
pub fn ipv4_safety_bypass(address: &[u8; 4]) -> bool {
    address[0] == 0 || address[0] == 127 || address[0] >= 224
}

/// `private_address.h::sb_ebpf_ipv6_safety_bypass`: ::, ff00::/8, ::1, and `::ffxx:…`
/// (first 12 bytes zero, byte 12 == 0xff).
#[inline(always)]
pub fn ipv6_safety_bypass(address: &[u8; 16]) -> bool {
    let w = |i: usize| u32::from_ne_bytes([address[i], address[i + 1], address[i + 2], address[i + 3]]);
    if (w(0) | w(4) | w(8) | w(12)) == 0 || address[0] == 0xff {
        return true;
    }
    if (w(0) | w(4) | w(8)) != 0 {
        return false;
    }
    if address[12] == 0 && address[13] == 0 && address[14] == 0 && address[15] == 1 {
        return true;
    }
    address[12] == 0xff
}

/// `private_address.h::sb_ebpf_ipv6_redirect_token`: fc00::/7 with the 0x5e 0xb6 marker in bytes 8–9.
#[inline(always)]
pub fn ipv6_redirect_token(address: &[u8; 16]) -> bool {
    (address[0] & 0xfe) == 0xfc && address[8] == IPV6_TOKEN_MARKER0 && address[9] == IPV6_TOKEN_MARKER1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_safety() {
        assert!(ipv4_safety_bypass(&[0, 1, 2, 3]));
        assert!(ipv4_safety_bypass(&[127, 0, 0, 1]));
        assert!(ipv4_safety_bypass(&[224, 0, 0, 1]));
        assert!(ipv4_safety_bypass(&[255, 255, 255, 255]));
        assert!(!ipv4_safety_bypass(&[10, 0, 0, 1]));
        assert!(!ipv4_safety_bypass(&[223, 255, 255, 255]));
    }

    #[test]
    fn ipv6_safety() {
        let mut a = [0u8; 16];
        assert!(ipv6_safety_bypass(&a));
        a[15] = 1;
        assert!(ipv6_safety_bypass(&a));
        a[15] = 2;
        assert!(!ipv6_safety_bypass(&a));
        a = [0; 16];
        a[12] = 0xff;
        assert!(ipv6_safety_bypass(&a));
        a = [0; 16];
        a[0] = 0xff;
        a[1] = 2;
        assert!(ipv6_safety_bypass(&a));
        a = [0; 16];
        a[0] = 0x20;
        a[1] = 0x01;
        assert!(!ipv6_safety_bypass(&a));
    }

    #[test]
    fn ipv6_token() {
        let mut a = [0u8; 16];
        a[0] = 0xfd;
        a[8] = 0x5e;
        a[9] = 0xb6;
        assert!(ipv6_redirect_token(&a));
        a[0] = 0x20;
        assert!(!ipv6_redirect_token(&a));
    }
}
