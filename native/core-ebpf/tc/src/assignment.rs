//! The assignment map's record rules (B1b b.1, first part): the key of a tuple, record identity and
//! the reclaim decision the sweep (`TCBackend.SweepFlows`) applies to every entry it reads.
//!
//! sing-ebpf @c897f17 `internal/core/tc_assignment.go::{makeTCAssignKey (160), sameTCAssignment
//! (320), TCBackend.assignmentReclaimable (332)}` and the constants at lines 44-58. The map I/O
//! (lookup / delete / restore, the released queue and the bounded scan) builds on these and lands
//! with the backend object (TODO(b.1): `SweepFlows`, `LookupAssignment`, `RemoveAssignmentIfMatch`).

use std::net::{IpAddr, SocketAddr};

use core_ebpf_abi::tc::{TcAssignKey, TcAssignValue, ASSIGNMENT_RELEASED};

/// network_generation.go:9 `networkGenerationMask`
pub const NETWORK_GENERATION_MASK: u32 = 0x7fff_ffff;
/// tc_assignment.go:58 `tcPathNoMirror`: kernel-only path bit; cleanup follows the incarnation.
pub const PATH_NO_MIRROR: u8 = 1 << 7;
/// abi.go:13-14
pub const ADDRESS_FAMILY_IPV4: u8 = 2;
pub const ADDRESS_FAMILY_IPV6: u8 = 10;

const _: () = assert!(ASSIGNMENT_RELEASED == !NETWORK_GENERATION_MASK);

/// tc_assignment.go:160 `makeTCAssignKey`: both ends valid and of one family. An IPv4-mapped IPv6
/// address is IPv6 here (`netip.Addr.Is4` is false for it), as upstream.
pub fn make_tc_assign_key(
    protocol: u8,
    source: SocketAddr,
    destination: SocketAddr,
    interface_index: u32,
) -> Result<TcAssignKey, String> {
    let mut key = TcAssignKey {
        protocol,
        source_port: source.port(),
        destination_port: destination.port(),
        interface_index,
        ..Default::default()
    };
    match (source.ip(), destination.ip()) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            key.family = ADDRESS_FAMILY_IPV4;
            key.source_addr[..4].copy_from_slice(&s.octets());
            key.destination_addr[..4].copy_from_slice(&d.octets());
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            key.family = ADDRESS_FAMILY_IPV6;
            key.source_addr = s.octets();
            key.destination_addr = d.octets();
        }
        _ => return Err("invalid TC eBPF assignment tuple".into()),
    }
    Ok(key)
}

/// tc_assignment.go:320 `sameTCAssignment`: equal apart from the activity stamp, the kernel-only
/// no-mirror path bit and the released bit of the network generation.
pub fn same_tc_assignment(mut left: TcAssignValue, mut right: TcAssignValue) -> bool {
    left.last_seen_ns = 0;
    right.last_seen_ns = 0;
    left.path &= !PATH_NO_MIRROR;
    right.path &= !PATH_NO_MIRROR;
    left.network_generation &= NETWORK_GENERATION_MASK;
    right.network_generation &= NETWORK_GENERATION_MASK;
    left == right
}

/// tc_assignment.go:332 `assignmentReclaimable`: an older network incarnation, a released record
/// quiet since `released_before`, or a live record idle since `stale_before` (a zero stamp is never
/// idle). `control_generation` is the backend's current `tc_control` network generation.
pub fn assignment_reclaimable(
    value: &TcAssignValue,
    control_generation: u32,
    stale_before: u64,
    released_before: u64,
) -> bool {
    if value.network_generation & NETWORK_GENERATION_MASK != control_generation {
        return true;
    }
    if value.network_generation & ASSIGNMENT_RELEASED != 0 {
        return value.last_seen_ns <= released_before;
    }
    value.last_seen_ns != 0 && value.last_seen_ns <= stale_before
}

#[cfg(test)]
mod tests {
    //! | # | behaviour | Go source | test |
    //! |---|---|---|---|
    //! | 1 | v4 key: family 2, first 4 bytes, host-order ports, ifindex | tc_assignment.go:160-176 | `ipv4_key` |
    //! | 2 | v6 key: family 10, 16 bytes | tc_assignment.go:177-182 | `ipv6_key` |
    //! | 3 | mixed families (incl. v4-mapped v6 vs v4) refused with upstream text | tc_assignment.go:162-164 | `mixed_families_are_refused` |
    //! | 4 | identity ignores stamp, no-mirror bit, released bit; not cookie/generation/mac/path | tc_assignment.go:320-327 | `identity` |
    //! | 5 | reclaim: other incarnation always; released by release grace (inclusive); live by idle (inclusive, 0 never) | tc_assignment.go:332-341 | `reclaim_rules` |
    use super::*;

    #[test]
    fn ipv4_key() {
        let k = make_tc_assign_key(6, "10.0.0.2:40000".parse().unwrap(), "1.2.3.4:443".parse().unwrap(), 7).unwrap();
        assert_eq!(k.family, ADDRESS_FAMILY_IPV4);
        assert_eq!((k.protocol, k.source_port, k.destination_port, k.interface_index), (6, 40000, 443, 7));
        assert_eq!(&k.source_addr[..4], &[10, 0, 0, 2]);
        assert_eq!(&k.source_addr[4..], &[0; 12]);
        assert_eq!(&k.destination_addr[..4], &[1, 2, 3, 4]);
        assert_eq!(k.reserved, 0);
    }

    #[test]
    fn ipv6_key() {
        let k = make_tc_assign_key(17, "[2001:db8::1]:53".parse().unwrap(), "[2001:db8::2]:5353".parse().unwrap(), 3)
            .unwrap();
        assert_eq!(k.family, ADDRESS_FAMILY_IPV6);
        assert_eq!(k.source_addr, "2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap().octets());
        assert_eq!(k.destination_addr[15], 2);
    }

    #[test]
    fn mixed_families_are_refused() {
        let e = make_tc_assign_key(6, "10.0.0.2:1".parse().unwrap(), "[2001:db8::2]:1".parse().unwrap(), 1);
        assert_eq!(e.unwrap_err(), "invalid TC eBPF assignment tuple");
        let mapped = make_tc_assign_key(6, "[::ffff:10.0.0.2]:1".parse().unwrap(), "1.2.3.4:1".parse().unwrap(), 1);
        assert!(mapped.is_err());
    }

    fn value() -> TcAssignValue {
        TcAssignValue {
            socket_cookie: 9,
            last_seen_ns: 100,
            generation: 4,
            ifindex: 3,
            source_mac: [1, 2, 3, 4, 5, 6],
            path: 2,
            source_mac_valid: 1,
            network_generation: 5,
        }
    }

    #[test]
    fn identity() {
        let a = value();
        let mut b = a;
        b.last_seen_ns = 999;
        b.path |= PATH_NO_MIRROR;
        b.network_generation |= ASSIGNMENT_RELEASED;
        assert!(same_tc_assignment(a, b));
        for change in [
            |v: &mut TcAssignValue| v.socket_cookie += 1,
            |v: &mut TcAssignValue| v.generation += 1,
            |v: &mut TcAssignValue| v.ifindex += 1,
            |v: &mut TcAssignValue| v.source_mac[0] ^= 1,
            |v: &mut TcAssignValue| v.path ^= 1,
            |v: &mut TcAssignValue| v.source_mac_valid ^= 1,
            |v: &mut TcAssignValue| v.network_generation += 1,
        ] {
            let mut c = a;
            change(&mut c);
            assert!(!same_tc_assignment(a, c));
        }
    }

    #[test]
    fn reclaim_rules() {
        let live = value(); // generation 5, stamp 100
        assert!(assignment_reclaimable(&live, 6, 0, 0), "older incarnation");
        assert!(!assignment_reclaimable(&live, 5, 99, u64::MAX), "live and recent");
        assert!(assignment_reclaimable(&live, 5, 100, 0), "idle bound is inclusive");
        let mut zero = live;
        zero.last_seen_ns = 0;
        assert!(!assignment_reclaimable(&zero, 5, u64::MAX, u64::MAX), "a zero stamp is never idle");
        let mut released = live;
        released.network_generation |= ASSIGNMENT_RELEASED;
        assert!(!assignment_reclaimable(&released, 5, u64::MAX, 99), "released, inside the grace");
        assert!(assignment_reclaimable(&released, 5, 0, 100), "released grace bound is inclusive");
        released.last_seen_ns = 0;
        assert!(assignment_reclaimable(&released, 5, 0, 0), "a released zero stamp is reclaimable");
        // the masked generation is compared, so a released record of the current incarnation is not
        // "older"
        assert!(!assignment_reclaimable(&value(), NETWORK_GENERATION_MASK & 5, 0, 0));
    }
}
