//! sing-ebpf `native/abi.h`: the local cgroup data plane ABI, the socket metadata bits shared by
//! the self-bypass / process-tracker programs and the TC data plane, and the LPM / port keys.
//! The stat indices are `cgroup.bpf.c`'s `SB_CGROUP_STAT_*`.

use core::mem::{offset_of, size_of};

use crate::{MarkMatch, MAX_BYPASS_MARKS};

/// `SB_EBPF_ORIGINAL_DST_FLAG_CONNECTED_UDP`.
pub const ORIGINAL_DST_FLAG_CONNECTED_UDP: u8 = 1;

/// `SB_EBPF_UDP_FLOW_ACTION_PROXY`.
pub const UDP_FLOW_ACTION_PROXY: u8 = 1;
/// `SB_EBPF_UDP_FLOW_ACTION_BYPASS`.
pub const UDP_FLOW_ACTION_BYPASS: u8 = 2;

/// `SB_EBPF_SOCKET_METADATA_SELF_BYPASS`: the socket belongs to the core (never intercepted).
pub const SOCKET_METADATA_SELF_BYPASS: u32 = 1 << 0;
/// `SB_EBPF_SOCKET_METADATA_POLICY_BYPASS`: the process tracker's UID policy said bypass.
pub const SOCKET_METADATA_POLICY_BYPASS: u32 = 1 << 1;
/// `SB_EBPF_SOCKET_METADATA_POLICY_INTERCEPT`: the process tracker's UID policy said intercept.
pub const SOCKET_METADATA_POLICY_INTERCEPT: u32 = 1 << 2;

/// `SB_EBPF_CGROUP_FLAG_*` (`sb_ebpf_cgroup_control.flags`).
pub mod cgroup_flag {
    pub const TCP: u32 = 1 << 0;
    pub const UDP: u32 = 1 << 1;
    pub const IPV4: u32 = 1 << 2;
    pub const IPV6: u32 = 1 << 3;
    pub const UID_POLICY: u32 = 1 << 5;
    pub const UID_DEFAULT_BYPASS: u32 = 1 << 6;
    pub const BYPASS_IPV4: u32 = 1 << 7;
    pub const BYPASS_IPV6: u32 = 1 << 8;
    pub const UDP_FLOW: u32 = 1 << 10;
    pub const HOST_IPV4: u32 = 1 << 13;
    pub const HOST_IPV6: u32 = 1 << 14;
    pub const FORCE_INTERCEPT_IPV4: u32 = 1 << 15;
    pub const FORCE_INTERCEPT_IPV6: u32 = 1 << 16;
    pub const BYPASS_PORT: u32 = 1 << 17;
    pub const UDP_RELEASE_NOTIFY: u32 = 1 << 18;
    pub const BYPASS_MARK: u32 = 1 << 19;
}

/// `cgroup.bpf.c` `SB_CGROUP_STAT_*` (indices of `cgroup_udp_release_stats`).
pub mod cgroup_stat {
    pub const RELEASE_NOTIFICATION_DROPS: u32 = 0;
    pub const TCP_REDIRECT_FAILURE: u32 = 1;
    pub const UDP_REDIRECT_FAILURE: u32 = 2;
    pub const UDP_TOKEN_FAILURE: u32 = 3;
    pub const UDP_TOKEN_REVERSE_FAILURE: u32 = 4;
    pub const UDP_PEER_FAILURE: u32 = 5;
    pub const TCP_PEER_FAILURE: u32 = 6;
    pub const UDP_RECOVERY_FAILURE: u32 = 7;
    pub const COUNT: u32 = 8;
}

/// `cgroup.bpf.c` `REDIRECT_TOKEN_ATTEMPTS`.
pub const REDIRECT_TOKEN_ATTEMPTS: u32 = 4;
/// `cgroup.bpf.c` `cgroup_udp_release_events` ring size.
pub const CGROUP_UDP_RELEASE_RING_SIZE: u32 = 65536;
/// `cgroup.bpf.c` `cgroup_socket_bypass` declared capacity.
pub const CGROUP_SOCKET_BYPASS_ENTRIES: u32 = 16384;

/// `struct sb_ebpf_cgroup_control`. `redirect_ipv4_prefix` / `redirect_ipv4_host_mask` are host
/// byte order (the programs compare them with `network_order32(token)`); `listener_port` is host
/// order; `redirect_ipv6_prefix` is the first 8 address bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CgroupControl {
    pub flags: u32,
    pub network_generation: u32,
    pub udp_timeout_seconds: u32,
    pub redirect_ipv4_prefix: u32,
    pub redirect_ipv4_host_mask: u32,
    pub listener_port: u16,
    pub reserved_policy: u16,
    pub redirect_ipv6_prefix: [u8; 8],
    pub self_bypass_tgid: u32,
    pub bypass_mark_count: u32,
    pub bypass_marks: [MarkMatch; MAX_BYPASS_MARKS],
}
const _: () = assert!(size_of::<CgroupControl>() == 168);
const _: () = assert!(offset_of!(CgroupControl, network_generation) == 4);
const _: () = assert!(offset_of!(CgroupControl, self_bypass_tgid) == 32);
const _: () = assert!(offset_of!(CgroupControl, bypass_mark_count) == 36);
const _: () = assert!(offset_of!(CgroupControl, bypass_marks) == 40);

/// `struct sb_ebpf_listener_key`: the token address a redirected socket was sent to.
/// `listener_port` is host order; `token_addr` holds an IPv4 token in its first 4 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ListenerKey {
    pub family: u8,
    pub protocol: u8,
    pub listener_port: u16,
    pub token_addr: [u8; 16],
}
const _: () = assert!(size_of::<ListenerKey>() == 20);

/// `struct sb_ebpf_udp_token_reverse_value`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UdpTokenReverseValue {
    pub socket_cookie: u64,
    pub network_generation: u32,
    pub reserved: u32,
}
const _: () = assert!(size_of::<UdpTokenReverseValue>() == 16);

/// `struct sb_ebpf_original_dst`: what a redirected socket originally addressed. `port` is host
/// order; `created_at_ns` is ktime for TCP, the release stamp in recovery entries, else 0.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OriginalDst {
    pub family: u8,
    pub protocol: u8,
    pub port: u16,
    pub addr: [u8; 16],
    pub flags: u8,
    pub reserved: [u8; 3],
    pub socket_cookie: u64,
    pub created_at_ns: u64,
}
const _: () = assert!(size_of::<OriginalDst>() == 40);
const _: () = assert!(offset_of!(OriginalDst, flags) == 20);
const _: () = assert!(offset_of!(OriginalDst, socket_cookie) == 24);
const _: () = assert!(offset_of!(OriginalDst, created_at_ns) == 32);

/// `struct sb_ebpf_udp_release_event` (ring buffer record of `sb_ebpf_rel_notify`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UdpReleaseEvent {
    pub socket_cookie: u64,
    pub listener: ListenerKey,
    pub network_generation: u32,
    pub released_at_ns: u64,
}
const _: () = assert!(size_of::<UdpReleaseEvent>() == 40);
const _: () = assert!(offset_of!(UdpReleaseEvent, listener) == 8);
const _: () = assert!(offset_of!(UdpReleaseEvent, network_generation) == 28);
const _: () = assert!(offset_of!(UdpReleaseEvent, released_at_ns) == 32);

/// `struct sb_ebpf_udp_peer_key`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct UdpPeerKey {
    pub cookie: u64,
}
const _: () = assert!(size_of::<UdpPeerKey>() == 8);

/// `struct sb_ebpf_udp_peer_value` (also the TCP peer, and the SK_STORAGE value
/// `struct sb_ebpf_socket_peer_storage { peer }`). `port` is host order.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UdpPeerValue {
    pub family: u8,
    pub protocol: u8,
    pub port: u16,
    pub addr: [u8; 16],
}
const _: () = assert!(size_of::<UdpPeerValue>() == 20);

/// `struct sb_ebpf_socket_peer_storage` (`SB_EBPF_USE_SK_STORAGE` objects).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SocketPeerStorage {
    pub peer: UdpPeerValue,
}
const _: () = assert!(size_of::<SocketPeerStorage>() == 20);

/// `struct sb_ebpf_udp_flow_key`. The destination part (from `family`) has the layout of
/// [`OriginalDst`] up to `flags`, which `flow_redirect_current` compares word by word.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct UdpFlowKey {
    pub cookie: u64,
    pub family: u8,
    pub protocol: u8,
    pub port: u16,
    pub addr: [u8; 16],
    pub reserved: [u8; 4],
}
const _: () = assert!(size_of::<UdpFlowKey>() == 32);
const _: () = assert!(offset_of!(UdpFlowKey, family) % 4 == 0);
const _: () = assert!(offset_of!(UdpFlowKey, addr) - offset_of!(UdpFlowKey, family) == offset_of!(OriginalDst, addr));

/// `struct sb_ebpf_udp_flow_value`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UdpFlowValue {
    pub action: u8,
    pub reserved: [u8; 3],
    pub last_seen_seconds: u32,
    pub listener: ListenerKey,
    pub network_generation: u32,
}
const _: () = assert!(size_of::<UdpFlowValue>() == 32);
const _: () = assert!(offset_of!(UdpFlowValue, network_generation) == 28);

/// `struct sb_ebpf_uid_lpm_key`: `uid` is big-endian so that a UID range is a prefix.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct UidLpmKey {
    pub prefixlen: u32,
    pub uid: [u8; 4],
}
const _: () = assert!(size_of::<UidLpmKey>() == 8);

/// `struct sb_ebpf_port_key` (also `sb_tc_port_key` / `sb_shared_port_key`). `port` is host order.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PortKey {
    pub protocol: u8,
    pub reserved: u8,
    pub port: u16,
}
const _: () = assert!(size_of::<PortKey>() == 4);

/// `struct sb_ebpf_ipv4_cidr_lpm_key` (also `sb_tc_ipv4_lpm_key`, `sb_force4_key`; the cgroup
/// host map uses it as an exact HASH key with `prefixlen = 32`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Ipv4LpmKey {
    pub prefixlen: u32,
    pub addr: [u8; 4],
}
const _: () = assert!(size_of::<Ipv4LpmKey>() == 8);

/// `struct sb_ebpf_ipv6_cidr_lpm_key` (also `sb_tc_ipv6_lpm_key`, `sb_force6_key`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Ipv6LpmKey {
    pub prefixlen: u32,
    pub addr: [u8; 16],
}
const _: () = assert!(size_of::<Ipv6LpmKey>() == 20);

/// `cgroup.bpf.c::mix32`: the token seed mixer (kept here so the user side and the tests derive
/// the same candidates the program does).
#[inline(always)]
pub const fn mix32(mut value: u32) -> u32 {
    value ^= value >> 16;
    value = value.wrapping_mul(0x7feb_352d);
    value ^= value >> 15;
    value = value.wrapping_mul(0x846c_a68b);
    value ^ (value >> 16)
}

/// `cgroup.bpf.c::token_v4` seed step between attempts.
pub const TOKEN_V4_SEED_STEP: u32 = 0x9e37_79b9;
/// `cgroup.bpf.c::token_v6` second seed step between attempts.
pub const TOKEN_V6_SEED1_STEP: u32 = 0x7f4a_7c15;
/// `cgroup.bpf.c::token_v6` second seed salt.
pub const TOKEN_V6_SEED1_SALT: u32 = 0x85eb_ca6b;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mix32_matches_reference_values() {
        // murmur-style finalizer used by cgroup.bpf.c::mix32; 0 is a fixed point.
        assert_eq!(mix32(0), 0);
        let a = mix32(1);
        let b = mix32(2);
        assert_ne!(a, b);
        // Recompute by hand to pin the constants.
        let mut v: u32 = 1;
        v ^= v >> 16;
        v = v.wrapping_mul(0x7feb352d);
        v ^= v >> 15;
        v = v.wrapping_mul(0x846ca68b);
        assert_eq!(a, v ^ (v >> 16));
    }
}
