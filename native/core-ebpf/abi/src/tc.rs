//! sing-ebpf `native/tc.bpf.c` + `native/tc_isolation.h`: TC control, assignment and return-path
//! layouts and constants.

use core::mem::{offset_of, size_of};

pub const DELIVERY_MAGIC: u32 = 0x5342_5443;
pub const DELIVERY_UDP_LOOKUP: u32 = 1;
pub const RETURN_ETHERNET: u32 = 0x100;
pub const REDIRECT_RECORD: u32 = 0x200;
pub const ACTIVITY_REFRESH_NS: u64 = 1_000_000_000;
pub const RETURN_RETIRING: u32 = 0x8000_0000;
pub const RETURN_NETWORK_MASK: u32 = 0x7fff_ffff;
pub const ASSIGNMENT_RELEASED: u32 = 0x8000_0000;
pub const SHARED_RETURN_HEADROOM: u32 = 128;

/// `struct sb_tc_return_value`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcReturnValue {
    pub last_seen_ns: u64,
    pub generation: u64,
    pub ifindex: u32,
    pub flags: u32,
    pub source_mac: [u8; 6],
    pub destination_mac: [u8; 6],
    pub network_generation: u32,
}
const _: () = assert!(size_of::<TcReturnValue>() == 40);
const _: () = assert!(offset_of!(TcReturnValue, ifindex) == 16);
const _: () = assert!(offset_of!(TcReturnValue, network_generation) == 36);

/// `native/tc.bpf.c` `SB_TC_FLAG_*` (`sb_tc_control.flags`).
pub mod flag {
    pub const IPV4: u32 = 1 << 0;
    pub const LOCAL_IPV6: u32 = 1 << 1;
    pub const TCP: u32 = 1 << 2;
    pub const UDP: u32 = 1 << 3;
    pub const UID_POLICY: u32 = 1 << 4;
    pub const UID_DEFAULT_BYPASS: u32 = 1 << 5;
    pub const SHARED_DEFAULT_BYPASS: u32 = 1 << 7;
    pub const BYPASS_IPV4: u32 = 1 << 8;
    pub const BYPASS_IPV6: u32 = 1 << 9;
    pub const LOCAL_BYPASS_IPV4: u32 = BYPASS_IPV4;
    pub const LOCAL_BYPASS_IPV6: u32 = BYPASS_IPV6;
    pub const FORCE_INTERCEPT_IPV4: u32 = 1 << 10;
    pub const FORCE_INTERCEPT_IPV6: u32 = 1 << 11;
    pub const INCLUDE_SOURCE: u32 = 1 << 12;
    pub const EXCLUDE_SOURCE: u32 = 1 << 13;
    pub const INCLUDE_SOURCE_MAC: u32 = 1 << 14;
    pub const EXCLUDE_SOURCE_MAC: u32 = 1 << 15;
    pub const HOST_IPV4: u32 = 1 << 16;
    pub const HOST_IPV6: u32 = 1 << 17;
    pub const SHARED_IPV6: u32 = 1 << 18;
    pub const BYPASS_MARK: u32 = 1 << 19;
    pub const LOCAL_BYPASS_PORT: u32 = 1 << 20;
    pub const SHARED_BYPASS_PORT: u32 = 1 << 21;
    pub const SHARED_BYPASS_IPV4: u32 = 1 << 22;
    pub const SHARED_BYPASS_IPV6: u32 = 1 << 23;
    pub const PRIVATE_LOOKUP: u32 = 1 << 24;
}

/// `SB_TC_DELIVERY_PEER`: `delivery_ifindex` bit selecting `bpf_redirect_peer`.
pub const DELIVERY_PEER: u32 = 1 << 31;
pub const SOCKET_POLICY_BYPASS: u32 = 1;
pub const SOCKET_POLICY_INTERCEPT: u32 = 2;
pub const ASSIGNMENT_CLAIM_PUBLISH: u32 = 1;
pub const ASSIGNMENT_CLAIM_RETIRE: u32 = 2;
pub const LISTENER_TCP4: u32 = 0;
pub const LISTENER_TCP6: u32 = 1;
pub const LISTENER_UDP4: u32 = 2;
pub const LISTENER_UDP6: u32 = 3;
pub const LISTENER_COUNT: u32 = 4;
pub const PATH_SHARED: u8 = 1;
pub const PATH_DELIVERY: u8 = 2;
pub const PATH_NO_MIRROR: u8 = 0x80;

/// `SB_TC_STAT_*` (indices of `tc_stats`).
pub mod stat {
    pub const SOCKET_LOOKUP_FAILURE: u32 = 0;
    pub const SK_ASSIGN_FAILURE: u32 = 1;
    pub const ASSIGNMENT_UPDATE_FAILURE: u32 = 2;
    pub const LOCAL_FRAGMENT_PASS: u32 = 3;
    pub const SHARED_FRAGMENT_PASS: u32 = 4;
    pub const RETURN_UPDATE_FAILURE: u32 = 5;
    pub const RETURN_CONFLICT: u32 = 6;
    pub const RETURN_FLOW_MISSING: u32 = 7;
    pub const RETURN_GENERATION_MISMATCH: u32 = 8;
    pub const RETURN_FRAGMENT_MISSING: u32 = 9;
    pub const RETURN_FRAGMENT_EXPIRED: u32 = 10;
    pub const COUNT: u32 = 11;
}

/// `struct sb_tc_control` (`tc_control`, also the replacement of `private_control_map`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcControl {
    pub enabled: u32,
    pub flags: u32,
    pub delivery_ifindex: u32,
    pub routing_mark: u32,
    pub listener_port: u16,
    pub reserved_policy: u16,
    pub network_generation: u32,
    pub delivery_mac: [u8; 6],
    pub reserved: u16,
}
const _: () = assert!(size_of::<TcControl>() == 32);
const _: () = assert!(offset_of!(TcControl, delivery_ifindex) == 8);
const _: () = assert!(offset_of!(TcControl, routing_mark) == 12);
const _: () = assert!(offset_of!(TcControl, listener_port) == 16);
const _: () = assert!(offset_of!(TcControl, network_generation) == 20);
const _: () = assert!(size_of::<TcControl>() == crate::private_lookup::CONTROL_MAP_VALUE_SIZE as usize);

/// `struct sb_tc_bypass_policy`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcBypassPolicy {
    pub count: u32,
    pub marks: [crate::MarkMatch; crate::MAX_BYPASS_MARKS],
}
const _: () = assert!(size_of::<TcBypassPolicy>() == 132);
const _: () = assert!(offset_of!(TcBypassPolicy, marks) == 4);

/// `struct sb_tc_ipv4_key` (exact host map key).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct TcIpv4Key {
    pub address: [u8; 4],
}

/// `struct sb_tc_ipv6_key`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct TcIpv6Key {
    pub address: [u8; 16],
}

/// `struct sb_tc_mac_key`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct TcMacKey {
    pub address: [u8; 6],
    pub reserved: [u8; 2],
}

/// `struct sb_tc_assign_key`. Ports are host order; IPv4 addresses use the first 4 bytes.
#[repr(C, align(4))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct TcAssignKey {
    pub family: u8,
    pub protocol: u8,
    pub source_port: u16,
    pub destination_port: u16,
    pub reserved: u16,
    pub interface_index: u32,
    pub source_addr: [u8; 16],
    pub destination_addr: [u8; 16],
}
const _: () = assert!(size_of::<TcAssignKey>() == 44);

/// `struct sb_tc_assign_value`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcAssignValue {
    pub socket_cookie: u64,
    pub last_seen_ns: u64,
    pub generation: u64,
    pub ifindex: u32,
    pub source_mac: [u8; 6],
    pub path: u8,
    pub source_mac_valid: u8,
    pub network_generation: u32,
}
const _: () = assert!(size_of::<TcAssignValue>() == 40);
const _: () = assert!(offset_of!(TcAssignValue, generation) == 16);
const _: () = assert!(offset_of!(TcAssignValue, network_generation) == 36);

/// `struct sb_tc_assignment_claim`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcAssignmentClaim {
    pub socket_cookie: u64,
    pub generation: u64,
    pub state: u32,
    pub reserved: u32,
}
const _: () = assert!(size_of::<TcAssignmentClaim>() == 24);
const _: () = assert!(offset_of!(TcAssignmentClaim, state) == 16);
