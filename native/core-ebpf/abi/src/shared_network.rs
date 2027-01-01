//! sing-ebpf `native/shared_network.h`.

use core::mem::{offset_of, size_of};

pub const OBJECT_MAP_ENTRIES: u32 = 65536;
pub const SOURCE_CIDR_MAP_ENTRIES: u32 = 4096;
pub const SOURCE_MAC_MAP_ENTRIES: u32 = 1024;
pub const TOKEN_ATTEMPTS: u32 = 8;
pub const SCRATCH_SIZE: usize = 192;
pub const ACTIVITY_UPDATE_INTERVAL_NS: u64 = 1_000_000_000;

/// `SB_SHARED_STAT_*`.
pub mod stat {
    pub const TOKEN_RESERVATION_FAILURE: u32 = 0;
    pub const REWRITE_FAILURE: u32 = 1;
    pub const INGRESS_FRAGMENT_PASS: u32 = 2;
    pub const EGRESS_FRAGMENT_PASS: u32 = 3;
    pub const COUNT: u32 = 4;
}

/// `SB_SHARED_FLAG_*` (`sb_shared_control.flags`).
pub mod flag {
    pub const IPV4: u32 = 1 << 0;
    pub const IPV6: u32 = 1 << 1;
    pub const TCP: u32 = 1 << 2;
    pub const UDP: u32 = 1 << 3;
    pub const HOST_IPV4: u32 = 1 << 5;
    pub const HOST_IPV6: u32 = 1 << 6;
    pub const BYPASS_IPV4: u32 = 1 << 7;
    pub const BYPASS_IPV6: u32 = 1 << 8;
    pub const INCLUDE_SOURCE: u32 = 1 << 9;
    pub const EXCLUDE_SOURCE: u32 = 1 << 10;
    pub const INCLUDE_SOURCE_MAC: u32 = 1 << 11;
    pub const EXCLUDE_SOURCE_MAC: u32 = 1 << 12;
    pub const DEFAULT_BYPASS: u32 = 1 << 13;
    pub const BYPASS_FLOW_CACHE: u32 = 1 << 14;
    pub const FORCE_INTERCEPT_IPV4: u32 = 1 << 16;
    pub const FORCE_INTERCEPT_IPV6: u32 = 1 << 17;
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SharedPortKey {
    pub protocol: u8,
    pub reserved: u8,
    pub port: u16,
}
const _: () = assert!(size_of::<SharedPortKey>() == 4);

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SharedControl {
    pub enabled: u32,
    pub flags: u32,
    pub listener_port: u16,
    pub reserved_policy: u16,
    pub token_ipv4_prefix: [u8; 4],
    pub token_ipv4_prefix_bits: u8,
    pub token_ipv6_prefix_bits: u8,
    pub reserved2: [u8; 2],
    pub token_ipv6_prefix: [u8; 16],
    pub udp_timeout_seconds: u32,
}
const _: () = assert!(size_of::<SharedControl>() == 40);

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SharedOriginalKey {
    pub ifindex: u32,
    pub family: u8,
    pub protocol: u8,
    pub client_port: u16,
    pub original_port: u16,
    pub reserved: u16,
    pub client_addr: [u8; 16],
    pub original_addr: [u8; 16],
}
const _: () = assert!(size_of::<SharedOriginalKey>() == 44);

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SharedTokenValue {
    pub token_addr: [u8; 16],
    pub generation: u64,
    pub last_seen_ns: u64,
    pub reserved: u64,
}
const _: () = assert!(size_of::<SharedTokenValue>() == 40);

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SharedMacKey {
    pub address: [u8; 6],
    pub reserved: [u8; 2],
}
const _: () = assert!(size_of::<SharedMacKey>() == 8);

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SharedListenerKey {
    pub family: u8,
    pub protocol: u8,
    pub listener_port: u16,
    pub token_addr: [u8; 16],
    pub client_port: u16,
    pub reserved: u16,
    pub client_addr: [u8; 16],
}
const _: () = assert!(size_of::<SharedListenerKey>() == 40);

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SharedOriginalValue {
    pub family: u8,
    pub protocol: u8,
    pub port: u16,
    pub addr: [u8; 16],
    pub ifindex: u32,
    pub generation: u64,
    pub source_mac: [u8; 6],
    pub reserved2: [u8; 2],
}
const _: () = assert!(size_of::<SharedOriginalValue>() == 40);
const _: () = assert!(offset_of!(SharedOriginalValue, generation) == 24);

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SharedBypassFlowValue {
    pub last_seen_ns: u64,
    pub tcp_sequence: u32,
    pub reserved: u32,
}
const _: () = assert!(size_of::<SharedBypassFlowValue>() == 16);

/// `struct sb_shared_scratch` (per-CPU scratch; `transport_offset` fills the padding before
/// `token`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SharedScratch {
    pub original: SharedOriginalKey,
    pub transport_offset: u32,
    pub token: SharedTokenValue,
    pub listener_key: SharedListenerKey,
    pub original_value: SharedOriginalValue,
    pub bypass_flow: SharedBypassFlowValue,
    pub source_mac: SharedMacKey,
}
const _: () = assert!(offset_of!(SharedScratch, token) == 48);
const _: () = assert!(offset_of!(SharedScratch, original_value) == 128);
const _: () = assert!(size_of::<SharedScratch>() == SCRATCH_SIZE);
