//! sing-ebpf `native/tc_isolation.h` (TC return path / delivery constants and
//! `struct sb_tc_return_value`).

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
