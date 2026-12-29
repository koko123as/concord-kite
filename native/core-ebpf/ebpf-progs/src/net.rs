//! Byte-order helpers (`network_order16` / `network_order32` of the C sources: the objects are
//! little-endian only).

#[inline(always)]
pub const fn network_order16(v: u16) -> u16 {
    v.swap_bytes()
}

#[inline(always)]
pub const fn network_order32(v: u32) -> u32 {
    v.swap_bytes()
}

