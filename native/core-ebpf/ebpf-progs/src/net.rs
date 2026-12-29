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

/// `IPV4_MAPPED_WORD`: the third word of `::ffff:0:0/96` in network order.
pub const IPV4_MAPPED_WORD: u32 = network_order32(0x0000_ffff);

/// `cgroup.bpf.c::ipv4_mapped`.
#[inline(always)]
pub fn ipv4_mapped(address: &[u32; 4]) -> bool {
    address[0] == 0 && address[1] == 0 && network_order32(address[2]) == 0x0000_ffff
}

/// The bytes of a `__u32 address[4]` (`memcpy` in the C sources).
#[inline(always)]
pub fn words_to_bytes(w: &[u32; 4]) -> [u8; 16] {
    unsafe { core::mem::transmute::<[u32; 4], [u8; 16]>(*w) }
}

/// The words of a 16-byte address.
#[inline(always)]
pub fn bytes_to_words(b: &[u8; 16]) -> [u32; 4] {
    unsafe { core::mem::transmute::<[u8; 16], [u32; 4]>(*b) }
}

/// The first four bytes as a word (`memcpy(&word, bytes, 4)`).
#[inline(always)]
pub fn load_word(b: &[u8]) -> u32 {
    u32::from_ne_bytes([b[0], b[1], b[2], b[3]])
}
