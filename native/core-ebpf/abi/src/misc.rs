//! Small program ABIs: `native/icmp_echo_reply.bpf.c`, `native/private_lookup.bpf.c`,
//! `native/map_count.bpf.c`.

use core::mem::size_of;

/// `icmp_echo_reply.bpf.c`.
pub mod icmp {
    use super::size_of;
    /// `SB_ICMP_ECHO_REPLY_FLAG_*` (`sb_icmp_echo_reply_control.flags`).
    pub const FLAG_ENABLED: u32 = 1 << 0;
    pub const FLAG_IPV4: u32 = 1 << 1;
    pub const FLAG_LOCAL_IPV6: u32 = 1 << 2;
    pub const FLAG_SHARED_IPV6: u32 = 1 << 3;
    pub const FLAG_FORCE_INTERCEPT_IPV4: u32 = 1 << 4;
    pub const FLAG_FORCE_INTERCEPT_IPV6: u32 = 1 << 5;
    pub const STAT_REPLY: u32 = 0;
    pub const STAT_PASS_THROUGH: u32 = 1;
    pub const STAT_REWRITE_FAILURE: u32 = 2;
    pub const STAT_COUNT: u32 = 3;
    /// `struct sb_icmp_echo_reply_control`.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct IcmpEchoReplyControl {
        pub flags: u32,
    }
    const _: () = assert!(size_of::<IcmpEchoReplyControl>() == 4);
}

/// `private_lookup.bpf.c` (`SEC("sk_lookup") sing_ebpf_private_lookup`).
pub mod private_lookup {
    use super::size_of;
    pub const FLAG_TCP: u32 = 1 << 2;
    pub const FLAG_UDP: u32 = 1 << 3;
    /// `private_listeners` sockmap slots: tcp4, tcp6, udp4, udp6.
    pub const LISTENER_TCP4: u32 = 0;
    pub const LISTENER_TCP6: u32 = 1;
    pub const LISTENER_UDP4: u32 = 2;
    pub const LISTENER_UDP6: u32 = 3;
    /// `private_control_map` declared value size. Upstream decision (private_lookup.bpf.c
    /// comment + `tc.go::LoadPrivateLookup`): the map is replaced by `tc_control`, whose value
    /// is the 32-byte `struct sb_tc_control`, so the declaration keeps 32 bytes (map
    /// replacement requires equal value sizes) while the program only reads the 24-byte
    /// [`PrivateControl`] prefix.
    pub const CONTROL_MAP_VALUE_SIZE: u32 = 32;
    /// `struct private_control`.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct PrivateControl {
        pub enabled: u32,
        pub flags: u32,
        pub delivery: u32,
        pub mark: u32,
        pub port: u16,
        pub reserved: u16,
        pub generation: u32,
    }
    const _: () = assert!(size_of::<PrivateControl>() == 24);
    /// `struct private_entry`.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct PrivateEntry {
        pub ifindex: u32,
        pub generation: u32,
    }
    const _: () = assert!(size_of::<PrivateEntry>() == 8);
}

/// `map_count.bpf.c` (`SEC("iter/bpf_map") sing_ebpf_map_count`).
pub mod map_count {
    use super::size_of;
    pub const COUNT_REQUESTS_ENTRIES: u32 = 256;
    /// The anonymous record written with `bpf_seq_write`.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct MapCountRecord {
        pub id: u32,
        pub capacity: u32,
        pub count: i64,
    }
    const _: () = assert!(size_of::<MapCountRecord>() == 16);
}
