//! Types shared between the kited eBPF programs and the `kited-ebpf` userspace loader.
//! Everything here is `#[repr(C)]` plain data: the layout is the map ABI.
#![no_std]

/// Map and program names. Userspace looks them up by these exact strings.
pub const MAP_CONFIG: &str = "KITED_CONFIG";
pub const MAP_STATS: &str = "KITED_STATS";
pub const MAP_BYPASS: &str = "KITED_BYPASS";
pub const MAP_LOCAL: &str = "KITED_LOCAL";
pub const PROG_EGRESS_ETH: &str = "kited_egress_eth";
pub const PROG_EGRESS_RAWIP: &str = "kited_egress_rawip";
pub const PROG_LO_INGRESS: &str = "kited_lo_ingress";

/// Runtime configuration, one entry (index 0) in `KITED_CONFIG`.
/// All fields in host byte order unless the name says `_be`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Config {
    /// 1 once userspace has filled the entry; the programs pass everything while it is 0.
    pub enabled: u32,
    /// ifindex of `lo`, the redirect target.
    pub lo_ifindex: u32,
    /// Bits that mark the proxy core's own sockets (SO_MARK / routing-mark). Any bit set: bypass.
    pub core_mark_mask: u32,
    /// Bit(s) kited ORs into skb->mark of a steered packet (ip rule fwmark -> local table).
    pub steer_mark: u32,
    /// Proxy listener address/port in network byte order (normally 127.0.0.1:7893).
    pub proxy_ip_be: u32,
    pub proxy_port_be: u16,
    /// Bit 0: leave TCP/UDP port 53 alone (system DNS untouched). Bit 1: steer TCP. Bit 2: steer UDP.
    pub flags: u16,
}

pub const FLAG_SKIP_DNS: u16 = 1 << 0;
pub const FLAG_TCP: u16 = 1 << 1;
pub const FLAG_UDP: u16 = 1 << 2;

/// Key of `KITED_BYPASS` (LPM trie): prefix length then the IPv4 address in network order.
/// Must match `aya_ebpf::maps::lpm_trie::Key<[u8; 4]>` (u32 prefix + data, packed).
pub type Ipv4Bytes = [u8; 4];

/// Indices into the per-CPU `KITED_STATS` array.
pub mod stat {
    /// IPv4 TCP/UDP packets seen at uplink egress.
    pub const SEEN: u32 = 0;
    /// Skipped: carried the core's mark or the steer mark, on skb->mark or on the owning socket's
    /// SO_MARK (the proxy's own upstream traffic).
    pub const BYPASS_MARK: u32 = 1;
    /// Skipped: destination in a bypass CIDR, a local address, or port 53.
    pub const BYPASS_DST: u32 = 2;
    /// Skipped: IPv4 fragment (no L4 ports to look up).
    pub const BYPASS_FRAG: u32 = 3;
    /// Redirected to lo ingress.
    pub const REDIRECTED: u32 = 4;
    /// lo ingress: handed to an existing (established/time-wait/connected-UDP) socket.
    pub const ASSIGNED_EST: u32 = 5;
    /// lo ingress: handed to the proxy listener.
    pub const ASSIGNED_LISTENER: u32 = 6;
    /// lo ingress: no listener on proxy_ip:proxy_port (core down) – packet passed, stack answers RST/ICMP.
    pub const NO_LISTENER: u32 = 7;
    /// bpf_sk_assign() returned an error.
    pub const ASSIGN_ERR: u32 = 8;
    /// Header rewrite / redirect helper failed (packet passed unmodified or dropped by the kernel).
    pub const ERR: u32 = 9;
    /// Subset of `BYPASS_MARK`: skb->mark had lost the core/steer bit at tc egress (rewritten in
    /// POSTROUTING or by a qos hook) and only the socket's SO_MARK still had it.
    pub const BYPASS_SK_MARK: u32 = 10;
    /// Skipped: a forwarded packet (`skb->ingress_ifindex != 0`, or no owning socket): hotspot /
    /// USB-tethered clients after MASQUERADE. eBPF mode does not take shared devices; they go
    /// direct, as documented.
    pub const BYPASS_FORWARDED: u32 = 11;
    pub const COUNT: u32 = 12;

    pub const NAMES: [&str; COUNT as usize] = [
        "seen",
        "bypass_mark",
        "bypass_dst",
        "bypass_frag",
        "redirected",
        "assigned_established",
        "assigned_listener",
        "no_listener",
        "assign_err",
        "err",
        "bypass_sk_mark",
        "bypass_forwarded",
    ];
}

#[cfg(feature = "user")]
mod user {
    // SAFETY: Config is repr(C) plain data with no padding-sensitive invariants.
    unsafe impl aya::Pod for super::Config {}
}
