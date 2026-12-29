//! Types shared between the kited eBPF programs and the `kited-ebpf` userspace loader.
//! Everything here is `#[repr(C)]` plain data: the layout is the map ABI.
#![no_std]

/// Map and program names. Userspace looks them up by these exact strings.
pub const MAP_CONFIG: &str = "KITED_CONFIG";
pub const MAP_STATS: &str = "KITED_STATS";
/// Direct (never steered) destinations, IPv4 and IPv6: each an ARRAY_OF_MAPS with one slot that
/// points at the current generation's LPM trie (bypass CIDRs, reserved ranges, DNS upstreams, and
/// later the geoip:cn ranges). A reload fills a fresh trie and swaps the slot.
pub const MAP_DIRECT4: &str = "KITED_DIRECT4";
pub const MAP_DIRECT6: &str = "KITED_DIRECT6";
pub const MAP_LOCAL: &str = "KITED_LOCAL";
pub const PROG_EGRESS_ETH: &str = "kited_egress_eth";
pub const PROG_EGRESS_RAWIP: &str = "kited_egress_rawip";
pub const PROG_LO_INGRESS: &str = "kited_lo_ingress";
/// IPv6 data plane: phone's own IPv6 addresses (exact match).
pub const MAP_LOCAL6: &str = "KITED_LOCAL6";
/// Per-app selection: uid -> `U_*` bits.
pub const MAP_UID: &str = "KITED_UID";
/// Uplink egress variants. Each feature lives in its own program so that a verifier rejection
/// disables only that feature: `_u` = base + per-app (uid) selection, `_u6` = `_u` + IPv6.
pub const PROG_EGRESS_ETH_U: &str = "kited_egress_eth_u";
pub const PROG_EGRESS_RAWIP_U: &str = "kited_egress_rawip_u";
pub const PROG_EGRESS_ETH_U6: &str = "kited_egress_eth_u6";
pub const PROG_EGRESS_RAWIP_U6: &str = "kited_egress_rawip_u6";
/// lo ingress with the IPv6 arm.
pub const PROG_LO_INGRESS6: &str = "kited_lo_ingress6";
/// Downstream (hotspot / USB tethering) clsact ingress: IPv4, and IPv4 + IPv6.
pub const PROG_DN_ETH: &str = "kited_dn_eth";
pub const PROG_DN_RAWIP: &str = "kited_dn_rawip";
pub const PROG_DN_ETH6: &str = "kited_dn_eth6";
pub const PROG_DN_RAWIP6: &str = "kited_dn_rawip6";

/// Cgroup socket plane (`local-plane: cgroup`, experimental): uplink egress variants that steer
/// only sockets the cgroup hooks marked for the core (`KITED_SOCK`), IPv4 + IPv6 arm.
pub const PROG_EGRESS_ETH_C: &str = "kited_egress_eth_c";
pub const PROG_EGRESS_RAWIP_C: &str = "kited_egress_rawip_c";
/// Cgroup v2 sock_addr hooks of the cgroup plane: decide per socket (connect) or per destination
/// of an unconnected UDP socket (sendmsg) whether it goes to the core.
pub const PROG_CONNECT4: &str = "kited_connect4";
pub const PROG_CONNECT6: &str = "kited_connect6";
pub const PROG_SENDMSG4: &str = "kited_sendmsg4";
pub const PROG_SENDMSG6: &str = "kited_sendmsg6";
/// The cgroup sock_addr programs (not tc classifiers: loaded and attached only by the cgroup plane).
pub const CGROUP_PROGS: [&str; 4] = [PROG_CONNECT4, PROG_CONNECT6, PROG_SENDMSG4, PROG_SENDMSG6];
/// Steer verdicts of the cgroup hooks: `SockKey` -> `V_STEER`. Only steered sockets are recorded.
pub const MAP_SOCK: &str = "KITED_SOCK";
/// max_entries of `KITED_SOCK` while the cgroup plane runs (the tc plane loads it with 1 entry).
/// An LRU hash: entries of closed sockets age out, a socket cookie is never reused while the
/// system runs.
pub const SOCK_MAX: u32 = 1 << 16;
/// `KITED_SOCK` value: the socket's packets to this destination go to the core.
pub const V_STEER: u32 = 1;

/// `KITED_SOCK` key: the socket (its cookie) and the destination its hook saw. Connected sockets
/// (TCP, connected UDP) have one destination; an unconnected UDP socket one key per destination.
/// IPv4 (also IPv4-mapped IPv6 destinations) as `family` 4 with the address in `addr[0]`.
/// Explicit padding, no implicit hole: every byte is written before the key is used.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SockKey {
    pub cookie: u64,
    /// destination address, network order words
    pub addr: [u32; 4],
    /// destination port, network order
    pub port: u16,
    /// 4 or 6
    pub family: u8,
    /// IPPROTO_TCP / IPPROTO_UDP
    pub proto: u8,
    pub _pad: u32,
}

/// Every tc program in the object (tc filters are recognised as kited's by these names).
pub const ALL_PROGS: [&str; 14] = [
    PROG_EGRESS_ETH,
    PROG_EGRESS_RAWIP,
    PROG_LO_INGRESS,
    PROG_EGRESS_ETH_U,
    PROG_EGRESS_RAWIP_U,
    PROG_EGRESS_ETH_U6,
    PROG_EGRESS_RAWIP_U6,
    PROG_LO_INGRESS6,
    PROG_DN_ETH,
    PROG_DN_RAWIP,
    PROG_DN_ETH6,
    PROG_DN_RAWIP6,
    PROG_EGRESS_ETH_C,
    PROG_EGRESS_RAWIP_C,
];

/// `Config::features`: runtime switches of the optional features. A bit is only set while the
/// feature's programs are loaded and attached (and, for IPv6, the core listens on IPv6).
pub const F_UID: u32 = 1 << 0;
pub const F_V6: u32 = 1 << 1;
pub const F_SHARED: u32 = 1 << 2;

/// `Config::uid_mode`
pub const UID_MODE_BYPASS: u32 = 1;
pub const UID_MODE_PROXY: u32 = 2;

const _: () = assert!(core::mem::size_of::<SockKey>() == 32);

/// `KITED_UID` value bits.
/// In BYPASS_PACKAGES (APP_MODE=bypass): never steered.
pub const U_BYPASS: u8 = 1 << 0;
/// In PROXY_PACKAGES (APP_MODE=proxy): the only apps steered.
pub const U_SELECT: u8 = 1 << 1;
/// IPv6 always direct (uid 1000/1001 VoLTE/IMS, 1029 clatd), as the iptables data plane does.
pub const U_SYS6: u8 = 1 << 2;
/// Excluded from the CN direct networks (`direct-cn-exclude-uid-file`): a destination that is
/// direct only because it is a CN network is steered for this uid like any other (the core
/// decides; its process rules see the app). Destinations direct for another reason (reserved
/// ranges, DNS upstreams, bypass CIDRs, the phone's own addresses) stay direct.
pub const U_CNX: u8 = 1 << 3;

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
    /// `F_*` bits: optional features that are active right now.
    pub features: u32,
    /// `UID_MODE_*` (0 = no per-app selection).
    pub uid_mode: u32,
    /// IPv6 proxy listener address, network order as 4 words (normally ::1).
    pub proxy_ip6: [u32; 4],
    /// IPV6_FAKE source address (network order words; all zero = off). A packet from it that is
    /// not steered is dropped at uplink egress (backstop of the ip6tables fail-fast chain).
    pub fake6: [u32; 4],
}

pub const FLAG_SKIP_DNS: u16 = 1 << 0;
pub const FLAG_TCP: u16 = 1 << 1;
pub const FLAG_UDP: u16 = 1 << 2;

/// Key data of the `KITED_DIRECT4` inner trie: the IPv4 address in network order, after the u32
/// prefix length of `lpm_trie::Key` (packed).
pub type Ipv4Bytes = [u8; 4];
/// Key data of the `KITED_DIRECT6` inner trie: the IPv6 address in network order.
pub type Ipv6Bytes = [u8; 16];

/// max_entries of every direct trie (the BTF inner-map template and each generation userspace
/// creates use the same value, so the kernel's inner-map compatibility check never depends on the
/// 5.10 max_entries relaxation). LPM tries are always BPF_F_NO_PREALLOC: the limit costs nothing
/// until entries are inserted, and a node is ~50-60 bytes. Sized for geoip:cn: about 8-9k merged
/// IPv4 networks and a few thousand merged IPv6 networks, several times that unmerged in some
/// databases, plus the bypass list; 1 << 17 leaves ample room for either family.
pub const DIRECT_MAX: u32 = 1 << 17;
/// Values of the direct tries. `DIRECT_ALWAYS`: never steered (bypass CIDRs, reserved ranges, DNS
/// upstreams; a CN network inside one of those is left out of the trie, so the longest match is
/// the bypass entry). `DIRECT_CN`: a CN network only, never steered unless the socket's uid has
/// `U_CNX`.
pub const DIRECT_ALWAYS: u8 = 1;
pub const DIRECT_CN: u8 = 2;
/// Map flags of the direct tries (template and generations must match exactly).
pub const DIRECT_FLAGS: u32 = 1; // BPF_F_NO_PREALLOC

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
    /// USB-tethered clients after MASQUERADE. Shared devices are taken at their own
    /// ingress (hotspot feature) before forwarding, never here.
    pub const BYPASS_FORWARDED: u32 = 11;
    /// Skipped by per-app selection (uid not proxied), IPv4 and IPv6.
    pub const BYPASS_UID: u32 = 12;
    /// IPv6 TCP/UDP packets seen at uplink egress (IPv6 feature active).
    pub const SEEN6: u32 = 13;
    /// IPv6 packets redirected to lo ingress.
    pub const REDIRECTED6: u32 = 14;
    /// Skipped: IPv6 fragment.
    pub const BYPASS_FRAG6: u32 = 15;
    /// Skipped: an IPv6 packet owned by an IPv4 socket (464XLAT translated by clat).
    pub const BYPASS_CLAT: u32 = 16;
    /// Dropped: IPV6_FAKE source address on a packet that was not steered (should stay 0).
    pub const FAKE6_DROP: u32 = 17;
    /// Downstream ingress: TCP/UDP packets from hotspot/USB clients seen.
    pub const DN_SEEN: u32 = 18;
    /// Downstream ingress: handed to the core (existing socket or listener).
    pub const DN_ASSIGNED: u32 = 19;
    /// Downstream ingress: no listener (core down): steered anyway, the client gets an RST.
    pub const DN_NO_LISTENER: u32 = 20;
    /// Downstream ingress: left alone (local/reserved destination, DNS, fragment).
    pub const DN_BYPASS: u32 = 21;
    /// lo ingress IPv6: handed to an existing socket or the listener.
    pub const ASSIGNED6: u32 = 22;
    /// lo ingress IPv6: no listener on [::1]:port.
    pub const NO_LISTENER6: u32 = 23;
    /// Steered although the destination is a CN network: the socket's uid is excluded from the
    /// CN direct networks (`U_CNX`), IPv4 and IPv6 (tc uplink and the cgroup hooks).
    pub const CN_EXCLUDED: u32 = 24;
    /// Cgroup plane: a connect / unconnected-UDP sendmsg the hooks sent to the core.
    pub const CG_STEER: u32 = 25;
    /// Cgroup plane: a connect / sendmsg the hooks left direct (uid, destination, DNS, mark).
    pub const CG_DIRECT: u32 = 26;
    /// Cgroup plane: a local packet at uplink egress whose socket has no steer verdict (direct).
    pub const CG_NO_VERDICT: u32 = 27;
    pub const COUNT: u32 = 28;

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
        "bypass_uid",
        "seen6",
        "redirected6",
        "bypass_frag6",
        "bypass_clat",
        "fake6_drop",
        "dn_seen",
        "dn_assigned",
        "dn_no_listener",
        "dn_bypass",
        "assigned6",
        "no_listener6",
        "cn_excluded",
        "cg_steer",
        "cg_direct",
        "cg_no_verdict",
    ];
}

#[cfg(feature = "user")]
mod user {
    // SAFETY: Config is repr(C) plain data with no padding-sensitive invariants.
    unsafe impl aya::Pod for super::Config {}
    // SAFETY: SockKey is repr(C) plain data with explicit padding.
    unsafe impl aya::Pod for super::SockKey {}
}
