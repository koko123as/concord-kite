//! kited eBPF programs: steer local IPv4 TCP/UDP into a transparent proxy listener without
//! iptables. Three tc BPF classifier (direct-action) programs:
//!
//! * `kited_egress_eth`   – clsact egress of an Ethernet uplink (wlan0, eth*).
//! * `kited_egress_rawip` – clsact egress of a raw-IP uplink (rmnet_data*, ccmni*), no L2 header.
//! * `kited_lo_ingress`   – clsact ingress of `lo`: picks the socket with bpf_sk_assign().
//!
//! Path of a steered packet (Linux 5.15 behaviour, file:function references are to v5.15):
//!
//! 1. An app's packet is routed to the uplink and reaches tc egress (`sch_handle_egress`,
//!    net/core/dev.c) after netfilter POSTROUTING. Packets whose skb->mark OR owning socket's
//!    SO_MARK (`bpf_sk_fullsock(skb->sk)->mark`) has a core-mark or steer-mark bit are left alone:
//!    POSTROUTING may rewrite skb->mark on some uplinks (rmnet), never the socket's mark. Forwarded
//!    packets (ingress_ifindex set or no socket: hotspot/tethering clients) are left alone too. These checks run
//!    before the raw-IP header push. If it is eligible we zero the destination MAC
//!    (or push a zeroed Ethernet header on a raw-IP device), OR `steer_mark` into skb->mark and
//!    call `bpf_redirect(lo, BPF_F_INGRESS)`.
//! 2. `skb_do_redirect` -> `__bpf_redirect` -> `__bpf_redirect_common` (net/core/filter.c):
//!    `lo` counts as a MAC-header device (`dev_is_mac_header_xmit`), so the skb must carry a link
//!    header (`mac_header < network_header`, else -ERANGE and the skb is freed: this is why the
//!    raw-IP variant pushes one with bpf_skb_change_head first – the helper's own comment says it
//!    exists "to push mac header for redirection into L2 device"). Then `__bpf_rx_skb` ->
//!    `dev_forward_skb_nomtu` -> `____dev_forward_skb` (no MTU check, so GSO skbs are fine) ->
//!    `skb_scrub_packet(skb, xnet=false)`: drops the dst and conntrack ref but KEEPS skb->mark, then
//!    `eth_type_trans(skb, lo)`: our zero destination MAC equals lo's all-zero dev_addr, so
//!    pkt_type = PACKET_HOST (anything else would be PACKET_OTHERHOST and `ip_rcv_core` drops it).
//!    CHECKSUM_PARTIAL from the sender stays valid on receive (`skb_csum_unnecessary` accepts it;
//!    csum_start is relative to skb->head so pulling the 14 header bytes does not move it).
//! 3. `netif_rx` -> lo's tc ingress runs `kited_lo_ingress`: for a packet carrying `steer_mark`
//!    whose destination is not a local address, look up an existing socket for the ORIGINAL tuple
//!    (core's accepted TCP child / connected transparent UDP reply socket), else the listener at
//!    proxy_ip:proxy_port, and `bpf_sk_assign()` it. bpf_sk_assign (filter.c) only works at tc
//!    ingress (`skb_at_tc_ingress`), rejects SO_REUSEPORT listeners on 5.15 (-ESOCKTNOSUPPORT;
//!    concord does not set SO_REUSEPORT), and `skb_orphan()`s the skb first, dropping the sending
//!    app's ownership.
//! 4. `ip_rcv_core` keeps the prefetched socket (`skb_sk_is_prefetched`), `ip_rcv_finish_core` does
//!    an input route lookup because the dst was scrubbed. Userspace installs
//!    `ip rule fwmark steer_mark lookup <table>` + `local 0.0.0.0/0 dev lo table <table>`, so the
//!    route is RTN_LOCAL and the packet is delivered locally; `fib_validate_source` then needs
//!    lo `accept_local=1` (the source is one of our own addresses) and no strict rp_filter.
//!    `tcp_v4_rcv` / `__udp4_lib_rcv` take the socket via `skb_steal_sock` instead of a hash lookup.
//!    The listener is IP_TRANSPARENT, so the TCP child is created with the original destination
//!    as its local address and can answer from it (`inet_csk_route_req` uses FLOWI_FLAG_ANYSRC);
//!    concord's tproxy UDP reads the original destination with IP_RECVORIGDSTADDR.
//! 5. Replies from the core go to the phone's own address, so they are routed locally through lo
//!    (they never reach the uplink). TCP children inherit the SYN's mark (Android sets
//!    net.ipv4.tcp_fwmark_accept=1), so `kited_lo_ingress` sees steer_mark on replies too: it skips
//!    them because their destination is in KITED_LOCAL (the phone's addresses, kept by userspace).
//!
//! Socket lookup order mirrors xt_TPROXY (net/netfilter/xt_TPROXY.c + nf_tproxy_ipv4.c): an
//! existing socket for the original tuple first (TCP: anything not LISTEN; UDP: connected and not
//! wildcard-bound), then the listener. The same pattern as the kernel selftest
//! tools/testing/selftests/bpf/progs/test_sk_assign.c.
//!
//! Optional features, each in programs of its own so that a verifier rejection only switches off
//! that feature (userspace attaches the best variant that loaded; see steer.rs):
//!
//! * `kited_egress_{eth,rawip}_u`  – the base uplink program plus per-app selection:
//!   `bpf_get_socket_uid(skb)` looked up in `KITED_UID` (APP_MODE bypass/proxy, every Android user).
//! * `kited_egress_{eth,rawip}_u6` – `_u` plus IPv6: the same path for IPv6 (lo ingress through
//!   `kited_lo_ingress6`, `ip -6 rule fwmark steer lookup <table>` + `local ::/0 dev lo`).
//!   IPv6 packets owned by an IPv4 socket are 464XLAT (clat) translations and are left alone.
//! * `kited_dn_{eth,rawip}[6]`     – clsact INGRESS of a downstream (hotspot / USB tethering)
//!   interface: a client's packet is given the steer mark (ip rule -> local route) and
//!   `bpf_sk_assign`ed to the core right there (tc ingress may assign; no redirect needed). On
//!   Android, netd's mangle INPUT rule for the downstream rewrites the mark after routing, so the
//!   core's accepted socket inherits netd's local-network mark (tcp_fwmark_accept) and its replies
//!   go back out of the downstream, as with iptables TPROXY.
//!
//! Cgroup socket plane (`local-plane: cgroup`, experimental, phone's own traffic only):
//!
//! * `kited_connect{4,6}` / `kited_sendmsg{4,6}` – cgroup v2 sock_addr hooks (attached to the
//!   cgroup v2 root or `cgroup-path`). At connect() (TCP, connected UDP) and at each sendmsg() of
//!   an unconnected UDP socket they decide once, with the same maps and the same meaning as the
//!   tc path (KITED_CONFIG flags and marks, KITED_UID with the calling process's uid, KITED_DIRECT4/6,
//!   KITED_LOCAL/6, port 53), whether the socket's packets to that destination go to the core, and
//!   record a steer verdict in KITED_SOCK (socket cookie + destination). They never rewrite the
//!   address and always allow the call.
//! * `kited_egress_{eth,rawip}_c` – the uplink programs of that plane: after the mark / forwarded
//!   checks they steer a packet only when its socket has a verdict for the packet's destination
//!   (one hash lookup instead of the per-packet uid / LPM lookups), and move it exactly like the
//!   tc plane (redirect to lo ingress, `kited_lo_ingress[6]` assigns it to the core). Hotspot
//!   clients stay with the downstream programs.
//!
//! Every program keeps all logic inline (no BPF-to-BPF calls, no tail calls).
#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::{
        __sk_buff, bpf_sock, bpf_sock_addr, bpf_sock_tuple, bpf_sock_tuple__bindgen_ty_1__bindgen_ty_1 as Tuple4,
        bpf_sock_tuple__bindgen_ty_1__bindgen_ty_2 as Tuple6, TC_ACT_OK, TC_ACT_SHOT, TC_ACT_UNSPEC,
    },
    btf_maps::{ArrayOfMaps, LpmTrie},
    helpers::{
        bpf_get_current_uid_gid, bpf_get_socket_cookie, bpf_get_socket_uid, bpf_redirect, bpf_sk_assign,
        bpf_sk_fullsock, bpf_sk_lookup_tcp, bpf_sk_lookup_udp, bpf_sk_release, bpf_skb_load_bytes, bpf_skc_lookup_tcp,
    },
    macros::{btf_map, cgroup_sock_addr, classifier, map},
    maps::{lpm_trie::Key, Array, HashMap, LruHashMap, PerCpuArray},
    programs::{SockAddrContext, TcContext},
    EbpfContext,
};
use core_ebpf_common::{
    stat, Config, Ipv4Bytes, Ipv6Bytes, SockKey, DIRECT_ALWAYS, DIRECT_CN, DIRECT_MAX, FLAG_SKIP_DNS, FLAG_TCP,
    FLAG_UDP, F_SHARED, F_UID, F_V6, SOCK_MAX, UID_MODE_BYPASS, UID_MODE_PROXY, U_BYPASS, U_CNX, U_SELECT, U_SYS6,
    V_STEER,
};

#[map]
static KITED_CONFIG: Array<Config> = Array::with_max_entries(1, 0);
#[map]
static KITED_STATS: PerCpuArray<u64> = PerCpuArray::with_max_entries(stat::COUNT, 0);
/// The current generation's direct trie (destinations never steered: reserved ranges, the core's
/// DNS upstreams, bypass CIDRs, geoip:cn when enabled), one per family. Slot 0 of the outer
/// array points at it; userspace fills a new trie and swaps the slot, so a reload never edits a
/// trie the programs are reading (all or nothing, no half-updated list). An empty slot (None)
/// means nothing extra is direct. BTF map definitions: the inner type is the template the kernel
/// checks each generation against (same type, key/value size and flags).
type Direct4 = LpmTrie<Ipv4Bytes, u8, { DIRECT_MAX as usize }>;
type Direct6 = LpmTrie<Ipv6Bytes, u8, { DIRECT_MAX as usize }>;
#[btf_map]
static KITED_DIRECT4: ArrayOfMaps<Direct4, 1> = ArrayOfMaps::new();
#[btf_map]
static KITED_DIRECT6: ArrayOfMaps<Direct6, 1> = ArrayOfMaps::new();
/// The phone's own IPv4 addresses (network order u32), refreshed by userspace on address events.
#[map]
static KITED_LOCAL: HashMap<u32, u8> = HashMap::with_max_entries(256, 0);
/// The phone's own IPv6 addresses (SLAAC/privacy addresses, IPV6_FAKE's address included).
/// A hash (exact match), not an LPM trie: no LPM updates for IPv6 (Linux 6.6.0-6.6.46 risk).
#[map]
static KITED_LOCAL6: HashMap<[u8; 16], u8> = HashMap::with_max_entries(512, 0);
/// Per-app selection: uid -> U_* bits.
#[map]
static KITED_UID: HashMap<u32, u8> = HashMap::with_max_entries(8192, 0);

/// Cgroup plane: steer verdicts (socket cookie + destination -> V_STEER) written by the cgroup
/// hooks, read by the `_c` uplink programs. Userspace loads it with 1 entry for the tc plane.
#[map]
static KITED_SOCK: LruHashMap<SockKey, u32> = LruHashMap::with_max_entries(SOCK_MAX, 0);

const ETH_HLEN: usize = 14;
const ETH_P_IP_BE: u16 = 0x0800u16.to_be();
const ETH_P_IPV6_BE: u16 = 0x86ddu16.to_be();
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const AF_INET: u32 = 2;
const BPF_F_INGRESS: u64 = 1;
const BPF_F_CURRENT_NETNS: u64 = u64::MAX; // (-1L) in uapi/linux/bpf.h
const BPF_TCP_ESTABLISHED: u32 = 1;
const BPF_TCP_LISTEN: u32 = 10;
/// Let the next tc filter (e.g. one of Android's) decide; with none left the packet goes on.
const PASS: i32 = TC_ACT_UNSPEC;

#[inline(always)]
fn count(idx: u32) {
    if let Some(p) = KITED_STATS.get_ptr_mut(idx) {
        unsafe { *p += 1 };
    }
}

#[inline(always)]
fn config() -> Option<Config> {
    let c = KITED_CONFIG.get(0)?;
    if c.enabled == 0 {
        return None;
    }
    Some(*c)
}

#[inline(always)]
fn skb(ctx: &TcContext) -> *mut __sk_buff {
    ctx.as_ptr() as *mut __sk_buff
}

/// IPv4 + L4 header fields we need. Addresses and ports stay in network byte order.
struct Pkt {
    proto: u8,
    saddr: u32,
    daddr: u32,
    sport: u16,
    dport: u16,
}

enum Parse {
    Ok(Pkt),
    /// Not IPv4 TCP/UDP: none of our business.
    Other,
    /// IPv4 TCP/UDP fragment: no ports on non-first fragments, so leave all fragments alone.
    Frag,
}

#[inline(always)]
fn parse_ipv4(ctx: &TcContext, off: usize) -> Parse {
    let Ok(vihl) = ctx.load::<u8>(off) else { return Parse::Other };
    if vihl >> 4 != 4 {
        return Parse::Other;
    }
    let ihl = ((vihl & 0x0f) as usize) * 4;
    if ihl < 20 {
        return Parse::Other;
    }
    let Ok(proto) = ctx.load::<u8>(off + 9) else { return Parse::Other };
    if proto != IPPROTO_TCP && proto != IPPROTO_UDP {
        return Parse::Other;
    }
    let Ok(frag) = ctx.load::<u16>(off + 6) else { return Parse::Other };
    // MF flag or a non-zero fragment offset
    if u16::from_be(frag) & 0x3fff != 0 {
        return Parse::Frag;
    }
    let (Ok(saddr), Ok(daddr)) = (ctx.load::<u32>(off + 12), ctx.load::<u32>(off + 16)) else {
        return Parse::Other;
    };
    let l4 = off + ihl;
    let (Ok(sport), Ok(dport)) = (ctx.load::<u16>(l4), ctx.load::<u16>(l4 + 2)) else {
        return Parse::Other;
    };
    Parse::Ok(Pkt { proto, saddr, daddr, sport, dport })
}

/// IPv6 + L4 fields. Addresses as raw network-order bytes.
///
/// Filled in place in a caller's zeroed buffer (`Pkt6::zeroed`), never returned by value inside an
/// enum: Linux before 6.3 (GKI 5.10 / 5.15 / 6.1) rejects any read of a stack byte that was not
/// written first, even under CAP_BPF ("invalid read from stack off -23+0 size 1"). r8-fix30's
/// `let (Ok(saddr), Ok(daddr)) = (load, load)` evaluated both loads first; on the path where the
/// first one failed LLVM still copied its (unwritten) buffer, and the verifier cannot tell that
/// path is dead (a "!= 0" on the helper's return value is not a range it tracks), so every IPv6
/// program was rejected there. `#[repr(C)]` with explicit padding: copying a Pkt6 reads no
/// uninitialised padding byte either.
#[repr(C, align(8))]
struct Pkt6 {
    saddr: [u8; 16],
    daddr: [u8; 16],
    sport: u16,
    dport: u16,
    proto: u8,
    _pad: [u8; 3],
}

impl Pkt6 {
    /// Zero all 40 bytes of `buf` in place (five 8-byte volatile stores) and hand it out. Built in
    /// place on purpose: a zero initialiser that is then moved becomes a call to `memset` in
    /// .text (a BPF-to-BPF call; every program here is kept inline).
    #[inline(always)]
    fn zeroed_in(buf: &mut core::mem::MaybeUninit<Pkt6>) -> &mut Pkt6 {
        let q = buf.as_mut_ptr() as *mut u64;
        unsafe {
            core::ptr::write_volatile(q, 0);
            core::ptr::write_volatile(q.add(1), 0);
            core::ptr::write_volatile(q.add(2), 0);
            core::ptr::write_volatile(q.add(3), 0);
            core::ptr::write_volatile(q.add(4), 0);
            &mut *buf.as_mut_ptr()
        }
    }
}

const _: () = assert!(core::mem::size_of::<Pkt6>() == 40);

/// `parse_ipv6` results (plain integers: no enum payload to copy).
const P6_OK: u8 = 0;
/// Not IPv6 TCP/UDP (or unreadable): none of our business.
const P6_OTHER: u8 = 1;
/// A Fragment header: sk_assign'ed fragments lose the socket in reassembly (skb_orphan), so
/// every fragment is left alone.
const P6_FRAG: u8 = 2;

/// 16 packet bytes at `off` straight into `dst` (already initialised by the caller), constant
/// length. False when the packet is shorter (`dst` is then left as it was, i.e. zero).
#[inline(always)]
fn load16(ctx: &TcContext, off: usize, dst: &mut [u8; 16]) -> bool {
    unsafe { bpf_skb_load_bytes(ctx.as_ptr() as *const _, off as u32, dst.as_mut_ptr() as *mut _, 16) == 0 }
}

/// One IPv6 extension header step: Some((next header, offset after it)) for the headers that may
/// precede TCP/UDP (hop-by-hop 0, routing 43, destination options 60, AH 51); None to stop.
#[inline(always)]
fn ext6(ctx: &TcContext, nh: u8, off: usize) -> Option<(u8, usize)> {
    let len = match nh {
        0 | 43 | 60 => (ctx.load::<u8>(off + 1).ok()? as usize + 1) * 8,
        51 => (ctx.load::<u8>(off + 1).ok()? as usize + 2) * 4,
        _ => return None,
    };
    Some((ctx.load::<u8>(off).ok()?, off + len))
}

/// Parse the IPv6 header at `off` into `p` (a zeroed `Pkt6`): P6_OK / P6_OTHER / P6_FRAG. Every
/// load is checked before the next one (no tuple of loads), and `p.saddr` is filled as soon as the
/// fixed header is known to be IPv6, also for P6_FRAG and non-TCP/UDP packets (the fake-IPv6
/// source check needs it).
#[inline(always)]
fn parse_ipv6(ctx: &TcContext, off: usize, p: &mut Pkt6) -> u8 {
    let Ok(v) = ctx.load::<u8>(off) else { return P6_OTHER };
    if v >> 4 != 6 {
        return P6_OTHER;
    }
    let Ok(mut nh) = ctx.load::<u8>(off + 6) else { return P6_OTHER };
    if !load16(ctx, off + 8, &mut p.saddr) {
        return P6_OTHER;
    }
    if !load16(ctx, off + 24, &mut p.daddr) {
        return P6_OTHER;
    }
    let mut l4 = off + 40;
    // at most 4 extension headers, written out (no loop for the verifier to bound)
    if let Some((n, o)) = ext6(ctx, nh, l4) {
        (nh, l4) = (n, o);
        if let Some((n, o)) = ext6(ctx, nh, l4) {
            (nh, l4) = (n, o);
            if let Some((n, o)) = ext6(ctx, nh, l4) {
                (nh, l4) = (n, o);
                if let Some((n, o)) = ext6(ctx, nh, l4) {
                    (nh, l4) = (n, o);
                }
            }
        }
    }
    if nh == 44 {
        return P6_FRAG;
    }
    if nh != IPPROTO_TCP && nh != IPPROTO_UDP {
        return P6_OTHER;
    }
    let Ok(sport) = ctx.load::<u16>(l4) else { return P6_OTHER };
    let Ok(dport) = ctx.load::<u16>(l4 + 2) else { return P6_OTHER };
    p.proto = nh;
    p.sport = sport;
    p.dport = dport;
    P6_OK
}

#[inline(always)]
fn is_local(daddr: u32) -> bool {
    // 127.0.0.0/8: first byte of the network-order address
    (daddr.to_ne_bytes()[0] == 127) || unsafe { KITED_LOCAL.get(&daddr).is_some() }
}

/// Why an IPv4 destination is direct: 0 = not direct, `DIRECT_ALWAYS` (the phone's own
/// addresses, bypass CIDRs, reserved ranges, DNS upstreams) or `DIRECT_CN` (a CN network only).
#[inline(always)]
fn direct4(daddr: u32) -> u8 {
    if is_local(daddr) {
        return DIRECT_ALWAYS;
    }
    let key = Key::new(32, daddr.to_ne_bytes());
    match KITED_DIRECT4.get(0) {
        Some(t) => match t.get(&key) {
            Some(v) => *v,
            None => 0,
        },
        None => 0,
    }
}

#[inline(always)]
fn is_bypass4(daddr: u32) -> bool {
    direct4(daddr) != 0
}

/// The direct decision of the phone's own packets: a `DIRECT_CN` hit is steered after all when
/// the owning socket's uid is excluded from the CN direct networks (`U_CNX` in KITED_UID).
#[inline(always)]
fn direct_for_socket(ctx: &TcContext, v: u8) -> bool {
    if v == 0 {
        return false;
    }
    if v & DIRECT_ALWAYS == 0 && v & DIRECT_CN != 0 {
        let uid = unsafe { bpf_get_socket_uid(skb(ctx)) };
        return direct_for_uid(uid, v);
    }
    true
}

/// `direct_for_socket` for a known uid (the cgroup hooks pass the calling process's uid): a
/// `DIRECT_CN`-only hit is steered when the uid has `U_CNX`.
#[inline(always)]
fn direct_for_uid(uid: u32, v: u8) -> bool {
    if v == 0 {
        return false;
    }
    if v & DIRECT_ALWAYS == 0 && v & DIRECT_CN != 0 {
        let f = unsafe { KITED_UID.get(&uid).copied().unwrap_or(0) };
        if f & U_CNX != 0 {
            count(stat::CN_EXCLUDED);
            return false;
        }
    }
    true
}

/// IPv6 destinations never steered: the phone's own addresses and the iptables data plane's
/// RESERVED6 minus 64:ff9b::/96 (NAT64 answers ARE steered: the core reaches them, and leaving
/// them direct would bypass it). Fixed ranges, checked inline:
/// ::/96 (::, ::1, IPv4-compatible) and ::ffff:0:0/96, 100::/64, 2001:db8::/32, fc00::/7,
/// fe80::/10, ff00::/8. Then the current `KITED_DIRECT6` generation (IPv6 bypass CIDRs,
/// geoip:cn when enabled).
#[inline(always)]
fn direct6(d: &[u8; 16]) -> u8 {
    if d[0] == 0xff || (d[0] & 0xfe) == 0xfc || (d[0] == 0xfe && (d[1] & 0xc0) == 0x80) {
        return DIRECT_ALWAYS;
    }
    if d[0] == 0x20 && d[1] == 0x01 && d[2] == 0x0d && d[3] == 0xb8 {
        return DIRECT_ALWAYS;
    }
    let z6 = d[2] == 0 && d[3] == 0 && d[4] == 0 && d[5] == 0 && d[6] == 0 && d[7] == 0;
    if d[0] == 0x01 && d[1] == 0 && z6 {
        return DIRECT_ALWAYS;
    }
    if d[0] == 0 && d[1] == 0 && z6 && d[8] == 0 && d[9] == 0 {
        if (d[10] == 0 && d[11] == 0) || (d[10] == 0xff && d[11] == 0xff) {
            return DIRECT_ALWAYS;
        }
    }
    // the phone's own addresses before the trie: a global address inside a CN network stays direct
    // for every uid
    if unsafe { KITED_LOCAL6.get(d).is_some() } {
        return DIRECT_ALWAYS;
    }
    let key = Key::new(128, *d);
    if let Some(t) = KITED_DIRECT6.get(0) {
        if let Some(v) = t.get(&key) {
            return *v;
        }
    }
    0
}

#[inline(always)]
fn is_bypass6(d: &[u8; 16]) -> bool {
    direct6(d) != 0
}

/// SO_MARK and address family of the socket that owns the skb: None when the skb has no socket
/// at all, Some((0, 0)) when it is not a full socket.
///
/// `__sk_buff->sk` is a `PTR_TO_SOCK_COMMON_OR_NULL` for tc programs (Linux 5.1+): it must be
/// NULL-checked before `bpf_sk_fullsock`, whose result (`PTR_TO_SOCKET_OR_NULL`) must be checked
/// again before `bpf_sock->mark` (read from `sk->sk_mark`) may be loaded. No reference is taken, so
/// nothing to release. Forwarded packets (hotspot / USB tethering) have no socket; request/time-wait
/// minisockets (SYN-ACK, TIME_WAIT ACK/RST) are not full sockets (only skb->mark counts for them).
/// Locally generated TCP and UDP (connected or not: ip_make_skb / skb_set_owner_w) carry their
/// full socket here. Read before `bpf_skb_change_head` (raw-IP), which invalidates skb pointers.
#[inline(always)]
fn socket_info(ctx: &TcContext) -> Option<(u32, u32)> {
    let sk = unsafe { (*skb(ctx)).__bindgen_anon_2.sk };
    if sk.is_null() {
        return None;
    }
    let full = unsafe { bpf_sk_fullsock(sk) };
    if full.is_null() {
        return Some((0, 0));
    }
    Some(unsafe { ((*full).mark, (*full).family) })
}

/// Per-app selection (same meaning as tproxy.sh app_filter): true = leave the packet alone.
/// `bpf_get_socket_uid` answers the owning full socket's uid (overflowuid 65534 without one, as
/// `-m owner` does not match such packets either). For IPv6, uid 1000/1001/1029 (U_SYS6) are
/// always left alone, whatever the mode.
#[inline(always)]
fn uid_skip(ctx: &TcContext, cfg: &Config, v6: bool) -> bool {
    if cfg.features & F_UID == 0 && !v6 {
        return false;
    }
    let uid = unsafe { bpf_get_socket_uid(skb(ctx)) };
    let f = unsafe { KITED_UID.get(&uid).copied().unwrap_or(0) };
    if v6 && f & U_SYS6 != 0 {
        return true;
    }
    if cfg.features & F_UID == 0 {
        return false;
    }
    if cfg.uid_mode == UID_MODE_BYPASS {
        return f & U_BYPASS != 0;
    }
    if cfg.uid_mode == UID_MODE_PROXY {
        return f & U_SELECT == 0;
    }
    false
}

#[inline(always)]
fn proto_on(cfg: &Config, proto: u8) -> bool {
    !((proto == IPPROTO_TCP && cfg.flags & FLAG_TCP == 0) || (proto == IPPROTO_UDP && cfg.flags & FLAG_UDP == 0))
}

/// Egress decision shared by every uplink program (IPv4). Returns true when the packet should be
/// steered. `UID`: per-app selection (programs `_u`, `_u6`).
#[inline(always)]
fn should_steer<const UID: bool, const CG: bool>(ctx: &TcContext, cfg: &Config, off: usize) -> bool {
    let p = match parse_ipv4(ctx, off) {
        Parse::Ok(p) => p,
        Parse::Other => return false,
        Parse::Frag => {
            count(stat::SEEN);
            count(stat::BYPASS_FRAG);
            return false;
        }
    };
    if !proto_on(cfg, p.proto) {
        return false;
    }
    count(stat::SEEN);
    // skb->mark at tc egress normally still is the socket's SO_MARK (__ip_queue_xmit / ip_make_skb
    // copy sk->sk_mark) plus whatever mangle OUTPUT set (the core-gid rule). Not reliable on every
    // uplink: a vendor/Android rule in mangle POSTROUTING (or a qos/IPA hook) may overwrite it
    // before tc egress – seen on rmnet_data* with the core's own upstream packets looping back. So
    // the owning socket's SO_MARK, which nothing on the way rewrites, is checked as well.
    let mark = unsafe { (*skb(ctx)).mark };
    let guard = cfg.core_mark_mask | cfg.steer_mark;
    if mark & guard != 0 {
        // core traffic, or already steered once (never steer twice)
        count(stat::BYPASS_MARK);
        return false;
    }
    // A forwarded packet (hotspot / USB-tethered client after MASQUERADE) came in on another
    // interface and has no socket; the phone's own packets have ingress_ifindex 0 and their
    // socket. Shared devices are taken at their own ingress (hotspot feature), never here:
    // steering them at the uplink would hand the core packets with no local socket behind them.
    if unsafe { (*skb(ctx)).ingress_ifindex } != 0 {
        count(stat::BYPASS_FORWARDED);
        return false;
    }
    let Some((sk_mark, _)) = socket_info(ctx) else {
        count(stat::BYPASS_FORWARDED);
        return false;
    };
    if sk_mark & guard != 0 {
        count(stat::BYPASS_MARK);
        count(stat::BYPASS_SK_MARK);
        return false;
    }
    // cgroup plane: the socket's hook already decided (uid, destination, DNS)
    if CG {
        if cg_verdict(ctx, p.proto, [p.daddr, 0, 0, 0], p.dport, 4) {
            return true;
        }
        count(stat::CG_NO_VERDICT);
        return false;
    }
    if UID && uid_skip(ctx, cfg, false) {
        count(stat::BYPASS_UID);
        return false;
    }
    if cfg.flags & FLAG_SKIP_DNS != 0 && p.dport == 53u16.to_be() {
        count(stat::BYPASS_DST);
        return false;
    }
    if direct_for_socket(ctx, direct4(p.daddr)) {
        count(stat::BYPASS_DST);
        return false;
    }
    true
}

/// IPv6 egress decision (programs `_u6`, IPv6 feature active).
#[inline(always)]
fn should_steer6<const CG: bool>(ctx: &TcContext, cfg: &Config, p: &Pkt6) -> bool {
    if !proto_on(cfg, p.proto) {
        return false;
    }
    // the cgroup plane's `_c` programs always parse IPv6; with the IPv6 feature off the hooks
    // record no IPv6 verdict, so leave the packet before counting it (as the tc plane's non-V6
    // programs never see it)
    if CG && cfg.features & F_V6 == 0 {
        return false;
    }
    count(stat::SEEN6);
    let mark = unsafe { (*skb(ctx)).mark };
    let guard = cfg.core_mark_mask | cfg.steer_mark;
    if mark & guard != 0 {
        count(stat::BYPASS_MARK);
        return false;
    }
    if unsafe { (*skb(ctx)).ingress_ifindex } != 0 {
        count(stat::BYPASS_FORWARDED);
        return false;
    }
    let Some((sk_mark, family)) = socket_info(ctx) else {
        count(stat::BYPASS_FORWARDED);
        return false;
    };
    if sk_mark & guard != 0 {
        count(stat::BYPASS_MARK);
        count(stat::BYPASS_SK_MARK);
        return false;
    }
    // clat (464XLAT) translated an app's IPv4 packet to IPv6 and redirected it here: the skb still
    // belongs to the app's AF_INET socket. Its IPv4 form was already steered (or chosen direct)
    // on v4-*; never take the translation.
    if family == AF_INET {
        count(stat::BYPASS_CLAT);
        return false;
    }
    if CG {
        let d: [u32; 4] = unsafe { core::mem::transmute(p.daddr) };
        if cg_verdict(ctx, p.proto, d, p.dport, 6) {
            return true;
        }
        count(stat::CG_NO_VERDICT);
        return false;
    }
    if uid_skip(ctx, cfg, true) {
        count(stat::BYPASS_UID);
        return false;
    }
    if cfg.flags & FLAG_SKIP_DNS != 0 && p.dport == 53u16.to_be() {
        count(stat::BYPASS_DST);
        return false;
    }
    if direct_for_socket(ctx, direct6(&p.daddr)) {
        count(stat::BYPASS_DST);
        return false;
    }
    true
}

#[inline(always)]
fn redirect_to_lo(ctx: &TcContext, cfg: &Config, which: u32) -> i32 {
    unsafe { (*skb(ctx)).mark |= cfg.steer_mark };
    count(which);
    // Returns TC_ACT_REDIRECT; skb_do_redirect() runs after the filter returns.
    unsafe { bpf_redirect(cfg.lo_ifindex, BPF_F_INGRESS) as i32 }
}

/// Make the packet acceptable to lo (Ethernet header with a zero destination MAC) and redirect it.
#[inline(always)]
fn steer<const ETH: bool>(ctx: &TcContext, cfg: &Config, ethertype_be: u16, which: u32) -> i32 {
    if ETH {
        // Destination MAC := 00:00:00:00:00:00 (lo's dev_addr) so eth_type_trans() on lo yields
        // PACKET_HOST. bpf_skb_store_bytes makes a cloned (TCP retransmit-queue) header private first.
        if ctx.store(0, &[0u8; 6], 0).is_err() {
            count(stat::ERR);
            return PASS;
        }
    } else {
        // Push a zeroed 14-byte Ethernet header (resets mac_header, keeps network_header) and set
        // its EtherType; only then does __bpf_redirect_common accept the skb for lo.
        if ctx.change_head(ETH_HLEN as u32, 0).is_err() {
            count(stat::ERR);
            return PASS;
        }
        if ctx.store(12, &ethertype_be, 0).is_err() {
            // header already pushed: the uplink would now send garbage, so drop instead
            count(stat::ERR);
            return TC_ACT_SHOT as i32;
        }
    }
    redirect_to_lo(ctx, cfg, which)
}

/// The packet's EtherType: from the Ethernet header (ETH) or skb->protocol (raw IP). None when
/// unreadable.
#[inline(always)]
fn ethertype<const ETH: bool>(ctx: &TcContext) -> Option<u16> {
    if ETH {
        ctx.load::<u16>(12).ok()
    } else {
        Some(unsafe { (*skb(ctx)).protocol } as u16)
    }
}

/// Uplink egress. `ETH`: Ethernet (else raw IP); `UID`: per-app selection; `V6`: IPv6 arm;
/// `CG`: cgroup plane (steer only sockets with a KITED_SOCK verdict).
#[inline(always)]
fn egress<const ETH: bool, const UID: bool, const V6: bool, const CG: bool>(ctx: &TcContext) -> i32 {
    let Some(cfg) = config() else { return PASS };
    let off = if ETH { ETH_HLEN } else { 0 };
    let t = if ETH {
        match ctx.load::<u16>(12) {
            Ok(t) => t,
            Err(_) => return PASS,
        }
    } else {
        // skb->protocol is a __be16 in a u32 field
        let p = unsafe { (*skb(ctx)).protocol };
        if p == ETH_P_IP_BE as u32 {
            ETH_P_IP_BE
        } else if p == ETH_P_IPV6_BE as u32 {
            ETH_P_IPV6_BE
        } else {
            return PASS;
        }
    };
    if t == ETH_P_IP_BE {
        if !should_steer::<UID, CG>(ctx, &cfg, off) {
            return PASS;
        }
        return steer::<ETH>(ctx, &cfg, ETH_P_IP_BE, stat::REDIRECTED);
    }
    if !V6 || t != ETH_P_IPV6_BE || cfg.features & F_V6 == 0 {
        return PASS;
    }
    let fake = (cfg.fake6[0] | cfg.fake6[1] | cfg.fake6[2] | cfg.fake6[3]) != 0;
    let mut buf = core::mem::MaybeUninit::<Pkt6>::uninit();
    let p = Pkt6::zeroed_in(&mut buf);
    let r = parse_ipv6(ctx, off, p);
    if r == P6_FRAG {
        count(stat::SEEN6);
        count(stat::BYPASS_FRAG6);
    }
    if r == P6_OK && should_steer6::<CG>(ctx, &cfg, p) {
        return steer::<ETH>(ctx, &cfg, ETH_P_IPV6_BE, stat::REDIRECTED6);
    }
    // IPV6_FAKE: the fake source address must never leave the phone (it has no route back); the
    // ip6tables chain rejects such packets first, this only catches what slipped past it. p.saddr
    // is the packet's source, or zero when unreadable (never equal to a configured fake address).
    if fake {
        let w: [u32; 4] = unsafe { core::mem::transmute(p.saddr) };
        if w == cfg.fake6 {
            count(stat::FAKE6_DROP);
            return TC_ACT_SHOT as i32;
        }
    }
    PASS
}

#[classifier]
pub fn kited_egress_eth(ctx: TcContext) -> i32 {
    egress::<true, false, false, false>(&ctx)
}

#[classifier]
pub fn kited_egress_rawip(ctx: TcContext) -> i32 {
    egress::<false, false, false, false>(&ctx)
}

#[classifier]
pub fn kited_egress_eth_u(ctx: TcContext) -> i32 {
    egress::<true, true, false, false>(&ctx)
}

#[classifier]
pub fn kited_egress_rawip_u(ctx: TcContext) -> i32 {
    egress::<false, true, false, false>(&ctx)
}

#[classifier]
pub fn kited_egress_eth_u6(ctx: TcContext) -> i32 {
    egress::<true, true, true, false>(&ctx)
}

#[classifier]
pub fn kited_egress_rawip_u6(ctx: TcContext) -> i32 {
    egress::<false, true, true, false>(&ctx)
}

#[classifier]
pub fn kited_egress_eth_c(ctx: TcContext) -> i32 {
    egress::<true, false, true, true>(&ctx)
}

#[classifier]
pub fn kited_egress_rawip_c(ctx: TcContext) -> i32 {
    egress::<false, false, true, true>(&ctx)
}

// ---------------------------------------------------------------- cgroup socket plane

/// Zero all 32 bytes of `buf` in place (four 8-byte volatile stores, no memset call) and hand it
/// out: a key whose every byte is written (Linux < 6.3 rejects reads of unwritten stack bytes).
#[inline(always)]
fn sock_key_in(buf: &mut core::mem::MaybeUninit<SockKey>) -> &mut SockKey {
    let q = buf.as_mut_ptr() as *mut u64;
    unsafe {
        core::ptr::write_volatile(q, 0);
        core::ptr::write_volatile(q.add(1), 0);
        core::ptr::write_volatile(q.add(2), 0);
        core::ptr::write_volatile(q.add(3), 0);
        &mut *buf.as_mut_ptr()
    }
}

/// `_c` uplink programs: does the packet's socket have a steer verdict for this destination?
#[inline(always)]
fn cg_verdict(ctx: &TcContext, proto: u8, addr: [u32; 4], port: u16, family: u8) -> bool {
    let mut buf = core::mem::MaybeUninit::<SockKey>::uninit();
    let k = sock_key_in(&mut buf);
    k.cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr()) };
    k.addr = addr;
    k.port = port;
    k.family = family;
    k.proto = proto;
    unsafe { KITED_SOCK.get(k).is_some() }
}

/// Per-app selection for a uid (the cgroup hooks pass the calling process's uid): the meaning of
/// `uid_skip`, true = leave the socket alone.
#[inline(always)]
fn cg_uid_skip(cfg: &Config, uid: u32, v6: bool) -> bool {
    if cfg.features & F_UID == 0 && !v6 {
        return false;
    }
    let f = unsafe { KITED_UID.get(&uid).copied().unwrap_or(0) };
    if v6 && f & U_SYS6 != 0 {
        return true;
    }
    if cfg.features & F_UID == 0 {
        return false;
    }
    if cfg.uid_mode == UID_MODE_BYPASS {
        return f & U_BYPASS != 0;
    }
    if cfg.uid_mode == UID_MODE_PROXY {
        return f & U_SELECT == 0;
    }
    false
}

/// IPv4-mapped IPv6 (`::ffff:a.b.c.d`), network-order words.
#[inline(always)]
fn mapped4(a: &[u32; 4]) -> bool {
    a[0] == 0 && a[1] == 0 && a[2] == u32::from_ne_bytes([0, 0, 0xff, 0xff])
}

/// The cgroup hooks (connect4/6, sendmsg4/6): decide for the socket and this destination with the
/// tc path's rules and record a steer verdict, or remove a stale one when it now goes direct.
/// Never rewrites the address; always allows the call (returns 1). `V6`: an AF_INET6 hook (the
/// destination may be IPv4-mapped: then it is decided as IPv4).
#[inline(always)]
fn sock_hook<const V6: bool>(ctx: &SockAddrContext) -> i32 {
    let Some(cfg) = config() else { return 1 };
    let sa: *mut bpf_sock_addr = ctx.sock_addr;
    let proto = unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*sa).protocol)) };
    if proto != IPPROTO_TCP as u32 && proto != IPPROTO_UDP as u32 {
        return 1;
    }
    let proto = proto as u8;
    if !proto_on(&cfg, proto) {
        return 1;
    }
    // network byte order in the low 16 bits
    let port = unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*sa).user_port)) } as u16;
    let mut buf = core::mem::MaybeUninit::<SockKey>::uninit();
    let k = sock_key_in(&mut buf);
    k.port = port;
    k.proto = proto;
    let mut v6 = false;
    if V6 {
        let a = unsafe {
            [
                core::ptr::read_volatile(core::ptr::addr_of!((*sa).user_ip6[0])),
                core::ptr::read_volatile(core::ptr::addr_of!((*sa).user_ip6[1])),
                core::ptr::read_volatile(core::ptr::addr_of!((*sa).user_ip6[2])),
                core::ptr::read_volatile(core::ptr::addr_of!((*sa).user_ip6[3])),
            ]
        };
        if mapped4(&a) {
            k.family = 4;
            k.addr[0] = a[3];
        } else {
            // IPv6 is steered only while the IPv6 feature is active (as on the tc path)
            if cfg.features & F_V6 == 0 {
                return 1;
            }
            k.family = 6;
            k.addr = a;
            v6 = true;
        }
    } else {
        k.family = 4;
        k.addr[0] = unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*sa).user_ip4)) };
    }
    // the core's own sockets (routing-mark) and anything already carrying the steer mark
    let sk = unsafe { (*sa).__bindgen_anon_1.sk };
    if !sk.is_null() && unsafe { (*sk).mark } & (cfg.core_mark_mask | cfg.steer_mark) != 0 {
        return 1;
    }
    k.cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr()) };
    let uid = bpf_get_current_uid_gid() as u32;
    let direct = if cg_uid_skip(&cfg, uid, v6) {
        true
    } else if cfg.flags & FLAG_SKIP_DNS != 0 && port == 53u16.to_be() {
        true
    } else if v6 {
        // a CN-only hit stays steered for a uid excluded from the CN direct networks (U_CNX),
        // as on the tc path
        let d: [u8; 16] = unsafe { core::mem::transmute(k.addr) };
        direct_for_uid(uid, direct6(&d))
    } else {
        direct_for_uid(uid, direct4(k.addr[0]))
    };
    if direct {
        count(stat::CG_DIRECT);
        // a verdict from before a list change (unconnected UDP, a re-connect) must not steer
        let _ = KITED_SOCK.remove(k);
        return 1;
    }
    count(stat::CG_STEER);
    if unsafe { KITED_SOCK.get(k).is_none() } {
        // a u32 on the stack, fully written (not a pointer into .rodata)
        let v: u32 = V_STEER;
        let _ = KITED_SOCK.insert(k, &v, 0);
    }
    1
}

#[cgroup_sock_addr(connect4)]
pub fn kited_connect4(ctx: SockAddrContext) -> i32 {
    sock_hook::<false>(&ctx)
}

#[cgroup_sock_addr(connect6)]
pub fn kited_connect6(ctx: SockAddrContext) -> i32 {
    sock_hook::<true>(&ctx)
}

#[cgroup_sock_addr(sendmsg4)]
pub fn kited_sendmsg4(ctx: SockAddrContext) -> i32 {
    sock_hook::<false>(&ctx)
}

#[cgroup_sock_addr(sendmsg6)]
pub fn kited_sendmsg6(ctx: SockAddrContext) -> i32 {
    sock_hook::<true>(&ctx)
}

/// The IPv4 arm of `struct bpf_sock_tuple`, built field by field (no memset: the helpers read
/// exactly `tuple_size` = 12 bytes, which the verifier checks are initialised stack).
#[inline(always)]
fn tuple(saddr: u32, daddr: u32, sport: u16, dport: u16) -> Tuple4 {
    Tuple4 { saddr, daddr, sport, dport }
}

#[inline(always)]
fn tp<T>(t: &mut T) -> *mut bpf_sock_tuple {
    t as *mut T as *mut bpf_sock_tuple
}

const TUPLE4_LEN: u32 = core::mem::size_of::<Tuple4>() as u32;
const TUPLE6_LEN: u32 = core::mem::size_of::<Tuple6>() as u32;

/// Assign `sk` (a referenced socket from a lookup helper) and release our reference.
#[inline(always)]
fn assign(ctx: &TcContext, sk: *mut bpf_sock, which: u32) -> i32 {
    let ret = unsafe { bpf_sk_assign(ctx.as_ptr(), sk as *mut _, 0) };
    unsafe { bpf_sk_release(sk as *mut _) };
    if ret == 0 {
        count(which);
    } else {
        count(stat::ASSIGN_ERR);
    }
    TC_ACT_OK as i32
}

/// Hand the packet to the core: an existing socket for the ORIGINAL tuple first (TCP: anything
/// not LISTEN; UDP: connected and not wildcard-bound), else the listener (lookup order of
/// xt_TPROXY). `orig`/`lis` point at an IPv4 or IPv6 `bpf_sock_tuple` arm of `len` bytes.
/// Stats: `est` / `lis_ok` / `none` (no listener: the packet goes on, the stack answers RST/ICMP).
#[inline(always)]
fn lookup_assign(
    ctx: &TcContext,
    proto: u8,
    v6: bool,
    orig: *mut bpf_sock_tuple,
    lis: *mut bpf_sock_tuple,
    len: u32,
    est: u32,
    lis_ok: u32,
    none: u32,
) -> i32 {
    let ctxp = ctx.as_ptr();
    if proto == IPPROTO_TCP {
        let sk = unsafe { bpf_skc_lookup_tcp(ctxp, orig, len, BPF_F_CURRENT_NETNS, 0) };
        if !sk.is_null() {
            if unsafe { (*sk).state } != BPF_TCP_LISTEN {
                return assign(ctx, sk, est);
            }
            unsafe { bpf_sk_release(sk as *mut _) };
        }
        let sk = unsafe { bpf_sk_lookup_tcp(ctxp, lis, len, BPF_F_CURRENT_NETNS, 0) };
        if sk.is_null() {
            count(none);
            return TC_ACT_OK as i32;
        }
        if unsafe { (*sk).state } != BPF_TCP_LISTEN {
            unsafe { bpf_sk_release(sk as *mut _) };
            count(none);
            return TC_ACT_OK as i32;
        }
        return assign(ctx, sk, lis_ok);
    }

    // UDP
    let sk = unsafe { bpf_sk_lookup_udp(ctxp, orig, len, BPF_F_CURRENT_NETNS, 0) };
    if !sk.is_null() {
        let state = unsafe { (*sk).state };
        let bound = if v6 {
            let a = unsafe { (*sk).src_ip6 };
            (a[0] | a[1] | a[2] | a[3]) != 0
        } else {
            (unsafe { (*sk).src_ip4 }) != 0
        };
        if state == BPF_TCP_ESTABLISHED && bound {
            return assign(ctx, sk, est);
        }
        unsafe { bpf_sk_release(sk as *mut _) };
    }
    let sk = unsafe { bpf_sk_lookup_udp(ctxp, lis, len, BPF_F_CURRENT_NETNS, 0) };
    if sk.is_null() {
        count(none);
        return TC_ACT_OK as i32;
    }
    assign(ctx, sk, lis_ok)
}

#[inline(always)]
fn assign4(ctx: &TcContext, cfg: &Config, p: &Pkt, est: u32, lis_ok: u32, none: u32) -> i32 {
    let mut orig = tuple(p.saddr, p.daddr, p.sport, p.dport);
    let mut lis = tuple(p.saddr, cfg.proxy_ip_be, p.sport, cfg.proxy_port_be);
    lookup_assign(ctx, p.proto, false, tp(&mut orig), tp(&mut lis), TUPLE4_LEN, est, lis_ok, none)
}

#[inline(always)]
fn assign6(ctx: &TcContext, cfg: &Config, p: &Pkt6, est: u32, lis_ok: u32, none: u32) -> i32 {
    let s: [u32; 4] = unsafe { core::mem::transmute(p.saddr) };
    let d: [u32; 4] = unsafe { core::mem::transmute(p.daddr) };
    let mut orig = Tuple6 { saddr: s, daddr: d, sport: p.sport, dport: p.dport };
    let mut lis = Tuple6 { saddr: s, daddr: cfg.proxy_ip6, sport: p.sport, dport: cfg.proxy_port_be };
    lookup_assign(ctx, p.proto, true, tp(&mut orig), tp(&mut lis), TUPLE6_LEN, est, lis_ok, none)
}

/// lo ingress. `V6`: also the IPv6 arm (IPv6 feature).
#[inline(always)]
fn lo_ingress<const V6: bool>(ctx: &TcContext) -> i32 {
    let Some(cfg) = config() else { return PASS };
    let s = skb(ctx);
    if unsafe { (*s).mark } & cfg.steer_mark == 0 {
        return PASS;
    }
    let proto = unsafe { (*s).protocol };
    if proto == ETH_P_IP_BE as u32 {
        // At tc ingress the BPF classifier pushes mac_len back, so data starts at lo's 14-byte header.
        let p = match parse_ipv4(ctx, ETH_HLEN) {
            Parse::Ok(p) => p,
            _ => return PASS,
        };
        // Replies from the core to apps (TCP children inherit the mark) are addressed to us.
        if is_local(p.daddr) {
            return PASS;
        }
        return assign4(ctx, &cfg, &p, stat::ASSIGNED_EST, stat::ASSIGNED_LISTENER, stat::NO_LISTENER);
    }
    if !V6 || proto != ETH_P_IPV6_BE as u32 || cfg.features & F_V6 == 0 {
        return PASS;
    }
    let mut buf = core::mem::MaybeUninit::<Pkt6>::uninit();
    let p = Pkt6::zeroed_in(&mut buf);
    if parse_ipv6(ctx, ETH_HLEN, p) != P6_OK {
        return PASS;
    }
    // replies from the core to apps; ::1 and the rest of the reserved ranges are never steered.
    // A CN network is: a uid excluded from the CN direct networks (U_CNX) gets it steered, and
    // the packet must reach the core here.
    if direct6(&p.daddr) & DIRECT_ALWAYS != 0 {
        return PASS;
    }
    assign6(ctx, &cfg, &p, stat::ASSIGNED6, stat::ASSIGNED6, stat::NO_LISTENER6)
}

#[classifier]
pub fn kited_lo_ingress(ctx: TcContext) -> i32 {
    lo_ingress::<false>(&ctx)
}

#[classifier]
pub fn kited_lo_ingress6(ctx: TcContext) -> i32 {
    lo_ingress::<true>(&ctx)
}

/// Downstream (hotspot / USB tethering) ingress: a client's TCP/UDP packet is handed to the core
/// here, before routing would forward it. Left alone: fragments, DNS (port 53: DNS_HIJACK's nat
/// PREROUTING rule or the system), destinations in KITED_BYPASS (reserved ranges: the client's
/// own LAN, DHCP broadcasts) and the phone's own addresses. Everything else gets the steer mark
/// (ip rule -> table with `local default dev lo`: delivered locally) and the core's socket.
/// With no listener (core restarting) the packet is still steered and the client gets an RST:
/// nothing a client sends leaks direct while hotspot proxying is on.
#[inline(always)]
fn downstream<const ETH: bool, const V6: bool>(ctx: &TcContext) -> i32 {
    let Some(cfg) = config() else { return PASS };
    if cfg.features & F_SHARED == 0 {
        return PASS;
    }
    let off = if ETH { ETH_HLEN } else { 0 };
    let Some(t) = ethertype::<ETH>(ctx) else { return PASS };
    if t == ETH_P_IP_BE {
        let p = match parse_ipv4(ctx, off) {
            Parse::Ok(p) => p,
            Parse::Other => return PASS,
            Parse::Frag => {
                count(stat::DN_BYPASS);
                return PASS;
            }
        };
        if !proto_on(&cfg, p.proto) {
            return PASS;
        }
        count(stat::DN_SEEN);
        if p.dport == 53u16.to_be() || is_bypass4(p.daddr) {
            count(stat::DN_BYPASS);
            return PASS;
        }
        unsafe { (*skb(ctx)).mark |= cfg.steer_mark };
        return assign4(ctx, &cfg, &p, stat::DN_ASSIGNED, stat::DN_ASSIGNED, stat::DN_NO_LISTENER);
    }
    if !V6 || t != ETH_P_IPV6_BE || cfg.features & F_V6 == 0 {
        return PASS;
    }
    let mut buf = core::mem::MaybeUninit::<Pkt6>::uninit();
    let p = Pkt6::zeroed_in(&mut buf);
    match parse_ipv6(ctx, off, p) {
        P6_OK => {}
        P6_FRAG => {
            count(stat::DN_BYPASS);
            return PASS;
        }
        _ => return PASS,
    }
    if !proto_on(&cfg, p.proto) {
        return PASS;
    }
    count(stat::DN_SEEN);
    if p.dport == 53u16.to_be() || is_bypass6(&p.daddr) {
        count(stat::DN_BYPASS);
        return PASS;
    }
    unsafe { (*skb(ctx)).mark |= cfg.steer_mark };
    assign6(ctx, &cfg, &p, stat::DN_ASSIGNED, stat::DN_ASSIGNED, stat::DN_NO_LISTENER)
}

#[classifier]
pub fn kited_dn_eth(ctx: TcContext) -> i32 {
    downstream::<true, false>(&ctx)
}

#[classifier]
pub fn kited_dn_rawip(ctx: TcContext) -> i32 {
    downstream::<false, false>(&ctx)
}

#[classifier]
pub fn kited_dn_eth6(ctx: TcContext) -> i32 {
    downstream::<true, true>(&ctx)
}

#[classifier]
pub fn kited_dn_rawip6(ctx: TcContext) -> i32 {
    downstream::<false, true>(&ctx)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 4] = *b"GPL\0";
