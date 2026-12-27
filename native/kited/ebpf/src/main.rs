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
#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::{
        __sk_buff, bpf_sock, bpf_sock_tuple, bpf_sock_tuple__bindgen_ty_1__bindgen_ty_1 as Tuple4, TC_ACT_OK,
        TC_ACT_UNSPEC,
    },
    helpers::{
        bpf_redirect, bpf_sk_assign, bpf_sk_fullsock, bpf_sk_lookup_tcp, bpf_sk_lookup_udp, bpf_sk_release,
        bpf_skc_lookup_tcp,
    },
    macros::{classifier, map},
    maps::{lpm_trie::Key, Array, HashMap, LpmTrie, PerCpuArray},
    programs::TcContext,
    EbpfContext,
};
use kited_common::{stat, Config, Ipv4Bytes, FLAG_SKIP_DNS, FLAG_TCP, FLAG_UDP};

#[map]
static KITED_CONFIG: Array<Config> = Array::with_max_entries(1, 0);
#[map]
static KITED_STATS: PerCpuArray<u64> = PerCpuArray::with_max_entries(stat::COUNT, 0);
/// Destinations never steered (reserved ranges, the core's DNS upstreams, user CIDRs).
#[map]
static KITED_BYPASS: LpmTrie<Ipv4Bytes, u8> = LpmTrie::with_max_entries(1024, 0);
/// The phone's own IPv4 addresses (network order u32), refreshed by userspace on address events.
#[map]
static KITED_LOCAL: HashMap<u32, u8> = HashMap::with_max_entries(256, 0);

const ETH_HLEN: usize = 14;
const ETH_P_IP_BE: u16 = 0x0800u16.to_be();
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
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

#[inline(always)]
fn is_local(daddr: u32) -> bool {
    // 127.0.0.0/8: first byte of the network-order address
    (daddr.to_ne_bytes()[0] == 127) || unsafe { KITED_LOCAL.get(&daddr).is_some() }
}

/// SO_MARK of the socket that owns the skb: None when the skb has no socket at all, Some(0) when
/// it is not a full socket.
///
/// `__sk_buff->sk` is a `PTR_TO_SOCK_COMMON_OR_NULL` for tc programs (Linux 5.1+): it must be
/// NULL-checked before `bpf_sk_fullsock`, whose result (`PTR_TO_SOCKET_OR_NULL`) must be checked
/// again before `bpf_sock->mark` (read from `sk->sk_mark`) may be loaded. No reference is taken, so
/// nothing to release. Forwarded packets (hotspot / USB tethering) have no socket; request/time-wait
/// minisockets (SYN-ACK, TIME_WAIT ACK/RST) are not full sockets (only skb->mark counts for them).
/// Locally generated TCP and UDP (connected or not: ip_make_skb / skb_set_owner_w) carry their
/// full socket here. Read before `bpf_skb_change_head` (raw-IP), which invalidates skb pointers.
#[inline(always)]
fn socket_mark(ctx: &TcContext) -> Option<u32> {
    let sk = unsafe { (*skb(ctx)).__bindgen_anon_2.sk };
    if sk.is_null() {
        return None;
    }
    let full = unsafe { bpf_sk_fullsock(sk) };
    if full.is_null() {
        return Some(0);
    }
    Some(unsafe { (*full).mark })
}

/// Egress decision shared by both uplink programs. Returns true when the packet should be steered.
#[inline(always)]
fn should_steer(ctx: &TcContext, cfg: &Config, off: usize) -> bool {
    let p = match parse_ipv4(ctx, off) {
        Parse::Ok(p) => p,
        Parse::Other => return false,
        Parse::Frag => {
            count(stat::SEEN);
            count(stat::BYPASS_FRAG);
            return false;
        }
    };
    if (p.proto == IPPROTO_TCP && cfg.flags & FLAG_TCP == 0) || (p.proto == IPPROTO_UDP && cfg.flags & FLAG_UDP == 0) {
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
    // socket. Shared devices are not taken in eBPF mode (they go direct, as documented):
    // steering them would hand the core packets with no local socket behind them.
    if unsafe { (*skb(ctx)).ingress_ifindex } != 0 {
        count(stat::BYPASS_FORWARDED);
        return false;
    }
    let Some(sk_mark) = socket_mark(ctx) else {
        count(stat::BYPASS_FORWARDED);
        return false;
    };
    if sk_mark & guard != 0 {
        count(stat::BYPASS_MARK);
        count(stat::BYPASS_SK_MARK);
        return false;
    }
    if cfg.flags & FLAG_SKIP_DNS != 0 && p.dport == 53u16.to_be() {
        count(stat::BYPASS_DST);
        return false;
    }
    let key = Key::new(32, p.daddr.to_ne_bytes());
    if KITED_BYPASS.get(&key).is_some() || is_local(p.daddr) {
        count(stat::BYPASS_DST);
        return false;
    }
    true
}

#[inline(always)]
fn redirect_to_lo(ctx: &TcContext, cfg: &Config) -> i32 {
    unsafe { (*skb(ctx)).mark |= cfg.steer_mark };
    count(stat::REDIRECTED);
    // Returns TC_ACT_REDIRECT; skb_do_redirect() runs after the filter returns.
    unsafe { bpf_redirect(cfg.lo_ifindex, BPF_F_INGRESS) as i32 }
}

#[classifier]
pub fn kited_egress_eth(ctx: TcContext) -> i32 {
    let Some(cfg) = config() else { return PASS };
    match ctx.load::<u16>(12) {
        Ok(t) if t == ETH_P_IP_BE => {}
        _ => return PASS,
    }
    if !should_steer(&ctx, &cfg, ETH_HLEN) {
        return PASS;
    }
    // Destination MAC := 00:00:00:00:00:00 (lo's dev_addr) so eth_type_trans() on lo yields
    // PACKET_HOST. bpf_skb_store_bytes makes a cloned (TCP retransmit-queue) header private first.
    if ctx.store(0, &[0u8; 6], 0).is_err() {
        count(stat::ERR);
        return PASS;
    }
    redirect_to_lo(&ctx, &cfg)
}

#[classifier]
pub fn kited_egress_rawip(ctx: TcContext) -> i32 {
    let Some(cfg) = config() else { return PASS };
    if unsafe { (*skb(&ctx)).protocol } != ETH_P_IP_BE as u32 {
        return PASS;
    }
    if !should_steer(&ctx, &cfg, 0) {
        return PASS;
    }
    // Push a zeroed 14-byte Ethernet header (resets mac_header, keeps network_header) and set
    // its EtherType; only then does __bpf_redirect_common accept the skb for lo.
    if ctx.change_head(ETH_HLEN as u32, 0).is_err() {
        count(stat::ERR);
        return PASS;
    }
    if ctx.store(12, &ETH_P_IP_BE, 0).is_err() {
        // header already pushed: the uplink would now send garbage, so drop instead
        count(stat::ERR);
        return aya_ebpf::bindings::TC_ACT_SHOT as i32;
    }
    redirect_to_lo(&ctx, &cfg)
}

/// The IPv4 arm of `struct bpf_sock_tuple`, built field by field (no memset: the helpers read
/// exactly `tuple_size` = 12 bytes, which the verifier checks are initialised stack).
#[inline(always)]
fn tuple(saddr: u32, daddr: u32, sport: u16, dport: u16) -> Tuple4 {
    Tuple4 { saddr, daddr, sport, dport }
}

#[inline(always)]
fn tp(t: &mut Tuple4) -> *mut bpf_sock_tuple {
    t as *mut Tuple4 as *mut bpf_sock_tuple
}

const TUPLE4_LEN: u32 = core::mem::size_of::<Tuple4>() as u32;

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

#[classifier]
pub fn kited_lo_ingress(ctx: TcContext) -> i32 {
    let Some(cfg) = config() else { return PASS };
    let s = skb(&ctx);
    if unsafe { (*s).mark } & cfg.steer_mark == 0 {
        return PASS;
    }
    if unsafe { (*s).protocol } != ETH_P_IP_BE as u32 {
        return PASS;
    }
    // At tc ingress the BPF classifier pushes mac_len back, so data starts at lo's 14-byte header.
    let p = match parse_ipv4(&ctx, ETH_HLEN) {
        Parse::Ok(p) => p,
        _ => return PASS,
    };
    // Replies from the core to apps (TCP children inherit the mark) are addressed to us.
    if is_local(p.daddr) {
        return PASS;
    }
    let ctxp = ctx.as_ptr();
    let mut orig = tuple(p.saddr, p.daddr, p.sport, p.dport);
    let mut lis = tuple(p.saddr, cfg.proxy_ip_be, p.sport, cfg.proxy_port_be);

    if p.proto == IPPROTO_TCP {
        let sk = unsafe { bpf_skc_lookup_tcp(ctxp, tp(&mut orig), TUPLE4_LEN, BPF_F_CURRENT_NETNS, 0) };
        if !sk.is_null() {
            if unsafe { (*sk).state } != BPF_TCP_LISTEN {
                return assign(&ctx, sk, stat::ASSIGNED_EST);
            }
            unsafe { bpf_sk_release(sk as *mut _) };
        }
        let sk = unsafe { bpf_sk_lookup_tcp(ctxp, tp(&mut lis), TUPLE4_LEN, BPF_F_CURRENT_NETNS, 0) };
        if sk.is_null() {
            count(stat::NO_LISTENER);
            return TC_ACT_OK as i32;
        }
        if unsafe { (*sk).state } != BPF_TCP_LISTEN {
            unsafe { bpf_sk_release(sk as *mut _) };
            count(stat::NO_LISTENER);
            return TC_ACT_OK as i32;
        }
        return assign(&ctx, sk, stat::ASSIGNED_LISTENER);
    }

    // UDP
    let sk = unsafe { bpf_sk_lookup_udp(ctxp, tp(&mut orig), TUPLE4_LEN, BPF_F_CURRENT_NETNS, 0) };
    if !sk.is_null() {
        let (state, src) = unsafe { ((*sk).state, (*sk).src_ip4) };
        if state == BPF_TCP_ESTABLISHED && src != 0 {
            return assign(&ctx, sk, stat::ASSIGNED_EST);
        }
        unsafe { bpf_sk_release(sk as *mut _) };
    }
    let sk = unsafe { bpf_sk_lookup_udp(ctxp, tp(&mut lis), TUPLE4_LEN, BPF_F_CURRENT_NETNS, 0) };
    if sk.is_null() {
        count(stat::NO_LISTENER);
        return TC_ACT_OK as i32;
    }
    assign(&ctx, sk, stat::ASSIGNED_LISTENER)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 4] = *b"GPL\0";
