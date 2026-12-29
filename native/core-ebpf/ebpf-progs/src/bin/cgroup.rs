//! sing-ebpf `native/cgroup.bpf.c` (and the 15 `native/cgroup_*.bpf.c` variants): cgroup
//! connect / sendmsg / recvmsg / getpeername / sock_release redirection into the transparent
//! listener through per-socket listener tokens.
//!
//! The four preprocessor switches are cargo features:
//! `cg-direct-tgid` = `SB_EBPF_DIRECT_TGID`, `cg-mark-bypass` = `SB_EBPF_CGROUP_MARK_BYPASS`,
//! `cg-sk-storage` = `SB_EBPF_USE_SK_STORAGE`, `cg-coarse-time` = `SB_EBPF_USE_COARSE_TIME`.
#![no_std]
#![no_main]
#![allow(clippy::too_many_arguments)]

use core::ptr::{addr_of, read_unaligned};

use core_ebpf_progs::{
    abi::{
        abi::{
            cgroup_flag as F, cgroup_stat as S, CgroupControl, Ipv4LpmKey, Ipv6LpmKey, ListenerKey, OriginalDst,
            PortKey, UdpFlowKey, UdpFlowValue, UdpPeerValue, UdpReleaseEvent, UdpTokenReverseValue,
            UidLpmKey, mix32, ORIGINAL_DST_FLAG_CONNECTED_UDP, REDIRECT_TOKEN_ATTEMPTS,
            TOKEN_V4_SEED_STEP, TOKEN_V6_SEED1_SALT, TOKEN_V6_SEED1_STEP, UDP_FLOW_ACTION_BYPASS,
            UDP_FLOW_ACTION_PROXY,
        },
        force::{PORT_AFTER_SELECTORS, PORT_INTERCEPT, PORT_PASS},
        private_address::{
            ipv4_safety_bypass, ipv6_redirect_token, ipv6_safety_bypass, IPV6_TOKEN_MARKER0, IPV6_TOKEN_MARKER1,
        },
        AF_INET, AF_INET6, BPF_F_NO_PREALLOC, BPF_NOEXIST, IPPROTO_TCP as TCP, IPPROTO_UDP as UDP,
        MAX_BYPASS_MARKS,
    },
    bindings::{bpf_sock, bpf_sock_addr},
    ctx::SockAddr,
    force_maps, helpers as h, license, map,
    maps::*,
    net::{bytes_to_words, ipv4_mapped, network_order16, network_order32, words_to_bytes, IPV4_MAPPED_WORD},
};

#[cfg(feature = "cg-sk-storage")]
use core_ebpf_progs::abi::abi::SocketPeerStorage;
#[cfg(not(feature = "cg-direct-tgid"))]
use core_ebpf_progs::abi::abi::SOCKET_METADATA_SELF_BYPASS;
#[cfg(not(feature = "cg-sk-storage"))]
use core_ebpf_progs::abi::abi::UdpPeerKey;

const SOL_SOCKET_VALUE: i32 = 1;
const SO_MARK_VALUE: i32 = 36;

#[derive(Clone, Copy, PartialEq, Eq)]
enum FlowCache {
    Miss,
    Bypass,
    Proxy,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Auto,
    TcpOnly,
    UdpOnly,
}

force_maps!(cgroup_force, cgroup_force4, cgroup_force6);

map!(cgroup_control: u32 => CgroupControl = BPF_MAP_TYPE_ARRAY as u32, 1, 0);
map!(cgroup_tcp_redirect: ListenerKey => OriginalDst = BPF_MAP_TYPE_HASH as u32, 1, 0);
map!(cgroup_udp_redirect: ListenerKey => OriginalDst = BPF_MAP_TYPE_HASH as u32, 1, 0);
map!(cgroup_udp_recovery: ListenerKey => OriginalDst = BPF_MAP_TYPE_LRU_HASH as u32, 1, 0);
map!(cgroup_udp_token: u64 => ListenerKey = BPF_MAP_TYPE_HASH as u32, 1, 0);
map!(cgroup_udp_token_reverse: ListenerKey => UdpTokenReverseValue = BPF_MAP_TYPE_HASH as u32, 1, 0);
#[cfg(not(feature = "cg-sk-storage"))]
map!(cgroup_udp_peer: UdpPeerKey => UdpPeerValue = BPF_MAP_TYPE_HASH as u32, 1, 0);
// Original destination of each redirected TCP socket, by socket cookie, for
// getpeername restoration.  TCP redirect entries are consumed when the
// listener accepts the connection, so they cannot answer later queries.
#[cfg(not(feature = "cg-sk-storage"))]
map!(cgroup_tcp_peer: UdpPeerKey => UdpPeerValue = BPF_MAP_TYPE_LRU_HASH as u32, 1, 0);
// SK_STORAGE needs key/value BTF, so this one is a BTF map definition (`.maps`).
#[cfg(feature = "cg-sk-storage")]
#[aya_ebpf::macros::btf_map]
#[allow(non_upper_case_globals)]
static cgroup_socket_peer_storage: aya_ebpf::btf_maps::SkStorage<SocketPeerStorage> =
    aya_ebpf::btf_maps::SkStorage::new();
map!(cgroup_udp_flow: UdpFlowKey => UdpFlowValue = BPF_MAP_TYPE_LRU_HASH as u32, 1, 0);
// Shared with the TC self-bypass owner. Do not silently evict live sockets.
map!(cgroup_socket_bypass: u64 => u32 = BPF_MAP_TYPE_HASH as u32, 16384, BPF_F_NO_PREALLOC);
map!(cgroup_uid_policy: UidLpmKey => u8 = BPF_MAP_TYPE_LPM_TRIE as u32, 1, 0);
map!(cgroup_bypass_port: PortKey => u8 = BPF_MAP_TYPE_HASH as u32, 1, 0);
map!(cgroup_bypass_ipv4: Ipv4LpmKey => u8 = BPF_MAP_TYPE_LPM_TRIE as u32, 1, 0);
map!(cgroup_bypass_ipv6: Ipv6LpmKey => u8 = BPF_MAP_TYPE_LPM_TRIE as u32, 1, 0);
map!(cgroup_host_ipv4: Ipv4LpmKey => u8 = BPF_MAP_TYPE_HASH as u32, 1, 0);
map!(cgroup_host_ipv6: Ipv6LpmKey => u8 = BPF_MAP_TYPE_HASH as u32, 1, 0);
map!(cgroup_udp_release_watch: u64 => u8 = BPF_MAP_TYPE_HASH as u32, 1, 0);
map!(cgroup_udp_release_stats: u32 => u64 = BPF_MAP_TYPE_PERCPU_ARRAY as u32, S::COUNT, 0);
map!(cgroup_udp_release_events: u8 => u8 = BPF_MAP_TYPE_RINGBUF as u32, 65536, 0, sized(0, 0));

/// cgroup.bpf.c::increment_cgroup_stat
#[inline(always)]
fn increment_cgroup_stat(index: u32) {
    if index >= S::COUNT {
        return;
    }
    let value = cgroup_udp_release_stats.lookup(&index);
    if !value.is_null() {
        unsafe { *value += 1 };
    }
}

/// cgroup.bpf.c::flow_time_ns
#[inline(always)]
fn flow_time_ns() -> u64 {
    #[cfg(feature = "cg-coarse-time")]
    {
        unsafe { h::bpf_ktime_get_coarse_ns() }
    }
    #[cfg(not(feature = "cg-coarse-time"))]
    {
        unsafe { h::bpf_ktime_get_ns() }
    }
}

/// cgroup.bpf.c::control
#[inline(always)]
fn control() -> *const CgroupControl {
    cgroup_control.lookup(&0u32)
}

/// cgroup.bpf.c::delete_present: a hash delete takes the bucket lock even when the key is
/// absent, while a lookup does not. Unused (as in C, where it is just never called) when both
/// SB_EBPF_USE_SK_STORAGE and SB_EBPF_DIRECT_TGID remove its callers.
#[cfg(not(all(feature = "cg-sk-storage", feature = "cg-direct-tgid")))]
#[inline(always)]
fn delete_present<K, V>(map: &Map<K, V>, key: &K) {
    if !map.lookup(key).is_null() {
        map.delete(key);
    }
}

#[inline(always)]
fn socket_cookie(ctx: *mut aya_ebpf::cty::c_void) -> u64 {
    unsafe { h::bpf_get_socket_cookie(ctx) }
}

/// cgroup.bpf.c::is_cookie_bypassed
#[inline(always)]
fn is_cookie_bypassed(cookie: u64) -> bool {
    #[cfg(feature = "cg-direct-tgid")]
    {
        // The direct-TGID object never publishes userspace cookie metadata.
        let _ = cookie;
        false
    }
    #[cfg(not(feature = "cg-direct-tgid"))]
    {
        if cookie == 0 {
            return false;
        }
        let metadata = cgroup_socket_bypass.lookup(&cookie);
        !metadata.is_null() && unsafe { *metadata } & SOCKET_METADATA_SELF_BYPASS != 0
    }
}

/// cgroup.bpf.c::is_direct_self_bypassed
#[inline(always)]
fn is_direct_self_bypassed(config: &CgroupControl) -> bool {
    #[cfg(feature = "cg-direct-tgid")]
    {
        if config.self_bypass_tgid == 0 {
            return false;
        }
        (unsafe { h::bpf_get_current_pid_tgid() } >> 32) as u32 == config.self_bypass_tgid
    }
    #[cfg(not(feature = "cg-direct-tgid"))]
    {
        let _ = config;
        false
    }
}

/// cgroup.bpf.c::mark_bypassed
#[inline(always)]
fn mark_bypassed(ctx: SockAddr, config: &CgroupControl) -> bool {
    #[cfg(feature = "cg-mark-bypass")]
    {
        if config.flags & F::BYPASS_MARK == 0 {
            return false;
        }
        let mut count = config.bypass_mark_count;
        if count == 0 {
            return false;
        }
        if count > MAX_BYPASS_MARKS as u32 {
            count = MAX_BYPASS_MARKS as u32;
        }
        let mut mark = 0u32;
        if unsafe {
            h::bpf_getsockopt(
                ctx.as_void(),
                SOL_SOCKET_VALUE,
                SO_MARK_VALUE,
                (&mut mark as *mut u32).cast(),
                4,
            )
        } != 0
        {
            return false;
        }
        let mut i = 0usize;
        while i < MAX_BYPASS_MARKS {
            if (i as u32) < count {
                let mask = config.bypass_marks[i].mask;
                if mask != 0 && (mark & mask) == config.bypass_marks[i].mark {
                    return true;
                }
            }
            i += 1;
        }
        false
    }
    #[cfg(not(feature = "cg-mark-bypass"))]
    {
        let _ = (ctx, config, SOL_SOCKET_VALUE, SO_MARK_VALUE, MAX_BYPASS_MARKS);
        false
    }
}

/// cgroup.bpf.c::uid_bypassed
#[inline(always)]
fn uid_bypassed(config: &CgroupControl) -> bool {
    if config.flags & F::UID_POLICY == 0 {
        return false;
    }
    let uid = network_order32(unsafe { h::bpf_get_current_uid_gid() } as u32);
    let key = UidLpmKey { prefixlen: 32, uid: uid.to_ne_bytes() };
    let matched = !cgroup_uid_policy.lookup(&key).is_null();
    if config.flags & F::UID_DEFAULT_BYPASS != 0 {
        !matched
    } else {
        matched
    }
}

/// cgroup.bpf.c::protocol_selected
#[inline(always)]
fn protocol_selected(config: &CgroupControl, protocol: u8) -> bool {
    if protocol == TCP {
        return config.flags & F::TCP != 0;
    }
    if protocol == UDP {
        return config.flags & F::UDP != 0;
    }
    false
}

/// cgroup.bpf.c::service_port
#[inline(always)]
fn service_port(protocol: u8, port: u16) -> bool {
    if protocol != UDP {
        return false;
    }
    port == 67 || port == 68 || port == 546 || port == 547
}

/// cgroup.bpf.c::port_action
#[inline(always)]
fn port_action(config: &CgroupControl, protocol: u8, port: u16) -> u8 {
    if config.flags & F::BYPASS_PORT == 0 {
        return 0;
    }
    let key = PortKey { protocol, reserved: 0, port };
    let action = cgroup_bypass_port.lookup(&key);
    if action.is_null() {
        0
    } else {
        unsafe { *action }
    }
}

/// cgroup.bpf.c::bypass_ipv4_cidr
#[inline(always)]
fn bypass_ipv4_cidr(address: u32) -> bool {
    let key = Ipv4LpmKey { prefixlen: 32, addr: address.to_ne_bytes() };
    !cgroup_bypass_ipv4.lookup(&key).is_null()
}

/// cgroup.bpf.c::bypass_ipv6_cidr
#[inline(always)]
fn bypass_ipv6_cidr(address: &[u32; 4]) -> bool {
    let key = Ipv6LpmKey { prefixlen: 128, addr: words_to_bytes(address) };
    !cgroup_bypass_ipv6.lookup(&key).is_null()
}

/// cgroup.bpf.c::host_ipv4
#[inline(always)]
fn host_ipv4(address: u32) -> bool {
    let key = Ipv4LpmKey { prefixlen: 32, addr: address.to_ne_bytes() };
    !cgroup_host_ipv4.lookup(&key).is_null()
}

/// cgroup.bpf.c::host_ipv6
#[inline(always)]
fn host_ipv6(address: &[u32; 4]) -> bool {
    let key = Ipv6LpmKey { prefixlen: 128, addr: words_to_bytes(address) };
    !cgroup_host_ipv6.lookup(&key).is_null()
}

/// cgroup.bpf.c::original_v4 / original_v6
#[inline(always)]
fn original(family: u8, protocol: u8, port: u16, addr: [u8; 16], cookie: u64, connected_udp: bool) -> OriginalDst {
    OriginalDst {
        family,
        protocol,
        port,
        addr,
        flags: if connected_udp { ORIGINAL_DST_FLAG_CONNECTED_UDP } else { 0 },
        reserved: [0; 3],
        socket_cookie: cookie,
        created_at_ns: if protocol == TCP { unsafe { h::bpf_ktime_get_ns() } } else { 0 },
    }
}

#[inline(always)]
fn v4_addr(address: u32) -> [u8; 16] {
    let mut a = [0u8; 16];
    let b = address.to_ne_bytes();
    a[0] = b[0];
    a[1] = b[1];
    a[2] = b[2];
    a[3] = b[3];
    a
}

/// The first `n` 32-bit words of a value (the C sources compare structs word by word).
#[inline(always)]
fn word<T>(value: *const T, index: usize) -> u32 {
    unsafe { read_unaligned(value.cast::<u32>().add(index)) }
}

/// cgroup.bpf.c::equal_original: everything before `created_at_ns`.
#[inline(always)]
fn equal_original(left: *const OriginalDst, right: *const OriginalDst) -> bool {
    let mut index = 0usize;
    while index < 32 / 4 {
        if word(left, index) != word(right, index) {
            return false;
        }
        index += 1;
    }
    true
}

/// The `protocol == TCP ? cgroup_tcp_redirect : cgroup_udp_redirect` claim of token_v4/v6.
#[inline(always)]
fn claim(protocol: u8, key: &ListenerKey, value: &OriginalDst) -> bool {
    let map = if protocol == TCP { &cgroup_tcp_redirect } else { &cgroup_udp_redirect };
    let existing = map.lookup(key);
    if !existing.is_null() && equal_original(existing, value) {
        return true;
    }
    existing.is_null() && map.update(key, value, BPF_NOEXIST) == 0
}

#[inline(always)]
fn redirect_failure(protocol: u8) {
    increment_cgroup_stat(if protocol == TCP { S::TCP_REDIRECT_FAILURE } else { S::UDP_REDIRECT_FAILURE });
}

/// cgroup.bpf.c::token_v4
#[inline(always)]
fn token_v4(
    config: &CgroupControl,
    key: &mut ListenerKey,
    value: &OriginalDst,
    address: u32,
    protocol: u8,
    cookie: u64,
) -> bool {
    let mut seed = mix32(
        address ^ ((value.port as u32) << 16) ^ (cookie as u32) ^ ((cookie >> 32) as u32) ^ config.network_generation,
    );
    key.family = AF_INET;
    key.protocol = protocol;
    key.listener_port = config.listener_port;
    let mut attempt = 0;
    while attempt < REDIRECT_TOKEN_ATTEMPTS {
        let candidate = config.redirect_ipv4_prefix | (seed & config.redirect_ipv4_host_mask);
        key.token_addr = v4_addr(network_order32(candidate));
        if claim(protocol, key, value) {
            return true;
        }
        seed = seed.wrapping_add(TOKEN_V4_SEED_STEP);
        attempt += 1;
    }
    redirect_failure(protocol);
    false
}

/// cgroup.bpf.c::token_v6
#[inline(always)]
fn token_v6(
    config: &CgroupControl,
    key: &mut ListenerKey,
    value: &OriginalDst,
    address: &[u32; 4],
    protocol: u8,
    cookie: u64,
) -> bool {
    let mut seed0 =
        mix32(address[0] ^ address[2] ^ ((value.port as u32) << 16) ^ (cookie as u32) ^ config.network_generation);
    let mut seed1 = mix32(address[1] ^ address[3] ^ ((cookie >> 32) as u32) ^ config.network_generation ^ TOKEN_V6_SEED1_SALT);
    key.family = AF_INET6;
    key.protocol = protocol;
    key.listener_port = config.listener_port;
    let mut attempt = 0;
    while attempt < REDIRECT_TOKEN_ATTEMPTS {
        let p = config.redirect_ipv6_prefix;
        let s0 = seed0.to_ne_bytes();
        let s1 = seed1.to_ne_bytes();
        key.token_addr = [
            p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7], IPV6_TOKEN_MARKER0, IPV6_TOKEN_MARKER1, s0[2], s0[3],
            s1[0], s1[1], s1[2], s1[3],
        ];
        if claim(protocol, key, value) {
            return true;
        }
        seed0 = seed0.wrapping_add(TOKEN_V4_SEED_STEP);
        seed1 = seed1.wrapping_add(TOKEN_V6_SEED1_STEP);
        attempt += 1;
    }
    redirect_failure(protocol);
    false
}

#[inline(always)]
fn token_word(key: &ListenerKey) -> u32 {
    u32::from_ne_bytes([key.token_addr[0], key.token_addr[1], key.token_addr[2], key.token_addr[3]])
}

/// cgroup.bpf.c::rewrite_v4
#[inline(always)]
fn rewrite_v4(ctx: SockAddr, key: &ListenerKey) -> bool {
    ctx.set_user_ip4(token_word(key));
    ctx.set_user_port(network_order16(key.listener_port));
    true
}

/// cgroup.bpf.c::rewrite_v6
#[inline(always)]
fn rewrite_v6(ctx: SockAddr, key: &ListenerKey) -> bool {
    // Linux 4.19 verifiers require fixed-offset 32-bit accesses to user_ip6.
    ctx.set_user_ip6(&bytes_to_words(&key.token_addr));
    ctx.set_user_port(network_order16(key.listener_port));
    true
}

/// cgroup.bpf.c::rewrite_v4_mapped
#[inline(always)]
fn rewrite_v4_mapped(ctx: SockAddr, key: &ListenerKey) -> bool {
    ctx.set_user_ip6(&[0, 0, IPV4_MAPPED_WORD, token_word(key)]);
    ctx.set_user_port(network_order16(key.listener_port));
    true
}

// UDP flow key and original destination share the destination layout.
const _: () = assert!(
    core::mem::offset_of!(UdpFlowKey, family) % 4 == 0
        && core::mem::offset_of!(UdpFlowKey, addr) - core::mem::offset_of!(UdpFlowKey, family)
            == core::mem::offset_of!(OriginalDst, addr)
        && core::mem::offset_of!(OriginalDst, flags) == 20
);

/// cgroup.bpf.c::flow_redirect_current
#[inline(always)]
fn flow_redirect_current(key: &UdpFlowKey, listener: &ListenerKey) -> bool {
    let original = cgroup_udp_redirect.lookup(listener);
    if original.is_null() || unsafe { (*original).socket_cookie } != key.cookie {
        return false;
    }
    // family, protocol, port and address, then flags and reserved bytes, which
    // are zero for the unconnected sends that this cache serves.
    let expected = addr_of!(key.family);
    let actual = original as *const OriginalDst;
    let mut index = 0usize;
    while index < 5 {
        if word(expected, index) != word(actual, index) {
            return false;
        }
        index += 1;
    }
    word(actual, 5) == 0
}

/// cgroup.bpf.c::flow_action
#[inline(always)]
fn flow_action(
    ctx: SockAddr,
    config: &CgroupControl,
    family: u8,
    protocol: u8,
    port: u16,
    address: &[u8; 16],
    cookie: u64,
    mapped_context: bool,
) -> FlowCache {
    if config.flags & F::UDP_FLOW == 0 || cookie == 0 {
        return FlowCache::Miss;
    }
    let flow_key = UdpFlowKey { cookie, family, protocol, port, addr: *address, reserved: [0; 4] };
    let flow = cgroup_udp_flow.lookup(&flow_key);
    if flow.is_null() {
        return FlowCache::Miss;
    }
    let flow = unsafe { &mut *flow };
    let now = (flow_time_ns() / 1_000_000_000) as u32;
    if flow.network_generation != config.network_generation
        || now.wrapping_sub(flow.last_seen_seconds) > config.udp_timeout_seconds
    {
        cgroup_udp_flow.delete(&flow_key);
        return FlowCache::Miss;
    }
    if flow.last_seen_seconds != now {
        flow.last_seen_seconds = now;
    }
    if flow.action == UDP_FLOW_ACTION_BYPASS {
        return FlowCache::Bypass;
    }
    if flow.action == UDP_FLOW_ACTION_PROXY {
        if !flow_redirect_current(&flow_key, &flow.listener) {
            cgroup_udp_flow.delete(&flow_key);
            return FlowCache::Miss;
        }
        if mapped_context {
            rewrite_v4_mapped(ctx, &flow.listener);
        } else if family == AF_INET {
            rewrite_v4(ctx, &flow.listener);
        } else {
            rewrite_v6(ctx, &flow.listener);
        }
        return FlowCache::Proxy;
    }
    FlowCache::Miss
}

/// cgroup.bpf.c::flow_store
#[inline(always)]
fn flow_store(
    config: &CgroupControl,
    family: u8,
    protocol: u8,
    port: u16,
    address: &[u8; 16],
    cookie: u64,
    action: u8,
    listener: Option<&ListenerKey>,
) {
    if config.flags & F::UDP_FLOW == 0 || cookie == 0 {
        return;
    }
    let key = UdpFlowKey { cookie, family, protocol, port, addr: *address, reserved: [0; 4] };
    let value = UdpFlowValue {
        action,
        reserved: [0; 3],
        last_seen_seconds: (flow_time_ns() / 1_000_000_000) as u32,
        listener: match listener {
            Some(l) => *l,
            None => ListenerKey { family: 0, protocol: 0, listener_port: 0, token_addr: [0; 16] },
        },
        network_generation: config.network_generation,
    };
    cgroup_udp_flow.update(&key, &value, 0);
}

/// cgroup.bpf.c::watch_udp_release
#[inline(always)]
fn watch_udp_release(config: &CgroupControl, cookie: u64) {
    if cookie == 0 || config.flags & F::UDP_RELEASE_NOTIFY == 0 {
        return;
    }
    if !cgroup_udp_release_watch.lookup(&cookie).is_null() {
        return;
    }
    // Only a connected socket owns a token the release hook can report. The no-exist flag
    // closes a race between concurrent connects; the UDP deadline remains the fallback if
    // this optional notification map is full.
    let _ = cgroup_udp_release_watch.update(&cookie, &1u8, BPF_NOEXIST);
}

/// cgroup.bpf.c::restore_connected_token
#[inline(always)]
fn restore_connected_token(ctx: SockAddr, cookie: u64, ipv6_context: bool, destination_missing: bool) -> bool {
    if !destination_missing || cookie == 0 {
        return false;
    }
    let token = cgroup_udp_token.lookup(&cookie);
    if token.is_null() {
        return false;
    }
    let token = unsafe { &*token };
    if token.protocol != UDP {
        return false;
    }
    if !ipv6_context {
        if token.family != AF_INET {
            return false;
        }
        return rewrite_v4(ctx, token);
    }
    if token.family == AF_INET {
        return rewrite_v4_mapped(ctx, token);
    }
    if token.family == AF_INET6 {
        return rewrite_v6(ctx, token);
    }
    false
}

/// cgroup.bpf.c::reset_connected_udp
#[inline(always)]
fn reset_connected_udp(cookie: u64) {
    if cookie == 0 {
        return;
    }
    let current = cgroup_udp_token.lookup(&cookie);
    if !current.is_null() {
        let listener = unsafe { *current };
        cgroup_udp_redirect.delete(&listener);
        cgroup_udp_token_reverse.delete(&listener);
        cgroup_udp_token.delete(&cookie);
    }
    #[cfg(not(feature = "cg-sk-storage"))]
    delete_present(&cgroup_udp_peer, &UdpPeerKey { cookie });
}

/// cgroup.bpf.c::store_connected_udp_token
#[inline(always)]
fn store_connected_udp_token(config: &CgroupControl, cookie: u64, listener: &ListenerKey) -> bool {
    if cookie == 0 {
        return false;
    }
    let previous = cgroup_udp_token_reverse.lookup(listener);
    if !previous.is_null() && unsafe { (*previous).socket_cookie } != cookie {
        let previous_cookie = unsafe { (*previous).socket_cookie };
        cgroup_udp_token.delete(&previous_cookie);
        #[cfg(not(feature = "cg-sk-storage"))]
        cgroup_udp_peer.delete(&UdpPeerKey { cookie: previous_cookie });
    }
    if cgroup_udp_token.update(&cookie, listener, 0) != 0 {
        increment_cgroup_stat(S::UDP_TOKEN_FAILURE);
        return false;
    }
    let reverse =
        UdpTokenReverseValue { socket_cookie: cookie, network_generation: config.network_generation, reserved: 0 };
    if cgroup_udp_token_reverse.update(listener, &reverse, 0) != 0 {
        cgroup_udp_token.delete(&cookie);
        cgroup_udp_token_reverse.delete(listener);
        increment_cgroup_stat(S::UDP_TOKEN_REVERSE_FAILURE);
        return false;
    }
    true
}

/// The peer slot of this socket: `sk_storage_get(&cgroup_socket_peer_storage, ctx->sk, 0, flags)`.
#[cfg(feature = "cg-sk-storage")]
#[inline(always)]
fn peer_storage(ctx: SockAddr, create: bool) -> *mut SocketPeerStorage {
    let c = aya_ebpf::programs::SockAddrContext::new(ctx.0);
    if create {
        cgroup_socket_peer_storage.get_or_insert_ptr_mut(&c, None)
    } else {
        cgroup_socket_peer_storage.get_ptr_mut(&c)
    }
}

/// The shared body of cgroup.bpf.c::store_udp_peer_v4/v6 and store_tcp_peer_v4/v6.
#[inline(always)]
fn store_peer(ctx: SockAddr, cookie: u64, peer: &UdpPeerValue, failure: u32) {
    #[cfg(feature = "cg-sk-storage")]
    {
        let _ = cookie;
        let storage = peer_storage(ctx, true);
        if storage.is_null() {
            increment_cgroup_stat(failure);
            return;
        }
        unsafe { (*storage).peer = *peer };
    }
    #[cfg(not(feature = "cg-sk-storage"))]
    {
        let _ = ctx;
        let map = if peer.protocol == TCP { &cgroup_tcp_peer } else { &cgroup_udp_peer };
        if map.update(&UdpPeerKey { cookie }, peer, 0) != 0 {
            increment_cgroup_stat(failure);
        }
    }
}

/// cgroup.bpf.c::store_udp_peer_v4
#[inline(always)]
fn store_udp_peer_v4(ctx: SockAddr, cookie: u64, address: u32, port: u16) {
    if cookie == 0 || address == 0 || port == 0 {
        return;
    }
    let peer = UdpPeerValue { family: AF_INET, protocol: UDP, port, addr: v4_addr(address) };
    store_peer(ctx, cookie, &peer, S::UDP_PEER_FAILURE);
}

/// cgroup.bpf.c::store_udp_peer_v6
#[inline(always)]
fn store_udp_peer_v6(ctx: SockAddr, cookie: u64, address: &[u32; 4], port: u16) {
    if cookie == 0 || port == 0 || (address[0] | address[1] | address[2] | address[3]) == 0 {
        return;
    }
    let peer = UdpPeerValue { family: AF_INET6, protocol: UDP, port, addr: words_to_bytes(address) };
    store_peer(ctx, cookie, &peer, S::UDP_PEER_FAILURE);
}

/// cgroup.bpf.c::store_tcp_peer_v4
#[inline(always)]
fn store_tcp_peer_v4(ctx: SockAddr, cookie: u64, address: u32, port: u16) {
    if cookie == 0 {
        return;
    }
    let peer = UdpPeerValue { family: AF_INET, protocol: TCP, port, addr: v4_addr(address) };
    store_peer(ctx, cookie, &peer, S::TCP_PEER_FAILURE);
}

/// cgroup.bpf.c::store_tcp_peer_v6
#[inline(always)]
fn store_tcp_peer_v6(ctx: SockAddr, cookie: u64, address: &[u32; 4], port: u16) {
    if cookie == 0 {
        return;
    }
    let peer = UdpPeerValue { family: AF_INET6, protocol: TCP, port, addr: words_to_bytes(address) };
    store_peer(ctx, cookie, &peer, S::TCP_PEER_FAILURE);
}

/// The UDP peer this socket recorded: storage slot, or `cgroup_udp_peer[cookie]`.
#[inline(always)]
fn udp_peer(ctx: SockAddr, cookie: u64) -> *const UdpPeerValue {
    #[cfg(feature = "cg-sk-storage")]
    {
        let _ = cookie;
        let storage = peer_storage(ctx, false);
        if storage.is_null() {
            return core::ptr::null();
        }
        unsafe { addr_of!((*storage).peer) }
    }
    #[cfg(not(feature = "cg-sk-storage"))]
    {
        let _ = ctx;
        cgroup_udp_peer.lookup(&UdpPeerKey { cookie })
    }
}

/// cgroup.bpf.c::restore_udp_peer_v4
#[inline(always)]
fn restore_udp_peer_v4(ctx: SockAddr, cookie: u64, address: &mut u32, port: &mut u16) -> bool {
    if cookie == 0 || (*address != 0 && *port != 0) {
        return false;
    }
    let peer = udp_peer(ctx, cookie);
    if peer.is_null() {
        return false;
    }
    let peer = unsafe { &*peer };
    if peer.family != AF_INET || peer.protocol != UDP {
        return false;
    }
    *address = u32::from_ne_bytes([peer.addr[0], peer.addr[1], peer.addr[2], peer.addr[3]]);
    *port = peer.port;
    true
}

/// cgroup.bpf.c::restore_udp_peer_v6
#[inline(always)]
fn restore_udp_peer_v6(ctx: SockAddr, cookie: u64, address: &mut [u32; 4], port: &mut u16) -> bool {
    if cookie == 0 || ((address[0] | address[1] | address[2] | address[3]) != 0 && *port != 0) {
        return false;
    }
    let peer = udp_peer(ctx, cookie);
    if peer.is_null() {
        return false;
    }
    let peer = unsafe { &*peer };
    if peer.family != AF_INET6 || peer.protocol != UDP {
        return false;
    }
    *address = bytes_to_words(&peer.addr);
    *port = peer.port;
    true
}

/// cgroup.bpf.c::restore_udp_peer_for_empty_v6
#[inline(always)]
fn restore_udp_peer_for_empty_v6(ctx: SockAddr, cookie: u64, address: &mut [u32; 4], port: &mut u16) -> bool {
    if cookie == 0 || (address[0] | address[1] | address[2] | address[3]) != 0 || *port != 0 {
        return false;
    }
    let peer = udp_peer(ctx, cookie);
    if peer.is_null() {
        return false;
    }
    let peer = unsafe { &*peer };
    if peer.protocol != UDP {
        return false;
    }
    if peer.family == AF_INET {
        *address = [0, 0, IPV4_MAPPED_WORD, u32::from_ne_bytes([peer.addr[0], peer.addr[1], peer.addr[2], peer.addr[3]])];
    } else if peer.family == AF_INET6 {
        *address = bytes_to_words(&peer.addr);
    } else {
        return false;
    }
    *port = peer.port;
    true
}

/// The protocol selection shared by handle_v4 / handle_v6. `None` = return 1.
#[inline(always)]
fn select_protocol(ctx: SockAddr, connect_hook: bool, mode: Mode) -> Option<u8> {
    match mode {
        Mode::TcpOnly => {
            if !connect_hook || ctx.protocol() != TCP as u32 {
                return None;
            }
            Some(TCP)
        }
        Mode::UdpOnly => {
            if !connect_hook || ctx.protocol() != UDP as u32 {
                return None;
            }
            Some(UDP)
        }
        Mode::Auto => Some(if connect_hook { ctx.protocol() as u8 } else { UDP }),
    }
}

/// The IPv4 tail shared by handle_v4 and the IPv4-mapped branch of handle_v6 (the C source
/// spells it out twice; `mapped` selects rewrite_v4_mapped and the mapped flow-cache rewrite).
#[inline(always)]
fn handle_ipv4_destination(
    ctx: SockAddr,
    config: &CgroupControl,
    connect_hook: bool,
    protocol: u8,
    mut destination: u32,
    mut port: u16,
    cookie: u64,
    mapped: bool,
) -> i32 {
    let connected_udp = connect_hook && protocol == UDP;
    if !connect_hook && (destination == 0 || port == 0) {
        let _ = restore_udp_peer_v4(ctx, cookie, &mut destination, &mut port);
    }
    if service_port(protocol, port) {
        return 1;
    }
    let destination_bytes = destination.to_ne_bytes();
    if ipv4_safety_bypass(&destination_bytes) {
        return 1;
    }
    let force_intercept =
        config.flags & F::FORCE_INTERCEPT_IPV4 != 0 && cgroup_force::force_ipv4(&destination_bytes);
    let action = port_action(config, protocol, port);
    let priority_intercept = action == PORT_INTERCEPT;
    let selected_intercept = (action & !PORT_AFTER_SELECTORS) == PORT_INTERCEPT;
    if !force_intercept && (action & !PORT_AFTER_SELECTORS) == PORT_PASS {
        return 1;
    }
    if connected_udp {
        reset_connected_udp(cookie);
        store_udp_peer_v4(ctx, cookie, destination, port);
    }
    let flow_address = v4_addr(destination);
    // UID policy is per socket operation.  It must precede the UDP flow cache:
    // Android resolver/netd may reuse a socket identity for requests with
    // different policy owners, and a cached proxy action must not override
    // respect_policy's UID bypass decision.
    if !force_intercept && !priority_intercept && uid_bypassed(config) {
        return 1;
    }
    if !connect_hook {
        let cached = flow_action(ctx, config, AF_INET, protocol, port, &flow_address, cookie, mapped);
        if cached == FlowCache::Proxy || (!force_intercept && !selected_intercept && cached == FlowCache::Bypass) {
            return 1;
        }
    }
    if !force_intercept && !selected_intercept {
        if config.flags & F::HOST_IPV4 != 0 && host_ipv4(destination) {
            return 1;
        }
        if config.flags & F::BYPASS_IPV4 != 0 && bypass_ipv4_cidr(destination) {
            if !connect_hook {
                flow_store(config, AF_INET, protocol, port, &flow_address, cookie, UDP_FLOW_ACTION_BYPASS, None);
            }
            return 1;
        }
    }
    let mut listener = ListenerKey { family: 0, protocol: 0, listener_port: 0, token_addr: [0; 16] };
    let original = original(AF_INET, protocol, port, v4_addr(destination), cookie, connected_udp);
    if !token_v4(config, &mut listener, &original, destination, protocol, cookie) {
        return 0;
    }
    if connected_udp && !store_connected_udp_token(config, cookie, &listener) {
        cgroup_udp_redirect.delete(&listener);
        return 0;
    }
    if !connect_hook && protocol == UDP {
        flow_store(config, AF_INET, protocol, port, &flow_address, cookie, UDP_FLOW_ACTION_PROXY, Some(&listener));
    }
    if connected_udp {
        watch_udp_release(config, cookie);
    }
    if connect_hook && protocol == TCP {
        store_tcp_peer_v4(ctx, cookie, destination, port);
    }
    let ok = if mapped { rewrite_v4_mapped(ctx, &listener) } else { rewrite_v4(ctx, &listener) };
    if ok {
        1
    } else {
        0
    }
}

/// cgroup.bpf.c::handle_v4
#[inline(always)]
fn handle_v4(raw: *mut bpf_sock_addr, connect_hook: bool, mode: Mode) -> i32 {
    let ctx = SockAddr(raw);
    let config = control();
    if config.is_null() {
        return 1;
    }
    let config = unsafe { &*config };
    if is_direct_self_bypassed(config) {
        return 1;
    }
    let Some(protocol) = select_protocol(ctx, connect_hook, mode) else { return 1 };
    if !protocol_selected(config, protocol) {
        return 1;
    }
    let port = network_order16(ctx.user_port());
    let cookie = socket_cookie(ctx.as_void());
    if is_cookie_bypassed(cookie) {
        return 1;
    }
    if mark_bypassed(ctx, config) {
        return 1;
    }
    let destination = ctx.user_ip4();
    if !connect_hook && restore_connected_token(ctx, cookie, false, destination == 0 || port == 0) {
        return 1;
    }
    handle_ipv4_destination(ctx, config, connect_hook, protocol, destination, port, cookie, false)
}

/// cgroup.bpf.c::handle_v6
#[inline(always)]
fn handle_v6(raw: *mut bpf_sock_addr, connect_hook: bool, enable_native_ipv6: bool, mode: Mode) -> i32 {
    let ctx = SockAddr(raw);
    let config = control();
    if config.is_null() {
        return 1;
    }
    let config = unsafe { &*config };
    if is_direct_self_bypassed(config) {
        return 1;
    }
    let mut address = ctx.user_ip6();
    let Some(protocol) = select_protocol(ctx, connect_hook, mode) else { return 1 };
    if !protocol_selected(config, protocol) {
        return 1;
    }
    let mut port = network_order16(ctx.user_port());
    let cookie = socket_cookie(ctx.as_void());
    if is_cookie_bypassed(cookie) {
        return 1;
    }
    if mark_bypassed(ctx, config) {
        return 1;
    }
    let missing_destination = (address[0] | address[1] | address[2] | address[3]) == 0 || port == 0;
    if !connect_hook && restore_connected_token(ctx, cookie, true, missing_destination) {
        return 1;
    }
    if !connect_hook {
        let _ = restore_udp_peer_for_empty_v6(ctx, cookie, &mut address, &mut port);
    }
    let connected_udp = connect_hook && protocol == UDP;
    if ipv4_mapped(&address) {
        if config.flags & F::IPV4 == 0 {
            return 1;
        }
        return handle_ipv4_destination(ctx, config, connect_hook, protocol, address[3], port, cookie, true);
    }
    if !enable_native_ipv6 {
        return 1;
    }
    if config.flags & F::IPV6 == 0 {
        return 1;
    }
    if !connect_hook {
        let _ = restore_udp_peer_v6(ctx, cookie, &mut address, &mut port);
    }
    if service_port(protocol, port) {
        return 1;
    }
    let bytes = words_to_bytes(&address);
    if ipv6_safety_bypass(&bytes) {
        return 1;
    }
    // Another backend sharing this socket's cgroup hooks already redirected it.
    if ipv6_redirect_token(&bytes) {
        return 1;
    }
    let force_intercept = config.flags & F::FORCE_INTERCEPT_IPV6 != 0 && cgroup_force::force_ipv6(&bytes);
    let action = port_action(config, protocol, port);
    let priority_intercept = action == PORT_INTERCEPT;
    let selected_intercept = (action & !PORT_AFTER_SELECTORS) == PORT_INTERCEPT;
    if !force_intercept && (action & !PORT_AFTER_SELECTORS) == PORT_PASS {
        return 1;
    }
    if connected_udp {
        reset_connected_udp(cookie);
        store_udp_peer_v6(ctx, cookie, &address, port);
    }
    let flow_address = bytes;
    // UID policy is per socket operation; do not let a cached UDP proxy
    // decision bypass respect_policy for a different policy owner.
    if !force_intercept && !priority_intercept && uid_bypassed(config) {
        return 1;
    }
    if !connect_hook {
        let cached = flow_action(ctx, config, AF_INET6, protocol, port, &flow_address, cookie, false);
        if cached == FlowCache::Proxy || (!force_intercept && !selected_intercept && cached == FlowCache::Bypass) {
            return 1;
        }
    }
    if !force_intercept && !selected_intercept {
        if config.flags & F::HOST_IPV6 != 0 && host_ipv6(&address) {
            return 1;
        }
        if config.flags & F::BYPASS_IPV6 != 0 && bypass_ipv6_cidr(&address) {
            if !connect_hook {
                flow_store(config, AF_INET6, protocol, port, &flow_address, cookie, UDP_FLOW_ACTION_BYPASS, None);
            }
            return 1;
        }
    }
    let mut listener = ListenerKey { family: 0, protocol: 0, listener_port: 0, token_addr: [0; 16] };
    let original = original(AF_INET6, protocol, port, bytes, cookie, connected_udp);
    if !token_v6(config, &mut listener, &original, &address, protocol, cookie) {
        return 0;
    }
    if connected_udp && !store_connected_udp_token(config, cookie, &listener) {
        cgroup_udp_redirect.delete(&listener);
        return 0;
    }
    if !connect_hook && protocol == UDP {
        flow_store(config, AF_INET6, protocol, port, &flow_address, cookie, UDP_FLOW_ACTION_PROXY, Some(&listener));
    }
    if connected_udp {
        watch_udp_release(config, cookie);
    }
    if connect_hook && protocol == TCP {
        store_tcp_peer_v6(ctx, cookie, &address, port);
    }
    if rewrite_v6(ctx, &listener) {
        1
    } else {
        0
    }
}

macro_rules! prog {
    ($section:literal, $name:ident, $ctx:ty, |$c:ident| $body:expr) => {
        #[unsafe(no_mangle)]
        #[unsafe(link_section = $section)]
        pub extern "C" fn $name($c: *mut $ctx) -> i32 {
            $body
        }
    };
}

prog!("cgroup/connect4_cookie", sb_ebpf_conn4_cookie, bpf_sock_addr, |c| handle_v4(c, true, Mode::Auto));
prog!("cgroup/connect4_cookie_tcp", sb_ebpf_conn4_cookie_tcp, bpf_sock_addr, |c| handle_v4(c, true, Mode::TcpOnly));
prog!("cgroup/connect4_cookie_udp", sb_ebpf_conn4_cookie_udp, bpf_sock_addr, |c| handle_v4(c, true, Mode::UdpOnly));
prog!("cgroup/sendmsg4_cookie", sb_ebpf_udp4_cookie, bpf_sock_addr, |c| handle_v4(c, false, Mode::Auto));
prog!("cgroup/connect6_cookie", sb_ebpf_conn6_cookie, bpf_sock_addr, |c| handle_v6(c, true, true, Mode::Auto));
prog!("cgroup/connect6_cookie_tcp", sb_ebpf_conn6_cookie_tcp, bpf_sock_addr, |c| handle_v6(
    c,
    true,
    true,
    Mode::TcpOnly
));
prog!("cgroup/connect6_cookie_udp", sb_ebpf_conn6_cookie_udp, bpf_sock_addr, |c| handle_v6(
    c,
    true,
    true,
    Mode::UdpOnly
));
prog!("cgroup/connect6_mapped_cookie", sb_ebpf_conn6_mapped_cookie, bpf_sock_addr, |c| handle_v6(
    c,
    true,
    false,
    Mode::Auto
));
prog!("cgroup/connect6_mapped_cookie_tcp", sb_ebpf_conn6_mapped_cookie_tcp, bpf_sock_addr, |c| handle_v6(
    c,
    true,
    false,
    Mode::TcpOnly
));
prog!("cgroup/connect6_mapped_cookie_udp", sb_ebpf_conn6_mapped_cookie_udp, bpf_sock_addr, |c| handle_v6(
    c,
    true,
    false,
    Mode::UdpOnly
));
prog!("cgroup/sendmsg6_cookie", sb_ebpf_udp6_cookie, bpf_sock_addr, |c| handle_v6(c, false, true, Mode::Auto));
prog!("cgroup/sendmsg6_mapped_cookie", sb_ebpf_udp6_mapped_cookie, bpf_sock_addr, |c| handle_v6(
    c,
    false,
    false,
    Mode::Auto
));

/// The `(network_order32(token) & ~host_mask) != prefix` test of recv/peer.
#[inline(always)]
fn ipv4_token(config: &CgroupControl, token: u32) -> bool {
    (network_order32(token) & !config.redirect_ipv4_host_mask) == config.redirect_ipv4_prefix
}

#[inline(always)]
fn ipv6_prefix_matches(config: &CgroupControl, address: &[u32; 4]) -> bool {
    let p = config.redirect_ipv6_prefix;
    let p0 = u32::from_ne_bytes([p[0], p[1], p[2], p[3]]);
    let p1 = u32::from_ne_bytes([p[4], p[5], p[6], p[7]]);
    address[0] == p0 && address[1] == p1
}

/// cgroup.bpf.c::recv_v4
#[inline(always)]
fn recv_v4(raw: *mut bpf_sock_addr) -> i32 {
    let ctx = SockAddr(raw);
    let config = control();
    if config.is_null() {
        return 1;
    }
    let config = unsafe { &*config };
    let destination = ctx.user_ip4();
    if config.flags & F::IPV4 == 0 {
        return 1;
    }
    if !ipv4_token(config, destination) {
        return 1;
    }
    let key = ListenerKey {
        family: AF_INET,
        protocol: UDP,
        listener_port: network_order16(ctx.user_port()),
        token_addr: v4_addr(destination),
    };
    let original = cgroup_udp_redirect.lookup(&key);
    if original.is_null() {
        return 1;
    }
    let original = unsafe { &*original };
    if original.family != AF_INET {
        return 1;
    }
    ctx.set_user_ip4(u32::from_ne_bytes([original.addr[0], original.addr[1], original.addr[2], original.addr[3]]));
    ctx.set_user_port(network_order16(original.port));
    1
}

/// cgroup.bpf.c::recv_v6
#[inline(always)]
fn recv_v6(raw: *mut bpf_sock_addr, enable_native_ipv6: bool) -> i32 {
    let ctx = SockAddr(raw);
    let config = control();
    if config.is_null() {
        return 1;
    }
    let config = unsafe { &*config };
    let address = ctx.user_ip6();
    if ipv4_mapped(&address) {
        if config.flags & F::IPV4 == 0 {
            return 1;
        }
        let v4 = address[3];
        if !ipv4_token(config, v4) {
            return 1;
        }
        let key = ListenerKey {
            family: AF_INET,
            protocol: UDP,
            listener_port: network_order16(ctx.user_port()),
            token_addr: v4_addr(v4),
        };
        let original = cgroup_udp_redirect.lookup(&key);
        if original.is_null() {
            return 1;
        }
        let original = unsafe { &*original };
        if original.family != AF_INET {
            return 1;
        }
        let a = u32::from_ne_bytes([original.addr[0], original.addr[1], original.addr[2], original.addr[3]]);
        ctx.set_user_ip6(&[0, 0, IPV4_MAPPED_WORD, a]);
        ctx.set_user_port(network_order16(original.port));
        return 1;
    }
    if !enable_native_ipv6 {
        return 1;
    }
    if config.flags & F::IPV6 == 0 {
        return 1;
    }
    if !ipv6_prefix_matches(config, &address) {
        return 1;
    }
    let key = ListenerKey {
        family: AF_INET6,
        protocol: UDP,
        listener_port: network_order16(ctx.user_port()),
        token_addr: words_to_bytes(&address),
    };
    let original = cgroup_udp_redirect.lookup(&key);
    if original.is_null() {
        return 1;
    }
    let original = unsafe { &*original };
    if original.family != AF_INET6 {
        return 1;
    }
    ctx.set_user_ip6(&bytes_to_words(&original.addr));
    ctx.set_user_port(network_order16(original.port));
    1
}

prog!("cgroup/recvmsg4", sb_ebpf_urcv4_c, bpf_sock_addr, |c| recv_v4(c));
prog!("cgroup/recvmsg6", sb_ebpf_urcv6_c, bpf_sock_addr, |c| recv_v6(c, true));
prog!("cgroup/recvmsg6_mapped", sb_ebpf_urcv6_mapped_c, bpf_sock_addr, |c| recv_v6(c, false));

// getpeername restoration.  A redirected socket is connected to a listener
// token, so without these hooks getpeername reports the token instead of the
// destination the application connected to.  The peer is looked up by socket
// cookie and only replaces an address that is a token of this backend's listener.

/// cgroup.bpf.c::redirected_peer
#[inline(always)]
fn redirected_peer(ctx: SockAddr, family: u8) -> *const UdpPeerValue {
    let cookie = socket_cookie(ctx.as_void());
    if cookie == 0 {
        return core::ptr::null();
    }
    #[cfg(feature = "cg-sk-storage")]
    let peer: *const UdpPeerValue = {
        let storage = peer_storage(ctx, false);
        if storage.is_null() {
            return core::ptr::null();
        }
        unsafe { addr_of!((*storage).peer) }
    };
    #[cfg(not(feature = "cg-sk-storage"))]
    let peer: *const UdpPeerValue = {
        let protocol = ctx.protocol();
        if protocol == TCP as u32 {
            cgroup_tcp_peer.lookup(&UdpPeerKey { cookie })
        } else if protocol == UDP as u32 {
            cgroup_udp_peer.lookup(&UdpPeerKey { cookie })
        } else {
            return core::ptr::null();
        }
    };
    if peer.is_null() || unsafe { (*peer).family } != family {
        return core::ptr::null();
    }
    peer
}

/// cgroup.bpf.c::peer_v4
#[inline(always)]
fn peer_v4(raw: *mut bpf_sock_addr) -> i32 {
    let ctx = SockAddr(raw);
    let config = control();
    if config.is_null() {
        return 1;
    }
    let config = unsafe { &*config };
    if config.flags & F::IPV4 == 0 {
        return 1;
    }
    let token = ctx.user_ip4();
    if !ipv4_token(config, token) {
        return 1;
    }
    if network_order16(ctx.user_port()) != config.listener_port {
        return 1;
    }
    let peer = redirected_peer(ctx, AF_INET);
    if peer.is_null() {
        return 1;
    }
    let peer = unsafe { &*peer };
    ctx.set_user_ip4(u32::from_ne_bytes([peer.addr[0], peer.addr[1], peer.addr[2], peer.addr[3]]));
    ctx.set_user_port(network_order16(peer.port));
    1
}

/// cgroup.bpf.c::peer_v6
#[inline(always)]
fn peer_v6(raw: *mut bpf_sock_addr, enable_native_ipv6: bool) -> i32 {
    let ctx = SockAddr(raw);
    let config = control();
    if config.is_null() {
        return 1;
    }
    let config = unsafe { &*config };
    if network_order16(ctx.user_port()) != config.listener_port {
        return 1;
    }
    let address = ctx.user_ip6();
    if ipv4_mapped(&address) {
        if config.flags & F::IPV4 == 0 {
            return 1;
        }
        if !ipv4_token(config, address[3]) {
            return 1;
        }
        let peer = redirected_peer(ctx, AF_INET);
        if peer.is_null() {
            return 1;
        }
        let peer = unsafe { &*peer };
        let a = u32::from_ne_bytes([peer.addr[0], peer.addr[1], peer.addr[2], peer.addr[3]]);
        ctx.set_user_ip6(&[0, 0, IPV4_MAPPED_WORD, a]);
        ctx.set_user_port(network_order16(peer.port));
        return 1;
    }
    if !enable_native_ipv6 {
        return 1;
    }
    if config.flags & F::IPV6 == 0 {
        return 1;
    }
    if !ipv6_prefix_matches(config, &address) {
        return 1;
    }
    let peer = redirected_peer(ctx, AF_INET6);
    if peer.is_null() {
        return 1;
    }
    let peer = unsafe { &*peer };
    ctx.set_user_ip6(&bytes_to_words(&peer.addr));
    ctx.set_user_port(network_order16(peer.port));
    1
}

prog!("cgroup/getpeername4", sb_ebpf_peer4_c, bpf_sock_addr, |c| peer_v4(c));
prog!("cgroup/getpeername6", sb_ebpf_peer6_c, bpf_sock_addr, |c| peer_v6(c, true));
prog!("cgroup/getpeername6_mapped", sb_ebpf_peer6_mapped_c, bpf_sock_addr, |c| peer_v6(c, false));

/// cgroup.bpf.c::release_socket_cookie
#[inline(always)]
fn release_socket_cookie(cookie: u64, released_at_ns: u64) -> i32 {
    if cookie == 0 {
        return 1;
    }
    let listener = cgroup_udp_token.lookup(&cookie);
    if !listener.is_null() {
        let listener = unsafe { &*listener };
        let original = cgroup_udp_redirect.lookup(listener);
        if !original.is_null() {
            let mut recovery = unsafe { *original };
            // UDP redirect values do not otherwise use created_at_ns.  Stamp
            // recovery entries with monotonic ktime so userspace can reclaim
            // entries that never receive a late packet.
            recovery.created_at_ns = if released_at_ns != 0 { released_at_ns } else { flow_time_ns() };
            if cgroup_udp_recovery.update(listener, &recovery, 0) != 0 {
                increment_cgroup_stat(S::UDP_RECOVERY_FAILURE);
            }
        }
        cgroup_udp_redirect.delete(listener);
        cgroup_udp_token_reverse.delete(listener);
        cgroup_udp_token.delete(&cookie);
    }
    // Every socket in the cgroup is released through here, while only
    // redirected TCP and connected UDP sockets own peer entries.
    #[cfg(not(feature = "cg-sk-storage"))]
    {
        delete_present(&cgroup_udp_peer, &UdpPeerKey { cookie });
        delete_present(&cgroup_tcp_peer, &UdpPeerKey { cookie });
    }
    // Direct-TGID objects never publish cookie self-bypass metadata.
    #[cfg(not(feature = "cg-direct-tgid"))]
    delete_present(&cgroup_socket_bypass, &cookie);
    1
}

/// cgroup.bpf.c::release_socket
#[inline(always)]
fn release_socket(ctx: *mut bpf_sock) -> i32 {
    release_socket_cookie(socket_cookie(ctx.cast()), 0)
}

/// cgroup.bpf.c::release_socket_notify
#[inline(always)]
fn release_socket_notify(ctx: *mut bpf_sock) -> i32 {
    let cookie = socket_cookie(ctx.cast());
    if cookie == 0 {
        return 1;
    }
    let watched = cgroup_udp_release_watch.lookup(&cookie);
    if !watched.is_null() {
        cgroup_udp_release_watch.delete(&cookie);
        let listener = cgroup_udp_token.lookup(&cookie);
        let released_at_ns = flow_time_ns();
        // Notification is best-effort. A full ring only postpones userspace
        // cleanup until the ordinary UDP deadline.
        if !listener.is_null() {
            // One checked lookup: verifiers through at least Linux 6.12 treat
            // every array lookup as nullable.
            let config = control();
            let mut event = UdpReleaseEvent {
                socket_cookie: cookie,
                listener: unsafe { *listener },
                network_generation: if config.is_null() { 0 } else { unsafe { (*config).network_generation } },
                released_at_ns,
            };
            if unsafe {
                h::bpf_ringbuf_output(
                    cgroup_udp_release_events.as_ptr(),
                    (&mut event as *mut UdpReleaseEvent).cast(),
                    size_of::<UdpReleaseEvent>() as u64,
                    0,
                )
            } != 0
            {
                increment_cgroup_stat(S::RELEASE_NOTIFICATION_DROPS);
            }
        }
        return release_socket_cookie(cookie, released_at_ns);
    }
    release_socket_cookie(cookie, 0)
}

prog!("cgroup/sock_release_cookie", sb_ebpf_rel_cookie, bpf_sock, |c| release_socket(c));
prog!("cgroup/sock_release_notify", sb_ebpf_rel_notify, bpf_sock, |c| release_socket_notify(c));

license!();
