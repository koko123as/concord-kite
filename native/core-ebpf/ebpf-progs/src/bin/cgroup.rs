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
            PortKey, UdpFlowKey, UdpFlowValue, UdpPeerKey, UdpPeerValue, UdpReleaseEvent, UdpTokenReverseValue,
            UidLpmKey, mix32, ORIGINAL_DST_FLAG_CONNECTED_UDP, REDIRECT_TOKEN_ATTEMPTS, SOCKET_METADATA_SELF_BYPASS,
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

license!();
