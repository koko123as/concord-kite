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
license!();
