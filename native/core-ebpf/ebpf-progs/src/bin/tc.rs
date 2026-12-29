//! sing-ebpf `native/tc.bpf.c` + `native/tc_isolation.h` (and `native/tc_storage.bpf.c` with the
//! `tc-storage` feature = `SB_TC_SELF_BYPASS_STORAGE`): TC selection of local egress and shared
//! ingress flows, delivery into the private namespace with `bpf_sk_assign`, the return path and
//! the UDP `sk_lookup` program.
#![no_std]
#![no_main]
#![allow(clippy::too_many_arguments)]

use core::ptr::read_unaligned;

use core_ebpf_progs::{
    abi::{
        abi::{Ipv4LpmKey, Ipv6LpmKey, PortKey, UidLpmKey, SOCKET_METADATA_POLICY_BYPASS, SOCKET_METADATA_POLICY_INTERCEPT, SOCKET_METADATA_SELF_BYPASS},
        force::{PORT_AFTER_SELECTORS, PORT_DROP_SELECTED, PORT_INTERCEPT, PORT_PASS},
        private_address::{ipv4_safety_bypass, ipv6_safety_bypass},
        tc::{
            flag as F, stat as S, TcAssignKey, TcAssignValue, TcAssignmentClaim, TcBypassPolicy, TcControl, TcIpv4Key,
            TcIpv6Key, TcMacKey, TcReturnValue, ACTIVITY_REFRESH_NS, ASSIGNMENT_CLAIM_PUBLISH, ASSIGNMENT_CLAIM_RETIRE,
            DELIVERY_MAGIC, DELIVERY_PEER, DELIVERY_UDP_LOOKUP, LISTENER_COUNT, LISTENER_TCP4, LISTENER_TCP6,
            LISTENER_UDP4, LISTENER_UDP6, PATH_DELIVERY, PATH_NO_MIRROR, PATH_SHARED, REDIRECT_RECORD, RETURN_ETHERNET,
            RETURN_NETWORK_MASK, SHARED_RETURN_HEADROOM,
        },
        AF_INET, AF_INET6, BPF_ANY, BPF_F_NO_PREALLOC, BPF_NOEXIST, IPPROTO_TCP as TCP, IPPROTO_UDP as UDP,
        MAX_BYPASS_MARKS,
    },
    bindings::{bpf_sk_lookup, bpf_sock, BPF_F_ADJ_ROOM_FIXED_GSO, BPF_F_INGRESS},
    ctx::Skb,
    force_maps, helpers as h, license, map,
    maps::*,
    net::{network_order16, network_order32},
    SK_DROP, SK_PASS,
};

const BPF_F_CURRENT_NETNS: u64 = u64::MAX;
const BPF_TCP_LISTEN: u32 = 10;
const BPF_ADJ_ROOM_NET: u32 = 0;
const TC_ACT_OK: i32 = 0;
const TC_ACT_REDIRECT: i32 = 7;
const TC_ACT_SHOT: i32 = 2;
const TC_ACT_UNSPEC: i32 = -1;

const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86dd;
const ETH_P_8021Q: u16 = 0x8100;
const ETH_P_8021AD: u16 = 0x88a8;
const IPPROTO_HOPOPTS: u8 = 0;
const IPPROTO_ROUTING: u8 = 43;
const IPPROTO_FRAGMENT: u8 = 44;
const IPPROTO_AH: u8 = 51;
const IPPROTO_DSTOPTS: u8 = 60;
const IPV4_FRAGMENT_OFFSET_MASK: u16 = 0x1fff;
const IPV4_FRAGMENT_MORE: u16 = 0x2000;
const IPV6_FRAGMENT_OFFSET_MASK: u16 = 0xfff8;
const IPV6_FRAGMENT_MORE: u16 = 0x0001;
const TCP_FLAG_SYN: u8 = 0x02;
const TCP_FLAGS_OFFSET: usize = 13;

const ETH_HLEN: usize = 14;
const VLAN_HLEN: usize = 4;
const IPV4_HLEN: usize = 20;
const IPV6_HLEN: usize = 40;

const PARSE_PASS: i32 = 0;
const PARSE_FLOW: i32 = 1;
const PARSE_FRAGMENT: i32 = 2;

/// `SB_TC_PULL_LENGTH_ETHERNET` / `SB_TC_PULL_LENGTH_RAW_IP`.
const PULL_LENGTH_ETHERNET: u32 = (ETH_HLEN + 2 * VLAN_HLEN + IPV6_HLEN + 8) as u32;
const PULL_LENGTH_RAW_IP: u32 = (IPV6_HLEN + 8) as u32;

map!(tc_control: u32 => TcControl = BPF_MAP_TYPE_ARRAY as u32, 1, 0);
map!(tc_bypass_marks: u32 => TcBypassPolicy = BPF_MAP_TYPE_ARRAY as u32, 1, 0);
map!(tc_listener_sockets: u32 => u32 = BPF_MAP_TYPE_SOCKMAP as u32, LISTENER_COUNT, 0);
// Assignment ownership is explicit: userspace reclaims entries by generation
// and activity timestamp. Do not let the kernel silently evict a live flow.
map!(tc_assignment: TcAssignKey => TcAssignValue = BPF_MAP_TYPE_HASH as u32, 32768, BPF_F_NO_PREALLOC);
// UDP SK_LOOKUP indexes the intercepted tuple without the host interface component.
map!(tc_udp_lookup: TcAssignKey => TcAssignValue = BPF_MAP_TYPE_HASH as u32, 32768, BPF_F_NO_PREALLOC);
// Short-lived publication claims serialize tuple reuse.
map!(tc_assignment_claim: TcAssignKey => TcAssignmentClaim = BPF_MAP_TYPE_HASH as u32, 32768, BPF_F_NO_PREALLOC);
map!(tc_stats: u32 => u64 = BPF_MAP_TYPE_PERCPU_ARRAY as u32, S::COUNT, 0);
// Self-bypass is core ownership state; silent LRU eviction can recapture an active proxy socket.
map!(tc_self_sockets: u64 => u32 = BPF_MAP_TYPE_HASH as u32, 65536, BPF_F_NO_PREALLOC);
// Optional socket-local visibility for local egress (SK_STORAGE needs BTF: `.maps`).
#[cfg(feature = "tc-storage")]
#[aya_ebpf::macros::btf_map]
#[allow(non_upper_case_globals)]
static tc_self_storage: aya_ebpf::btf_maps::SkStorage<u32> = aya_ebpf::btf_maps::SkStorage::new();
map!(tc_uid_policy: UidLpmKey => u8 = BPF_MAP_TYPE_LPM_TRIE as u32, 4096, 0);
map!(tc_local_bypass_ipv4: Ipv4LpmKey => u8 = BPF_MAP_TYPE_LPM_TRIE as u32, 65536, 0);
map!(tc_local_bypass_ipv6: Ipv6LpmKey => u8 = BPF_MAP_TYPE_LPM_TRIE as u32, 65536, 0);
map!(tc_shared_bypass_ipv4: Ipv4LpmKey => u8 = BPF_MAP_TYPE_LPM_TRIE as u32, 65536, 0);
map!(tc_shared_bypass_ipv6: Ipv6LpmKey => u8 = BPF_MAP_TYPE_LPM_TRIE as u32, 65536, 0);
map!(tc_include_source_ipv4: Ipv4LpmKey => u8 = BPF_MAP_TYPE_LPM_TRIE as u32, 4096, 0);
map!(tc_include_source_ipv6: Ipv6LpmKey => u8 = BPF_MAP_TYPE_LPM_TRIE as u32, 4096, 0);
map!(tc_exclude_source_ipv4: Ipv4LpmKey => u8 = BPF_MAP_TYPE_LPM_TRIE as u32, 4096, 0);
map!(tc_exclude_source_ipv6: Ipv6LpmKey => u8 = BPF_MAP_TYPE_LPM_TRIE as u32, 4096, 0);
map!(tc_include_source_mac: TcMacKey => u8 = BPF_MAP_TYPE_HASH as u32, 1024, 0);
map!(tc_exclude_source_mac: TcMacKey => u8 = BPF_MAP_TYPE_HASH as u32, 1024, 0);
map!(tc_host_ipv4: TcIpv4Key => u8 = BPF_MAP_TYPE_HASH as u32, 4096, 0);
map!(tc_host_ipv6: TcIpv6Key => u8 = BPF_MAP_TYPE_HASH as u32, 4096, 0);
force_maps!(tc_local_force, tc_local_force4, tc_local_force6);
force_maps!(tc_shared_force, tc_shared_force4, tc_shared_force6);
map!(tc_local_bypass_port: PortKey => u8 = BPF_MAP_TYPE_HASH as u32, 4096, 0);
map!(tc_shared_bypass_port: PortKey => u8 = BPF_MAP_TYPE_HASH as u32, 4096, 0);
// tc_isolation.h: a TCP return route remains necessary after accept; never evict it.
map!(tc_return: TcAssignKey => TcReturnValue = BPF_MAP_TYPE_HASH as u32, 65536, 0);
// Only locally generated reply fragments use this short-lived cache.
map!(tc_return_frag: TcAssignKey => TcReturnValue = BPF_MAP_TYPE_LRU_HASH as u32, 1024, 0);

/// tc.bpf.c::next_assignment_generation
#[inline(always)]
fn next_assignment_generation(existing: *const TcAssignValue, now: u64) -> u64 {
    let mut generation = if now == 0 { 1 } else { now };
    if !existing.is_null() && generation == unsafe { (*existing).generation } {
        generation = generation.wrapping_add(1);
        if generation == 0 {
            generation = 1;
        }
    }
    generation
}

/// tc.bpf.c::increment_stat
#[inline(always)]
fn increment_stat(index: u32) {
    if index >= S::COUNT {
        return;
    }
    let value = tc_stats.lookup(&index);
    if !value.is_null() {
        unsafe { *value += 1 };
    }
}

#[inline(always)]
fn ktime_get_ns() -> u64 {
    unsafe { h::bpf_ktime_get_ns() }
}

/// tc.bpf.c::load_control
#[inline(always)]
fn load_control() -> *const TcControl {
    tc_control.lookup(&0u32)
}

/// tc.bpf.c::protocol_enabled
#[inline(always)]
fn protocol_enabled(control: &TcControl, protocol: u8) -> bool {
    if protocol == TCP {
        return control.flags & F::TCP != 0;
    }
    if protocol == UDP {
        return control.flags & F::UDP != 0;
    }
    false
}

/// tc.bpf.c::service_port
#[inline(always)]
fn service_port(protocol: u8, source: u16, destination: u16) -> bool {
    if protocol != UDP {
        return false;
    }
    source == 67
        || source == 68
        || source == 546
        || source == 547
        || destination == 67
        || destination == 68
        || destination == 546
        || destination == 547
}

/// tc.bpf.c::uid_bypassed
#[inline(always)]
fn uid_bypassed(skb: Skb, control: &TcControl) -> bool {
    if control.flags & F::UID_POLICY == 0 {
        return false;
    }
    let uid = network_order32(unsafe { h::bpf_get_socket_uid(skb.0) });
    let key = UidLpmKey { prefixlen: 32, uid: uid.to_ne_bytes() };
    let matched = !tc_uid_policy.lookup(&key).is_null();
    if control.flags & F::UID_DEFAULT_BYPASS != 0 {
        !matched
    } else {
        matched
    }
}

/// tc.bpf.c::socket_storage_metadata
#[inline(always)]
fn socket_storage_metadata(skb: Skb) -> u32 {
    #[cfg(feature = "tc-storage")]
    {
        let sk = skb.sk();
        if !sk.is_null() {
            let socket = unsafe { h::bpf_sk_fullsock(sk) };
            if !socket.is_null() {
                let storage = unsafe { h::bpf_sk_storage_get(tc_self_storage_ptr(), socket.cast(), core::ptr::null_mut(), 0) }
                    .cast::<u32>();
                if !storage.is_null() {
                    return unsafe { *storage };
                }
            }
        }
    }
    #[cfg(not(feature = "tc-storage"))]
    let _ = skb;
    0
}

/// The BTF map definition's address, as `&tc_self_storage` in C.
#[cfg(feature = "tc-storage")]
#[inline(always)]
fn tc_self_storage_ptr() -> *mut aya_ebpf::cty::c_void {
    (&tc_self_storage as *const aya_ebpf::btf_maps::SkStorage<u32>).cast_mut().cast()
}

/// tc.bpf.c::socket_metadata
#[inline(always)]
fn socket_metadata(socket_cookie: u64) -> u32 {
    if socket_cookie == 0 {
        return 0;
    }
    let metadata = tc_self_sockets.lookup(&socket_cookie);
    if metadata.is_null() {
        0
    } else {
        unsafe { *metadata }
    }
}

/// tc.bpf.c::port_action
#[inline(always)]
fn port_action(control: &TcControl, flow: &TcAssignKey, shared: bool) -> u8 {
    let flag = if shared { F::SHARED_BYPASS_PORT } else { F::LOCAL_BYPASS_PORT };
    if control.flags & flag == 0 {
        return 0;
    }
    let key = PortKey { protocol: flow.protocol, reserved: 0, port: flow.destination_port };
    let action = if shared { tc_shared_bypass_port.lookup(&key) } else { tc_local_bypass_port.lookup(&key) };
    if action.is_null() {
        0
    } else {
        unsafe { *action }
    }
}

#[inline(always)]
fn addr4(a: &[u8; 16]) -> [u8; 4] {
    [a[0], a[1], a[2], a[3]]
}

/// tc.bpf.c::force_intercept_destination
#[inline(always)]
fn force_intercept_destination(control: &TcControl, key: &TcAssignKey, shared: bool) -> bool {
    if key.family == AF_INET {
        if control.flags & F::FORCE_INTERCEPT_IPV4 == 0 {
            return false;
        }
        let a = addr4(&key.destination_addr);
        return if shared { tc_shared_force::force_ipv4(&a) } else { tc_local_force::force_ipv4(&a) };
    }
    if control.flags & F::FORCE_INTERCEPT_IPV6 == 0 {
        return false;
    }
    if shared {
        tc_shared_force::force_ipv6(&key.destination_addr)
    } else {
        tc_local_force::force_ipv6(&key.destination_addr)
    }
}

/// tc.bpf.c::bypass_destination
#[inline(always)]
fn bypass_destination(control: &TcControl, flow: &TcAssignKey, shared: bool) -> bool {
    if flow.family == AF_INET {
        let flag = if shared { F::SHARED_BYPASS_IPV4 } else { F::LOCAL_BYPASS_IPV4 };
        if control.flags & flag == 0 {
            return false;
        }
        let key = Ipv4LpmKey { prefixlen: 32, addr: addr4(&flow.destination_addr) };
        return if shared {
            !tc_shared_bypass_ipv4.lookup(&key).is_null()
        } else {
            !tc_local_bypass_ipv4.lookup(&key).is_null()
        };
    }
    let flag = if shared { F::SHARED_BYPASS_IPV6 } else { F::LOCAL_BYPASS_IPV6 };
    if control.flags & flag == 0 {
        return false;
    }
    let key = Ipv6LpmKey { prefixlen: 128, addr: flow.destination_addr };
    if shared {
        !tc_shared_bypass_ipv6.lookup(&key).is_null()
    } else {
        !tc_local_bypass_ipv6.lookup(&key).is_null()
    }
}

/// tc.bpf.c::source_address_excluded
#[inline(always)]
fn source_address_excluded(control: &TcControl, flow: &TcAssignKey) -> bool {
    if control.flags & F::EXCLUDE_SOURCE == 0 {
        return false;
    }
    if flow.family == AF_INET {
        let key = Ipv4LpmKey { prefixlen: 32, addr: addr4(&flow.source_addr) };
        return !tc_exclude_source_ipv4.lookup(&key).is_null();
    }
    let key = Ipv6LpmKey { prefixlen: 128, addr: flow.source_addr };
    !tc_exclude_source_ipv6.lookup(&key).is_null()
}

/// tc.bpf.c::source_address_included
#[inline(always)]
fn source_address_included(control: &TcControl, flow: &TcAssignKey) -> bool {
    if control.flags & F::INCLUDE_SOURCE == 0 {
        return false;
    }
    if flow.family == AF_INET {
        let key = Ipv4LpmKey { prefixlen: 32, addr: addr4(&flow.source_addr) };
        return !tc_include_source_ipv4.lookup(&key).is_null();
    }
    let key = Ipv6LpmKey { prefixlen: 128, addr: flow.source_addr };
    !tc_include_source_ipv6.lookup(&key).is_null()
}

/// tc.bpf.c::host_destination
#[inline(always)]
fn host_destination(control: &TcControl, flow: &TcAssignKey) -> bool {
    if flow.family == AF_INET {
        if control.flags & F::HOST_IPV4 == 0 {
            return false;
        }
        let key = TcIpv4Key { address: addr4(&flow.destination_addr) };
        return !tc_host_ipv4.lookup(&key).is_null();
    }
    if control.flags & F::HOST_IPV6 == 0 {
        return false;
    }
    let key = TcIpv6Key { address: flow.destination_addr };
    !tc_host_ipv6.lookup(&key).is_null()
}

/// tc.bpf.c::source_mac_excluded
#[inline(always)]
fn source_mac_excluded(control: &TcControl, source_mac: &[u8; 6]) -> bool {
    if control.flags & F::EXCLUDE_SOURCE_MAC == 0 {
        return false;
    }
    let key = TcMacKey { address: *source_mac, reserved: [0; 2] };
    !tc_exclude_source_mac.lookup(&key).is_null()
}

/// tc.bpf.c::source_mac_included
#[inline(always)]
fn source_mac_included(control: &TcControl, source_mac: &[u8; 6]) -> bool {
    if control.flags & F::INCLUDE_SOURCE_MAC == 0 {
        return false;
    }
    let key = TcMacKey { address: *source_mac, reserved: [0; 2] };
    !tc_include_source_mac.lookup(&key).is_null()
}

/// tc.bpf.c::shared_source_selected
#[inline(always)]
fn shared_source_selected(control: &TcControl, flow: &TcAssignKey, source_mac: &[u8; 6]) -> bool {
    if source_address_excluded(control, flow) || source_mac_excluded(control, source_mac) {
        return false;
    }
    if control.flags & F::SHARED_DEFAULT_BYPASS == 0 {
        return true;
    }
    source_address_included(control, flow) || source_mac_included(control, source_mac)
}

/// tc.bpf.c::local_decision
#[inline(always)]
fn local_decision(skb: Skb, control: &TcControl, key: &TcAssignKey, socket_metadata_value: u32) -> u8 {
    if force_intercept_destination(control, key, false) {
        return PORT_INTERCEPT;
    }
    let action = port_action(control, key, false);
    if (action & !PORT_AFTER_SELECTORS) == PORT_PASS {
        return PORT_PASS;
    }
    if action == PORT_INTERCEPT {
        return PORT_INTERCEPT;
    }
    if socket_metadata_value & SOCKET_METADATA_POLICY_BYPASS != 0 {
        return PORT_PASS;
    }
    if socket_metadata_value & SOCKET_METADATA_POLICY_INTERCEPT == 0 && uid_bypassed(skb, control) {
        return PORT_PASS;
    }
    if (action & !PORT_AFTER_SELECTORS) == PORT_INTERCEPT {
        return PORT_INTERCEPT;
    }
    if host_destination(control, key) {
        return PORT_PASS;
    }
    if bypass_destination(control, key, false) {
        return PORT_PASS;
    }
    if action == PORT_DROP_SELECTED {
        PORT_DROP_SELECTED
    } else {
        PORT_INTERCEPT
    }
}

/// tc.bpf.c::shared_decision
#[inline(always)]
fn shared_decision(control: &TcControl, key: &TcAssignKey, source_mac: &[u8; 6]) -> u8 {
    if force_intercept_destination(control, key, true) {
        return PORT_INTERCEPT;
    }
    let action = port_action(control, key, true);
    if (action & !PORT_AFTER_SELECTORS) == PORT_PASS {
        return PORT_PASS;
    }
    if action == PORT_INTERCEPT {
        return PORT_INTERCEPT;
    }
    if !shared_source_selected(control, key, source_mac) {
        return PORT_PASS;
    }
    if (action & !PORT_AFTER_SELECTORS) == PORT_INTERCEPT {
        return PORT_INTERCEPT;
    }
    if host_destination(control, key) {
        return PORT_PASS;
    }
    if bypass_destination(control, key, true) {
        return PORT_PASS;
    }
    if action == PORT_DROP_SELECTED {
        PORT_DROP_SELECTED
    } else {
        PORT_INTERCEPT
    }
}

/// A checked direct packet read of `T` at `data + offset` (`(void *)(p + 1) > data_end`).
#[inline(always)]
fn pkt<T>(data: usize, data_end: usize, offset: usize) -> Option<*const T> {
    let p = data + offset;
    if p + size_of::<T>() > data_end {
        return None;
    }
    Some(p as *const T)
}

#[inline(always)]
fn rd16(p: *const u8, off: usize) -> u16 {
    unsafe { read_unaligned(p.add(off).cast::<u16>()) }
}

#[inline(always)]
fn rd32(p: *const u8, off: usize) -> u32 {
    unsafe { read_unaligned(p.add(off).cast::<u32>()) }
}

#[inline(always)]
fn rd_mac(p: *const u8, off: usize) -> [u8; 6] {
    unsafe { read_unaligned(p.add(off).cast::<[u8; 6]>()) }
}

#[inline(always)]
fn rd_addr16(p: *const u8, off: usize) -> [u8; 16] {
    // Word moves: every caller copies between 4-byte aligned fields (copy_address).
    let w = unsafe { read_unaligned(p.add(off).cast::<[u32; 4]>()) };
    unsafe { core::mem::transmute::<[u32; 4], [u8; 16]>(w) }
}

/// tc.bpf.c::parse_ethernet
#[inline(always)]
fn parse_ethernet(data: usize, data_end: usize, protocol: &mut u16, l3_offset: &mut u32, source_mac: &mut [u8; 6]) -> bool {
    let Some(ethernet) = pkt::<[u8; ETH_HLEN]>(data, data_end, 0) else { return false };
    let e = ethernet.cast::<u8>();
    *protocol = network_order16(rd16(e, 12));
    *l3_offset = ETH_HLEN as u32;
    *source_mac = rd_mac(e, 6);
    let mut depth = 0;
    while depth < 2 {
        if *protocol != ETH_P_8021Q && *protocol != ETH_P_8021AD {
            break;
        }
        let Some(vlan) = pkt::<[u8; VLAN_HLEN]>(data, data_end, *l3_offset as usize) else { return false };
        *protocol = network_order16(rd16(vlan.cast(), 2));
        *l3_offset += VLAN_HLEN as u32;
        depth += 1;
    }
    true
}

/// `struct sb_tc_fragment`: 0 = whole, 1 = first, 2 = tail.
#[derive(Clone, Copy, Default)]
struct Fragment {
    id: u32,
    state: u32,
}

/// tc.bpf.c::tcp_flags: a header that cannot be read is reported as a SYN.
#[inline(always)]
fn tcp_flags(transport: usize, data_end: usize, protocol: u8) -> u8 {
    if protocol != TCP {
        return 0;
    }
    let flags = transport + TCP_FLAGS_OFFSET;
    if flags + 1 > data_end {
        return TCP_FLAG_SYN;
    }
    unsafe { *(flags as *const u8) }
}

#[inline(always)]
fn empty_key() -> TcAssignKey {
    TcAssignKey {
        family: 0,
        protocol: 0,
        source_port: 0,
        destination_port: 0,
        reserved: 0,
        interface_index: 0,
        source_addr: [0; 16],
        destination_addr: [0; 16],
    }
}

/// tc.bpf.c::fill_ipv4_key
#[inline(always)]
fn fill_ipv4_key(
    data: usize,
    data_end: usize,
    l3_offset: u32,
    control: &TcControl,
    key: &mut TcAssignKey,
    fragment: Option<&mut Fragment>,
    flags: Option<&mut u8>,
) -> i32 {
    let Some(ip) = pkt::<[u8; IPV4_HLEN]>(data, data_end, l3_offset as usize) else { return PARSE_PASS };
    let ip = ip.cast::<u8>();
    let vihl = unsafe { *ip };
    let ihl = vihl & 0x0f;
    let protocol = unsafe { *ip.add(9) };
    if (vihl >> 4) != 4 || ihl < 5 || !protocol_enabled(control, protocol) {
        return PARSE_PASS;
    }
    let fragment_offset = network_order16(rd16(ip, 6));
    let mut tail = false;
    if fragment_offset & (IPV4_FRAGMENT_OFFSET_MASK | IPV4_FRAGMENT_MORE) != 0 {
        let Some(fragment) = fragment else { return PARSE_FRAGMENT };
        fragment.id = network_order16(rd16(ip, 4)) as u32;
        fragment.state = if fragment_offset & IPV4_FRAGMENT_OFFSET_MASK != 0 { 2 } else { 1 };
        tail = fragment.state == 2;
    }
    let header_length = (ihl as usize) * 4;
    let ports = ip as usize + header_length;
    let (mut source_port, mut destination_port) = (0u16, 0u16);
    if !tail {
        if ports + 4 > data_end {
            return PARSE_PASS;
        }
        source_port = network_order16(rd16(ports as *const u8, 0));
        destination_port = network_order16(rd16(ports as *const u8, 2));
    }
    if service_port(protocol, source_port, destination_port) {
        return PARSE_PASS;
    }
    let destination = rd32(ip, 16).to_ne_bytes();
    if ipv4_safety_bypass(&destination) {
        return PARSE_PASS;
    }
    if let Some(flags) = flags {
        *flags = tcp_flags(ports, data_end, protocol);
    }
    *key = empty_key();
    key.family = AF_INET;
    key.protocol = protocol;
    key.source_port = source_port;
    key.destination_port = destination_port;
    let s = rd32(ip, 12).to_ne_bytes();
    key.source_addr[..4].copy_from_slice(&s);
    key.destination_addr[..4].copy_from_slice(&destination);
    PARSE_FLOW
}

/// tc.bpf.c::fill_ipv6_key
#[inline(always)]
fn fill_ipv6_key(
    data: usize,
    data_end: usize,
    l3_offset: u32,
    control: &TcControl,
    key: &mut TcAssignKey,
    mut fragment_info: Option<&mut Fragment>,
    flags: Option<&mut u8>,
) -> i32 {
    let Some(ip) = pkt::<[u8; IPV6_HLEN]>(data, data_end, l3_offset as usize) else { return PARSE_PASS };
    let ip = ip.cast::<u8>();
    if (network_order32(rd32(ip, 0)) >> 28) != 6 {
        return PARSE_PASS;
    }
    let mut protocol = unsafe { *ip.add(6) };
    let mut transport_offset = l3_offset as usize + IPV6_HLEN;
    let mut tail = false;
    let mut depth = 0;
    while depth < 4 {
        depth += 1;
        if protocol == IPPROTO_FRAGMENT {
            let Some(fragment) = pkt::<[u8; 8]>(data, data_end, transport_offset) else { return PARSE_PASS };
            let fragment = fragment.cast::<u8>();
            let offset_flags = network_order16(rd16(fragment, 2));
            let next_header = unsafe { *fragment };
            if offset_flags & (IPV6_FRAGMENT_OFFSET_MASK | IPV6_FRAGMENT_MORE) != 0 {
                let Some(info) = fragment_info.as_deref_mut() else { return PARSE_FRAGMENT };
                if !protocol_enabled(control, next_header) {
                    return PARSE_FRAGMENT;
                }
                info.id = network_order32(rd32(fragment, 4));
                info.state = if offset_flags & IPV6_FRAGMENT_OFFSET_MASK != 0 { 2 } else { 1 };
                tail = info.state == 2;
            }
            protocol = next_header;
            transport_offset += 8;
            continue;
        }
        if protocol != IPPROTO_HOPOPTS && protocol != IPPROTO_ROUTING && protocol != IPPROTO_DSTOPTS && protocol != IPPROTO_AH {
            break;
        }
        let Some(extension) = pkt::<[u8; 2]>(data, data_end, transport_offset) else { return PARSE_PASS };
        let extension = extension.cast::<u8>();
        let length = unsafe { *extension.add(1) } as usize;
        let extension_length = if protocol == IPPROTO_AH { (length + 2) * 4 } else { (length + 1) * 8 };
        if extension_length < 8 || data + transport_offset + extension_length > data_end {
            return PARSE_PASS;
        }
        protocol = unsafe { *extension };
        transport_offset += extension_length;
    }
    if !protocol_enabled(control, protocol) {
        return PARSE_PASS;
    }
    let ports = data + transport_offset;
    let (mut source_port, mut destination_port) = (0u16, 0u16);
    if !tail {
        if ports + 4 > data_end {
            return PARSE_PASS;
        }
        source_port = network_order16(rd16(ports as *const u8, 0));
        destination_port = network_order16(rd16(ports as *const u8, 2));
    }
    let destination = rd_addr16(ip, 24);
    if service_port(protocol, source_port, destination_port) || ipv6_safety_bypass(&destination) {
        return PARSE_PASS;
    }
    if let Some(flags) = flags {
        *flags = tcp_flags(ports, data_end, protocol);
    }
    *key = empty_key();
    key.family = AF_INET6;
    key.protocol = protocol;
    key.source_port = source_port;
    key.destination_port = destination_port;
    key.source_addr = rd_addr16(ip, 8);
    key.destination_addr = destination;
    PARSE_FLOW
}

/// tc.bpf.c::pull_headers
#[inline(always)]
fn pull_headers(skb: Skb, mut length: u32) {
    let available = skb.len();
    if available < length {
        length = available;
    }
    if skb.data() + length as usize <= skb.data_end() {
        return;
    }
    let _ = unsafe { h::bpf_skb_pull_data(skb.0, length) };
}

/// tc.bpf.c::parse_flow
#[inline(always)]
fn parse_flow(
    skb: Skb,
    control: &TcControl,
    ipv6_flag: u32,
    ethernet: bool,
    pull: bool,
    key: &mut TcAssignKey,
    source_mac: &mut [u8; 6],
    flags: Option<&mut u8>,
) -> i32 {
    if pull {
        pull_headers(skb, if ethernet { PULL_LENGTH_ETHERNET } else { PULL_LENGTH_RAW_IP });
    }
    let data = skb.data();
    let data_end = skb.data_end();
    let mut ether_type = 0u16;
    let mut l3_offset = 0u32;
    if ethernet {
        if !parse_ethernet(data, data_end, &mut ether_type, &mut l3_offset, source_mac) {
            return PARSE_PASS;
        }
    } else {
        ether_type = network_order16(skb.protocol() as u16);
        l3_offset = 0;
        *source_mac = [0; 6];
    }
    if ether_type == ETH_P_IP && control.flags & F::IPV4 != 0 {
        return fill_ipv4_key(data, data_end, l3_offset, control, key, None, flags);
    }
    if ether_type == ETH_P_IPV6 && control.flags & ipv6_flag != 0 {
        return fill_ipv6_key(data, data_end, l3_offset, control, key, None, flags);
    }
    PARSE_PASS
}

/// [`parse_flow`] results for the local / shared classifiers.
#[repr(C)]
struct ParsedFlow {
    key: TcAssignKey,
    source_mac: [u8; 6],
    flags: u8,
}

const PARSE_ETHERNET: u32 = 1;
const PARSE_PULL: u32 = 2;

/// [`parse_flow`] out of line for the local / shared classifiers (divergence from tc.bpf.c,
/// where parse_flow is INLINE): inlined, its scratch sits in the frame that also calls the
/// NOINLINE prepare_isolated, and the aya build's combined stack (240 + 304 = 544 bytes)
/// exceeds the verifier's 512. BPF calls take at most five arguments, hence the struct and
/// the packed mode bits.
#[inline(never)]
fn parse_flow_isolated(skb: Skb, control: &TcControl, ipv6_flag: u32, mode: u32, out: &mut ParsedFlow) -> i32 {
    parse_flow(
        skb,
        control,
        ipv6_flag,
        mode & PARSE_ETHERNET != 0,
        mode & PARSE_PULL != 0,
        &mut out.key,
        &mut out.source_mac,
        Some(&mut out.flags),
    )
}

/// tc.bpf.c::parse_pass
#[inline(always)]
fn parse_pass(parsed: i32, fragment_stat: u32) -> i32 {
    if parsed == PARSE_FRAGMENT {
        increment_stat(fragment_stat);
    }
    TC_ACT_UNSPEC
}

/// `struct bpf_sock_tuple` (ipv4 / ipv6 arms).
#[repr(C)]
#[derive(Clone, Copy)]
struct Tuple4 {
    saddr: u32,
    daddr: u32,
    sport: u16,
    dport: u16,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct Tuple6 {
    saddr: [u32; 4],
    daddr: [u32; 4],
    sport: u16,
    dport: u16,
}
#[repr(C)]
union SockTuple {
    ipv4: Tuple4,
    ipv6: Tuple6,
}

#[inline(always)]
fn word4(a: &[u8; 16]) -> u32 {
    u32::from_ne_bytes([a[0], a[1], a[2], a[3]])
}

#[inline(always)]
fn words(a: &[u8; 16]) -> [u32; 4] {
    unsafe { core::mem::transmute::<[u8; 16], [u32; 4]>(*a) }
}

/// The tuple of `key` with `dport` as the destination port, and its size.
#[inline(always)]
fn tuple_for(key: &TcAssignKey, dport: u16) -> (SockTuple, u32) {
    let mut tuple = SockTuple { ipv6: Tuple6 { saddr: [0; 4], daddr: [0; 4], sport: 0, dport: 0 } };
    if key.family == AF_INET {
        tuple.ipv4 = Tuple4 {
            saddr: word4(&key.source_addr),
            daddr: word4(&key.destination_addr),
            sport: network_order16(key.source_port),
            dport: network_order16(dport),
        };
        (tuple, size_of::<Tuple4>() as u32)
    } else {
        tuple.ipv6 = Tuple6 {
            saddr: words(&key.source_addr),
            daddr: words(&key.destination_addr),
            sport: network_order16(key.source_port),
            dport: network_order16(dport),
        };
        (tuple, size_of::<Tuple6>() as u32)
    }
}

#[inline(always)]
fn set_dport(tuple: &mut SockTuple, family: u8, dport: u16) {
    if family == AF_INET {
        tuple.ipv4.dport = network_order16(dport);
    } else {
        tuple.ipv6.dport = network_order16(dport);
    }
}

#[inline(always)]
fn skc_lookup_tcp(skb: Skb, tuple: &mut SockTuple, size: u32) -> *mut bpf_sock {
    unsafe { h::bpf_skc_lookup_tcp(skb.as_void(), (tuple as *mut SockTuple).cast(), size, BPF_F_CURRENT_NETNS, 0) }
        .cast()
}

#[inline(always)]
fn sk_lookup_udp(skb: Skb, tuple: &mut SockTuple, size: u32) -> *mut bpf_sock {
    unsafe { h::bpf_sk_lookup_udp(skb.as_void(), (tuple as *mut SockTuple).cast(), size, BPF_F_CURRENT_NETNS, 0) }
        .cast()
}

#[inline(always)]
fn sk_release(socket: *mut bpf_sock) {
    unsafe { h::bpf_sk_release(socket.cast()) };
}

#[inline(always)]
fn sock_state(socket: *mut bpf_sock) -> u32 {
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*socket).state)) }
}

/// tc.bpf.c::lookup_tcp_socket
#[inline(never)]
fn lookup_tcp_socket(skb: Skb, control: &TcControl, key: &TcAssignKey) -> *mut bpf_sock {
    let (mut tuple, size) = tuple_for(key, key.destination_port);
    let socket = skc_lookup_tcp(skb, &mut tuple, size);
    if !socket.is_null() && sock_state(socket) != BPF_TCP_LISTEN {
        return socket;
    }
    if !socket.is_null() {
        sk_release(socket);
    }
    let listener = if key.family == AF_INET { LISTENER_TCP4 } else { LISTENER_TCP6 };
    let registered = tc_listener_sockets.lookup(&listener).cast::<bpf_sock>();
    if !registered.is_null() {
        return registered;
    }
    // A SOCKMAP holds only plain TCP sockets, so an MPTCP listener is not
    // registered. Find its TCP subflow listener by port (wildcard bind).
    set_dport(&mut tuple, key.family, control.listener_port);
    skc_lookup_tcp(skb, &mut tuple, size)
}

/// tc.bpf.c::lookup_tcp_socket_legacy
#[inline(never)]
fn lookup_tcp_socket_legacy(skb: Skb, control: &TcControl, key: &TcAssignKey) -> *mut bpf_sock {
    let (mut tuple, size) = tuple_for(key, key.destination_port);
    let socket = skc_lookup_tcp(skb, &mut tuple, size);
    if !socket.is_null() && sock_state(socket) != BPF_TCP_LISTEN {
        return socket;
    }
    if !socket.is_null() {
        sk_release(socket);
    }
    // The legacy path has no SOCKMAP. Query the transparent listener port.
    set_dport(&mut tuple, key.family, control.listener_port);
    skc_lookup_tcp(skb, &mut tuple, size)
}

/// tc.bpf.c::lookup_udp_socket
#[inline(never)]
fn lookup_udp_socket(skb: Skb, control: &TcControl, key: &TcAssignKey) -> *mut bpf_sock {
    // A registered UDP listener avoids the per-datagram sk_lookup helper.
    let listener = if key.family == AF_INET { LISTENER_UDP4 } else { LISTENER_UDP6 };
    let registered = tc_listener_sockets.lookup(&listener).cast::<bpf_sock>();
    if !registered.is_null() {
        return registered;
    }
    let (mut tuple, size) = tuple_for(key, control.listener_port);
    sk_lookup_udp(skb, &mut tuple, size)
}

/// tc.bpf.c::lookup_udp_socket_direct: never references tc_listener_sockets.
#[inline(never)]
fn lookup_udp_socket_direct(skb: Skb, control: &TcControl, key: &TcAssignKey) -> *mut bpf_sock {
    let (mut tuple, size) = tuple_for(key, control.listener_port);
    sk_lookup_udp(skb, &mut tuple, size)
}

/// tc.bpf.c::sing_ebpf_sk_lookup_udp
#[unsafe(no_mangle)]
#[unsafe(link_section = "sk_lookup")]
pub extern "C" fn sing_ebpf_sk_lookup_udp(ctx: *mut bpf_sk_lookup) -> u32 {
    use core::ptr::{addr_of, read_volatile};
    let protocol = unsafe { read_volatile(addr_of!((*ctx).protocol)) };
    if protocol != UDP as u32 {
        return SK_PASS;
    }
    let control = load_control();
    if control.is_null() || unsafe { (*control).enabled } == 0 {
        return SK_PASS;
    }
    let control = unsafe { &*control };
    let family = unsafe { read_volatile(addr_of!((*ctx).family)) };
    let mut flow = empty_key();
    flow.protocol = UDP;
    let remote_port = unsafe { read_volatile(addr_of!((*ctx).remote_port)) };
    let local_port = unsafe { read_volatile(addr_of!((*ctx).local_port)) };
    if family == AF_INET as u32 {
        flow.family = AF_INET;
        let r = unsafe { read_volatile(addr_of!((*ctx).remote_ip4)) }.to_ne_bytes();
        let l = unsafe { read_volatile(addr_of!((*ctx).local_ip4)) }.to_ne_bytes();
        flow.source_addr[..4].copy_from_slice(&r);
        flow.destination_addr[..4].copy_from_slice(&l);
    } else if family == AF_INET6 as u32 {
        flow.family = AF_INET6;
        let mut r = [0u32; 4];
        let mut l = [0u32; 4];
        let mut i = 0;
        while i < 4 {
            r[i] = unsafe { read_volatile(addr_of!((*ctx).remote_ip6[i])) };
            l[i] = unsafe { read_volatile(addr_of!((*ctx).local_ip6[i])) };
            i += 1;
        }
        flow.source_addr = unsafe { core::mem::transmute::<[u32; 4], [u8; 16]>(r) };
        flow.destination_addr = unsafe { core::mem::transmute::<[u32; 4], [u8; 16]>(l) };
    } else {
        return SK_PASS;
    }
    flow.source_port = network_order16(remote_port);
    flow.destination_port = local_port as u16;
    flow.interface_index = 0;
    let published = tc_udp_lookup.lookup(&flow);
    if published.is_null() || unsafe { (*published).network_generation } != control.network_generation {
        return SK_PASS;
    }
    let listener = if family == AF_INET as u32 { LISTENER_UDP4 } else { LISTENER_UDP6 };
    let socket = tc_listener_sockets.lookup(&listener).cast::<bpf_sock>();
    if socket.is_null() {
        increment_stat(S::SOCKET_LOOKUP_FAILURE);
        return SK_DROP;
    }
    let result = unsafe { h::bpf_sk_assign(ctx.cast(), socket.cast(), 0) };
    sk_release(socket);
    if result != 0 {
        increment_stat(S::SK_ASSIGN_FAILURE);
        return SK_DROP;
    }
    SK_PASS
}

/// tc.bpf.c::source_mac_equal
#[inline(always)]
fn source_mac_equal(left: &[u8; 6], right: &[u8; 6]) -> bool {
    let ll = u32::from_ne_bytes([left[0], left[1], left[2], left[3]]);
    let rl = u32::from_ne_bytes([right[0], right[1], right[2], right[3]]);
    let lh = u16::from_ne_bytes([left[4], left[5]]);
    let rh = u16::from_ne_bytes([right[4], right[5]]);
    ll == rl && lh == rh
}

// ---- tc_isolation.h ----

/// tc_isolation.h::refresh_tc_activity
#[inline(always)]
fn refresh_tc_activity(last_seen: &mut u64, now: u64) {
    if now > *last_seen && now - *last_seen >= ACTIVITY_REFRESH_NS {
        *last_seen = now;
    }
}

/// tc_isolation.h::reverse_flow
#[inline(always)]
fn reverse_flow(flow: &TcAssignKey) -> TcAssignKey {
    let mut reverse = *flow;
    reverse.source_port = flow.destination_port;
    reverse.destination_port = flow.source_port;
    reverse.source_addr = flow.destination_addr;
    reverse.destination_addr = flow.source_addr;
    reverse
}

/// tc_isolation.h::same_return_owner
#[inline(always)]
fn same_return_owner(left: &TcReturnValue, right: &TcReturnValue) -> bool {
    left.ifindex == right.ifindex
        && left.flags == right.flags
        && (left.network_generation & RETURN_NETWORK_MASK) == (right.network_generation & RETURN_NETWORK_MASK)
        && source_mac_equal(&left.source_mac, &right.source_mac)
        && source_mac_equal(&left.destination_mac, &right.destination_mac)
}

/// tc_isolation.h::assignment_record: only TCP setup packets record the assignment.
#[inline(always)]
fn assignment_record(flow: &TcAssignKey, tcp_flag_byte: u8) -> u32 {
    if flow.protocol != TCP || tcp_flag_byte & TCP_FLAG_SYN != 0 {
        REDIRECT_RECORD
    } else {
        0
    }
}

/// tc_isolation.h::deliver_isolated
#[inline(always)]
fn deliver_isolated(skb: Skb, control: &TcControl, ethernet: bool, udp_lookup: bool) -> i32 {
    if ethernet {
        if unsafe { h::bpf_skb_store_bytes(skb.0, 0, control.delivery_mac.as_ptr().cast(), 6, 0) } != 0 {
            return TC_ACT_SHOT;
        }
    } else {
        let mut header = [0u8; ETH_HLEN];
        let m = control.delivery_mac;
        header[0] = m[0];
        header[1] = m[1];
        header[2] = m[2];
        header[3] = m[3];
        header[4] = m[4];
        header[5] = m[5];
        let protocol = (skb.protocol() as u16).to_ne_bytes();
        header[12] = protocol[0];
        header[13] = protocol[1];
        if unsafe { h::bpf_skb_change_head(skb.0, ETH_HLEN as u32, 0) } != 0
            || unsafe { h::bpf_skb_store_bytes(skb.0, 0, header.as_ptr().cast(), ETH_HLEN as u32, 0) } != 0
        {
            return TC_ACT_SHOT;
        }
    }
    skb.set_cb(0, DELIVERY_MAGIC);
    skb.set_cb(1, if udp_lookup { DELIVERY_UDP_LOOKUP } else { 0 });
    TC_ACT_REDIRECT
}

/// The steady-state / unchanged-owner comparison of prepare_isolated.
#[inline(always)]
fn same_assignment(previous: &TcAssignValue, cookie: u64, ifindex: u32, path: u8, source_mac_valid: u8, network_generation: u32, mac: &[u8; 6]) -> bool {
    previous.socket_cookie == cookie
        && previous.ifindex == ifindex
        && (previous.path & !PATH_NO_MIRROR) == path
        && previous.source_mac_valid == source_mac_valid
        && previous.network_generation == network_generation
        && source_mac_equal(&previous.source_mac, mac)
}

/// tc_isolation.h::prepare_isolated: publish state and prepare the frame before the caller
/// chooses the redirect helper.
#[inline(never)]
fn prepare_isolated(skb: Skb, control: &TcControl, flow: &TcAssignKey, cookie: u64, flags: u32) -> i32 {
    let record = flags & REDIRECT_RECORD != 0;
    let flags = flags & !REDIRECT_RECORD;
    let ethernet = flags & RETURN_ETHERNET != 0;
    let path = (flags & 0xff) as u8;
    let now = ktime_get_ns();
    let mut value = TcReturnValue {
        last_seen_ns: now,
        generation: now,
        ifindex: skb.ifindex(),
        flags,
        source_mac: [0; 6],
        destination_mac: [0; 6],
        network_generation: control.network_generation & RETURN_NETWORK_MASK,
    };
    if ethernet {
        let Some(header) = pkt::<[u8; ETH_HLEN]>(skb.data(), skb.data_end(), 0) else { return TC_ACT_SHOT };
        value.source_mac = rd_mac(header.cast(), 0);
        value.destination_mac = rd_mac(header.cast(), 6);
    }
    let source_mac_valid = (ethernet && path == PATH_SHARED) as u8;
    let mut previous: *mut TcAssignValue = core::ptr::null_mut();
    if record {
        previous = tc_assignment.lookup(flow);
        // Steady fast path: while the current incarnation's stamp is less than a refresh
        // interval old, its return route exists, belongs to this owner and is fresh.
        if !previous.is_null() {
            let p = unsafe { &*previous };
            if same_assignment(p, cookie, value.ifindex, path, source_mac_valid, control.network_generation, &value.destination_mac)
                && (now <= p.last_seen_ns || now - p.last_seen_ns < ACTIVITY_REFRESH_NS)
            {
                return deliver_isolated(skb, control, ethernet, flow.protocol == UDP && p.path & PATH_NO_MIRROR == 0);
            }
        }
    }
    let reverse = reverse_flow(flow);
    let mut existing = tc_return.lookup(&reverse);
    // Never overwrite a live route of the current network generation blindly.
    if !existing.is_null() && unsafe { (*existing).network_generation } != value.network_generation {
        if tc_return.update(&reverse, &value, BPF_ANY) != 0 {
            existing = core::ptr::null_mut();
        } else {
            existing = tc_return.lookup(&reverse);
        }
    }
    if existing.is_null() {
        // Another CPU may publish this flow concurrently. Never overwrite a different publisher.
        tc_return.update(&reverse, &value, BPF_NOEXIST);
        existing = tc_return.lookup(&reverse);
    }
    if existing.is_null() {
        increment_stat(S::RETURN_UPDATE_FAILURE);
        return TC_ACT_SHOT;
    }
    let existing = unsafe { &mut *existing };
    if !same_return_owner(existing, &value) {
        increment_stat(S::RETURN_CONFLICT);
        return TC_ACT_SHOT;
    }
    refresh_tc_activity(&mut existing.last_seen_ns, now);

    if !record {
        return deliver_isolated(skb, control, ethernet, false);
    }

    let mut assignment = TcAssignValue {
        socket_cookie: cookie,
        last_seen_ns: now,
        generation: next_assignment_generation(previous, now),
        ifindex: value.ifindex,
        source_mac: value.destination_mac,
        path,
        source_mac_valid,
        network_generation: control.network_generation,
    };
    let udp_flow = flow.protocol == UDP;
    // A released record never matches: its network generation carries the release bit.
    if !previous.is_null() {
        let p = unsafe { &mut *previous };
        if same_assignment(p, cookie, value.ifindex, path, assignment.source_mac_valid, assignment.network_generation, &assignment.source_mac) {
            // Keep the original publication mode for this incarnation.
            if now > p.last_seen_ns && now - p.last_seen_ns >= ACTIVITY_REFRESH_NS {
                p.last_seen_ns = now;
                let retiring = tc_assignment_claim.lookup(flow);
                if !retiring.is_null() && unsafe { (*retiring).state } == ASSIGNMENT_CLAIM_RETIRE {
                    return deliver_isolated(skb, control, ethernet, false);
                }
            }
            return deliver_isolated(skb, control, ethernet, udp_flow && p.path & PATH_NO_MIRROR == 0);
        }
    }
    let claim = TcAssignmentClaim {
        socket_cookie: cookie,
        generation: assignment.generation,
        state: ASSIGNMENT_CLAIM_PUBLISH,
        reserved: 0,
    };
    let mut claimed = false;
    let mut existing_claim = tc_assignment_claim.lookup(flow);
    if existing_claim.is_null() {
        claimed = tc_assignment_claim.update(flow, &claim, BPF_NOEXIST) == 0;
        if !claimed {
            existing_claim = tc_assignment_claim.lookup(flow);
        }
    }
    if !claimed {
        // Another owner holds the tuple. Only a different socket racing for the tuple is a
        // conflict; otherwise deliver through the TC listener lookup.
        if !existing_claim.is_null() {
            let c = unsafe { &*existing_claim };
            if c.state == ASSIGNMENT_CLAIM_PUBLISH && c.socket_cookie != cookie {
                increment_stat(S::ASSIGNMENT_UPDATE_FAILURE);
                return TC_ACT_SHOT;
            }
        }
        return deliver_isolated(skb, control, ethernet, false);
    }
    // The publication claim fences the tuple before its UDP mirror is changed.
    let mirror = udp_flow && control.flags & F::PRIVATE_LOOKUP == 0;
    if udp_flow && !mirror {
        assignment.path |= PATH_NO_MIRROR;
    }
    let previous_mirror = udp_flow && !previous.is_null() && unsafe { (*previous).path } & PATH_NO_MIRROR == 0;
    let mut lookup_key = *flow;
    lookup_key.interface_index = 0;
    if mirror && tc_udp_lookup.update(&lookup_key, &assignment, BPF_ANY) != 0 {
        tc_assignment_claim.delete(flow);
        increment_stat(S::ASSIGNMENT_UPDATE_FAILURE);
        return deliver_isolated(skb, control, ethernet, false);
    }
    if tc_assignment.update(flow, &assignment, BPF_ANY) != 0 {
        if mirror {
            if previous_mirror && !previous.is_null() {
                tc_udp_lookup.update(&lookup_key, unsafe { &*previous }, BPF_ANY);
            } else {
                tc_udp_lookup.delete(&lookup_key);
            }
        }
        tc_assignment_claim.delete(flow);
        increment_stat(S::ASSIGNMENT_UPDATE_FAILURE);
        return TC_ACT_SHOT;
    }
    if !mirror && previous_mirror {
        tc_udp_lookup.delete(&lookup_key);
    }
    tc_assignment_claim.delete(flow);
    deliver_isolated(skb, control, ethernet, mirror)
}

/// tc_isolation.h::set_packet_host
#[inline(always)]
fn set_packet_host(skb: Skb) -> bool {
    skb.pkt_type() == 0 || unsafe { h::bpf_skb_change_type(skb.0, 0) } == 0
}

/// tc_isolation.h::isolated_delivery
#[inline(always)]
fn isolated_delivery(skb: Skb, legacy: bool, udp_only: bool, defer_udp_lookup: bool, use_sockmap: bool) -> i32 {
    let control = load_control();
    if control.is_null() || unsafe { (*control).enabled } == 0 || skb.cb(0) != DELIVERY_MAGIC {
        return TC_ACT_SHOT;
    }
    let control = unsafe { &*control };
    let udp_lookup = defer_udp_lookup && skb.cb(1) == DELIVERY_UDP_LOOKUP;
    skb.set_cb(0, 0);
    skb.set_cb(1, 0);
    if udp_lookup {
        // Only a UDP flow whose mirror the selecting program published sets this marker;
        // socket selection then runs at the private namespace's SK_LOOKUP hook.
        if !set_packet_host(skb) {
            return TC_ACT_SHOT;
        }
        skb.set_mark(control.routing_mark);
        return TC_ACT_OK;
    }
    let mut flow = empty_key();
    let mut mac = [0u8; 6];
    if parse_flow(skb, control, F::LOCAL_IPV6 | F::SHARED_IPV6, true, false, &mut flow, &mut mac, None) != PARSE_FLOW {
        return TC_ACT_SHOT;
    }
    let socket = if !udp_only && flow.protocol == TCP {
        if legacy {
            lookup_tcp_socket_legacy(skb, control, &flow)
        } else {
            lookup_tcp_socket(skb, control, &flow)
        }
    } else {
        // Lookup the private UDP listener at loopback, not at the original remote address.
        flow.destination_addr = [0; 16];
        if flow.family == AF_INET {
            flow.destination_addr[0] = 127;
            flow.destination_addr[3] = 1;
        } else {
            flow.destination_addr[15] = 1;
        }
        if use_sockmap {
            lookup_udp_socket(skb, control, &flow)
        } else {
            lookup_udp_socket_direct(skb, control, &flow)
        }
    };
    if socket.is_null() {
        increment_stat(S::SOCKET_LOOKUP_FAILURE);
        return TC_ACT_SHOT;
    }
    let result = unsafe { h::bpf_sk_assign(skb.as_void(), socket.cast(), 0) };
    sk_release(socket);
    if result != 0 {
        increment_stat(S::SK_ASSIGN_FAILURE);
        return TC_ACT_SHOT;
    }
    if !set_packet_host(skb) {
        return TC_ACT_SHOT;
    }
    skb.set_mark(control.routing_mark);
    TC_ACT_OK
}

macro_rules! classifier {
    ($section:literal, $name:ident, |$s:ident| $body:expr) => {
        #[unsafe(no_mangle)]
        #[unsafe(link_section = $section)]
        pub extern "C" fn $name(skb: *mut aya_ebpf::bindings::__sk_buff) -> i32 {
            let $s = Skb(skb);
            $body
        }
    };
}

classifier!("classifier/isolated_delivery", sing_ebpf_tc_isolated_delivery, |s| isolated_delivery(s, false, false, false, true));
classifier!("classifier/isolated_delivery_legacy", sing_ebpf_tc_isolated_delivery_legacy, |s| isolated_delivery(s, true, false, false, true));
classifier!("classifier/isolated_delivery_udp", sing_ebpf_tc_isolated_delivery_udp, |s| isolated_delivery(s, true, true, false, true));
classifier!("classifier/isolated_delivery_sk_lookup", sing_ebpf_tc_isolated_delivery_sk_lookup, |s| isolated_delivery(s, false, false, true, true));
classifier!("classifier/isolated_delivery_sk_lookup_udp", sing_ebpf_tc_isolated_delivery_sk_lookup_udp, |s| isolated_delivery(s, true, true, true, true));
classifier!("classifier/isolated_delivery_direct", sing_ebpf_tc_isolated_delivery_direct, |s| isolated_delivery(s, true, false, false, false));
classifier!("classifier/isolated_delivery_udp_direct", sing_ebpf_tc_isolated_delivery_udp_direct, |s| isolated_delivery(s, true, true, false, false));

// Native netkit runs before the packet crosses the namespace boundary; socket assignment waits
// for the peer namespace's SK_LOOKUP. Only the selecting programs set the magic.
classifier!("classifier/isolated_netkit_delivery", sing_ebpf_netkit_delivery, |skb| {
    let control = load_control();
    if control.is_null() || unsafe { (*control).enabled } == 0 || skb.cb(0) != DELIVERY_MAGIC {
        return TC_ACT_SHOT;
    }
    skb.set_cb(0, 0);
    skb.set_cb(1, 0);
    if !set_packet_host(skb) {
        return TC_ACT_SHOT;
    }
    skb.set_mark(unsafe { (*control).routing_mark });
    TC_ACT_OK
});

/// tc_isolation.h::isolated_return
#[inline(always)]
fn isolated_return(skb: Skb, reserve_headroom: bool) -> i32 {
    let control = load_control();
    if control.is_null() || unsafe { (*control).enabled } == 0 {
        return TC_ACT_SHOT;
    }
    let control = unsafe { &*control };
    let mut flow = empty_key();
    let mut mac = [0u8; 6];
    let mut fragment = Fragment::default();
    let data = skb.data();
    let end = skb.data_end();
    let mut protocol = 0u16;
    let mut offset = 0u32;
    if !parse_ethernet(data, end, &mut protocol, &mut offset, &mut mac) {
        return TC_ACT_SHOT;
    }
    if protocol == ETH_P_IP {
        if fill_ipv4_key(data, end, offset, control, &mut flow, Some(&mut fragment), None) != PARSE_FLOW {
            return TC_ACT_SHOT;
        }
    } else if protocol == ETH_P_IPV6 {
        if fill_ipv6_key(data, end, offset, control, &mut flow, Some(&mut fragment), None) != PARSE_FLOW {
            return TC_ACT_SHOT;
        }
    } else {
        return TC_ACT_SHOT;
    }
    // Only fragments use the fragment key.
    let now = ktime_get_ns();
    let entry = if fragment.state == 2 {
        let mut fragment_key = flow;
        fragment_key.source_port = 0;
        fragment_key.destination_port = 0;
        fragment_key.interface_index = fragment.id;
        let entry = tc_return_frag.lookup(&fragment_key);
        if entry.is_null() {
            increment_stat(S::RETURN_FRAGMENT_MISSING);
            return TC_ACT_SHOT;
        }
        if now.wrapping_sub(unsafe { (*entry).last_seen_ns }) > 2_000_000_000 {
            increment_stat(S::RETURN_FRAGMENT_EXPIRED);
            return TC_ACT_SHOT;
        }
        entry
    } else {
        let entry = tc_return.lookup(&flow);
        if entry.is_null() {
            increment_stat(S::RETURN_FLOW_MISSING);
            return TC_ACT_SHOT;
        }
        entry
    };
    let entry = unsafe { &mut *entry };
    if (entry.network_generation & RETURN_NETWORK_MASK) != (control.network_generation & RETURN_NETWORK_MASK) {
        increment_stat(S::RETURN_GENERATION_MISMATCH);
        return TC_ACT_SHOT;
    }
    if fragment.state != 2 {
        refresh_tc_activity(&mut entry.last_seen_ns, now);
    }
    if fragment.state == 1 {
        let mut cached = *entry;
        cached.last_seen_ns = now;
        let mut fragment_key = flow;
        fragment_key.source_port = 0;
        fragment_key.destination_port = 0;
        fragment_key.interface_index = fragment.id;
        if tc_return_frag.update(&fragment_key, &cached, BPF_ANY) != 0 {
            increment_stat(S::RETURN_UPDATE_FAILURE);
            return TC_ACT_SHOT;
        }
    }
    // Read the route once: the entry stays valid under RCU.
    let flags = entry.flags;
    let ifindex = entry.ifindex;
    if flags & RETURN_ETHERNET != 0 {
        // Destination and source MAC are adjacent: rewrite both in one store.
        let d = entry.destination_mac;
        let s = entry.source_mac;
        let addresses = [d[0], d[1], d[2], d[3], d[4], d[5], s[0], s[1], s[2], s[3], s[4], s[5]];
        if unsafe { h::bpf_skb_store_bytes(skb.0, 0, addresses.as_ptr().cast(), 12, 0) } != 0 {
            return TC_ACT_SHOT;
        }
    }
    if !set_packet_host(skb) {
        return TC_ACT_SHOT;
    }
    skb.set_mark(0);
    // bpf_redirect skips the stack's skb_cow_head(); Broadcom DHD stalls its AC_BE flow ring
    // on veth replies without room for its msgbuf header. Grow then shrink to reserve it.
    if reserve_headroom
        && (flags & 0xff) as u8 == PATH_SHARED
        && unsafe {
            h::bpf_skb_adjust_room(skb.0, SHARED_RETURN_HEADROOM as i32, BPF_ADJ_ROOM_NET, BPF_F_ADJ_ROOM_FIXED_GSO as u64)
        } == 0
        && unsafe {
            h::bpf_skb_adjust_room(skb.0, -(SHARED_RETURN_HEADROOM as i32), BPF_ADJ_ROOM_NET, BPF_F_ADJ_ROOM_FIXED_GSO as u64)
        } != 0
    {
        return TC_ACT_SHOT;
    }
    let redirect_flags = if (flags & 0xff) as u8 == PATH_DELIVERY { BPF_F_INGRESS as u64 } else { 0 };
    unsafe { h::bpf_redirect(ifindex, redirect_flags) as i32 }
}

classifier!("classifier/isolated_return", sing_ebpf_tc_isolated_return, |s| isolated_return(s, true));
// Only for a netkit pair with verified device headroom in the integration matrix.
classifier!("classifier/netkit_reserved_return", sing_ebpf_netkit_reserved_return, |s| isolated_return(s, false));

// ---- tc.bpf.c entry programs ----

/// tc.bpf.c::local_egress_mark
#[inline(always)]
fn local_egress_mark(skb: Skb, ethernet: bool, track_process: bool) -> i32 {
    let control = load_control();
    if control.is_null() {
        return TC_ACT_UNSPEC;
    }
    let control = unsafe { &*control };
    if control.enabled == 0 || control.delivery_ifindex == 0 {
        return TC_ACT_UNSPEC;
    }
    if skb.ingress_ifindex() != 0 {
        return TC_ACT_UNSPEC;
    }
    if control.flags & F::BYPASS_MARK != 0 {
        let policy = tc_bypass_marks.lookup(&0u32);
        if policy.is_null() {
            return TC_ACT_UNSPEC;
        }
        let policy = unsafe { &*policy };
        let mut mark_count = policy.count;
        if mark_count > MAX_BYPASS_MARKS as u32 {
            mark_count = MAX_BYPASS_MARKS as u32;
        }
        let mark = skb.mark();
        let mut index = 0usize;
        while index < MAX_BYPASS_MARKS {
            if (index as u32) < mark_count {
                let mask = policy.marks[index].mask;
                if mask != 0 && (mark & mask) == policy.marks[index].mark {
                    return TC_ACT_UNSPEC;
                }
            }
            index += 1;
        }
    }
    let mut p = ParsedFlow { key: empty_key(), source_mac: [0u8; 6], flags: 0 };
    // Parse before the socket-metadata lookup; fragments are still counted only after the
    // self-bypass check.
    let parsed = parse_flow_isolated(skb, control, F::LOCAL_IPV6, if ethernet { PARSE_ETHERNET } else { 0 }, &mut p);
    let ParsedFlow { key, source_mac: _, flags } = p;
    if parsed == PARSE_PASS {
        return TC_ACT_UNSPEC;
    }
    if socket_storage_metadata(skb) & SOCKET_METADATA_SELF_BYPASS != 0 {
        return TC_ACT_UNSPEC;
    }
    let socket_cookie = unsafe { h::bpf_get_socket_cookie(skb.as_void()) };
    let socket_metadata_value = socket_metadata(socket_cookie);
    if socket_metadata_value & SOCKET_METADATA_SELF_BYPASS != 0 {
        return TC_ACT_UNSPEC;
    }
    if parsed != PARSE_FLOW {
        return parse_pass(parsed, S::LOCAL_FRAGMENT_PASS);
    }
    let decision = local_decision(skb, control, &key, socket_metadata_value);
    if decision == PORT_PASS {
        return TC_ACT_UNSPEC;
    }
    if decision == PORT_DROP_SELECTED {
        return TC_ACT_SHOT;
    }
    // UDP socket identity is independent from optional process ownership; TCP only needs the
    // cookie when its owner is requested.
    let assignment_cookie = if key.protocol == UDP || track_process { socket_cookie } else { 0 };
    let action = prepare_isolated(
        skb,
        control,
        &key,
        assignment_cookie,
        PATH_DELIVERY as u32 | if ethernet { RETURN_ETHERNET } else { 0 } | assignment_record(&key, flags),
    );
    if action != TC_ACT_REDIRECT {
        return action;
    }
    unsafe { h::bpf_redirect(control.delivery_ifindex & !DELIVERY_PEER, 0) as i32 }
}

classifier!("classifier/local_egress_ethernet_isolated", sing_ebpf_tc_local_ethernet_isolated, |s| local_egress_mark(s, true, false));
classifier!("classifier/local_egress_raw_ip_isolated", sing_ebpf_tc_local_raw_isolated, |s| local_egress_mark(s, false, false));
classifier!("classifier/local_egress_ethernet_isolated_process", sing_ebpf_tc_local_ethernet_isolated_process, |s| local_egress_mark(s, true, true));
classifier!("classifier/local_egress_raw_ip_isolated_process", sing_ebpf_tc_local_raw_isolated_process, |s| local_egress_mark(s, false, true));

/// tc.bpf.c::shared_isolated
#[inline(always)]
fn shared_isolated(skb: Skb, ethernet: bool, peer: bool, udp_peer_only: bool) -> i32 {
    let control = load_control();
    if control.is_null() {
        return TC_ACT_UNSPEC;
    }
    let control = unsafe { &*control };
    if control.enabled == 0 || control.delivery_ifindex == 0 {
        return TC_ACT_UNSPEC;
    }
    let mut p = ParsedFlow { key: empty_key(), source_mac: [0u8; 6], flags: 0 };
    let mode = PARSE_PULL | if ethernet { PARSE_ETHERNET } else { 0 };
    let parsed = parse_flow_isolated(skb, control, F::SHARED_IPV6, mode, &mut p);
    let ParsedFlow { key, source_mac, flags } = p;
    if parsed != PARSE_FLOW {
        return parse_pass(parsed, S::SHARED_FRAGMENT_PASS);
    }
    if !ethernet && control.flags & (F::INCLUDE_SOURCE_MAC | F::EXCLUDE_SOURCE_MAC) != 0 {
        return TC_ACT_UNSPEC;
    }
    let decision = shared_decision(control, &key, &source_mac);
    if decision == PORT_PASS {
        return TC_ACT_UNSPEC;
    }
    if decision == PORT_DROP_SELECTED {
        return TC_ACT_SHOT;
    }
    let action = prepare_isolated(
        skb,
        control,
        &key,
        0,
        PATH_SHARED as u32 | if ethernet { RETURN_ETHERNET } else { 0 } | assignment_record(&key, flags),
    );
    if action != TC_ACT_REDIRECT {
        return action;
    }
    // Peer redirection resumes ingress without running the veth transmit path. Keep VLAN
    // handling on the normal path, including hardware tags.
    let target = control.delivery_ifindex;
    let protocol = skb.protocol() as u16;
    if peer
        && (!udp_peer_only || key.protocol == UDP)
        && target & DELIVERY_PEER != 0
        && skb.vlan_present() == 0
        && (protocol == network_order16(ETH_P_IP) || protocol == network_order16(ETH_P_IPV6))
    {
        return unsafe { h::bpf_redirect_peer(target & !DELIVERY_PEER, 0) as i32 };
    }
    unsafe { h::bpf_redirect(target & !DELIVERY_PEER, 0) as i32 }
}

// The mixed protocol trial is loaded only by the integration harness (not in tc_storage).
#[cfg(not(feature = "tc-storage"))]
classifier!("classifier/shared_ingress_ethernet_udp_peer", sing_ebpf_tc_shared_ethernet_udp_peer, |s| shared_isolated(s, true, true, true));
classifier!("classifier/shared_ingress_ethernet_peer", sing_ebpf_tc_shared_ethernet_peer, |s| shared_isolated(s, true, true, false));
classifier!("classifier/shared_ingress_ethernet_isolated", sing_ebpf_tc_shared_ethernet_isolated, |s| shared_isolated(s, true, false, false));
classifier!("classifier/shared_ingress_raw_ip_isolated", sing_ebpf_tc_shared_raw_isolated, |s| shared_isolated(s, false, false, false));

license!();
