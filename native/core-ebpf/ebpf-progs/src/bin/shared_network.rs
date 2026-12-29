//! sing-ebpf `native/shared_network.bpf.c` (+ `shared_network.h`, `shared_network_packet.h`,
//! `shared_network_policy.h`, `shared_network_flow.h`, `shared_network_rewrite.h`): the shared
//! (tethering) network TC programs. Ingress rewrites a selected client flow to a reserved token
//! address and the listener port; egress rewrites the listener's replies back to the original
//! destination.
//!
//! Map declarations keep the C types (`EXTERNAL_MAP` = `BPF_MAP_TYPE_HASH`); the loader applies
//! the same type/size rewrites the Go loader applies (`core-ebpf-abi::tables`).
#![no_std]
#![no_main]
#![allow(clippy::too_many_arguments)]

use core::ptr::{addr_of, addr_of_mut, read_unaligned, read_volatile, write_bytes};

use aya_ebpf::bindings::__sk_buff;
use core_ebpf_progs::{
    abi::{
        abi::{Ipv4LpmKey, Ipv6LpmKey},
        force::{PORT_AFTER_SELECTORS, PORT_DROP_SELECTED, PORT_INTERCEPT, PORT_PASS},
        private_address::{ipv4_safety_bypass, ipv6_safety_bypass},
        shared_network::{
            flag as F, stat as S, SharedBypassFlowValue, SharedControl, SharedListenerKey, SharedMacKey,
            SharedOriginalKey, SharedOriginalValue, SharedPortKey, SharedScratch, SharedTokenValue,
            ACTIVITY_UPDATE_INTERVAL_NS, OBJECT_MAP_ENTRIES, SOURCE_CIDR_MAP_ENTRIES, SOURCE_MAC_MAP_ENTRIES,
            TOKEN_ATTEMPTS,
        },
        AF_INET, AF_INET6, BPF_ANY, BPF_NOEXIST, IPPROTO_TCP as TCP, IPPROTO_UDP as UDP,
    },
    ctx::Skb,
    force_maps, helpers as h, license, map,
    maps::*,
    net::{network_order16, network_order32},
};

const SB_SHARED_POLICY_BYPASS: u8 = 0;
const SB_SHARED_POLICY_PROXY: u8 = 1;
const SB_SHARED_POLICY_CACHE_BYPASS: u8 = 2;
const SB_SHARED_POLICY_CONTINUE: u8 = 3;
const SB_SHARED_POLICY_RESPECT_SOURCE: u8 = 4;
const SB_SHARED_POLICY_DROP_SELECTED: u8 = 5;

const TC_ACT_UNSPEC: i32 = -1;
const TC_ACT_OK: i32 = 0;
const TC_ACT_SHOT: i32 = 2;
// TCX only continues with later TCX programs and the legacy clsact chain for TC_ACT_UNSPEC.
const SB_SHARED_ACT_CONTINUE: i32 = TC_ACT_UNSPEC;

const BPF_F_RECOMPUTE_CSUM: u64 = 1 << 0;
const BPF_F_PSEUDO_HDR: u64 = 1 << 4;
const BPF_F_MARK_MANGLED_0: u64 = 1 << 5;
const BPF_F_MARK_ENFORCE: u64 = 1 << 6;

// shared_network_packet.h
const ETH_P_IP_VALUE: u16 = 0x0800;
const ETH_P_IPV6_VALUE: u16 = 0x86dd;
const ETH_P_8021Q_VALUE: u16 = 0x8100;
const ETH_P_8021AD_VALUE: u16 = 0x88a8;
const IPV4_FRAGMENT_OFFSET_MASK: u16 = 0x1fff;
const IPV4_FRAGMENT_MORE: u16 = 0x2000;
const IPV6_FRAGMENT_OFFSET_MASK: u16 = 0xfff8;
const IPV6_FRAGMENT_MORE: u16 = 0x0001;
const TCP_FLAG_SYN: u16 = 0x0002;
const TCP_FLAG_ACK: u16 = 0x0010;
const IPV6_TRANSPORT_MIN_OFFSET: u32 = 54;
const IPV6_TRANSPORT_MAX_OFFSET: u32 = 6206;
const IPV6_TRANSPORT_MASK: u32 = 0x1fff;
const IPV6_TRANSPORT_BYPASS: u32 = 0xffff_ffff;
const IPV6_TRANSPORT_DROP: u32 = 0xffff_fffe;
const IPV6_TRANSPORT_FRAGMENT: u32 = 0xffff_fffd;

// Header sizes and field offsets (`struct ethernet_header`, `vlan_header`, `ipv4_header`,
// `ipv6_header`, `ipv6_extension_header`, `ipv6_fragment_header`, `transport_ports`,
// `tcp_header_min`, `udp_header_min`).
const ETHERNET_HLEN: usize = 14;
const VLAN_HLEN: usize = 4;
const IPV4_HLEN: usize = 20;
const IPV6_HLEN: usize = 40;
const IPV6_EXTENSION_HLEN: usize = 2;
const IPV6_FRAGMENT_HLEN: usize = 8;
const PORTS_LEN: usize = 4;
const TCP_MIN_HLEN: usize = 20;
const UDP_MIN_HLEN: usize = 8;
const IPV4_FRAGMENT_OFFSET: usize = 6;
const IPV4_PROTOCOL: usize = 9;
const IPV4_CHECKSUM: u32 = 10;
const IPV4_SOURCE: usize = 12;
const IPV4_DESTINATION: usize = 16;
const IPV6_NEXT_HEADER: usize = 6;
const IPV6_SOURCE: usize = 8;
const IPV6_DESTINATION: usize = 24;
const TCP_SEQUENCE: usize = 4;
const TCP_FLAGS: usize = 12;
const TCP_CHECKSUM: u32 = 16;
const UDP_CHECKSUM: u32 = 6;

/// `SB_SHARED_PULL_LENGTH`: Ethernet, two VLAN tags, IPv6 and the UDP header.
const SB_SHARED_PULL_LENGTH: u32 = (ETHERNET_HLEN + 2 * VLAN_HLEN + IPV6_HLEN + UDP_MIN_HLEN) as u32;

force_maps!(shared_force, shared_force4, shared_force6);

map!(shared_control: u32 => SharedControl = BPF_MAP_TYPE_HASH as u32, 1, 0);
map!(shared_stats: u32 => u64 = BPF_MAP_TYPE_PERCPU_ARRAY as u32, S::COUNT, 0);
map!(shared_flow_by_original: SharedOriginalKey => SharedTokenValue = BPF_MAP_TYPE_HASH as u32, OBJECT_MAP_ENTRIES, 0);
map!(shared_bypass_flow: SharedOriginalKey => SharedBypassFlowValue = BPF_MAP_TYPE_LRU_HASH as u32, OBJECT_MAP_ENTRIES, 0);
map!(shared_flow_by_token: SharedListenerKey => SharedOriginalValue = BPF_MAP_TYPE_HASH as u32, OBJECT_MAP_ENTRIES, 0);
map!(shared_host_ipv4: Ipv4LpmKey => u8 = BPF_MAP_TYPE_HASH as u32, 256, 0);
map!(shared_host_ipv6: Ipv6LpmKey => u8 = BPF_MAP_TYPE_HASH as u32, 256, 0);
map!(shared_include_source_ipv4: Ipv4LpmKey => u8 = BPF_MAP_TYPE_HASH as u32, SOURCE_CIDR_MAP_ENTRIES, 0);
map!(shared_include_source_ipv6: Ipv6LpmKey => u8 = BPF_MAP_TYPE_HASH as u32, SOURCE_CIDR_MAP_ENTRIES, 0);
map!(shared_exclude_source_ipv4: Ipv4LpmKey => u8 = BPF_MAP_TYPE_HASH as u32, SOURCE_CIDR_MAP_ENTRIES, 0);
map!(shared_exclude_source_ipv6: Ipv6LpmKey => u8 = BPF_MAP_TYPE_HASH as u32, SOURCE_CIDR_MAP_ENTRIES, 0);
map!(shared_include_source_mac: SharedMacKey => u8 = BPF_MAP_TYPE_HASH as u32, SOURCE_MAC_MAP_ENTRIES, 0);
map!(shared_exclude_source_mac: SharedMacKey => u8 = BPF_MAP_TYPE_HASH as u32, SOURCE_MAC_MAP_ENTRIES, 0);
map!(shared_bypass_port: SharedPortKey => u8 = BPF_MAP_TYPE_HASH as u32, 4096, 0);
map!(shared_bypass_ipv4: Ipv4LpmKey => u8 = BPF_MAP_TYPE_HASH as u32, 65536, 0);
map!(shared_bypass_ipv6: Ipv6LpmKey => u8 = BPF_MAP_TYPE_HASH as u32, 65536, 0);
map!(shared_scratch: u32 => SharedScratch = BPF_MAP_TYPE_PERCPU_ARRAY as u32, 1, 0);

// ---------------------------------------------------------------------------------------------
// shared_network.bpf.c helpers

/// shared_network.bpf.c::record_shared_stat
#[inline(always)]
fn record_shared_stat(key: u32) {
    let counter = shared_stats.lookup(&key);
    if !counter.is_null() {
        unsafe { *counter += 1 };
    }
}

/// shared_network.bpf.c::record_token_reservation_failure
#[inline(always)]
fn record_token_reservation_failure() {
    record_shared_stat(S::TOKEN_RESERVATION_FAILURE);
}

/// shared_network.bpf.c::record_rewrite_failure
#[inline(always)]
fn record_rewrite_failure() {
    record_shared_stat(S::REWRITE_FAILURE);
}

/// shared_network.bpf.c::shared_ingress_pass
#[inline(always)]
fn shared_ingress_pass() -> i32 {
    SB_SHARED_ACT_CONTINUE
}

/// shared_network.bpf.c::shared_egress_pass
#[inline(always)]
fn shared_egress_pass() -> i32 {
    SB_SHARED_ACT_CONTINUE
}

/// shared_network.bpf.c::shared_ingress_fragment_pass
#[inline(always)]
fn shared_ingress_fragment_pass() -> i32 {
    record_shared_stat(S::INGRESS_FRAGMENT_PASS);
    SB_SHARED_ACT_CONTINUE
}

/// shared_network.bpf.c::shared_egress_fragment_pass
#[inline(always)]
fn shared_egress_fragment_pass() -> i32 {
    record_shared_stat(S::EGRESS_FRAGMENT_PASS);
    SB_SHARED_ACT_CONTINUE
}

/// shared_network.bpf.c::refresh_activity_timestamp
#[inline(always)]
fn refresh_activity_timestamp(last_seen_ns: *mut u64, now: u64) {
    let previous = unsafe { *last_seen_ns };
    if now >= previous && now - previous >= ACTIVITY_UPDATE_INTERVAL_NS {
        unsafe { *last_seen_ns = now };
    }
}

#[inline(always)]
fn ktime_get_ns() -> u64 {
    unsafe { h::bpf_ktime_get_ns() }
}

#[inline(always)]
fn rd8(p: usize) -> u8 {
    unsafe { *(p as *const u8) }
}

#[inline(always)]
fn rd16(p: usize) -> u16 {
    unsafe { read_unaligned(p as *const u16) }
}

#[inline(always)]
fn rd32(p: usize) -> u32 {
    unsafe { read_unaligned(p as *const u32) }
}

/// shared_network.bpf.c::copy_address: whole IPv6 addresses between 4-byte aligned fields,
/// moved as words.
#[inline(always)]
fn copy_address(destination: *mut u8, source: *const u8) {
    let d = destination.cast::<u32>();
    let s = source.cast::<u32>();
    unsafe {
        *d = read_unaligned(s);
        *d.add(1) = read_unaligned(s.add(1));
        *d.add(2) = read_unaligned(s.add(2));
        *d.add(3) = read_unaligned(s.add(3));
    }
}

#[inline(always)]
fn addr4_at(p: usize) -> [u8; 4] {
    rd32(p).to_ne_bytes()
}

#[inline(always)]
fn addr16_at(p: usize) -> [u8; 16] {
    let mut out = [0u8; 16];
    copy_address(out.as_mut_ptr(), p as *const u8);
    out
}

// ---------------------------------------------------------------------------------------------
// shared_network_policy.h

/// shared_network_policy.h::selected_protocol
#[inline(always)]
fn selected_protocol(protocol: u8, control: &SharedControl) -> bool {
    if protocol == TCP {
        return control.flags & F::TCP != 0;
    }
    if protocol == UDP {
        return control.flags & F::UDP != 0;
    }
    false
}

/// shared_network_policy.h::dhcp_packet
#[inline(always)]
fn dhcp_packet(protocol: u8, source_port: u16, destination_port: u16) -> bool {
    if protocol != UDP {
        return false;
    }
    source_port == 67
        || source_port == 68
        || source_port == 546
        || source_port == 547
        || destination_port == 67
        || destination_port == 68
        || destination_port == 546
        || destination_port == 547
}

const SB_SHARED_SOURCE_IP_POLICY_FLAGS: u32 = F::INCLUDE_SOURCE | F::EXCLUDE_SOURCE;
const SB_SHARED_SOURCE_MAC_POLICY_FLAGS: u32 = F::INCLUDE_SOURCE_MAC | F::EXCLUDE_SOURCE_MAC;

/// shared_network_policy.h::ipv4_source_excluded
#[inline(always)]
fn ipv4_source_excluded(source: &[u8; 4], flags: u32) -> bool {
    if flags & F::EXCLUDE_SOURCE == 0 {
        return false;
    }
    let key = Ipv4LpmKey { prefixlen: 32, addr: *source };
    !shared_exclude_source_ipv4.lookup(&key).is_null()
}

/// shared_network_policy.h::ipv4_source_included
#[inline(always)]
fn ipv4_source_included(source: &[u8; 4], flags: u32) -> bool {
    if flags & F::INCLUDE_SOURCE == 0 {
        return false;
    }
    let key = Ipv4LpmKey { prefixlen: 32, addr: *source };
    !shared_include_source_ipv4.lookup(&key).is_null()
}

/// shared_network_policy.h::ipv6_source_excluded
#[inline(always)]
fn ipv6_source_excluded(source: &[u8; 16], flags: u32) -> bool {
    if flags & F::EXCLUDE_SOURCE == 0 {
        return false;
    }
    let key = Ipv6LpmKey { prefixlen: 128, addr: *source };
    !shared_exclude_source_ipv6.lookup(&key).is_null()
}

/// shared_network_policy.h::ipv6_source_included
#[inline(always)]
fn ipv6_source_included(source: &[u8; 16], flags: u32) -> bool {
    if flags & F::INCLUDE_SOURCE == 0 {
        return false;
    }
    let key = Ipv6LpmKey { prefixlen: 128, addr: *source };
    !shared_include_source_ipv6.lookup(&key).is_null()
}

/// shared_network_policy.h::source_mac_excluded
#[inline(always)]
fn source_mac_excluded(source: &[u8; 6], flags: u32) -> bool {
    if flags & F::EXCLUDE_SOURCE_MAC == 0 {
        return false;
    }
    let key = SharedMacKey { address: *source, reserved: [0; 2] };
    !shared_exclude_source_mac.lookup(&key).is_null()
}

/// shared_network_policy.h::source_mac_included
#[inline(always)]
fn source_mac_included(source: &[u8; 6], flags: u32) -> bool {
    if flags & F::INCLUDE_SOURCE_MAC == 0 {
        return false;
    }
    let key = SharedMacKey { address: *source, reserved: [0; 2] };
    !shared_include_source_mac.lookup(&key).is_null()
}

/// shared_network_policy.h::ipv4_client_selected
#[inline(always)]
fn ipv4_client_selected(source_mac: &[u8; 6], source: &[u8; 4], control: &SharedControl) -> bool {
    let flags = control.flags;
    if ipv4_source_excluded(source, flags) || source_mac_excluded(source_mac, flags) {
        return false;
    }
    if flags & F::DEFAULT_BYPASS == 0 {
        return true;
    }
    if flags & SB_SHARED_SOURCE_IP_POLICY_FLAGS != 0 && ipv4_source_included(source, flags) {
        return true;
    }
    if flags & SB_SHARED_SOURCE_MAC_POLICY_FLAGS != 0 && source_mac_included(source_mac, flags) {
        return true;
    }
    false
}

/// shared_network_policy.h::ipv6_client_selected
#[inline(always)]
fn ipv6_client_selected(source_mac: &[u8; 6], source: &[u8; 16], control: &SharedControl) -> bool {
    let flags = control.flags;
    if ipv6_source_excluded(source, flags) || source_mac_excluded(source_mac, flags) {
        return false;
    }
    if flags & F::DEFAULT_BYPASS == 0 {
        return true;
    }
    if flags & SB_SHARED_SOURCE_IP_POLICY_FLAGS != 0 && ipv6_source_included(source, flags) {
        return true;
    }
    if flags & SB_SHARED_SOURCE_MAC_POLICY_FLAGS != 0 && source_mac_included(source_mac, flags) {
        return true;
    }
    false
}

/// shared_network_policy.h::shared_port_policy
#[inline(always)]
fn shared_port_policy(protocol: u8, destination_port: u16) -> u8 {
    let key = SharedPortKey { protocol, reserved: 0, port: destination_port };
    let value = shared_bypass_port.lookup(&key);
    if value.is_null() {
        return SB_SHARED_POLICY_CONTINUE;
    }
    let action = unsafe { *value };
    if action & !PORT_AFTER_SELECTORS == PORT_PASS {
        return SB_SHARED_POLICY_BYPASS;
    }
    if action == PORT_INTERCEPT {
        return SB_SHARED_POLICY_PROXY;
    }
    if action == PORT_INTERCEPT | PORT_AFTER_SELECTORS {
        return SB_SHARED_POLICY_RESPECT_SOURCE;
    }
    if action == PORT_DROP_SELECTED {
        return SB_SHARED_POLICY_DROP_SELECTED;
    }
    SB_SHARED_POLICY_CONTINUE
}

/// shared_network_policy.h::ipv4_policy
#[inline(never)]
fn ipv4_policy(destination: &[u8; 4], control: &SharedControl) -> u8 {
    if ipv4_safety_bypass(destination) {
        return SB_SHARED_POLICY_BYPASS;
    }
    let map_policy_flags = control.flags & (F::HOST_IPV4 | F::BYPASS_IPV4);
    let key = Ipv4LpmKey { prefixlen: 32, addr: *destination };
    if map_policy_flags & F::HOST_IPV4 != 0 && !shared_host_ipv4.lookup(&key).is_null() {
        return SB_SHARED_POLICY_BYPASS;
    }
    if map_policy_flags == 0 {
        return SB_SHARED_POLICY_PROXY;
    }
    if map_policy_flags & F::BYPASS_IPV4 == 0 {
        return SB_SHARED_POLICY_PROXY;
    }
    if shared_bypass_ipv4.lookup(&key).is_null() {
        SB_SHARED_POLICY_PROXY
    } else {
        SB_SHARED_POLICY_CACHE_BYPASS
    }
}

/// shared_network_policy.h::ipv6_policy
#[inline(never)]
fn ipv6_policy(destination: &[u8; 16], control: &SharedControl) -> u8 {
    if ipv6_safety_bypass(destination) {
        return SB_SHARED_POLICY_BYPASS;
    }
    let map_policy_flags = control.flags & (F::HOST_IPV6 | F::BYPASS_IPV6);
    let key = Ipv6LpmKey { prefixlen: 128, addr: *destination };
    if map_policy_flags & F::HOST_IPV6 != 0 && !shared_host_ipv6.lookup(&key).is_null() {
        return SB_SHARED_POLICY_BYPASS;
    }
    if map_policy_flags == 0 {
        return SB_SHARED_POLICY_PROXY;
    }
    if map_policy_flags & F::BYPASS_IPV6 == 0 {
        return SB_SHARED_POLICY_PROXY;
    }
    if shared_bypass_ipv6.lookup(&key).is_null() {
        SB_SHARED_POLICY_PROXY
    } else {
        SB_SHARED_POLICY_CACHE_BYPASS
    }
}

// ---------------------------------------------------------------------------------------------
// shared_network_flow.h

/// shared_network_flow.h::mix32
#[inline(always)]
fn mix32(mut value: u32) -> u32 {
    value ^= value >> 16;
    value = value.wrapping_mul(0x7feb_352d);
    value ^= value >> 15;
    value = value.wrapping_mul(0x846c_a68b);
    value ^ (value >> 16)
}

/// shared_network_flow.h::hash_original: two independently seeded hashes of the flow key, one
/// per 32-bit half, from a single word-wise pass.
#[inline(never)]
fn hash_original(key: *const SharedOriginalKey, salt: u32) -> u64 {
    let mut first: u32 = 2_166_136_261 ^ salt;
    let mut second: u32 = 0x85eb_ca6b ^ salt;
    let words = key.cast::<u32>();
    let mut index = 0;
    while index < size_of::<SharedOriginalKey>() / 4 {
        let word = unsafe { *words.add(index) };
        first = (first ^ word).wrapping_mul(16_777_619);
        first ^= first >> 15;
        second = (second ^ word).wrapping_mul(0x9e37_79b1);
        second ^= second >> 13;
        index += 1;
    }
    ((mix32(first) as u64) << 32) | mix32(second) as u64
}

/// shared_network_flow.h::copy_scratch_address
#[inline(always)]
fn copy_scratch_address(destination: *mut u8, source: *const u8, ipv6: bool) {
    let d = destination.cast::<u32>();
    let s = source.cast::<u32>();
    unsafe {
        *d = *s;
        if ipv6 {
            *d.add(1) = *s.add(1);
            *d.add(2) = *s.add(2);
            *d.add(3) = *s.add(3);
        }
    }
}

/// shared_network_flow.h::fill_listener
#[inline(always)]
fn fill_listener(scratch: *mut SharedScratch, control: &SharedControl) {
    unsafe {
        let s = &mut *scratch;
        write_bytes(addr_of_mut!(s.listener_key), 0, 1);
        s.listener_key.family = s.original.family;
        s.listener_key.protocol = s.original.protocol;
        s.listener_key.listener_port = control.listener_port;
        s.listener_key.client_port = s.original.client_port;
        let ipv6 = s.original.family == AF_INET6;
        copy_scratch_address(s.listener_key.token_addr.as_mut_ptr(), s.token.token_addr.as_ptr(), ipv6);
        copy_scratch_address(s.listener_key.client_addr.as_mut_ptr(), s.original.client_addr.as_ptr(), ipv6);
        write_bytes(addr_of_mut!(s.original_value), 0, 1);
        s.original_value.family = s.original.family;
        s.original_value.protocol = s.original.protocol;
        s.original_value.port = s.original.original_port;
        s.original_value.ifindex = s.original.ifindex;
        s.original_value.generation = s.token.generation;
        s.original_value.source_mac = s.source_mac.address;
        copy_scratch_address(s.original_value.addr.as_mut_ptr(), s.original.original_addr.as_ptr(), ipv6);
    }
}

/// shared_network_flow.h::publish_token
#[inline(never)]
fn publish_token(scratch: *mut SharedScratch, control: &SharedControl, listener_flags: u64) -> bool {
    fill_listener(scratch, control);
    unsafe { shared_flow_by_token.update(&(*scratch).listener_key, &(*scratch).original_value, listener_flags) == 0 }
}

/// shared_network_flow.h::delete_token_generation
#[inline(always)]
fn delete_token_generation(scratch: *mut SharedScratch) {
    unsafe {
        let reverse = shared_flow_by_token.lookup(&(*scratch).listener_key);
        if !reverse.is_null() && (*reverse).generation == (*scratch).token.generation {
            shared_flow_by_token.delete(&(*scratch).listener_key);
        }
    }
}

const SB_SHARED_TOKEN_RETRY: i32 = 0;
const SB_SHARED_TOKEN_RESERVED: i32 = 1;

/// shared_network_flow.h::reserve_token_attempt: each attempt is its own BPF subprogram.
#[inline(never)]
fn reserve_token_attempt(scratch: *mut SharedScratch, control: &SharedControl, hash: u32, second: u32, now: u64) -> i32 {
    unsafe {
        let s = &mut *scratch;
        write_bytes(addr_of_mut!(s.token), 0, 1);
        if s.original.family == AF_INET {
            let p = control.token_ipv4_prefix;
            let prefix = ((p[0] as u32) << 24) | ((p[1] as u32) << 16) | ((p[2] as u32) << 8) | p[3] as u32;
            let host_bits = 32 - control.token_ipv4_prefix_bits as u32;
            let host_mask = 0xffff_ffffu32 >> (32 - host_bits);
            let candidate = (prefix & !host_mask) | (hash & host_mask);
            if candidate & host_mask == 0 || candidate & host_mask == host_mask {
                return SB_SHARED_TOKEN_RETRY;
            }
            s.token.token_addr[0] = (candidate >> 24) as u8;
            s.token.token_addr[1] = (candidate >> 16) as u8;
            s.token.token_addr[2] = (candidate >> 8) as u8;
            s.token.token_addr[3] = candidate as u8;
        } else {
            let d = s.token.token_addr.as_mut_ptr().cast::<u32>();
            let src = control.token_ipv6_prefix.as_ptr().cast::<u32>();
            *d = *src;
            *d.add(1) = *src.add(1);
            s.token.token_addr[8] = (hash >> 24) as u8;
            s.token.token_addr[9] = (hash >> 16) as u8;
            s.token.token_addr[10] = (hash >> 8) as u8;
            s.token.token_addr[11] = hash as u8;
            s.token.token_addr[12] = (second >> 24) as u8;
            s.token.token_addr[13] = (second >> 16) as u8;
            s.token.token_addr[14] = (second >> 8) as u8;
            s.token.token_addr[15] = second as u8;
        }
        s.token.generation = now ^ ((hash as u64) << 32);
        s.token.last_seen_ns = now;
    }
    if !publish_token(scratch, control, BPF_NOEXIST) {
        return SB_SHARED_TOKEN_RETRY;
    }
    unsafe {
        if shared_flow_by_original.update(&(*scratch).original, &(*scratch).token, BPF_NOEXIST) == 0 {
            return SB_SHARED_TOKEN_RESERVED;
        }
    }
    delete_token_generation(scratch);
    unsafe {
        let existing = shared_flow_by_original.lookup(&(*scratch).original);
        if !existing.is_null() {
            (*scratch).token = *existing;
            return SB_SHARED_TOKEN_RESERVED;
        }
    }
    SB_SHARED_TOKEN_RETRY
}

/// shared_network_flow.h::reserve_token: the flow is hashed once per reservation and each
/// attempt derives its own candidate.
#[inline(never)]
fn reserve_token(scratch: *mut SharedScratch, control: &SharedControl) -> bool {
    let now = ktime_get_ns();
    let hashes = hash_original(unsafe { addr_of!((*scratch).original) }, (now as u32) ^ ((now >> 32) as u32));
    let hash = (hashes >> 32) as u32;
    let second = hashes as u32;
    let mut result = SB_SHARED_TOKEN_RETRY;
    let mut attempt: u32 = 0;
    while attempt < TOKEN_ATTEMPTS {
        if result == SB_SHARED_TOKEN_RETRY {
            result = reserve_token_attempt(
                scratch,
                control,
                mix32(hash.wrapping_add(0x9e37_79b9u32.wrapping_mul(attempt + 1))),
                mix32(second.wrapping_add(0x7f4a_7c15u32.wrapping_mul(attempt + 1))),
                now,
            );
        }
        attempt += 1;
    }
    if result != SB_SHARED_TOKEN_RESERVED {
        record_token_reservation_failure();
    }
    result == SB_SHARED_TOKEN_RESERVED
}

/// shared_network_flow.h::load_cached_token: TCP only refreshes the activity time on an initial
/// SYN that reuses the flow.
#[inline(always)]
fn load_cached_token(scratch: *mut SharedScratch, initial_syn: bool) -> bool {
    unsafe {
        let existing = shared_flow_by_original.lookup(&(*scratch).original);
        if existing.is_null() {
            return false;
        }
        if (*scratch).original.protocol != TCP {
            refresh_activity_timestamp(addr_of_mut!((*existing).last_seen_ns), ktime_get_ns());
        } else if initial_syn {
            (*existing).last_seen_ns = ktime_get_ns();
        }
        (*scratch).token = *existing;
    }
    true
}

/// shared_network_flow.h::initial_tcp_syn
#[inline(always)]
fn initial_tcp_syn(protocol: u8, ports: usize, data_end: usize, sequence: &mut u32) -> bool {
    if protocol != TCP {
        return false;
    }
    if ports + TCP_MIN_HLEN > data_end {
        return false;
    }
    let flags = network_order16(rd16(ports + TCP_FLAGS));
    if flags & TCP_FLAG_SYN == 0 || flags & TCP_FLAG_ACK != 0 {
        return false;
    }
    *sequence = rd32(ports + TCP_SEQUENCE);
    true
}

/// shared_network_flow.h::load_cached_bypass
///
/// Deviation from upstream: `control.flags` and `control.udp_timeout_seconds` are read with
/// `read_volatile`. With plain loads LLVM's argument promotion replaced `control` by those two
/// fields (six arguments, upstream has five), and the sixth went on the BPF stack through R11,
/// which the verifier rejects ("R11 is invalid"); argument promotion leaves volatile loads alone.
#[inline(never)]
fn load_cached_bypass(
    scratch: *mut SharedScratch,
    control: &SharedControl,
    protocol: u8,
    initial_syn: bool,
    tcp_sequence: u32,
) -> bool {
    let flags = unsafe { read_volatile(addr_of!(control.flags)) };
    if flags & F::BYPASS_FLOW_CACHE == 0 {
        return false;
    }
    let original = unsafe { &(*scratch).original };
    let cached = shared_bypass_flow.lookup(original);
    if cached.is_null() {
        return false;
    }
    if protocol == TCP {
        if !initial_syn || unsafe { (*cached).tcp_sequence } == tcp_sequence {
            return true;
        }
        shared_bypass_flow.delete(original);
        return false;
    }
    let now = ktime_get_ns();
    let udp_timeout_seconds = unsafe { read_volatile(addr_of!(control.udp_timeout_seconds)) };
    let timeout = udp_timeout_seconds as u64 * 1_000_000_000;
    if now.wrapping_sub(unsafe { (*cached).last_seen_ns }) > timeout {
        shared_bypass_flow.delete(original);
        return false;
    }
    refresh_activity_timestamp(unsafe { addr_of_mut!((*cached).last_seen_ns) }, now);
    true
}

/// shared_network_flow.h::cache_bypass
#[inline(never)]
fn cache_bypass(scratch: *mut SharedScratch, protocol: u8, tcp_sequence: u32) {
    unsafe {
        let s = &mut *scratch;
        write_bytes(addr_of_mut!(s.bypass_flow), 0, 1);
        s.bypass_flow.last_seen_ns = ktime_get_ns();
        if protocol == TCP {
            s.bypass_flow.tcp_sequence = tcp_sequence;
        }
        shared_bypass_flow.update(&s.original, &s.bypass_flow, BPF_ANY);
    }
}

// ---------------------------------------------------------------------------------------------
// shared_network_rewrite.h

/// shared_network_rewrite.h::checksum_flags
#[inline(always)]
fn checksum_flags(protocol: u8, size: u64) -> u64 {
    let mut flags = size;
    if protocol == UDP {
        flags |= BPF_F_MARK_MANGLED_0 | BPF_F_MARK_ENFORCE;
    }
    flags
}

/// shared_network_rewrite.h::pseudo_header_checksum_flags
#[inline(always)]
fn pseudo_header_checksum_flags(protocol: u8, size: u64) -> u64 {
    checksum_flags(protocol, size) | BPF_F_PSEUDO_HDR
}

#[inline(always)]
fn skb_load_bytes(skb: Skb, offset: u32, to: *mut u8, length: u32) -> i64 {
    unsafe { h::bpf_skb_load_bytes(skb.as_void() as *const _, offset, to.cast(), length) }
}

#[inline(always)]
fn skb_store_bytes(skb: Skb, offset: u32, from: *const u8, length: u32, flags: u64) -> i64 {
    unsafe { h::bpf_skb_store_bytes(skb.0, offset, from.cast(), length, flags) }
}

#[inline(always)]
fn l3_csum_replace(skb: Skb, offset: u32, from: u64, to: u64, flags: u64) -> i64 {
    unsafe { h::bpf_l3_csum_replace(skb.0, offset, from, to, flags) }
}

#[inline(always)]
fn l4_csum_replace(skb: Skb, offset: u32, from: u64, to: u64, flags: u64) -> i64 {
    unsafe { h::bpf_l4_csum_replace(skb.0, offset, from, to, flags) }
}

/// shared_network_rewrite.h::ipv4_udp_checksum_disabled: a zero IPv4 UDP checksum is either
/// "disabled" or a zero CHECKSUM_PARTIAL seed; probe with a nonzero delta and restore.
#[inline(always)]
fn ipv4_udp_checksum_disabled(skb: Skb, offset: u32) -> i32 {
    let mut slot: u16 = 0;
    // Every access goes through one pointer: the helpers write the slot behind Rust's back.
    let checksum = addr_of_mut!(slot);
    let p = checksum.cast::<u8>();
    if skb_load_bytes(skb, offset, p, 2) != 0 {
        return -1;
    }
    if unsafe { checksum.read_volatile() } != 0 {
        return 0;
    }
    if l4_csum_replace(skb, offset, 0, 1, 2) != 0 || skb_load_bytes(skb, offset, p, 2) != 0 {
        return -1;
    }
    if unsafe { checksum.read_volatile() } == 0 {
        return 0;
    }
    unsafe { checksum.write_volatile(0) };
    if skb_store_bytes(skb, offset, p, 2, 0) != 0 {
        return -1;
    }
    1
}

/// shared_network_rewrite.h::rewrite_ipv4
#[inline(always)]
fn rewrite_ipv4(
    skb: Skb,
    l3_offset: u32,
    l4_offset: u32,
    source: bool,
    old_address: u32,
    new_address: u32,
    old_port: u16,
    new_port: u16,
    protocol: u8,
) -> i32 {
    let address_offset = l3_offset + if source { IPV4_SOURCE as u32 } else { IPV4_DESTINATION as u32 };
    let port_offset = l4_offset + if source { 0 } else { 2 };
    let checksum_offset = l4_offset + if protocol == TCP { TCP_CHECKSUM } else { UDP_CHECKSUM };
    let checksum_disabled = if protocol == UDP { ipv4_udp_checksum_disabled(skb, checksum_offset) } else { 0 };
    if checksum_disabled < 0 {
        record_rewrite_failure();
        return TC_ACT_SHOT;
    }
    if l3_csum_replace(skb, l3_offset + IPV4_CHECKSUM, old_address as u64, new_address as u64, 4) != 0 {
        record_rewrite_failure();
        return TC_ACT_SHOT;
    }
    // A 4-byte pseudo-header replacement folds the address change directly.
    let new_address_value = new_address;
    let new_port_value = new_port;
    if (checksum_disabled == 0
        && (l4_csum_replace(
            skb,
            checksum_offset,
            old_address as u64,
            new_address as u64,
            pseudo_header_checksum_flags(protocol, 4),
        ) != 0
            || l4_csum_replace(skb, checksum_offset, old_port as u64, new_port as u64, checksum_flags(protocol, 2)) != 0))
        || skb_store_bytes(skb, address_offset, addr_of!(new_address_value).cast(), 4, 0) != 0
        || skb_store_bytes(skb, port_offset, addr_of!(new_port_value).cast(), 2, 0) != 0
    {
        record_rewrite_failure();
        return TC_ACT_SHOT;
    }
    TC_ACT_OK
}

/// shared_network_rewrite.h::rewrite_ipv6: the pseudo-header replacement on a CHECKSUM_COMPLETE
/// skb also takes the address diff out of skb->csum, so the address store recomputes it.
#[inline(always)]
fn rewrite_ipv6(
    skb: Skb,
    l3_offset: u32,
    l4_offset: u32,
    source: bool,
    old_address: *const u8,
    new_address: *const u8,
    old_port: u16,
    new_port: u16,
    protocol: u8,
) -> i32 {
    let checksum_offset = l4_offset + if protocol == TCP { TCP_CHECKSUM } else { UDP_CHECKSUM };
    let address_diff =
        unsafe { h::bpf_csum_diff(old_address as *mut u32, 16, new_address as *mut u32, 16, 0) };
    if address_diff < 0 {
        record_rewrite_failure();
        return TC_ACT_SHOT;
    }
    let address_offset = l3_offset + if source { IPV6_SOURCE as u32 } else { IPV6_DESTINATION as u32 };
    let port_offset = l4_offset + if source { 0 } else { 2 };
    let new_port_value = new_port;
    if l4_csum_replace(skb, checksum_offset, 0, address_diff as u64, pseudo_header_checksum_flags(protocol, 0)) != 0
        || l4_csum_replace(skb, checksum_offset, old_port as u64, new_port as u64, checksum_flags(protocol, 2)) != 0
        || skb_store_bytes(skb, address_offset, new_address, 16, BPF_F_RECOMPUTE_CSUM) != 0
        || skb_store_bytes(skb, port_offset, addr_of!(new_port_value).cast(), 2, 0) != 0
    {
        record_rewrite_failure();
        return TC_ACT_SHOT;
    }
    TC_ACT_OK
}

/// shared_network_rewrite.h::ipv4_token_address
#[inline(always)]
fn ipv4_token_address(address: u32, control: &SharedControl) -> bool {
    let host = network_order32(address);
    let p = control.token_ipv4_prefix;
    let prefix = ((p[0] as u32) << 24) | ((p[1] as u32) << 16) | ((p[2] as u32) << 8) | p[3] as u32;
    let bits = control.token_ipv4_prefix_bits as u32;
    let mask = if bits == 0 { 0 } else { 0xffff_ffffu32 << (32 - bits) };
    host & mask == prefix & mask
}

/// shared_network_rewrite.h::ipv6_token_address: tokens fill the host half of a /64 prefix.
#[inline(always)]
fn ipv6_token_address(address: usize, control: &SharedControl) -> bool {
    let prefix = control.token_ipv6_prefix.as_ptr().cast::<u32>();
    rd32(address) == unsafe { *prefix } && rd32(address + 4) == unsafe { *prefix.add(1) }
}

// ---------------------------------------------------------------------------------------------
// shared_network.bpf.c

#[inline(always)]
fn source_mac_bytes(first: u32, last: u16) -> [u8; 6] {
    let f = first.to_ne_bytes();
    let l = last.to_ne_bytes();
    [f[0], f[1], f[2], f[3], l[0], l[1]]
}

/// shared_network.bpf.c::ingress_ipv4
#[inline(never)]
fn ingress_ipv4(skb: Skb, l3_offset: u32, control: &SharedControl, source_mac_first: u32, source_mac_last: u16) -> i32 {
    let data = skb.data();
    let data_end = skb.data_end();
    let ip = data + l3_offset as usize;
    if ip + IPV4_HLEN > data_end {
        return shared_ingress_pass();
    }
    let version_ihl = rd8(ip);
    if version_ihl >> 4 != 4 || version_ihl & 0x0f < 5 {
        return shared_ingress_pass();
    }
    let protocol = rd8(ip + IPV4_PROTOCOL);
    if !selected_protocol(protocol, control) {
        return shared_ingress_pass();
    }
    let fragment = network_order16(rd16(ip + IPV4_FRAGMENT_OFFSET));
    if fragment & (IPV4_FRAGMENT_OFFSET_MASK | IPV4_FRAGMENT_MORE) != 0 {
        return shared_ingress_fragment_pass();
    }
    let header_length = (version_ihl & 0x0f) as u32 * 4;
    let scratch = shared_scratch.lookup(&0u32);
    if scratch.is_null() {
        return TC_ACT_SHOT;
    }
    let ports = ip + header_length as usize;
    if ports + PORTS_LEN > data_end {
        return TC_ACT_SHOT;
    }
    let original_address = rd32(ip + IPV4_DESTINATION);
    let destination_port_raw = rd16(ports + 2);
    let source_port = network_order16(rd16(ports));
    let destination_port = network_order16(destination_port_raw);
    let source = addr4_at(ip + IPV4_SOURCE);
    let destination = addr4_at(ip + IPV4_DESTINATION);
    unsafe {
        let s = &mut *scratch;
        write_bytes(addr_of_mut!(s.original), 0, 1);
        s.original.ifindex = skb.ifindex();
        s.original.family = AF_INET;
        s.original.protocol = protocol;
        s.original.client_port = source_port;
        s.original.original_port = destination_port;
        s.source_mac.address = source_mac_bytes(source_mac_first, source_mac_last);
        s.original.client_addr[..4].copy_from_slice(&source);
        s.original.original_addr[..4].copy_from_slice(&destination);
    }
    if dhcp_packet(protocol, source_port, destination_port) {
        return shared_ingress_pass();
    }
    if ipv4_safety_bypass(&destination) {
        return shared_ingress_pass();
    }
    let force_intercept = control.flags & F::FORCE_INTERCEPT_IPV4 != 0 && shared_force::force_ipv4(&destination);
    let port_policy = if force_intercept { SB_SHARED_POLICY_PROXY } else { shared_port_policy(protocol, destination_port) };
    if port_policy == SB_SHARED_POLICY_BYPASS {
        return shared_ingress_pass();
    }
    let respect_source = port_policy == SB_SHARED_POLICY_RESPECT_SOURCE;
    let mut tcp_sequence = 0u32;
    let initial_syn = initial_tcp_syn(protocol, ports, data_end, &mut tcp_sequence);
    let cached = load_cached_token(scratch, initial_syn);
    if !cached && port_policy != SB_SHARED_POLICY_PROXY {
        if !respect_source && load_cached_bypass(scratch, control, protocol, initial_syn, tcp_sequence) {
            return shared_ingress_pass();
        }
        if !ipv4_client_selected(unsafe { &(*scratch).source_mac.address }, &source, control) {
            cache_bypass(scratch, protocol, tcp_sequence);
            return shared_ingress_pass();
        }
        if !respect_source {
            let policy = ipv4_policy(&destination, control);
            if policy != SB_SHARED_POLICY_PROXY {
                if policy == SB_SHARED_POLICY_CACHE_BYPASS {
                    cache_bypass(scratch, protocol, tcp_sequence);
                }
                return shared_ingress_pass();
            }
            if port_policy == SB_SHARED_POLICY_DROP_SELECTED {
                return TC_ACT_SHOT;
            }
        }
    }

    // The rewrite helpers make the headers writable on demand and only need the values read
    // above, so the packet is neither pulled nor parsed again.
    if !cached && !reserve_token(scratch, control) {
        return TC_ACT_SHOT;
    }
    let token_address = unsafe { read_unaligned((*scratch).token.token_addr.as_ptr().cast::<u32>()) };
    rewrite_ipv4(
        skb,
        l3_offset,
        l3_offset + header_length,
        false,
        original_address,
        token_address,
        destination_port_raw,
        network_order16(control.listener_port),
        protocol,
    )
}

/// shared_network.bpf.c::egress_ipv4
#[inline(never)]
fn egress_ipv4(skb: Skb, l3_offset: u32, control: &SharedControl) -> i32 {
    let data = skb.data();
    let data_end = skb.data_end();
    let ip = data + l3_offset as usize;
    if ip + IPV4_HLEN > data_end {
        return shared_egress_pass();
    }
    let version_ihl = rd8(ip);
    if version_ihl >> 4 != 4 || version_ihl & 0x0f < 5 {
        return shared_egress_pass();
    }
    if !ipv4_token_address(rd32(ip + IPV4_SOURCE), control) {
        return shared_egress_pass();
    }
    let protocol = rd8(ip + IPV4_PROTOCOL);
    if !selected_protocol(protocol, control) {
        return TC_ACT_SHOT;
    }
    let fragment = network_order16(rd16(ip + IPV4_FRAGMENT_OFFSET));
    if fragment & (IPV4_FRAGMENT_OFFSET_MASK | IPV4_FRAGMENT_MORE) != 0 {
        return shared_egress_fragment_pass();
    }
    let header_length = (version_ihl & 0x0f) as u32 * 4;
    let scratch = shared_scratch.lookup(&0u32);
    if scratch.is_null() {
        return TC_ACT_SHOT;
    }
    let ports = ip + header_length as usize;
    if ports + PORTS_LEN > data_end {
        return TC_ACT_SHOT;
    }
    let source_port_raw = rd16(ports);
    if network_order16(source_port_raw) != control.listener_port {
        return shared_egress_pass();
    }
    let token_address = rd32(ip + IPV4_SOURCE);
    let client = addr4_at(ip + IPV4_DESTINATION);
    let client_port = network_order16(rd16(ports + 2));
    unsafe {
        let s = &mut *scratch;
        write_bytes(addr_of_mut!(s.listener_key), 0, 1);
        s.listener_key.family = AF_INET;
        s.listener_key.protocol = protocol;
        s.listener_key.client_port = client_port;
        s.listener_key.listener_port = control.listener_port;
        s.listener_key.client_addr[..4].copy_from_slice(&client);
        s.listener_key.token_addr[..4].copy_from_slice(&token_address.to_ne_bytes());
        let original = shared_flow_by_token.lookup(&s.listener_key);
        if original.is_null() || (*original).ifindex != skb.ifindex() {
            return TC_ACT_SHOT;
        }
        s.original_value = *original;
    }
    let original_address = unsafe { read_unaligned((*scratch).original_value.addr.as_ptr().cast::<u32>()) };
    let original_port = unsafe { (*scratch).original_value.port };
    rewrite_ipv4(
        skb,
        l3_offset,
        l3_offset + header_length,
        true,
        token_address,
        original_address,
        source_port_raw,
        network_order16(original_port),
        protocol,
    )
}

/// One `for (depth ...)` iteration of shared_network.bpf.c::ipv6_transport_offset.
///
/// Deviation from upstream (layout only): upstream fully unrolls the loop with
/// `#pragma clang loop unroll(full)`; rustc has no such pragma and kept the loop, and its loop
/// passes rewrote `fragment + 8 > data_end` into `fragment > data_end - 8` with `data_end - 8`
/// hoisted out of the loop, which the verifier rejects ("arithmetic on pkt_end prohibited").
/// [`ipv6_transport_offset`] calls this body four times instead, the same unrolled code clang
/// emits; the statements are upstream's, `continue` becoming `return`.
#[inline(always)]
fn ipv6_transport_step(
    data: usize,
    data_end: usize,
    protocol: &mut u8,
    offset: &mut u32,
    result: &mut u64,
    protocol_out: &mut u8,
) {
    if *result != 0 {
        return;
    }
    if *protocol == TCP || *protocol == UDP {
        *protocol_out = *protocol;
        *result = *offset as u64;
    } else if *protocol == 44 {
        let fragment = data + *offset as usize;
        if fragment + IPV6_FRAGMENT_HLEN > data_end {
            *result = IPV6_TRANSPORT_DROP as u64;
            return;
        }
        *protocol = rd8(fragment);
        let fragment_offset = network_order16(rd16(fragment + 2));
        if fragment_offset & (IPV6_FRAGMENT_OFFSET_MASK | IPV6_FRAGMENT_MORE) != 0 {
            *result = IPV6_TRANSPORT_FRAGMENT as u64;
            return;
        }
        if *protocol != TCP && *protocol != UDP {
            if *protocol == 0 || *protocol == 43 || *protocol == 60 || *protocol == 51 || *protocol == 44 {
                *result = IPV6_TRANSPORT_DROP as u64;
            } else {
                *result = IPV6_TRANSPORT_BYPASS as u64;
            }
            return;
        }
        *offset += IPV6_FRAGMENT_HLEN as u32;
        *protocol_out = *protocol;
        *result = *offset as u64;
    } else if *protocol != 0 && *protocol != 43 && *protocol != 60 && *protocol != 51 {
        *result = IPV6_TRANSPORT_BYPASS as u64;
    } else {
        let extension = data + *offset as usize;
        if extension + IPV6_EXTENSION_HLEN > data_end {
            *result = IPV6_TRANSPORT_DROP as u64;
            return;
        }
        let current = *protocol;
        *protocol = rd8(extension);
        let length = rd8(extension + 1) as u32;
        *offset += if current == 51 { (length + 2) * 4 } else { (length + 1) * 8 };
        if data + *offset as usize > data_end {
            *result = IPV6_TRANSPORT_DROP as u64;
        }
    }
}

/// shared_network.bpf.c::ipv6_transport_offset (loop unrolled, see [`ipv6_transport_step`])
#[inline(never)]
fn ipv6_transport_offset(data: usize, data_end: usize, l3_offset: u32, protocol_out: &mut u8) -> u64 {
    let ip = data + l3_offset as usize;
    if ip + IPV6_HLEN > data_end {
        return IPV6_TRANSPORT_DROP as u64;
    }
    let mut protocol = rd8(ip + IPV6_NEXT_HEADER);
    let mut offset = l3_offset + IPV6_HLEN as u32;
    let mut result: u64 = 0;
    // depth 0..4
    ipv6_transport_step(data, data_end, &mut protocol, &mut offset, &mut result, protocol_out);
    ipv6_transport_step(data, data_end, &mut protocol, &mut offset, &mut result, protocol_out);
    ipv6_transport_step(data, data_end, &mut protocol, &mut offset, &mut result, protocol_out);
    ipv6_transport_step(data, data_end, &mut protocol, &mut offset, &mut result, protocol_out);
    if result == 0 {
        IPV6_TRANSPORT_DROP as u64
    } else {
        result
    }
}

/// shared_network.bpf.c::ingress_ipv6
#[inline(never)]
fn ingress_ipv6(skb: Skb, l3_offset: u32, control: &SharedControl, source_mac_first: u32, source_mac_last: u16) -> i32 {
    let data = skb.data();
    let data_end = skb.data_end();
    let ip = data + l3_offset as usize;
    if ip + IPV6_HLEN > data_end || network_order32(rd32(ip)) >> 28 != 6 {
        return shared_ingress_pass();
    }
    let mut protocol = 0u8;
    let transport_result = ipv6_transport_offset(data, data_end, l3_offset, &mut protocol);
    let mut transport = transport_result as u32;
    if transport == IPV6_TRANSPORT_DROP {
        return TC_ACT_SHOT;
    }
    if transport == IPV6_TRANSPORT_BYPASS {
        return shared_ingress_pass();
    }
    if transport == IPV6_TRANSPORT_FRAGMENT {
        return shared_ingress_fragment_pass();
    }
    if transport & IPV6_TRANSPORT_MASK < IPV6_TRANSPORT_MIN_OFFSET
        || transport & IPV6_TRANSPORT_MASK > IPV6_TRANSPORT_MAX_OFFSET
    {
        return TC_ACT_SHOT;
    }
    transport &= IPV6_TRANSPORT_MASK;
    if !selected_protocol(protocol, control) {
        return shared_ingress_pass();
    }
    let scratch = shared_scratch.lookup(&0u32);
    if scratch.is_null() {
        return TC_ACT_SHOT;
    }
    let ports = data + transport as usize;
    if ports + PORTS_LEN > data_end {
        return TC_ACT_SHOT;
    }
    let source_port_raw = rd16(ports);
    let destination_port_raw = rd16(ports + 2);
    let source_port = network_order16(source_port_raw);
    let destination_port = network_order16(destination_port_raw);
    let source = addr16_at(ip + IPV6_SOURCE);
    let destination = addr16_at(ip + IPV6_DESTINATION);
    unsafe {
        let s = &mut *scratch;
        write_bytes(addr_of_mut!(s.original), 0, 1);
        s.original.ifindex = skb.ifindex();
        s.original.family = AF_INET6;
        s.original.protocol = protocol;
        s.original.client_port = source_port;
        s.original.original_port = destination_port;
        s.source_mac.address = source_mac_bytes(source_mac_first, source_mac_last);
        copy_address(s.original.client_addr.as_mut_ptr(), (ip + IPV6_SOURCE) as *const u8);
        copy_address(s.original.original_addr.as_mut_ptr(), (ip + IPV6_DESTINATION) as *const u8);
    }
    if dhcp_packet(protocol, source_port, destination_port) {
        return shared_ingress_pass();
    }
    if ipv6_safety_bypass(&destination) {
        return shared_ingress_pass();
    }
    let force_intercept = control.flags & F::FORCE_INTERCEPT_IPV6 != 0 && shared_force::force_ipv6(&destination);
    let port_policy = if force_intercept { SB_SHARED_POLICY_PROXY } else { shared_port_policy(protocol, destination_port) };
    if port_policy == SB_SHARED_POLICY_BYPASS {
        return shared_ingress_pass();
    }
    let respect_source = port_policy == SB_SHARED_POLICY_RESPECT_SOURCE;
    let mut tcp_sequence = 0u32;
    let initial_syn = initial_tcp_syn(protocol, ports, data_end, &mut tcp_sequence);
    let cached = load_cached_token(scratch, initial_syn);
    if !cached && port_policy != SB_SHARED_POLICY_PROXY {
        if !respect_source && load_cached_bypass(scratch, control, protocol, initial_syn, tcp_sequence) {
            return shared_ingress_pass();
        }
        if !ipv6_client_selected(unsafe { &(*scratch).source_mac.address }, &source, control) {
            cache_bypass(scratch, protocol, tcp_sequence);
            return shared_ingress_pass();
        }
        if !respect_source {
            let policy = ipv6_policy(&destination, control);
            if policy != SB_SHARED_POLICY_PROXY {
                if policy == SB_SHARED_POLICY_CACHE_BYPASS {
                    cache_bypass(scratch, protocol, tcp_sequence);
                }
                return shared_ingress_pass();
            }
            if port_policy == SB_SHARED_POLICY_DROP_SELECTED {
                return TC_ACT_SHOT;
            }
        }
    }

    // The transport offset goes through scratch memory: its extension-header dependent bounds
    // would otherwise make the verifier walk reserve_token once per header layout.
    unsafe { (*scratch).transport_offset = transport };
    if !cached && !reserve_token(scratch, control) {
        return TC_ACT_SHOT;
    }
    unsafe {
        rewrite_ipv6(
            skb,
            l3_offset,
            (*scratch).transport_offset,
            false,
            (*scratch).original.original_addr.as_ptr(),
            (*scratch).token.token_addr.as_ptr(),
            destination_port_raw,
            network_order16(control.listener_port),
            protocol,
        )
    }
}

/// shared_network.bpf.c::egress_ipv6
#[inline(never)]
fn egress_ipv6(skb: Skb, l3_offset: u32, control: &SharedControl) -> i32 {
    let data = skb.data();
    let data_end = skb.data_end();
    let ip = data + l3_offset as usize;
    if ip + IPV6_HLEN > data_end || network_order32(rd32(ip)) >> 28 != 6 {
        return shared_egress_pass();
    }
    if !ipv6_token_address(ip + IPV6_SOURCE, control) {
        return shared_egress_pass();
    }
    let mut protocol = 0u8;
    let transport_result = ipv6_transport_offset(data, data_end, l3_offset, &mut protocol);
    let mut transport = transport_result as u32;
    if transport == IPV6_TRANSPORT_BYPASS {
        return TC_ACT_SHOT;
    }
    if transport == IPV6_TRANSPORT_FRAGMENT {
        return shared_egress_fragment_pass();
    }
    if transport & IPV6_TRANSPORT_MASK < IPV6_TRANSPORT_MIN_OFFSET
        || transport & IPV6_TRANSPORT_MASK > IPV6_TRANSPORT_MAX_OFFSET
    {
        return TC_ACT_SHOT;
    }
    transport &= IPV6_TRANSPORT_MASK;
    if !selected_protocol(protocol, control) {
        return TC_ACT_SHOT;
    }
    let scratch = shared_scratch.lookup(&0u32);
    if scratch.is_null() {
        return TC_ACT_SHOT;
    }
    let ports = data + transport as usize;
    if ports + PORTS_LEN > data_end {
        return TC_ACT_SHOT;
    }
    let source_port_raw = rd16(ports);
    if network_order16(source_port_raw) != control.listener_port {
        return shared_egress_pass();
    }
    let destination_port_raw = rd16(ports + 2);
    unsafe {
        let s = &mut *scratch;
        write_bytes(addr_of_mut!(s.listener_key), 0, 1);
        s.listener_key.family = AF_INET6;
        s.listener_key.protocol = protocol;
        s.listener_key.client_port = network_order16(destination_port_raw);
        s.listener_key.listener_port = control.listener_port;
        copy_address(s.listener_key.client_addr.as_mut_ptr(), (ip + IPV6_DESTINATION) as *const u8);
        copy_address(s.listener_key.token_addr.as_mut_ptr(), (ip + IPV6_SOURCE) as *const u8);
        let original = shared_flow_by_token.lookup(&s.listener_key);
        if original.is_null() || (*original).ifindex != skb.ifindex() {
            return TC_ACT_SHOT;
        }
        s.original_value = *original;
        rewrite_ipv6(
            skb,
            l3_offset,
            transport,
            true,
            s.listener_key.token_addr.as_ptr(),
            s.original_value.addr.as_ptr(),
            source_port_raw,
            network_order16(s.original_value.port),
            protocol,
        )
    }
}

/// shared_network.bpf.c::pull_headers: pull the longest parsed header layout into the linear
/// area before anything is parsed.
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

/// The VLAN walk shared by classify_ingress / classify_egress.
#[inline(always)]
fn walk_vlans(data: usize, data_end: usize, protocol: &mut u16, l3_offset: &mut u32) -> bool {
    let mut depth = 0;
    while depth < 2 {
        if *protocol != ETH_P_8021Q_VALUE && *protocol != ETH_P_8021AD_VALUE {
            break;
        }
        let vlan = data + *l3_offset as usize;
        if vlan + VLAN_HLEN > data_end {
            return false;
        }
        *protocol = network_order16(rd16(vlan + 2));
        *l3_offset += VLAN_HLEN as u32;
        depth += 1;
    }
    true
}

/// shared_network.bpf.c::classify_ingress
#[inline(never)]
fn classify_ingress(skb: Skb) -> i32 {
    let control = shared_control.lookup(&0u32);
    if control.is_null() || unsafe { (*control).enabled } == 0 {
        return shared_ingress_pass();
    }
    let control = unsafe { &*control };
    pull_headers(skb, SB_SHARED_PULL_LENGTH);
    let data = skb.data();
    let data_end = skb.data_end();
    if data + ETHERNET_HLEN > data_end {
        return shared_ingress_pass();
    }
    let mut protocol = network_order16(rd16(data + 12));
    let mut l3_offset = ETHERNET_HLEN as u32;
    if !walk_vlans(data, data_end, &mut protocol, &mut l3_offset) {
        return shared_ingress_pass();
    }
    let source_mac_first = rd32(data + 6);
    let source_mac_last = rd16(data + 10);
    if protocol == ETH_P_IP_VALUE && control.flags & F::IPV4 != 0 {
        return ingress_ipv4(skb, l3_offset, control, source_mac_first, source_mac_last);
    }
    if protocol == ETH_P_IPV6_VALUE && control.flags & F::IPV6 != 0 {
        return ingress_ipv6(skb, l3_offset, control, source_mac_first, source_mac_last);
    }
    shared_ingress_pass()
}

/// shared_network.bpf.c::classify_egress
#[inline(never)]
fn classify_egress(skb: Skb) -> i32 {
    let control = shared_control.lookup(&0u32);
    if control.is_null() || unsafe { (*control).enabled } == 0 {
        return shared_egress_pass();
    }
    let control = unsafe { &*control };
    let data = skb.data();
    let data_end = skb.data_end();
    if data + ETHERNET_HLEN > data_end {
        return shared_egress_pass();
    }
    let mut protocol = network_order16(rd16(data + 12));
    let mut l3_offset = ETHERNET_HLEN as u32;
    if !walk_vlans(data, data_end, &mut protocol, &mut l3_offset) {
        return shared_egress_pass();
    }
    if protocol == ETH_P_IP_VALUE && control.flags & F::IPV4 != 0 {
        return egress_ipv4(skb, l3_offset, control);
    }
    if protocol == ETH_P_IPV6_VALUE && control.flags & F::IPV6 != 0 {
        return egress_ipv6(skb, l3_offset, control);
    }
    shared_egress_pass()
}

/// shared_network.bpf.c::sing_ebpf_shared_ingress
#[unsafe(no_mangle)]
#[unsafe(link_section = "classifier/ingress")]
pub extern "C" fn sing_ebpf_shared_ingress(skb: *mut __sk_buff) -> i32 {
    classify_ingress(Skb(skb))
}

/// shared_network.bpf.c::sing_ebpf_shared_egress
#[unsafe(no_mangle)]
#[unsafe(link_section = "classifier/egress")]
pub extern "C" fn sing_ebpf_shared_egress(skb: *mut __sk_buff) -> i32 {
    classify_egress(Skb(skb))
}

license!();
