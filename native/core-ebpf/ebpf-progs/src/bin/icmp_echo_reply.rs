//! sing-ebpf `native/icmp_echo_reply.bpf.c`: answers ICMP / ICMPv6 Echo Requests to the
//! ForceIntercept prefixes with an Echo Reply built in place and bounced straight back.
//!
//! Parsing is limited to the fully bounds-checked subset of the C object: IPv4 without options
//! or fragmentation, IPv6 with no extension header in front of ICMPv6. Everything else passes
//! through unmodified (`TC_ACT_UNSPEC`).
#![no_std]
#![no_main]

use core::ptr::{addr_of, read_unaligned};

use aya_ebpf::bindings::__sk_buff;
use core_ebpf_progs::{
    abi::icmp::{
        IcmpEchoReplyControl, FLAG_ENABLED, FLAG_IPV4, FLAG_LOCAL_IPV6, FLAG_SHARED_IPV6, STAT_COUNT, STAT_PASS_THROUGH,
        STAT_REPLY, STAT_REWRITE_FAILURE,
    },
    ctx::Skb,
    force_maps, helpers as h, license, map,
    maps::*,
    net::{network_order16, network_order32},
};

const TC_ACT_OK: i32 = 0;
const TC_ACT_SHOT: i32 = 2;
const TC_ACT_UNSPEC: i32 = -1;

const BPF_F_INGRESS: u64 = 1 << 0;
const BPF_F_PSEUDO_HDR: u64 = 1 << 4;

const ETH_P_IP_VALUE: u16 = 0x0800;
const ETH_P_IPV6_VALUE: u16 = 0x86dd;
const ETH_P_8021Q_VALUE: u16 = 0x8100;
const ETH_P_8021AD_VALUE: u16 = 0x88a8;

const IPPROTO_ICMP_VALUE: u8 = 1;
const IPPROTO_ICMPV6_VALUE: u8 = 58;

const IPV4_FRAGMENT_OFFSET_MASK: u16 = 0x1fff;
const IPV4_FRAGMENT_MORE: u16 = 0x2000;

const ICMP_ECHO_REQUEST_VALUE: u8 = 8;
const ICMP_ECHO_REPLY_VALUE: u8 = 0;
const ICMPV6_ECHO_REQUEST_VALUE: u8 = 128;
const ICMPV6_ECHO_REPLY_VALUE: u8 = 129;

// `struct ethernet_header`, `vlan_header`, `ipv4_header`, `ipv6_header`, `icmp_echo_header`.
const ETHERNET_HLEN: usize = 14;
const VLAN_HLEN: usize = 4;
const IPV4_HLEN: usize = 20;
const IPV6_HLEN: usize = 40;
const ICMP_ECHO_HLEN: usize = 8;
const IPV4_TOTAL_LENGTH: usize = 2;
const IPV4_FRAGMENT_OFFSET: usize = 6;
const IPV4_PROTOCOL: usize = 9;
const IPV4_CHECKSUM: u32 = 10;
const IPV4_SOURCE: usize = 12;
const IPV4_DESTINATION: usize = 16;
const IPV6_PAYLOAD_LENGTH: usize = 4;
const IPV6_NEXT_HEADER: usize = 6;
const IPV6_SOURCE: usize = 8;
const IPV6_DESTINATION: usize = 24;
const ICMP_TYPE: u32 = 0;
const ICMP_CHECKSUM: u32 = 2;

/// `SB_ICMP_PULL_LENGTH_ETHERNET` / `SB_ICMP_PULL_LENGTH_RAW_IP`.
const SB_ICMP_PULL_LENGTH_ETHERNET: u32 = (ETHERNET_HLEN + 2 * VLAN_HLEN + IPV6_HLEN + ICMP_ECHO_HLEN) as u32;
const SB_ICMP_PULL_LENGTH_RAW_IP: u32 = (IPV6_HLEN + ICMP_ECHO_HLEN) as u32;

force_maps!(icmp_local, icmp_local_force4, icmp_local_force6);
force_maps!(icmp_shared, icmp_shared_force4, icmp_shared_force6);

map!(icmp_echo_reply_control: u32 => IcmpEchoReplyControl = BPF_MAP_TYPE_ARRAY as u32, 1, 0);
map!(icmp_echo_reply_stats: u32 => u64 = BPF_MAP_TYPE_PERCPU_ARRAY as u32, STAT_COUNT, 0);

/// icmp_echo_reply.bpf.c::record_icmp_echo_reply_stat
#[inline(always)]
fn record_icmp_echo_reply_stat(key: u32) {
    let counter = icmp_echo_reply_stats.lookup(&key);
    if !counter.is_null() {
        unsafe { *counter += 1 };
    }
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

#[inline(always)]
fn rd_bytes<const N: usize>(p: usize) -> [u8; N] {
    unsafe { read_unaligned(p as *const [u8; N]) }
}

#[inline(always)]
fn skb_store_bytes(skb: Skb, offset: u32, from: *const u8, length: u32) -> i64 {
    unsafe { h::bpf_skb_store_bytes(skb.0, offset, from.cast(), length, 0) }
}

/// icmp_echo_reply.bpf.c::pull_headers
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

/// icmp_echo_reply.bpf.c::load_control
#[inline(always)]
fn load_control() -> *const IcmpEchoReplyControl {
    icmp_echo_reply_control.lookup(&0u32)
}

/// icmp_echo_reply.bpf.c::parse_ethernet
#[inline(always)]
fn parse_ethernet(data: usize, data_end: usize, protocol: &mut u16, l3_offset: &mut u32) -> bool {
    if data + ETHERNET_HLEN > data_end {
        return false;
    }
    *protocol = network_order16(rd16(data + 12));
    *l3_offset = ETHERNET_HLEN as u32;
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

/// icmp_echo_reply.bpf.c::swap_ethernet_addresses: the reply goes back to the requesting
/// client (shared), or reads as PACKET_HOST once reinjected into this device (local).
#[inline(always)]
fn swap_ethernet_addresses(skb: Skb) -> bool {
    let data = skb.data();
    let data_end = skb.data_end();
    if data + ETHERNET_HLEN > data_end {
        return false;
    }
    let old_destination: [u8; 6] = rd_bytes(data);
    let old_source: [u8; 6] = rd_bytes(data + 6);
    if skb_store_bytes(skb, 0, old_source.as_ptr(), 6) != 0 || skb_store_bytes(skb, 6, old_destination.as_ptr(), 6) != 0 {
        return false;
    }
    true
}

/// icmp_echo_reply.bpf.c::find_ipv4_echo_request: pass-through is counted only once the packet
/// is known to be ICMP. Returns the IPv4 header address.
#[inline(always)]
fn find_ipv4_echo_request(data: usize, data_end: usize, packet_length: u32, l3_offset: u32, shared: bool) -> Option<usize> {
    let header = data + l3_offset as usize;
    if header + IPV4_HLEN > data_end {
        return None;
    }
    if rd8(header + IPV4_PROTOCOL) != IPPROTO_ICMP_VALUE {
        return None;
    }
    let version_ihl = rd8(header);
    if version_ihl >> 4 != 4 || version_ihl & 0x0f != 5 {
        record_icmp_echo_reply_stat(STAT_PASS_THROUGH);
        return None;
    }
    if network_order16(rd16(header + IPV4_FRAGMENT_OFFSET)) & (IPV4_FRAGMENT_OFFSET_MASK | IPV4_FRAGMENT_MORE) != 0 {
        record_icmp_echo_reply_stat(STAT_PASS_THROUGH);
        return None;
    }
    let total_length = network_order16(rd16(header + IPV4_TOTAL_LENGTH));
    if (total_length as usize) < IPV4_HLEN + ICMP_ECHO_HLEN {
        record_icmp_echo_reply_stat(STAT_PASS_THROUGH);
        return None;
    }
    if packet_length < l3_offset || total_length as u32 > packet_length - l3_offset {
        record_icmp_echo_reply_stat(STAT_PASS_THROUGH);
        return None;
    }
    let destination: [u8; 4] = rd_bytes(header + IPV4_DESTINATION);
    let forced = if shared { icmp_shared::force_ipv4(&destination) } else { icmp_local::force_ipv4(&destination) };
    if !forced {
        record_icmp_echo_reply_stat(STAT_PASS_THROUGH);
        return None;
    }
    let echo = header + IPV4_HLEN;
    if echo + ICMP_ECHO_HLEN > data_end {
        record_icmp_echo_reply_stat(STAT_PASS_THROUGH);
        return None;
    }
    if rd8(echo) != ICMP_ECHO_REQUEST_VALUE || rd8(echo + 1) != 0 {
        record_icmp_echo_reply_stat(STAT_PASS_THROUGH);
        return None;
    }
    Some(header)
}

/// icmp_echo_reply.bpf.c::find_ipv6_echo_request. Returns the IPv6 header address.
#[inline(always)]
fn find_ipv6_echo_request(data: usize, data_end: usize, packet_length: u32, l3_offset: u32, shared: bool) -> Option<usize> {
    let header = data + l3_offset as usize;
    if header + IPV6_HLEN > data_end {
        return None;
    }
    if rd8(header + IPV6_NEXT_HEADER) != IPPROTO_ICMPV6_VALUE {
        return None;
    }
    if network_order32(rd32(header)) >> 28 != 6 {
        record_icmp_echo_reply_stat(STAT_PASS_THROUGH);
        return None;
    }
    let payload_length = network_order16(rd16(header + IPV6_PAYLOAD_LENGTH));
    if (payload_length as usize) < ICMP_ECHO_HLEN {
        record_icmp_echo_reply_stat(STAT_PASS_THROUGH);
        return None;
    }
    if packet_length < l3_offset || payload_length as u32 + IPV6_HLEN as u32 > packet_length - l3_offset {
        record_icmp_echo_reply_stat(STAT_PASS_THROUGH);
        return None;
    }
    let destination: [u8; 16] = rd_bytes(header + IPV6_DESTINATION);
    let forced = if shared { icmp_shared::force_ipv6(&destination) } else { icmp_local::force_ipv6(&destination) };
    if !forced {
        record_icmp_echo_reply_stat(STAT_PASS_THROUGH);
        return None;
    }
    let echo = header + IPV6_HLEN;
    if echo + ICMP_ECHO_HLEN > data_end {
        record_icmp_echo_reply_stat(STAT_PASS_THROUGH);
        return None;
    }
    if rd8(echo) != ICMPV6_ECHO_REQUEST_VALUE || rd8(echo + 1) != 0 {
        record_icmp_echo_reply_stat(STAT_PASS_THROUGH);
        return None;
    }
    Some(header)
}

/// The `{type, code}` byte pair as the 16-bit word the checksum helpers fold.
#[inline(always)]
fn type_code(t: u8, code: u8) -> u16 {
    u16::from_ne_bytes([t, code])
}

/// icmp_echo_reply.bpf.c::reply_ipv4_echo
#[inline(always)]
fn reply_ipv4_echo(skb: Skb, l3_offset: u32, old_source: u32, old_destination: u32, old_type: u8, old_code: u8) -> i32 {
    let new_source = old_destination;
    let new_destination = old_source;
    let source_offset = l3_offset + IPV4_SOURCE as u32;
    let destination_offset = l3_offset + IPV4_DESTINATION as u32;
    let checksum_offset = l3_offset + IPV4_CHECKSUM;
    let icmp_offset = l3_offset + IPV4_HLEN as u32;
    let new_type = ICMP_ECHO_REPLY_VALUE;
    let old_type_code = type_code(old_type, old_code);
    let new_type_code = type_code(new_type, old_code);
    let icmp_checksum_offset = icmp_offset + ICMP_CHECKSUM;
    unsafe {
        if h::bpf_l3_csum_replace(skb.0, checksum_offset, old_source as u64, new_source as u64, 4) != 0
            || h::bpf_l3_csum_replace(skb.0, checksum_offset, old_destination as u64, new_destination as u64, 4) != 0
            || h::bpf_l4_csum_replace(skb.0, icmp_checksum_offset, old_type_code as u64, new_type_code as u64, 2) != 0
            || skb_store_bytes(skb, source_offset, addr_of!(new_source).cast(), 4) != 0
            || skb_store_bytes(skb, destination_offset, addr_of!(new_destination).cast(), 4) != 0
            || skb_store_bytes(skb, icmp_offset + ICMP_TYPE, addr_of!(new_type), 1) != 0
        {
            record_icmp_echo_reply_stat(STAT_REWRITE_FAILURE);
            return TC_ACT_SHOT;
        }
    }
    record_icmp_echo_reply_stat(STAT_REPLY);
    TC_ACT_OK
}

/// icmp_echo_reply.bpf.c::reply_ipv6_echo
#[inline(always)]
fn reply_ipv6_echo(skb: Skb, l3_offset: u32, old_addresses: &[u32; 8], old_type: u8, old_code: u8) -> i32 {
    let new_addresses: [u32; 8] = [
        old_addresses[4],
        old_addresses[5],
        old_addresses[6],
        old_addresses[7],
        old_addresses[0],
        old_addresses[1],
        old_addresses[2],
        old_addresses[3],
    ];
    let source_offset = l3_offset + IPV6_SOURCE as u32;
    let icmp_offset = l3_offset + IPV6_HLEN as u32;
    let new_type = ICMPV6_ECHO_REPLY_VALUE;
    let old_type_code = type_code(old_type, old_code);
    let new_type_code = type_code(new_type, old_code);
    let icmp_checksum_offset = icmp_offset + ICMP_CHECKSUM;
    let address_diff = unsafe {
        h::bpf_csum_diff(old_addresses.as_ptr() as *mut u32, 32, new_addresses.as_ptr() as *mut u32, 32, 0)
    };
    if address_diff < 0 {
        record_icmp_echo_reply_stat(STAT_REWRITE_FAILURE);
        return TC_ACT_SHOT;
    }
    unsafe {
        if h::bpf_l4_csum_replace(skb.0, icmp_checksum_offset, 0, address_diff as u64, BPF_F_PSEUDO_HDR) != 0
            || h::bpf_l4_csum_replace(skb.0, icmp_checksum_offset, old_type_code as u64, new_type_code as u64, 2) != 0
            || skb_store_bytes(skb, source_offset, new_addresses.as_ptr().cast(), 32) != 0
            || skb_store_bytes(skb, icmp_offset + ICMP_TYPE, addr_of!(new_type), 1) != 0
        {
            record_icmp_echo_reply_stat(STAT_REWRITE_FAILURE);
            return TC_ACT_SHOT;
        }
    }
    record_icmp_echo_reply_stat(STAT_REPLY);
    TC_ACT_OK
}

/// The IPv4 / IPv6 answer shared by local_reply and shared_reply; `redirect_flags` is
/// `BPF_F_INGRESS` for local (reinject into this device) and 0 for shared (back out).
#[inline(always)]
fn reply(skb: Skb, control: &IcmpEchoReplyControl, ethernet: bool, shared: bool, ipv6_flag: u32, redirect_flags: u64) -> i32 {
    let data = skb.data();
    let data_end = skb.data_end();
    let mut ether_type = 0u16;
    let mut l3_offset = 0u32;
    if ethernet {
        if !parse_ethernet(data, data_end, &mut ether_type, &mut l3_offset) {
            return TC_ACT_UNSPEC;
        }
    } else {
        ether_type = network_order16(skb.protocol() as u16);
        l3_offset = 0;
    }
    if ether_type == ETH_P_IP_VALUE && control.flags & FLAG_IPV4 != 0 {
        let Some(ip) = find_ipv4_echo_request(data, data_end, skb.len(), l3_offset, shared) else {
            return TC_ACT_UNSPEC;
        };
        let old_source = rd32(ip + IPV4_SOURCE);
        let old_destination = rd32(ip + IPV4_DESTINATION);
        let old_type = rd8(ip + IPV4_HLEN);
        let old_code = rd8(ip + IPV4_HLEN + 1);
        if ethernet && !swap_ethernet_addresses(skb) {
            record_icmp_echo_reply_stat(STAT_REWRITE_FAILURE);
            return TC_ACT_SHOT;
        }
        let result = reply_ipv4_echo(skb, l3_offset, old_source, old_destination, old_type, old_code);
        if result != TC_ACT_OK {
            return result;
        }
        return unsafe { h::bpf_redirect(skb.ifindex(), redirect_flags) } as i32;
    }
    if ether_type == ETH_P_IPV6_VALUE && control.flags & ipv6_flag != 0 {
        let Some(ip) = find_ipv6_echo_request(data, data_end, skb.len(), l3_offset, shared) else {
            return TC_ACT_UNSPEC;
        };
        let mut old_addresses = [0u32; 8];
        let mut i = 0;
        while i < 8 {
            old_addresses[i] = rd32(ip + IPV6_SOURCE + i * 4);
            i += 1;
        }
        let old_type = rd8(ip + IPV6_HLEN);
        let old_code = rd8(ip + IPV6_HLEN + 1);
        if ethernet && !swap_ethernet_addresses(skb) {
            record_icmp_echo_reply_stat(STAT_REWRITE_FAILURE);
            return TC_ACT_SHOT;
        }
        let result = reply_ipv6_echo(skb, l3_offset, &old_addresses, old_type, old_code);
        if result != TC_ACT_OK {
            return result;
        }
        return unsafe { h::bpf_redirect(skb.ifindex(), redirect_flags) } as i32;
    }
    TC_ACT_UNSPEC
}

/// icmp_echo_reply.bpf.c::local_reply: only locally generated requests (no ingress ifindex),
/// reinjected into this device's receive path.
#[inline(always)]
fn local_reply(skb: Skb, ethernet: bool) -> i32 {
    let control = load_control();
    if control.is_null() || unsafe { (*control).flags } & FLAG_ENABLED == 0 {
        return TC_ACT_UNSPEC;
    }
    if skb.ingress_ifindex() != 0 {
        return TC_ACT_UNSPEC;
    }
    reply(skb, unsafe { &*control }, ethernet, false, FLAG_LOCAL_IPV6, BPF_F_INGRESS)
}

/// icmp_echo_reply.bpf.c::shared_reply: requests from shared clients, sent back out of the
/// interface they came in on.
#[inline(always)]
fn shared_reply(skb: Skb, ethernet: bool) -> i32 {
    let control = load_control();
    if control.is_null() || unsafe { (*control).flags } & FLAG_ENABLED == 0 {
        return TC_ACT_UNSPEC;
    }
    pull_headers(skb, if ethernet { SB_ICMP_PULL_LENGTH_ETHERNET } else { SB_ICMP_PULL_LENGTH_RAW_IP });
    reply(skb, unsafe { &*control }, ethernet, true, FLAG_SHARED_IPV6, 0)
}

macro_rules! classifier {
    ($section:literal, $name:ident, |$s:ident| $body:expr) => {
        #[unsafe(no_mangle)]
        #[unsafe(link_section = $section)]
        pub extern "C" fn $name(skb: *mut __sk_buff) -> i32 {
            let $s = Skb(skb);
            $body
        }
    };
}

classifier!("classifier/icmp_echo_reply_local_reply_ethernet", sing_ebpf_icmp_echo_reply_local_reply_ethernet, |s| local_reply(s, true));
classifier!("classifier/icmp_echo_reply_local_reply_raw_ip", sing_ebpf_icmp_echo_reply_local_reply_raw_ip, |s| local_reply(s, false));
classifier!("classifier/icmp_echo_reply_shared_reply_ethernet", sing_ebpf_icmp_echo_reply_shared_reply_ethernet, |s| shared_reply(s, true));
classifier!("classifier/icmp_echo_reply_shared_reply_raw_ip", sing_ebpf_icmp_echo_reply_shared_reply_raw_ip, |s| shared_reply(s, false));

license!();
