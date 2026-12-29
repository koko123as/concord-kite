//! sing-ebpf `native/private_lookup.bpf.c`: the frozen per-delivery-pair `sk_lookup` entry gate.
//! The loader (`tc.go::LoadPrivateLookup`) replaces `private_control_map` with `tc_control` and
//! `private_listeners` with `tc_listener_sockets`, so only `private_entry_map` is created here.
#![no_std]
#![no_main]

use core_ebpf_progs::{
    abi::{
        private_lookup::{
            PrivateControl, PrivateEntry, CONTROL_MAP_VALUE_SIZE, FLAG_TCP, FLAG_UDP, LISTENER_TCP4, LISTENER_UDP4,
        },
        AF_INET, AF_INET6, IPPROTO_TCP, IPPROTO_UDP,
    },
    bindings::{bpf_sk_lookup, bpf_sock},
    helpers::{bpf_sk_assign, bpf_sk_release},
    license, map,
    maps::*,
    SK_DROP, SK_PASS,
};

map!(private_control_map: u32 => PrivateControl = BPF_MAP_TYPE_ARRAY as u32, 1, 0, sized(4, CONTROL_MAP_VALUE_SIZE));
map!(private_listeners: u32 => u32 = BPF_MAP_TYPE_SOCKMAP as u32, 4, 0);
map!(private_entry_map: u32 => PrivateEntry = BPF_MAP_TYPE_ARRAY as u32, 1, 0);

/// private_lookup.bpf.c::sing_ebpf_private_lookup
#[unsafe(no_mangle)]
#[unsafe(link_section = "sk_lookup")]
pub extern "C" fn sing_ebpf_private_lookup(ctx: *mut bpf_sk_lookup) -> u32 {
    let zero = 0u32;
    let control = private_control_map.lookup(&zero);
    let entry = private_entry_map.lookup(&zero);
    // The entry is frozen before attaching and never updated. A generation
    // switch revokes old links even if their packets are still queued.
    if control.is_null() || entry.is_null() {
        return SK_PASS;
    }
    let (control, entry, ctx) = unsafe { (&*control, &*entry, &*ctx) };
    if control.enabled == 0
        || entry.ifindex == 0
        || ctx.ingress_ifindex != entry.ifindex
        || control.generation != entry.generation
    {
        return SK_PASS;
    }
    let mut listener = if ctx.protocol == IPPROTO_TCP as u32 {
        if control.flags & FLAG_TCP == 0 {
            return SK_PASS;
        }
        LISTENER_TCP4
    } else if ctx.protocol == IPPROTO_UDP as u32 {
        if control.flags & FLAG_UDP == 0 {
            return SK_PASS;
        }
        LISTENER_UDP4
    } else {
        return SK_PASS;
    };
    if ctx.family == AF_INET6 as u32 {
        listener += 1;
    } else if ctx.family != AF_INET as u32 {
        return SK_PASS;
    }
    let socket = private_listeners.lookup(&listener).cast::<bpf_sock>();
    if socket.is_null() {
        return SK_DROP;
    }
    let result = unsafe { bpf_sk_assign((ctx as *const bpf_sk_lookup).cast_mut().cast(), socket.cast(), 0) };
    unsafe { bpf_sk_release(socket.cast()) };
    if result != 0 {
        SK_DROP
    } else {
        SK_PASS
    }
}

license!();
