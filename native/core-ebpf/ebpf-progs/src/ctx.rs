//! Context field access. Every context field is read and written with one volatile 32-bit
//! access at its fixed offset, which is what the C sources get from clang and what older
//! verifiers (Linux 4.19 for `user_ip6`) insist on: LLVM must not narrow, widen or merge them.

use core::ptr::{addr_of, addr_of_mut, read_volatile, write_volatile};

use aya_ebpf::bindings::bpf_sock_addr;

/// `struct bpf_sock_addr *` accessors.
#[derive(Clone, Copy)]
pub struct SockAddr(pub *mut bpf_sock_addr);

impl SockAddr {
    #[inline(always)]
    pub fn user_ip4(self) -> u32 {
        unsafe { read_volatile(addr_of!((*self.0).user_ip4)) }
    }
    #[inline(always)]
    pub fn set_user_ip4(self, v: u32) {
        unsafe { write_volatile(addr_of_mut!((*self.0).user_ip4), v) }
    }
    #[inline(always)]
    pub fn user_ip6(self) -> [u32; 4] {
        unsafe {
            [
                read_volatile(addr_of!((*self.0).user_ip6[0])),
                read_volatile(addr_of!((*self.0).user_ip6[1])),
                read_volatile(addr_of!((*self.0).user_ip6[2])),
                read_volatile(addr_of!((*self.0).user_ip6[3])),
            ]
        }
    }
    #[inline(always)]
    pub fn set_user_ip6(self, a: &[u32; 4]) {
        unsafe {
            write_volatile(addr_of_mut!((*self.0).user_ip6[0]), a[0]);
            write_volatile(addr_of_mut!((*self.0).user_ip6[1]), a[1]);
            write_volatile(addr_of_mut!((*self.0).user_ip6[2]), a[2]);
            write_volatile(addr_of_mut!((*self.0).user_ip6[3]), a[3]);
        }
    }
    /// `(__u16)ctx->user_port` (network order).
    #[inline(always)]
    pub fn user_port(self) -> u16 {
        unsafe { read_volatile(addr_of!((*self.0).user_port)) as u16 }
    }
    /// `ctx->user_port = v` (network order).
    #[inline(always)]
    pub fn set_user_port(self, v: u16) {
        unsafe { write_volatile(addr_of_mut!((*self.0).user_port), v as u32) }
    }
    #[inline(always)]
    pub fn protocol(self) -> u32 {
        unsafe { read_volatile(addr_of!((*self.0).protocol)) }
    }
    /// `ctx->sk`.
    #[inline(always)]
    pub fn sk(self) -> *mut aya_ebpf::bindings::bpf_sock {
        unsafe { read_volatile(addr_of!((*self.0).__bindgen_anon_1.sk)) }
    }
    #[inline(always)]
    pub fn as_void(self) -> *mut aya_ebpf::cty::c_void {
        self.0.cast()
    }
}

use aya_ebpf::bindings::__sk_buff;

/// `struct __sk_buff *` accessors (32-bit context loads / stores at fixed offsets).
#[derive(Clone, Copy)]
pub struct Skb(pub *mut __sk_buff);

macro_rules! skb_u32 {
    ($get:ident, $set:ident, $field:ident) => {
        #[inline(always)]
        pub fn $get(self) -> u32 {
            unsafe { read_volatile(addr_of!((*self.0).$field)) }
        }
        #[inline(always)]
        pub fn $set(self, v: u32) {
            unsafe { write_volatile(addr_of_mut!((*self.0).$field), v) }
        }
    };
}

impl Skb {
    skb_u32!(len, set_len_unused, len);
    skb_u32!(pkt_type, set_pkt_type_unused, pkt_type);
    skb_u32!(mark, set_mark, mark);
    skb_u32!(protocol, set_protocol_unused, protocol);
    skb_u32!(vlan_present, set_vlan_present_unused, vlan_present);
    skb_u32!(ingress_ifindex, set_ingress_ifindex_unused, ingress_ifindex);
    skb_u32!(ifindex, set_ifindex_unused, ifindex);

    #[inline(always)]
    pub fn cb(self, i: usize) -> u32 {
        unsafe { read_volatile(addr_of!((*self.0).cb[i])) }
    }
    #[inline(always)]
    pub fn set_cb(self, i: usize, v: u32) {
        unsafe { write_volatile(addr_of_mut!((*self.0).cb[i]), v) }
    }
    /// `(void *)(long)skb->data` (volatile: `SKB_DATA`).
    #[inline(always)]
    pub fn data(self) -> usize {
        unsafe { read_volatile(addr_of!((*self.0).data)) as usize }
    }
    /// `(void *)(long)skb->data_end` (volatile: `SKB_DATA_END`).
    #[inline(always)]
    pub fn data_end(self) -> usize {
        unsafe { read_volatile(addr_of!((*self.0).data_end)) as usize }
    }
    /// `skb->sk`.
    #[inline(always)]
    pub fn sk(self) -> *mut aya_ebpf::bindings::bpf_sock {
        unsafe { read_volatile(addr_of!((*self.0).__bindgen_anon_2.sk)) }
    }
    #[inline(always)]
    pub fn as_void(self) -> *mut aya_ebpf::cty::c_void {
        self.0.cast()
    }
}
