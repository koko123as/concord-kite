//! Classic map definitions (`bpf_compat.h::struct bpf_map_def` in `SEC("maps")`), in the
//! layout aya reads (`type, key_size, value_size, max_entries, map_flags, id, pinning`).
//!
//! The symbol name is the C map name; declare with [`crate::map!`]. Lookups return raw
//! pointers exactly like `bpf_map_lookup_elem`, which keeps the ported control flow (and the
//! verifier's view of it) the same as the C code.

use core::{cell::UnsafeCell, marker::PhantomData};

use aya_ebpf::{bindings::bpf_map_def, cty::c_void, helpers::generated as h};

pub use aya_ebpf::bindings::bpf_map_type::*;

#[repr(transparent)]
pub struct Map<K, V> {
    def: UnsafeCell<bpf_map_def>,
    _t: PhantomData<(K, V)>,
}

unsafe impl<K, V> Sync for Map<K, V> {}

impl<K, V> Map<K, V> {
    /// A map whose key/value sizes are those of `K` / `V`.
    pub const fn new(map_type: u32, max_entries: u32, map_flags: u32) -> Self {
        Self::sized(map_type, size_of::<K>() as u32, size_of::<V>() as u32, max_entries, map_flags)
    }

    /// A map with explicit key/value sizes (a declaration larger than the type the program
    /// reads, such as `private_control_map`).
    pub const fn sized(map_type: u32, key_size: u32, value_size: u32, max_entries: u32, map_flags: u32) -> Self {
        Self {
            def: UnsafeCell::new(bpf_map_def {
                type_: map_type,
                key_size,
                value_size,
                max_entries,
                map_flags,
                id: 0,
                pinning: 0,
            }),
            _t: PhantomData,
        }
    }

    #[inline(always)]
    pub fn as_ptr(&self) -> *mut c_void {
        self.def.get().cast()
    }

    /// `bpf_map_lookup_elem`.
    #[inline(always)]
    pub fn lookup(&self, key: &K) -> *mut V {
        unsafe { h::bpf_map_lookup_elem(self.as_ptr(), (key as *const K).cast()) }.cast()
    }

    /// `bpf_map_update_elem`.
    #[inline(always)]
    pub fn update(&self, key: &K, value: &V, flags: u64) -> i64 {
        unsafe { h::bpf_map_update_elem(self.as_ptr(), (key as *const K).cast(), (value as *const V).cast(), flags) }
    }

    /// `bpf_map_delete_elem`.
    #[inline(always)]
    pub fn delete(&self, key: &K) -> i64 {
        unsafe { h::bpf_map_delete_elem(self.as_ptr(), (key as *const K).cast()) }
    }
}

/// `struct bpf_map_def SEC("maps") <name> = {...}` with the C name as the symbol.
#[macro_export]
macro_rules! map {
    ($name:ident : $k:ty => $v:ty = $kind:expr, $max:expr, $flags:expr) => {
        #[unsafe(no_mangle)]
        #[unsafe(link_section = "maps")]
        #[allow(non_upper_case_globals)]
        pub static $name: $crate::maps::Map<$k, $v> = $crate::maps::Map::new($kind, $max, $flags);
    };
    ($name:ident : $k:ty => $v:ty = $kind:expr, $max:expr, $flags:expr, sized($ks:expr, $vs:expr)) => {
        #[unsafe(no_mangle)]
        #[unsafe(link_section = "maps")]
        #[allow(non_upper_case_globals)]
        pub static $name: $crate::maps::Map<$k, $v> = $crate::maps::Map::sized($kind, $ks, $vs, $max, $flags);
    };
}
