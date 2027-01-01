//! sing-ebpf `native/force_intercept_policy.h`: `SB_FORCE_MAPS(name)` / `SB_FORCE_LOOKUP(name)`.

/// `SB_FORCE_MAPS(name); SB_FORCE_LOOKUP(name)`: declares `<name>_force4` / `<name>_force6`
/// (LPM trie, value size 1, `BPF_F_NO_PREALLOC`, sized by the loader) and the two lookups
/// `force_ipv4(&[u8; 4])` / `force_ipv6(&[u8; 16])` in a module named `$module`.
#[macro_export]
macro_rules! force_maps {
    ($module:ident, $m4:ident, $m6:ident) => {
        $crate::map!($m4: $crate::abi::force::Force4Key => u8 =
            $crate::maps::BPF_MAP_TYPE_LPM_TRIE as u32, 1, $crate::abi::BPF_F_NO_PREALLOC);
        $crate::map!($m6: $crate::abi::force::Force6Key => u8 =
            $crate::maps::BPF_MAP_TYPE_LPM_TRIE as u32, 1, $crate::abi::BPF_F_NO_PREALLOC);
        mod $module {
            /// `<name>_force_ipv4`.
            #[inline(always)]
            pub fn force_ipv4(address: &[u8; 4]) -> bool {
                let key = $crate::abi::force::Force4Key { prefixlen: 32, addr: *address };
                !super::$m4.lookup(&key).is_null()
            }
            /// `<name>_force_ipv6`.
            #[inline(always)]
            pub fn force_ipv6(address: &[u8; 16]) -> bool {
                let key = $crate::abi::force::Force6Key { prefixlen: 128, addr: *address };
                !super::$m6.lookup(&key).is_null()
            }
        }
    };
}
