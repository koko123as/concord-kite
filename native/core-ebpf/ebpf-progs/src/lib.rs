//! Shared code of the kite-ebpf BPF programs, ported from reF1nd/sing-ebpf `c897f17c110c`
//! `native/`:
//!
//! * [`maps`] – classic `struct bpf_map_def SEC("maps")` declarations (`bpf_compat.h`) with
//!   raw-pointer lookups, so the programs read like their C originals.
//! * [`net`] – byte-order and packet helpers the C sources inline.
//!
//! Every program is a `#[no_mangle] extern "C"` function in the upstream section, so the object
//! keeps the upstream section and function names (`core-ebpf-abi::tables::PROGRAMS`).
#![no_std]

pub mod ctx;
pub mod force;
pub mod maps;
pub mod net;

pub use aya_ebpf::bindings;
pub use aya_ebpf::helpers::generated as helpers;
pub use core_ebpf_abi as abi;

/// `SK_DROP`.
pub const SK_DROP: u32 = 0;
/// `SK_PASS`.
pub const SK_PASS: u32 = 1;

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

/// Emits the `license` section (`char _license[] SEC("license") = "GPL";`).
#[macro_export]
macro_rules! license {
    () => {
        #[unsafe(no_mangle)]
        #[unsafe(link_section = "license")]
        pub static _license: [u8; 4] = *b"GPL\0";
    };
}
