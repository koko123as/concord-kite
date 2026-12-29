//! Kernel/user ABI of the kite-ebpf BPF programs, ported file by file from reF1nd/sing-ebpf
//! `c897f17c110c` `native/*.h` (and the map layouts of the programs sing-ebpf assembles in Go).
//!
//! Every `#[repr(C)]` type here has the byte layout of the C struct it names; the size and offset
//! assertions are the `_Static_assert`s of the C headers. The BPF programs (`../ebpf-progs`) and
//! the user-space loader / policy compiler share these types, so a layout change breaks both
//! builds instead of the running kernel object.
//!
//! * [`abi`] – `native/abi.h` (cgroup data plane, shared metadata bits, LPM keys).
//! * [`force`] – `native/force_intercept_policy.h` (force-intercept keys, port actions).
//! * [`private_address`] – `native/private_address.h` (safety bypass, IPv6 token marker).
//! * [`tc`], [`shared_network`], [`misc`] (`icmp`, `private_lookup`, `map_count`).
//! * [`policy_vector`] – `internal/core/policy_vector.go` (the policy vector encoded into each
//!   backend's control flags).
//!
//! * `tc` – `native/tc.bpf.c` + `native/tc_isolation.h` structs and constants.
//! * `shared_network` – `native/shared_network.h`.
//! * `icmp` – `native/icmp_echo_reply.bpf.c` control / stats.
//! * `private_lookup` – `native/private_lookup.bpf.c`.
//! * `map_count` – `native/map_count.bpf.c` record.
//! * `self_bypass` / `process` – map layouts of `internal/core/self_bypass.go` and
//!   `internal/core/process_tracker.go`.
//! * `maps` – every map the objects declare: C name, kernel name (the Go loader's override
//!   table), key / value size, default type, capacity and flags.
//! * `programs` – every program: upstream section and C function, the Rust symbol, the kernel
//!   name the loader gives it, and its attach point.
//! * `asm` (planned) – the programs sing-ebpf builds with cilium/ebpf `asm`, as raw BPF
//!   instructions.
#![cfg_attr(not(test), no_std)]

pub mod abi;
pub mod force;
pub mod misc;
pub mod policy_vector;
pub mod private_address;
pub mod process;
pub mod shared_network;
pub mod tables;
pub mod tc;
pub use misc::{icmp, map_count, private_lookup};

/// `AF_INET` (`AF_INET_VALUE` in the C sources).
pub const AF_INET: u8 = 2;
/// `AF_INET6` (`AF_INET6_VALUE`).
pub const AF_INET6: u8 = 10;
/// `IPPROTO_TCP`.
pub const IPPROTO_TCP: u8 = 6;
/// `IPPROTO_UDP`.
pub const IPPROTO_UDP: u8 = 17;

/// `BPF_ANY`.
pub const BPF_ANY: u64 = 0;
/// `BPF_NOEXIST`.
pub const BPF_NOEXIST: u64 = 1;
/// `BPF_F_NO_PREALLOC`.
pub const BPF_F_NO_PREALLOC: u32 = 1;

/// `struct sb_ebpf_mark_match` (`abi.h`): one `(mark & mask) == mark` bypass rule.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MarkMatch {
    pub mark: u32,
    pub mask: u32,
}
const _: () = assert!(core::mem::size_of::<MarkMatch>() == 8);

/// `SB_EBPF_CGROUP_MAX_BYPASS_MARKS` / `SB_EBPF_MAX_BYPASS_MARKS`.
pub const MAX_BYPASS_MARKS: usize = 16;
