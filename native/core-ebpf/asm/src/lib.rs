//! BPF programs reF1nd/sing-ebpf `c897f17c110c` builds in Go with cilium/ebpf `asm`, written
//! as hand-built instruction sequences in Rust, plus `native/map_count.bpf.c` (CO-RE + kfunc,
//! which aya-ebpf cannot express) assembled from offsets the loader resolves in kernel BTF.
//!
//! * [`insn`] – the label-resolving assembler (`asm.Instructions`).
//! * [`self_bypass`] – `self_bypass.go` (`sb_self_*`, kernel TGID probe).
//! * [`process_tracker`] – `process_tracker.go` (`sb_proc_*`).
//! * [`probes`] – capability probes (`sb_rel_probe`, getpeername, cgroup mark, redirect-peer),
//!   the netd placeholder (`sb_hook_allow`) and the tc / cgroup netns-cookie guards.
//! * [`map_count`] – `sb_map_count` and its record decoder.
//!
//! * [`program_name`] – the kernel names of all of them (`ASM_PROGRAM_NAMES`), the single source.

pub mod insn;
pub mod map_count;
pub mod probes;
pub mod process_tracker;
pub mod program_name;
pub mod self_bypass;
