//! BPF programs reF1nd/sing-ebpf `c897f17c110c` builds in Go with cilium/ebpf `asm`, written
//! as hand-built instruction sequences in Rust, plus `native/map_count.bpf.c` (CO-RE + kfunc,
//! which aya-ebpf cannot express) assembled from offsets the loader resolves in kernel BTF.
//!
//! * [`insn`] – the label-resolving assembler (`asm.Instructions`).
//! * [`self_bypass`] – `self_bypass.go` (`sb_self_*`, kernel TGID probe).
//! * [`process_tracker`] – `process_tracker.go` (`sb_proc_*`).
//!
//! Kernel program names come from `core-ebpf-abi::tables::ASM_PROGRAM_NAMES`.

pub mod insn;
pub mod process_tracker;
pub mod self_bypass;
