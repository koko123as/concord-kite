//! Pure-logic parts of the kite-ebpf runtime: kernel capability checks and refusal policy,
//! and the start/close lifecycle state machines. System calls sit behind traits so the logic
//! is testable with fakes.

pub mod claim;
pub mod kernel;
pub mod lifecycle;
pub mod start;
