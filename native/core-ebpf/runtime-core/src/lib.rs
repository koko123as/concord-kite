//! Pure-logic parts of the kite-ebpf runtime: kernel capability checks and refusal policy,
//! and the start/close lifecycle state machines. System calls sit behind traits so the logic
//! is testable with fakes. `ownership` (instance slots) binds abstract unix sockets directly, as upstream.

pub mod claim;
pub mod cleanup;
pub mod kernel;
pub mod lifecycle;
pub mod ownership;
pub mod retry;
pub mod start;
