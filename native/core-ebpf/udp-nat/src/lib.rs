//! The eBPF inbound's UDP NAT service, ported from reF1nd/sing-box @ 8fcc403 `protocol/ebpf`
//! (the eBPF inbound NetProxy-Magisk ships):
//!
//! - [`service`]: `udp_nat.go` (`udpNATService`, `udpNATConn`, `connection`, the byte-bounded
//!   receive queue, write accounting, socket release) and `udp_nat_cleanup.go` (`cleanupLoop`,
//!   `cleanupEntry`) over the queue in `core_ebpf_config::udp_session`;
//! - [`lru`]: the session cache (sing `contrab/freelru` as `udp_nat.go` uses it: 1024 entries,
//!   per-entry lifetime, health check, eviction callback);
//! - [`client_state`]: `udp_client_state.go` (`udpClientTable`, generations, bindings, retire);
//! - [`deadline_pool`] (sing-ebpf `runtime/deadline_pool.go`) and [`reply_socket_pool`]
//!   (`udp_reply_socket_pool.go`);
//! - [`batch_scratch`] (`udp_batch_scratch.go`);
//! - [`shared_udp_state`]: `shared_rewrite_udp_state.go` (the shared packet-rewrite client table);
//! - [`shared_packet`]: `shared_rewrite_connection.go:70-266` (a shared datagram's binding, the
//!   shared session's writer and close);
//! - [`tc_packet_writer`]: a TC session's reply path (`tc_connection.go::tcPacketWriter`).
//!
//! Session identity, the sharded registry, the cleanup deadline queue, queue admission and the
//! socket-release bookkeeping are `core_ebpf_config::{udp, udp_session}` and are reused here.
//! Nothing in this crate touches the concord core; ext wraps it in the core's UDP types.

pub mod batch_scratch;
pub mod cgroup_packet;
pub mod client_state;
pub mod deadline_pool;
pub mod lru;
pub mod reply_socket_pool;
pub mod service;
pub mod shared_packet;
pub mod shared_udp_state;
pub mod tc_packet_writer;

pub use core_ebpf_config::udp::{UdpSessionKey, UdpSessionScope};
