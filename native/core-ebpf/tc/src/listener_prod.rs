//! The listener registration in production (b.2 B2-R part 6): `TCBackend.RegisterTCPListener` /
//! `RegisterUDPListener` over the object's `tc_listener_sockets` SOCKMAP, the listener socket's
//! `SO_PROTOCOL`, the backend's `programsExposed` / `Enabled` state and its selections; the
//! decisions themselves are [`crate::listener`]'s (L2-L5).
//!
//! sing-ebpf @57b271b `internal/core/tc.go::{RegisterTCPListener (795-836), RegisterUDPListener
//! (843-880), PrivateLookupReady (1351-1366)}`, `map.go::{updateMap, deleteMap}` (raw bpf(2), the
//! bare errno).
//!
//! Behaviour list (one test each, in `listener_prod_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | LP1 | TCP: the fd goes to key TCP4 / TCP6 of the object's SOCKMAP (value the fd, `BPF_ANY`); the mode becomes in-SOCKMAP, so the TCP lookup mode is `sockmap` and, with every enabled family registered, `PrivateLookupReady` turns true; an unusable (closed) backend refuses | tc.go:795-811, 834, 1351-1366 |
//! | LP2 | TCP: an MPTCP socket (SO_PROTOCOL) is found by port and recorded as a `tcp_listener` rejection; a failed update is `register TC eBPF TCP listener: <errno>`; EOPNOTSUPP while no program was handed out and the backend is disabled tries the direct-listener reload, which this port cannot do yet, so both errors are returned (see the divergences) | tc.go:812-833, 954-980 |
//! | LP3 | UDP: the fd goes to key UDP4 / UDP6; a failed update leaves the family by port with a `udp_listener` rejection and no error; an object without the map turns the UDP map off | tc.go:843-880 |
//! | LP4 | `SO_PROTOCOL` over the kernel (IPPROTO_TCP / IPPROTO_UDP, `None` for a bad fd); the SOCKMAP by fd is raw bpf(2) with Go's errno text (`updateMap` / `deleteMap`); the kernel half is the `#[ignore]`d privileged `lp4_sockmap_by_fd_over_the_kernel` on a real SOCKMAP (listening TCP / bound UDP in, a non-listening TCP socket EOPNOTSUPP, an empty-slot delete ENOENT/EINVAL), run by core-ebpf-privileged-tc | tc.go:812, map.go |
//!
//! Divergence (推断, listed for a later item): `useDirectTCPListenersLocked` reloads the
//! `classifier/isolated_delivery_legacy` program in place of the delivery program
//! (tc.go:954-980); the object reload over aya is not ported, so on a kernel whose SOCKMAP refuses
//! TCP listeners with EOPNOTSUPP the registration fails with
//! `register TC eBPF TCP listener: operation not supported` joined with
//! [`DIRECT_RELOAD_UNAVAILABLE`], where Go would switch to the direct (by-port) TCP lookup. Until
//! it is ported the result is Go's for a reload that fails (tc.go:829-831).

use core_ebpf_maps::MapFd;

use crate::error::KernelError;
use crate::listener::ListenerMap;

/// The direct-listener reload's error in this port (LP2).
pub const DIRECT_RELOAD_UNAVAILABLE: &str = "direct TC listener program reload is not available in this port";

/// LP4: `tc_listener_sockets` by fd.
pub struct FdListenerMap(pub MapFd);

impl ListenerMap for FdListenerMap {
    fn update(&mut self, key: u32, fd: u32) -> Result<(), KernelError> {
        // updateMap: BPF_MAP_UPDATE_ELEM with BPF_ANY, the bare errno
        self.0.update(&key, &fd, 0).map_err(|e| KernelError::errno(e.0))
    }
    fn delete(&mut self, key: u32) -> Result<(), KernelError> {
        self.0.delete(&key).map_err(|e| KernelError::errno(e.0))
    }
}

/// A TCP listener map recorded but not in the object (Go would dereference a nil map).
pub struct MissingListenerMap;

impl ListenerMap for MissingListenerMap {
    fn update(&mut self, _: u32, _: u32) -> Result<(), KernelError> {
        Err(KernelError::other("eBPF object is missing map tc_listener_sockets"))
    }
    fn delete(&mut self, _: u32) -> Result<(), KernelError> {
        Err(KernelError::other("eBPF object is missing map tc_listener_sockets"))
    }
}

/// LP4: `unix.GetsockoptInt(fd, SOL_SOCKET, SO_PROTOCOL)`, `None` when it fails.
pub fn socket_protocol(fd: i32) -> Option<i32> {
    let mut value: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: plain getsockopt into a local int.
    let r = unsafe {
        libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_PROTOCOL, (&mut value as *mut libc::c_int).cast(), &mut len)
    };
    (r == 0).then_some(value)
}

#[cfg(test)]
#[path = "listener_prod_tests.rs"]
mod tests;
