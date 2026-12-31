//! User-space half of the eBPF self-bypass (anti-loop) path.
//!
//! Ported from sing-ebpf `internal/core/self_bypass.go` (SelfBypass lifecycle, RegisterSocket,
//! UnregisterSocket), `socket_lifecycle.go` (SocketRegistry) and sing-box
//! `common/dialer/ebpf_self_bypass_linux.go` (selfBypassDialAttempt). Kernel maps sit behind
//! [`CookieMap`] / [`SocketCookies`] so tests run on fakes. [`SelfBypassHook`] adapts the
//! registry to the core's `ext::SocketHook` (`created(RawSock, SocketRole) -> SocketToken`,
//! `released(SocketToken)`), whose signatures are mirrored here until the core crate is a dep.
//!
//! Modules: [`self_bypass`] (the full `SelfBypass`: map / storage lifecycle, cgroup hook
//! selection and fallback, diagnostics), [`process_tracker`], [`selection`] (backend selection
//! model), [`kernel`] (the `bpf(2)` traits), [`memory`] (in-memory kernel), [`procfs`] (real
//! `/proc` and `SO_COOKIE`), [`direct`], [`cgroup_mark`] and [`error`]. The hand-assembled cgroup
//! programs come from `core-ebpf-asm` ([`kernel::ProgramSpec::instructions`]), bpfel only.

use std::collections::HashSet;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// `ext::RawSock` from core patch 0001.
pub type RawSock = i64;

/// `ext::SocketRole` from core patch 0001 (no DNS role: sing-box dials DNS upstreams with the
/// ordinary dialer and sing-ebpf `SocketRegistry::RegisterSocket` takes no role).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketRole {
    Outbound,
    Listener,
    TransparentReply,
    Icmp,
}

/// `ext::SocketToken` from core patch 0001.
#[derive(Debug, PartialEq, Eq)]
pub struct SocketToken(pub u64);

/// sing-ebpf `core.SocketRegistration`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SocketRegistration {
    pub cookie: u64,
}

impl SocketRegistration {
    /// sing-ebpf `SocketRegistration.Active`.
    pub fn active(&self) -> bool {
        self.cookie != 0
    }
}

/// `getsockopt(SO_COOKIE)`.
pub trait SocketCookies: Send + Sync {
    fn cookie(&self, socket: RawSock) -> io::Result<u64>;
}

/// sing-ebpf `selfBypassLifecycle*` bits.
pub const LIFECYCLE_CONFIGURED: u32 = 1;
pub const LIFECYCLE_REGISTRATION: u32 = 1 << 1;
pub const LIFECYCLE_UNREGISTER: u32 = 1 << 2;

/// sing-ebpf `SocketRegistry`.
pub trait SocketRegistry: Send + Sync {
    fn needs_userspace_registration(&self) -> bool;
    fn needs_userspace_unregister(&self) -> bool;
    fn register_socket(&self, socket: RawSock) -> io::Result<SocketRegistration>;
    fn socket_cookie(&self, socket: RawSock) -> io::Result<u64>;
    fn unregister_cookie(&self, cookie: u64) -> io::Result<()>;
}

pub use kernel::CookieMap;
pub use self_bypass::SelfBypass;

/// sing-box `selfBypassDialAttempt`: tracks the sockets a (possibly racing) dial registered,
/// keeps the winner and releases the losers.
pub struct DialAttempt<R: SocketRegistry + ?Sized> {
    registry: Arc<R>,
    inner: Mutex<(HashSet<u64>, bool)>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct DialDone;

impl<R: SocketRegistry + ?Sized> DialAttempt<R> {
    pub fn new(registry: Arc<R>) -> Self {
        Self { registry, inner: Mutex::new((HashSet::new(), false)) }
    }
    /// ebpf_self_bypass_linux.go::selfBypassDialAttempt.register
    pub fn register(&self, socket: RawSock) -> io::Result<()> {
        let reg = self.registry.register_socket(socket)?;
        if !reg.active() {
            return Ok(());
        }
        let mut g = self.inner.lock().unwrap();
        if g.1 {
            drop(g);
            let _ = self.registry.unregister_cookie(reg.cookie);
            return Err(io::Error::other("eBPF self-bypass dial attempt already finished"));
        }
        g.0.insert(reg.cookie);
        Ok(())
    }
    /// ebpf_self_bypass_linux.go::selfBypassDialAttempt.commit
    pub fn commit(&self, winner: Option<RawSock>) -> bool {
        let Some(s) = winner else { return false };
        let Ok(cookie) = self.registry.socket_cookie(s) else { return false };
        self.inner.lock().unwrap().0.remove(&cookie);
        true
    }
    /// ebpf_self_bypass_linux.go::selfBypassDialAttempt.cleanup
    pub fn cleanup(&self) {
        let pending: Vec<u64> = {
            let mut g = self.inner.lock().unwrap();
            g.1 = true;
            g.0.drain().collect()
        };
        for c in pending {
            let _ = self.registry.unregister_cookie(c);
        }
    }
}

/// Adapter onto core patch 0001 `ext::SocketHook`; the token is the cookie (0 = nothing to undo).
/// It also reserves outbound TCP source ports while local socket assignment is active
/// ([`outbound_port`], sing-box `common/dialer/ebpf_outbound_port_linux.go`).
pub struct SelfBypassHook<R: SocketRegistry> {
    registry: Arc<R>,
    /// sing-box `route/network_ebpf.go` `ebpfSelfBypass.localSocketAssign`.
    local_socket_assign: AtomicBool,
    /// sing-box `ebpf_outbound_port_linux.go` `ebpfOutboundPorts`.
    ports: outbound_port::OutboundPortSequence,
}

impl<R: SocketRegistry> SelfBypassHook<R> {
    pub fn new(registry: Arc<R>) -> Self {
        Self::with_ports(registry, outbound_port::OutboundPortSequence::default())
    }

    /// [`new`](Self::new) with another port source (tests).
    pub fn with_ports(registry: Arc<R>, ports: outbound_port::OutboundPortSequence) -> Self {
        Self { registry, local_socket_assign: AtomicBool::new(false), ports }
    }

    pub fn registry(&self) -> &Arc<R> {
        &self.registry
    }

    pub fn created(&self, socket: RawSock, _role: SocketRole) -> io::Result<SocketToken> {
        let reg = self.registry.register_socket(socket)?;
        if !reg.active() || !self.registry.needs_userspace_unregister() {
            return Ok(SocketToken(0));
        }
        Ok(SocketToken(reg.cookie))
    }

    pub fn released(&self, token: SocketToken) {
        if token.0 != 0 {
            let _ = self.registry.unregister_cookie(token.0);
        }
    }

    /// route/network_ebpf.go::SetEBPFLocalSocketAssign, set by the eBPF listener when it
    /// prepares the self-bypass (ebpf_self_bypass_linux.go::PrepareEBPFSelfBypass: `local` on
    /// with `data_plane: socket_assign`) and cleared when it closes.
    pub fn set_local_socket_assign(&self, enabled: bool) {
        self.local_socket_assign.store(enabled, Ordering::SeqCst);
    }

    /// route/network_ebpf.go::EBPFLocalSocketAssign (ebpf_outbound_port_linux.go::
    /// ebpfReservesOutboundPorts).
    pub fn local_socket_assign(&self) -> bool {
        self.local_socket_assign.load(Ordering::SeqCst)
    }

    /// `ext::SocketHook::before_connect` for an outbound TCP socket:
    /// ebpf_outbound_port_linux.go::appendEBPFOutboundPortReservation / reserveEBPFOutboundPort.
    /// concord's socket options carry no bind address, `IP_BIND_ADDRESS_NO_PORT` or netns, so
    /// upstream's exclusions (`reserve4` / `reserve6`, default.go::NewDefault) never apply.
    pub fn before_connect(&self, socket: RawSock, ipv6: bool) -> io::Result<()> {
        if !self.local_socket_assign() {
            return Ok(());
        }
        let fd = libc::c_int::try_from(socket).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        outbound_port::reserve_outbound_port(fd, ipv6, &self.ports)
    }

    /// `ext::SocketHook::redial_after`, asked only for outbound TCP dials:
    /// ebpf_outbound_port_linux.go::ebpfOutboundPortCollided.
    pub fn redial_after(&self, err: &io::Error) -> bool {
        outbound_port::outbound_port_collided(self.local_socket_assign(), true, err)
    }
}

pub mod direct;
#[cfg(test)]
mod direct_tests;
#[cfg(test)]
mod tests;

/// sing-ebpf `SelfBypassMode` (the historical composite summary); discriminants are the Go
/// `iota` values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum SelfBypassMode {
    Userspace,
    CgroupSocket,
    CgroupSocketAddrRelease,
    UserspaceRelease,
    CgroupSocketAddr,
    DirectTgid,
}

impl SelfBypassMode {
    /// Inverse of `as u32`; unknown values read as `Userspace` (Go `String` default branch).
    pub fn from_u32(v: u32) -> Self {
        match v {
            1 => Self::CgroupSocket,
            2 => Self::CgroupSocketAddrRelease,
            3 => Self::UserspaceRelease,
            4 => Self::CgroupSocketAddr,
            5 => Self::DirectTgid,
            _ => Self::Userspace,
        }
    }
    /// self_bypass.go::SelfBypassMode.String
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CgroupSocket => "cgroup_socket_cookie",
            Self::CgroupSocketAddr => "cgroup_socket_addr",
            Self::CgroupSocketAddrRelease => "cgroup_socket_addr_release",
            Self::UserspaceRelease => "userspace_socket_cookie_release",
            Self::DirectTgid => "direct_tgid",
            Self::Userspace => "userspace_socket_cookie",
        }
    }
    /// self_bypass.go::SelfBypassMode.CleanupMode
    pub fn cleanup_mode(self) -> &'static str {
        match self {
            Self::CgroupSocket | Self::CgroupSocketAddrRelease => "socket_release",
            Self::DirectTgid => "none",
            _ => "userspace_unregister",
        }
    }
    /// self_bypass.go::SelfBypass.CgroupAttached
    pub fn cgroup_attached(self) -> bool {
        matches!(self, Self::CgroupSocket | Self::CgroupSocketAddr | Self::CgroupSocketAddrRelease | Self::DirectTgid)
    }
}
pub mod bpf_permission;
pub mod cgroup_attach;
pub mod cgroup_mark;
#[cfg(test)]
mod cgroup_mark_tests;
pub mod error;
pub mod kernel;
pub mod kernel_compat;
pub mod memory;
pub mod outbound_port;
#[cfg(test)]
mod outbound_port_tests;
#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod priv_test_support;
pub mod process_info_cache;
pub mod process_tracker;
#[cfg(test)]
mod process_tracker_tests;
pub mod procfs;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod real;
pub mod selection;
#[cfg(test)]
mod selection_tests;
pub mod self_bypass;
/// The hand-assembled programs (`core-ebpf-asm`), for crates that load them through [`sys`].
pub use core_ebpf_asm as asm;
#[cfg(test)]
mod self_bypass_tests;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod sys;
