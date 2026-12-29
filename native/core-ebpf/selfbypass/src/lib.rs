//! User-space half of the eBPF self-bypass (anti-loop) path.
//!
//! Ported from sing-ebpf `internal/core/self_bypass.go` (SelfBypass lifecycle, RegisterSocket,
//! UnregisterSocket), `socket_lifecycle.go` (SocketRegistry) and sing-box
//! `common/dialer/ebpf_self_bypass_linux.go` (selfBypassDialAttempt). Kernel maps sit behind
//! [`CookieMap`] / [`SocketCookies`] so tests run on fakes. [`SelfBypassHook`] adapts the
//! registry to the core's `ext::SocketHook` (`created(RawSock, SocketRole) -> SocketToken`,
//! `released(SocketToken)`), whose signatures are mirrored here until the core crate is a dep.

use std::collections::HashSet;
use std::io;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

/// `ext::RawSock` from core patch 0001.
pub type RawSock = i64;

/// `ext::SocketRole` from core patch 0001.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketRole {
    Outbound,
    Dns,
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

/// The self-bypass socket map (cookie -> marker). ENOENT on delete must be reported as `Ok`.
pub trait CookieMap: Send + Sync {
    fn insert(&self, cookie: u64) -> io::Result<()>;
    fn delete(&self, cookie: u64) -> io::Result<()>;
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

/// sing-ebpf `SelfBypass` (user-space part).
pub struct SelfBypass {
    lifecycle: AtomicU32,
    map: Box<dyn CookieMap>,
    cookies: Box<dyn SocketCookies>,
}

impl SelfBypass {
    pub fn new(map: Box<dyn CookieMap>, cookies: Box<dyn SocketCookies>) -> Self {
        Self { lifecycle: AtomicU32::new(0), map, cookies }
    }

    /// Records which cleanup paths the kernel attach provided (cgroup sock_release etc.).
    pub fn set_lifecycle(&self, state: u32) {
        self.lifecycle.store(state, Ordering::Release);
    }
}

impl SocketRegistry for SelfBypass {
    /// self_bypass.go::NeedsUserspaceRegistration — unconfigured (0) means userspace.
    fn needs_userspace_registration(&self) -> bool {
        let s = self.lifecycle.load(Ordering::Acquire);
        s == 0 || s & LIFECYCLE_REGISTRATION != 0
    }
    /// self_bypass.go::NeedsUserspaceUnregister.
    fn needs_userspace_unregister(&self) -> bool {
        let s = self.lifecycle.load(Ordering::Acquire);
        s == 0 || s & LIFECYCLE_UNREGISTER != 0
    }
    /// self_bypass.go::RegisterSocket.
    fn register_socket(&self, socket: RawSock) -> io::Result<SocketRegistration> {
        if !self.needs_userspace_registration() {
            return Ok(SocketRegistration::default());
        }
        let cookie = self.cookies.cookie(socket)?;
        if cookie == 0 {
            return Ok(SocketRegistration::default());
        }
        self.map.insert(cookie)?;
        Ok(SocketRegistration { cookie })
    }
    fn socket_cookie(&self, socket: RawSock) -> io::Result<u64> {
        self.cookies.cookie(socket)
    }
    /// self_bypass.go::UnregisterSocket — idempotent.
    fn unregister_cookie(&self, cookie: u64) -> io::Result<()> {
        if cookie == 0 || !self.needs_userspace_unregister() {
            return Ok(());
        }
        match self.map.delete(cookie) {
            Err(e) if e.raw_os_error() == Some(libc_enoent()) => Ok(()),
            r => r,
        }
    }
}

fn libc_enoent() -> i32 {
    2
}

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
pub struct SelfBypassHook<R: SocketRegistry>(pub Arc<R>);

impl<R: SocketRegistry> SelfBypassHook<R> {
    pub fn created(&self, socket: RawSock, _role: SocketRole) -> io::Result<SocketToken> {
        let reg = self.0.register_socket(socket)?;
        if !reg.active() || !self.0.needs_userspace_unregister() {
            return Ok(SocketToken(0));
        }
        Ok(SocketToken(reg.cookie))
    }
    pub fn released(&self, token: SocketToken) {
        if token.0 != 0 {
            let _ = self.0.unregister_cookie(token.0);
        }
    }
}

#[cfg(test)]
mod tests;
pub mod direct;
#[cfg(test)]
mod direct_tests;

/// sing-ebpf `SelfBypassMode` (the historical composite summary).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelfBypassMode {
    Userspace,
    CgroupSocket,
    CgroupSocketAddrRelease,
    UserspaceRelease,
    CgroupSocketAddr,
    DirectTgid,
}

impl SelfBypassMode {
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
        matches!(
            self,
            Self::CgroupSocket | Self::CgroupSocketAddr | Self::CgroupSocketAddrRelease | Self::DirectTgid
        )
    }
}
pub mod cgroup_mark;
#[cfg(test)]
mod cgroup_mark_tests;
pub mod error;
pub mod selection;
#[cfg(test)]
mod selection_tests;
