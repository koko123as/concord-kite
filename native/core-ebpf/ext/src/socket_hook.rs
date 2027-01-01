//! The core's socket hook (native/core-patches 0001 `ext::SocketHook`) and the process-wide
//! self-bypass slot behind it.
//!
//! sing-box keeps the prepared self-bypass on the network manager (`route/network_ebpf.go`
//! `ebpfSelfBypassState`: `SetEBPFSelfBypass`, `ClaimEBPFSelfBypass`,
//! `CloseUnclaimedEBPFSelfBypass`, `EBPFSelfBypass`, `SetEBPFLocalSocketAssign`,
//! `ClearEBPFSelfBypass`) and every dialer reads it from there
//! (`common/dialer/ebpf_self_bypass_linux.go::{EBPFSelfBypassRegistryFrom, AppendEBPFSelfBypass}`,
//! `ebpf_outbound_port_linux.go::{ebpfReservesOutboundPorts, appendEBPFOutboundPortReservation}`).
//! concord installs one hook per process before any profile is read, so the hook is
//! [`SocketHookAdapter`] around [`NetworkSelfBypass`], the same slot: empty, every socket passes
//! untouched (`EBPFSelfBypassRegistryFrom` returning nil).

use std::io;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use concord_common::ext::{RawSock, SocketHook, SocketRole, SocketToken};
use core_ebpf_selfbypass::{SelfBypass, SelfBypassHook};

/// The hook over the prepared self-bypass.
pub type Tracker = Arc<SelfBypassHook<SelfBypass>>;

/// route/network_ebpf.go `ebpfSelfBypassState`. `access` serializes the hand-over between the
/// listener claiming the tracker and the slot closing it while unclaimed.
#[derive(Default)]
pub struct NetworkSelfBypass {
    access: Mutex<State>,
}

#[derive(Default)]
struct State {
    tracker: Option<Tracker>,
    claimed: bool,
}

impl NetworkSelfBypass {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.access.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// route/network_ebpf.go::SetEBPFSelfBypass.
    pub fn set(&self, tracker: Tracker) -> Result<(), String> {
        let mut s = self.lock();
        if let Some(current) = &s.tracker {
            if !Arc::ptr_eq(current, &tracker) {
                return Err("eBPF self-bypass tracker is already configured".into());
            }
        }
        s.tracker = Some(tracker);
        // A new tracker starts unclaimed (a new box in sing-box).
        s.claimed = false;
        Ok(())
    }

    /// route/network_ebpf.go::ClaimEBPFSelfBypass: false when the slot no longer holds `tracker`.
    pub fn claim(&self, tracker: &Tracker) -> bool {
        let mut s = self.lock();
        match &s.tracker {
            Some(current) if Arc::ptr_eq(current, tracker) => {
                s.claimed = true;
                true
            }
            _ => false,
        }
    }

    /// route/network_ebpf.go::CloseUnclaimedEBPFSelfBypass.
    pub fn close_unclaimed(&self) -> io::Result<()> {
        let tracker = {
            let mut s = self.lock();
            if s.claimed {
                return Ok(());
            }
            s.tracker.take()
        };
        match tracker {
            Some(t) => t.registry().close(),
            None => Ok(()),
        }
    }

    /// route/network_ebpf.go::EBPFSelfBypass.
    pub fn get(&self) -> Option<Tracker> {
        self.lock().tracker.clone()
    }

    /// route/network_ebpf.go::SetEBPFLocalSocketAssign, on the tracker in the slot (concord keeps
    /// the flag with the tracker: a slot without one reserves nothing).
    pub fn set_local_socket_assign(&self, enabled: bool) {
        if let Some(t) = &self.lock().tracker {
            t.set_local_socket_assign(enabled);
        }
    }

    /// route/network_ebpf.go::ClearEBPFSelfBypass (`CompareAndSwap(tracker, nil)`).
    pub fn clear(&self, tracker: &Tracker) {
        let mut s = self.lock();
        if s.tracker.as_ref().is_some_and(|current| Arc::ptr_eq(current, tracker)) {
            s.tracker = None;
            s.claimed = false;
        }
    }
}

/// The process's slot (sing-box: the box's network manager).
pub fn network() -> &'static NetworkSelfBypass {
    static NETWORK: OnceLock<NetworkSelfBypass> = OnceLock::new();
    NETWORK.get_or_init(NetworkSelfBypass::default)
}

/// `ext::SocketHook` over [`network`]: registration (`AppendEBPFSelfBypass`), the listening
/// socket's release (`RegisterEBPFUDPListener` / `bindEBPFSelfBypassConnLifecycle`), and the
/// outbound port reservation (`appendEBPFOutboundPortReservation`, `dialWithSelfBypassRetry`).
pub struct SocketHookAdapter;

/// `ext::SocketRole` onto the self-bypass crate's copy (`SocketRegistry::RegisterSocket` takes
/// no role; the mapping is kept exhaustive so a new core role fails to build here).
pub fn role(role: SocketRole) -> core_ebpf_selfbypass::SocketRole {
    match role {
        SocketRole::Outbound => core_ebpf_selfbypass::SocketRole::Outbound,
        SocketRole::Listener => core_ebpf_selfbypass::SocketRole::Listener,
        SocketRole::TransparentReply => core_ebpf_selfbypass::SocketRole::TransparentReply,
        SocketRole::Icmp => core_ebpf_selfbypass::SocketRole::Icmp,
    }
}

impl SocketHook for SocketHookAdapter {
    fn created(&self, socket: RawSock, socket_role: SocketRole) -> io::Result<SocketToken> {
        let Some(tracker) = network().get() else {
            return Ok(SocketToken(0));
        };
        tracker.created(socket, role(socket_role)).map(|t| SocketToken(t.0))
    }

    fn released(&self, token: SocketToken) {
        if token.0 == 0 {
            return;
        }
        if let Some(tracker) = network().get() {
            tracker.released(core_ebpf_selfbypass::SocketToken(token.0));
        }
    }

    fn before_connect(&self, socket: RawSock, ipv6: bool) -> io::Result<()> {
        match network().get() {
            Some(tracker) => tracker.before_connect(socket, ipv6),
            None => Ok(()),
        }
    }

    fn redial_after(&self, err: &io::Error) -> bool {
        network().get().is_some_and(|tracker| tracker.redial_after(err))
    }
}

/// ⑦ (review §240): the slot's hand-over as route/network_ebpf.go keeps it, on a slot of its own
/// (not [`network`], which other tests share). Together with the listener's rollbacks
/// (`EbpfListener::{initialize, start}` close on failure, listener.rs) and the core building a
/// listener only in `ExtensionListeners::reconcile`, which closes a changed listener before
/// building its successor and calls initialize right after a successful build, no tracker is left
/// unclaimed in the slot; see docs/ebpf-config.md「self-bypass 槽的回收」.
#[cfg(test)]
mod tests {
    use super::*;
    use core_ebpf_selfbypass::memory::MemoryCookieMap;
    use core_ebpf_selfbypass::{RawSock as SbSock, SelfBypass, SocketCookies};

    struct FdCookie;
    impl SocketCookies for FdCookie {
        fn cookie(&self, s: SbSock) -> io::Result<u64> {
            Ok(s as u64 + 1000)
        }
    }

    fn tracker() -> Tracker {
        let bypass = SelfBypass::new(Box::new(MemoryCookieMap::new(8)), Box::new(FdCookie));
        Arc::new(SelfBypassHook::new(Arc::new(bypass)))
    }

    /// SetEBPFSelfBypass refuses a second tracker while one is held; the same one is accepted.
    #[test]
    fn set_refuses_a_second_tracker_until_the_first_is_cleared() {
        let slot = NetworkSelfBypass::default();
        let (a, b) = (tracker(), tracker());
        slot.set(a.clone()).unwrap();
        slot.set(a.clone()).unwrap();
        let err = slot.set(b.clone()).unwrap_err();
        assert_eq!(err, "eBPF self-bypass tracker is already configured");
        // the listener's close_resources: ClearEBPFSelfBypass, then the next build's set succeeds
        slot.clear(&a);
        slot.set(b.clone()).unwrap();
        assert!(slot.get().is_some_and(|t| Arc::ptr_eq(&t, &b)));
    }

    /// CloseUnclaimedEBPFSelfBypass closes and drops an unclaimed tracker (box.go:261-272, a New
    /// that failed after PrepareEBPFSelfBypass), so a later set succeeds.
    #[test]
    fn close_unclaimed_releases_an_unclaimed_tracker() {
        let slot = NetworkSelfBypass::default();
        let (a, b) = (tracker(), tracker());
        slot.set(a.clone()).unwrap();
        slot.close_unclaimed().unwrap();
        assert!(slot.get().is_none());
        assert!(a.registry().is_closed());
        slot.set(b).unwrap();
    }

    /// A claimed tracker belongs to its listener: CloseUnclaimed leaves it (box.go:603-609 runs it
    /// at Close, after the inbound's own close cleared the slot).
    #[test]
    fn close_unclaimed_leaves_a_claimed_tracker() {
        let slot = NetworkSelfBypass::default();
        let a = tracker();
        slot.set(a.clone()).unwrap();
        assert!(slot.claim(&a));
        slot.close_unclaimed().unwrap();
        assert!(slot.get().is_some_and(|t| Arc::ptr_eq(&t, &a)));
        assert!(!a.registry().is_closed());
        // a stale tracker does not claim the slot
        assert!(!slot.claim(&tracker()));
    }
}
