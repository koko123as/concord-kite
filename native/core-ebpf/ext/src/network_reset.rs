//! DP-1 (ck33 data-plane audit): the listener's network reset, sing-box e04d310
//! `route/network.go` `NetworkManager` on the owned Linux/Android monitors (:132-153), whose
//! default-interface callback (`notifyInterfaceUpdate`, :201-206, :638-646) ends in
//! `ResetNetwork` once the new default interface is in place (:720-735, :584-611).
//!
//! concord's Linux/Android engine has no such monitor: its own network watch only moves an epoch,
//! and `Engine::reset_network` runs only for the control API's `network.update` that platform
//! clients send. So nothing ever reset the engine on Android (connections over the old network
//! kept, DNS cache and QUIC sessions kept), and the `subscribe_network_change` callbacks the eBPF
//! listener relies on (the TC monitor's `InterfaceUpdated`, `local.fake6`) never ran. The listener
//! owns the default-interface monitor anyway (sing-box's owned path, [`crate::interfaces`]), so it
//! asks the engine for the reset through the generic hook of patch 0001
//! (`EngineHooks::reset_network`); the engine then notifies every `subscribe_network_change`
//! subscriber on its event thread (0002), which reaches the TC monitor and fake6.
//!
//! The monitor pair lives at listener level (`StartState::listener_network`):
//! the TC interface monitor registers on the same pair, so the reset only ever follows a default
//! the TC loop has already recorded, and a listener without a TC monitor resets too.

use std::sync::{Arc, Mutex};

use core_ebpf_tc::rtnl_monitor::{CallbackId, DefaultInterface, DefaultInterfaceMonitor};

/// What a reset does: `EngineHooks::reset_network` in production.
pub type ResetNetwork = Arc<dyn Fn() + Send + Sync>;

/// Whether a default-interface report is a network change to reset for.
///
/// Decision (DP-1): the start-up check is not a change. Reference: sing-box e04d310
/// route/network.go:638-646 records `networkResetPending` for the first check too and
/// :257-259 dispatches it once the manager starts, so sing-box resets once at box start, when
/// no connection exists yet. Reason: this listener starts inside a running engine (every
/// reload re-creates it), where that one reset would close every open connection on each config
/// apply; the monitor itself only reports a default that differs from the one it holds
/// (rtnl_monitor `post_check_update`, sing-tun monitor_shared.go), so A→A never reaches here.
/// A lost default route (`None`) is not reset for either (network.go:673-677 "missing default
/// interface" returns before the reset); the next default is a change from it (A→none→B and
/// A→none→A both reset once, as the pending flag does upstream).
#[derive(Debug, Default)]
pub struct ResetGate {
    /// The start-up check's result is known: every later report is a change.
    baseline: bool,
    closed: bool,
}

impl ResetGate {
    /// `known`: the monitor already holds a default, so its start-up check is done.
    pub fn new(known: bool) -> Self {
        ResetGate { baseline: known, closed: false }
    }

    /// One default-interface report; true when the engine should reset.
    pub fn on_default(&mut self, iface: Option<&DefaultInterface>) -> bool {
        if self.closed {
            return false;
        }
        if !self.baseline {
            // the start-up check's (late) result, e.g. after a failed first lookup
            self.baseline = true;
            return false;
        }
        iface.is_some()
    }

    pub fn close(&mut self) {
        self.closed = true;
    }
}

/// The armed reset on one default-interface monitor; [`NetworkReset::disarm`] (or drop)
/// unregisters it.
pub struct NetworkReset {
    default: Arc<DefaultInterfaceMonitor>,
    callback: Option<CallbackId>,
    gate: Arc<Mutex<ResetGate>>,
}

impl NetworkReset {
    /// Registers the reset on `default` (already started: its current value is the baseline).
    pub fn arm(default: &Arc<DefaultInterfaceMonitor>, reset: ResetNetwork) -> Self {
        let gate = Arc::new(Mutex::new(ResetGate::new(default.default_interface().is_some())));
        let callback = {
            let gate = gate.clone();
            default.register(Arc::new(move |iface: Option<&DefaultInterface>| {
                let go = gate.lock().unwrap_or_else(|e| e.into_inner()).on_default(iface);
                if go {
                    if let Some(i) = iface {
                        tracing::info!(
                            "eBPF: default interface changed to {} (index {}), resetting network",
                            i.name,
                            i.index
                        );
                    }
                    reset();
                }
            }))
        };
        NetworkReset { default: default.clone(), callback: Some(callback), gate }
    }

    pub fn disarm(&mut self) {
        self.gate.lock().unwrap_or_else(|e| e.into_inner()).close();
        if let Some(id) = self.callback.take() {
            self.default.unregister(id);
        }
    }
}

impl Drop for NetworkReset {
    fn drop(&mut self) {
        self.disarm();
    }
}

/// `EngineHooks::reset_network` as a [`ResetNetwork`]. The monitor calls back on its own timer
/// thread; the reset runs inside the engine's tokio runtime when the listener started on one
/// (the control API's `network.update` runs it there), so nothing in it finds no runtime.
pub fn engine_reset(engine: Arc<dyn concord_common::ext::EngineHooks>) -> ResetNetwork {
    let runtime = tokio::runtime::Handle::try_current().ok();
    Arc::new(move || {
        let _guard = runtime.as_ref().map(|r| r.enter());
        engine.reset_network();
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    type Script = Arc<Mutex<Vec<Result<Option<(u32, &'static str)>, &'static str>>>>;

    /// A default-interface monitor whose lookups follow `script` (the last answer repeats).
    fn scripted(script: Vec<Result<Option<(u32, &'static str)>, &'static str>>) -> Arc<DefaultInterfaceMonitor> {
        let script: Script = Arc::new(Mutex::new(script));
        let last = Arc::new(Mutex::new(Ok(None)));
        let lookup: core_ebpf_tc::rtnl_monitor::DefaultLookup = Arc::new(move || {
            let mut s = script.lock().unwrap();
            let next = if s.is_empty() { *last.lock().unwrap() } else { s.remove(0) };
            *last.lock().unwrap() = next;
            next.map(|o| o.map(|(index, name)| DefaultInterface { index, name: name.into() })).map_err(String::from)
        });
        DefaultInterfaceMonitor::new(lookup, Arc::new(|_, _: &str| {}))
    }

    fn counter() -> (Arc<AtomicUsize>, ResetNetwork) {
        let n = Arc::new(AtomicUsize::new(0));
        let c = n.clone();
        let reset: ResetNetwork = Arc::new(move || {
            c.fetch_add(1, Ordering::SeqCst);
        });
        (n, reset)
    }

    /// DP-1: the start-up check does not reset; A→B resets once; A→A never resets.
    #[test]
    fn dp1_resets_once_per_real_change_and_not_for_the_startup_check() {
        let m = scripted(vec![
            Ok(Some((8, "wlan0"))),        // start-up check
            Ok(Some((8, "wlan0"))),        // A→A
            Ok(Some((19, "rmnet_data0"))), // A→B
            Ok(Some((19, "rmnet_data0"))), // B→B
        ]);
        m.post_check_update(); // the start-up check, before the reset is armed
        let (n, reset) = counter();
        let mut armed = NetworkReset::arm(&m, reset);
        assert_eq!(n.load(Ordering::SeqCst), 0, "start-up check must not reset");
        m.post_check_update();
        assert_eq!(n.load(Ordering::SeqCst), 0, "A→A must not reset");
        m.post_check_update();
        assert_eq!(n.load(Ordering::SeqCst), 1, "A→B resets once");
        m.post_check_update();
        assert_eq!(n.load(Ordering::SeqCst), 1);
        // disarmed: a later change no longer resets
        armed.disarm();
        assert_eq!(m.callback_count(), 0);
    }

    /// DP-1: a start-up check that finishes only after the reset was armed (the first lookup
    /// failed) is still the start-up check.
    #[test]
    fn dp1_late_startup_check_does_not_reset() {
        let m = scripted(vec![Err("EINTR"), Ok(Some((8, "wlan0"))), Ok(Some((21, "wlan1")))]);
        m.post_check_update(); // failed: nothing held yet
        let (n, reset) = counter();
        let _armed = NetworkReset::arm(&m, reset);
        m.post_check_update(); // the start-up result arrives
        assert_eq!(n.load(Ordering::SeqCst), 0);
        m.post_check_update(); // wlan0 → wlan1
        assert_eq!(n.load(Ordering::SeqCst), 1);
    }

    /// DP-1 (network.go:673-677): losing the default route does not reset; the default that
    /// follows does, once (A→none→B, then B→none→B).
    #[test]
    fn dp1_no_route_waits_for_the_next_default() {
        let m = scripted(vec![
            Ok(Some((8, "wlan0"))),
            Ok(None),
            Ok(Some((19, "rmnet_data0"))),
            Ok(None),
            Ok(Some((19, "rmnet_data0"))),
        ]);
        m.post_check_update();
        let (n, reset) = counter();
        let _armed = NetworkReset::arm(&m, reset);
        m.post_check_update();
        assert_eq!(n.load(Ordering::SeqCst), 0, "no route: nothing to reset onto");
        m.post_check_update();
        assert_eq!(n.load(Ordering::SeqCst), 1);
        m.post_check_update();
        m.post_check_update();
        assert_eq!(n.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn dp1_gate_closed_never_resets() {
        let mut g = ResetGate::new(true);
        let wlan = DefaultInterface { index: 8, name: "wlan0".into() };
        assert!(g.on_default(Some(&wlan)));
        g.close();
        assert!(!g.on_default(Some(&wlan)));
    }
}
