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
    /// The default this gate last took in: the baseline read at arm time, then each report.
    /// Problem 8 (bughunt 2027-01-02): the reset registers before it reads the baseline, so a
    /// change the monitor made between the two reaches the callback with the value already read;
    /// that one report is the baseline again, not a change.
    last: Option<DefaultInterface>,
}

impl ResetGate {
    /// `known`: the monitor already holds a default, so its start-up check is done.
    pub fn new(known: bool) -> Self {
        ResetGate { baseline: known, closed: false, last: None }
    }

    /// The gate on the default the monitor holds when the reset is armed (`None`: nothing held
    /// yet, its start-up check has not succeeded).
    pub fn with_current(current: Option<DefaultInterface>) -> Self {
        ResetGate { baseline: current.is_some(), closed: false, last: current }
    }

    /// One default-interface report; true when the engine should reset.
    pub fn on_default(&mut self, iface: Option<&DefaultInterface>) -> bool {
        if self.closed {
            return false;
        }
        // problem 8: the report of the default the baseline already holds (the monitor only
        // reports a default that differs from the previous one, so a repeat is that race)
        if iface.is_some() && iface == self.last.as_ref() {
            return false;
        }
        self.last = iface.cloned();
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
        Self::arm_with(default, reset, || {})
    }

    /// Problem 8 (bughunt 2027-01-02): register first, then read the baseline, both under the
    /// gate lock. Decision: a report the monitor emits after registering can no longer be lost
    /// (the old order read, then registered, and a change in between was never seen: a late
    /// start-up result then made the next real change look like the start-up check). A report
    /// that races the read waits on the gate lock and, when it carries the value just read, is
    /// dropped by [`ResetGate::on_default`]. Reference: NetProxy dfa0788
    /// src/netproxyd/internal/worker/network_events_unix.go:89-101 subscribes to route / link /
    /// address updates before its first `notify()` reads the state, and network.go:232 skips a
    /// state whose fingerprint equals the last one. `between` runs after the registration
    /// (tests put the racing change there).
    fn arm_with(default: &Arc<DefaultInterfaceMonitor>, reset: ResetNetwork, between: impl FnOnce()) -> Self {
        let gate = Arc::new(Mutex::new(ResetGate::default()));
        let mut held = gate.lock().unwrap_or_else(|e| e.into_inner());
        let callback = {
            let gate = gate.clone();
            default.register(Arc::new(move |iface: Option<&DefaultInterface>| {
                // Problem 9 (bughunt 2027-01-02): the reset runs with the gate held, so
                // `disarm` (which closes the gate under the same lock) returns only after a
                // reset that already passed the gate has finished, and none starts after it.
                let mut g = gate.lock().unwrap_or_else(|e| e.into_inner());
                if !g.on_default(iface) {
                    return;
                }
                if let Some(i) = iface {
                    tracing::info!(
                        "eBPF: default interface changed to {} (index {}), resetting network",
                        i.name,
                        i.index
                    );
                }
                reset();
                drop(g);
            }))
        };
        between();
        *held = ResetGate::with_current(default.default_interface());
        drop(held);
        NetworkReset { default: default.clone(), callback: Some(callback), gate }
    }

    /// Problem 9 (bughunt 2027-01-02): closes the gate under its lock, which waits for a reset
    /// in progress, then unregisters. After it returns no reset runs. Decision + reference:
    /// NetProxy dfa0788 src/netproxyd/internal/worker/network.go:143-151 cancels and then
    /// `evaluationWait.Wait()`s for the evaluation in flight before the watcher returns (and
    /// network_events_unix.go:61 waits `<-done` for its reader). Reason: the listener closes
    /// after this; a reset reaching the engine from a closed listener is what DP-1 said it
    /// prevents ("no reset from a listener that is closing"). The reset itself
    /// (`Engine::reset_network`) does not close listeners or wait on this listener, so the wait
    /// is bounded by one reset (inferred from concord 7305c41 crates/engine/src/engine.rs:566-574).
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

    /// Problem 8: a change the monitor makes between the registration and the baseline read
    /// is not lost. The monitor held nothing (its first check failed); its start-up result
    /// arrives while the reset is being armed; the next change must reset. With the old
    /// read-then-register order the start-up result was missed and that change was taken for
    /// the start-up check (no reset).
    #[test]
    fn dp1_p8_change_during_arm_is_not_lost() {
        let m = scripted(vec![Err("EINTR"), Ok(Some((8, "wlan0"))), Ok(Some((19, "rmnet_data0")))]);
        m.post_check_update(); // failed: nothing held
        let (n, reset) = counter();
        let racer: Arc<Mutex<Option<std::thread::JoinHandle<()>>>> = Arc::default();
        let armed = {
            let (m2, racer2) = (m.clone(), racer.clone());
            NetworkReset::arm_with(&m, reset, move || {
                // the start-up check lands now, on the monitor's own thread
                let m3 = m2.clone();
                *racer2.lock().unwrap() = Some(std::thread::spawn(move || m3.post_check_update()));
                while m2.default_interface().is_none() {
                    std::thread::yield_now();
                }
            })
        };
        racer.lock().unwrap().take().unwrap().join().unwrap();
        assert_eq!(n.load(Ordering::SeqCst), 0, "the start-up result is the baseline, not a change");
        m.post_check_update(); // wlan0 → rmnet_data0
        assert_eq!(n.load(Ordering::SeqCst), 1, "the first real change resets");
        drop(armed);
    }

    /// Problem 8: the report of the value read as the baseline is dropped; a real change and
    /// A→none→A still reset.
    #[test]
    fn dp1_p8_gate_drops_the_baseline_repeat() {
        let wlan = DefaultInterface { index: 8, name: "wlan0".into() };
        let rmnet = DefaultInterface { index: 19, name: "rmnet_data0".into() };
        let mut g = ResetGate::with_current(Some(wlan.clone()));
        assert!(!g.on_default(Some(&wlan)), "the racing report of the baseline");
        assert!(g.on_default(Some(&rmnet)));
        assert!(!g.on_default(None));
        assert!(g.on_default(Some(&rmnet)), "B→none→B resets once");
        // nothing held at arm time: the first default is the (late) start-up result
        let mut g = ResetGate::with_current(None);
        assert!(!g.on_default(Some(&wlan)));
        assert!(g.on_default(Some(&rmnet)));
    }

    /// Problem 9: `disarm` returns only after a reset that already passed the gate finished,
    /// and no reset starts after it.
    #[test]
    fn dp1_p9_disarm_waits_for_a_running_reset() {
        use std::sync::atomic::AtomicBool;
        use std::sync::mpsc;
        let m = scripted(vec![Ok(Some((8, "wlan0"))), Ok(Some((19, "rmnet_data0"))), Ok(Some((21, "wlan1")))]);
        m.post_check_update();
        let (entered_tx, entered_rx) = mpsc::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let release_rx = Mutex::new(release_rx);
        let entered_tx = Mutex::new(entered_tx);
        let finished = Arc::new(AtomicBool::new(false));
        let calls = Arc::new(AtomicUsize::new(0));
        let reset: ResetNetwork = {
            let (finished, calls) = (finished.clone(), calls.clone());
            Arc::new(move || {
                calls.fetch_add(1, Ordering::SeqCst);
                entered_tx.lock().unwrap().send(()).unwrap();
                release_rx.lock().unwrap().recv().unwrap();
                finished.store(true, Ordering::SeqCst);
            })
        };
        let armed = NetworkReset::arm(&m, reset);
        let change = {
            let m = m.clone();
            std::thread::spawn(move || m.post_check_update()) // wlan0 → rmnet_data0
        };
        entered_rx.recv().unwrap(); // the reset is running
        let disarmed = Arc::new(AtomicBool::new(false));
        let disarm = {
            let disarmed = disarmed.clone();
            let finished = finished.clone();
            let mut armed = armed;
            std::thread::spawn(move || {
                armed.disarm();
                disarmed.store(true, Ordering::SeqCst);
                assert!(finished.load(Ordering::SeqCst), "disarm returned while a reset ran");
            })
        };
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(!disarmed.load(Ordering::SeqCst), "disarm must wait for the running reset");
        release_tx.send(()).unwrap();
        disarm.join().unwrap();
        change.join().unwrap();
        m.post_check_update(); // rmnet_data0 → wlan1 after disarm
        assert_eq!(calls.load(Ordering::SeqCst), 1, "no reset after disarm");
        assert_eq!(m.callback_count(), 0);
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
