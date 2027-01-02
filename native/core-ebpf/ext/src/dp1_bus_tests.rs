//! r13 ① (DP-1): a default-interface change reaches the `subscribe_network_change` subscribers
//! (the TC interface monitor's `InterfaceUpdated`, fake6 in `crate::fake6::tests`) through
//! `EngineHooks::reset_network` and the engine's network-change bus.
//!
//! [`BusHooks`] is the engine side as patch 0002 builds it (crates/engine/src/ext.rs): `reset_network`
//! ends in `notify_network_changed`, which queues one message; a delivery thread
//! (`concord-ext-events`) copies the network subscribers out under the lock and calls them outside
//! it, in order (0002 `bus` / `deliver` / `send` / `subscribe_with`); a `Subscription` drop removes
//! its callback. The engine's own half (the real `Hooks::reset_network` → `Engine::reset_network` →
//! bus → subscriber) is tested in patch 0002 (`ext::tests::reset_network_reaches_network_subscribers`),
//! as this crate cannot depend on concord-engine (it is built outside the core's workspace members,
//! so a dev-dependency would not resolve, and the core job builds with `--locked`).
//!
//! Reference: sing-box e04d310 route/network.go:720-735 (`ResetNetwork` once the new default
//! interface is in place) and :584-611 (`ResetNetwork` → each inbound's `InterfaceUpdated`);
//! NetProxy dfa0788 runs this sing-box, so a network switch resets connections and calls the eBPF
//! inbound's `InterfaceUpdated` there; its own worker re-evaluates on the same netlink events
//! (src/netproxyd/internal/worker/network.go:154-166).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use concord_common::ext::{EngineEvent, EngineHooks, Mode, RuleProviderView, RuleView, Subscription};

type OnNetworkChange = Arc<dyn Fn() + Send + Sync>;

#[derive(Default)]
struct Subscribers {
    next: u64,
    network: Vec<(u64, OnNetworkChange)>,
}

#[derive(Default)]
struct BusState {
    subscribers: Mutex<Subscribers>,
    delivered: Mutex<usize>,
    delivered_cv: Condvar,
}

/// The engine's hooks with patch 0002's network-change bus (see the module docs).
pub(crate) struct BusHooks {
    state: Arc<BusState>,
    queue: Mutex<mpsc::Sender<()>>,
    pub(crate) resets: AtomicUsize,
}

impl BusHooks {
    pub(crate) fn new() -> Arc<Self> {
        let state = Arc::new(BusState::default());
        let (queue, messages) = mpsc::channel::<()>();
        let delivering = state.clone();
        std::thread::Builder::new()
            .name("concord-ext-events".into())
            .spawn(move || {
                for () in messages {
                    // 0002 `deliver`: copy out under the lock, call outside it
                    let callbacks: Vec<OnNetworkChange> =
                        delivering.subscribers.lock().unwrap().network.iter().map(|(_, c)| c.clone()).collect();
                    for callback in callbacks {
                        callback();
                    }
                    *delivering.delivered.lock().unwrap() += 1;
                    delivering.delivered_cv.notify_all();
                }
            })
            .unwrap();
        Arc::new(BusHooks { state, queue: Mutex::new(queue), resets: AtomicUsize::new(0) })
    }

    /// Waits until `n` network-change messages were delivered to every subscriber.
    pub(crate) fn wait_delivered(&self, n: usize) -> bool {
        let guard = self.state.delivered.lock().unwrap();
        let (guard, _) =
            self.state.delivered_cv.wait_timeout_while(guard, Duration::from_secs(10), |d| *d < n).unwrap();
        *guard >= n
    }

    pub(crate) fn network_subscribers(&self) -> usize {
        self.state.subscribers.lock().unwrap().network.len()
    }
}

impl EngineHooks for BusHooks {
    fn mode(&self) -> Mode {
        Mode::Rule
    }
    fn rules(&self) -> Vec<RuleView> {
        Vec::new()
    }
    fn rule_provider(&self, _: &str) -> Option<Arc<dyn RuleProviderView>> {
        None
    }
    fn subscribe(&self, _: Box<dyn Fn(EngineEvent) + Send + Sync>) -> Subscription {
        Subscription::none()
    }
    fn subscribe_network_change(&self, on_change: Box<dyn Fn() + Send + Sync>) -> Subscription {
        let state = self.state.clone();
        let id = {
            let mut s = state.subscribers.lock().unwrap();
            let id = s.next;
            s.next += 1;
            s.network.push((id, Arc::from(on_change)));
            id
        };
        Subscription::new(move || state.subscribers.lock().unwrap().network.retain(|(other, _)| *other != id))
    }
    /// `Engine::reset_network` closes connections, then `crate::ext::notify_network_changed()`.
    fn reset_network(&self) {
        self.resets.fetch_add(1, Ordering::SeqCst);
        let _ = self.queue.lock().unwrap().send(());
    }
    fn need_find_process(&self) -> bool {
        false
    }
    fn routing_mark(&self) -> u32 {
        0
    }
}

/// A default-interface monitor whose lookup answers what `next` holds.
pub(crate) fn settable_default(
    first: (u32, &str),
) -> (
    Arc<core_ebpf_tc::rtnl_monitor::DefaultInterfaceMonitor>,
    Arc<Mutex<Option<core_ebpf_tc::rtnl_monitor::DefaultInterface>>>,
) {
    use core_ebpf_tc::rtnl_monitor::{DefaultInterface, DefaultInterfaceMonitor, DefaultLookup};
    let next = Arc::new(Mutex::new(Some(DefaultInterface { index: first.0, name: first.1.into() })));
    let lookup: DefaultLookup = {
        let next = next.clone();
        Arc::new(move || Ok(next.lock().unwrap().clone()))
    };
    (DefaultInterfaceMonitor::new(lookup, Arc::new(|_, _: &str| {})), next)
}

mod tc {
    use super::*;
    use crate::interfaces::{Interfaces, SharedInterfaces, TcInterfaceMonitor};
    use concord_common::ext::ListenerDeps;
    use concord_common::FlowHandler;
    use core_ebpf_config::cgroup_network::CgroupNetworkBackend;
    use core_ebpf_tc::rtnl_monitor::{DefaultInterface, NetworkUpdateMonitor};

    struct NoHandler;
    impl FlowHandler for NoHandler {
        fn handle_tcp(&self, _: concord_common::meta::FlowMeta, _: concord_common::BoxStream) {}
        fn handle_udp(
            &self,
            _: concord_common::meta::UdpFlow<'_>,
            _: concord_common::UdpPayload<'_>,
            _: &Arc<dyn concord_common::UdpReply>,
        ) {
        }
    }

    /// K7's observable: the cgroup backend's `ResetNetworkState` (interface_events.go:61-62).
    #[derive(Default)]
    struct CountingCgroup(AtomicUsize);
    impl CgroupNetworkBackend for CountingCgroup {
        fn update_host_addresses(&self, _: &[std::net::IpAddr]) -> Result<(), String> {
            Ok(())
        }
        fn reset_network_state(&self) -> Result<(), String> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    /// r13 ①: default wlan0 → rmnet_data0 on the listener's default-interface monitor → the armed
    /// `NetworkReset` calls `EngineHooks::reset_network` once → the bus delivers the network change
    /// → the TC interface monitor's `InterfaceUpdated` runs: the network generation advances and the
    /// cgroup backend's network state is reset (interface_events.go:51-67). The start-up check and
    /// A→A deliver nothing; after the monitor stops, a change resets the engine but reaches no TC
    /// subscriber.
    #[test]
    fn r13_dp1_default_change_reaches_the_tc_monitor_through_the_bus() {
        let bus = BusHooks::new();
        let cgroup = Arc::new(CountingCgroup::default());
        let interfaces: SharedInterfaces = Arc::new(Mutex::new(Interfaces {
            state: core_ebpf_tc::interfaces::TcInterfaceState::new(false, Vec::new(), false, false),
            tc: None,
            shared: None,
            maintenance: None,
            tc_backend: Default::default(),
            shared_reconcile_failures: Default::default(),
            udp_resets: Default::default(),
            cgroup: Some(cgroup.clone()),
            cgroup_recovery: Default::default(),
            fakeip_icmp_route: Default::default(),
        }));
        let generation = || interfaces.lock().unwrap().state.generation.ensure();
        let deps = ListenerDeps { handler: Arc::new(NoHandler), dns: None, engine: bus.clone(), routing_mark: 0 };
        // the listener's pair (StartState::listener_network); the network monitor is not started
        // (no rtnetlink needed), the default monitor is driven by post_check_update
        let network = NetworkUpdateMonitor::new(false, Arc::new(|_, _: &str| {})).unwrap();
        let (default, next) = settable_default((8, "wlan0"));
        default.post_check_update(); // the start-up check
        let mut tc = TcInterfaceMonitor::start(
            interfaces.clone(),
            &deps,
            (network, default.clone()),
            None,
            Arc::default(),
            Default::default(),
        )
        .unwrap();
        assert_eq!(bus.network_subscribers(), 1, "the TC monitor subscribes to the network change");
        // listener.rs arms the reset once everything runs
        let mut reset =
            crate::network_reset::NetworkReset::arm(&default, crate::network_reset::engine_reset(bus.clone()));
        let before = generation();
        default.post_check_update(); // A→A: no change
        assert_eq!(bus.resets.load(Ordering::SeqCst), 0);
        *next.lock().unwrap() = Some(DefaultInterface { index: 19, name: "rmnet_data0".into() });
        default.post_check_update(); // the switch
        assert_eq!(bus.resets.load(Ordering::SeqCst), 1, "one reset per real change");
        assert!(bus.wait_delivered(1));
        assert_eq!(cgroup.0.load(Ordering::SeqCst), 1, "InterfaceUpdated reset the cgroup network state");
        assert!(generation() > before, "InterfaceUpdated advanced the network generation");
        // stopped: the subscription is gone, a later change reaches no TC subscriber
        tc.stop().unwrap();
        assert_eq!(bus.network_subscribers(), 0);
        *next.lock().unwrap() = Some(DefaultInterface { index: 8, name: "wlan0".into() });
        default.post_check_update();
        assert!(bus.wait_delivered(2));
        assert_eq!(cgroup.0.load(Ordering::SeqCst), 1);
        reset.disarm();
    }
}
