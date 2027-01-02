//! A running `type: ebpf` listener (native/core-patches 0001 `ext::ExtensionListener`): sing-box
//! `protocol/ebpf/lifecycle_start.go::Start` (`StartStateInitialize`, then `StartStateStart`
//! → `startInbound`) and `lifecycle_close.go::{Close, cleanupStartFailure, closeResources}`, with
//! the retry registration of `lifecycle_retry.go` on the process-wide registry
//! (`core_ebpf_runtime_core::cleanup::global`, sing-box `internal/ebpfcleanup`).
//!
//! concord drops a listener whose `initialize` or `start` failed without closing it (patch 0002
//! `ExtensionListeners::reconcile`), where sing-box's lifecycle scope closes it; so both close
//! what they acquired themselves before returning the error.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use concord_common::ext::{ExtError, ExtensionListener, ListenerDeps};
use core_ebpf_config::config::DataPlaneKind;
use core_ebpf_config::inbound::InboundSpec;
use core_ebpf_runtime_core::claim::{self, InitializePlan, InitializeSys, SelfBypassClaimer};
use core_ebpf_runtime_core::cleanup::{self, CleanupEntry, SingError};
use core_ebpf_runtime_core::lifecycle::{combine_start_error, Resources};
use core_ebpf_runtime_core::start::{start_inbound, RuntimeState, StartOnce};
use core_ebpf_selfbypass::self_bypass::SelfBypassCgroupConfig;

use crate::executor::{start_config, EbpfExecutor, StartState};
use crate::socket_hook::{network, Tracker};

fn next_instance() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// What one instance owns (sing-box `Inbound.inboundResources` and the lifecycle fields).
struct Owned {
    resources: Resources,
    /// `inboundResources.selfBypass`; `None` once closed.
    self_bypass: Option<Tracker>,
    /// `Inbound.selfBypassCgroup`
    self_bypass_cgroup: bool,
    /// udp_nat.go `idleUDPNATService` start-once (the service itself is B1d).
    udp_nat: StartOnce,
    redirect: Option<core_ebpf_config::redirect::RedirectPrefixes>,
    start: StartState,
    runtime: RuntimeState,
    /// GET /ebpf's concord6 entry of the running `local.fake6` resource (diagnostics_snapshot.rs F6)
    fake6_diagnostics: Option<crate::fake6::Fake6DiagnosticsReader>,
}

struct Inner {
    id: u64,
    name: String,
    spec: InboundSpec,
    deps: ListenerDeps,
    owned: Mutex<Owned>,
}

pub struct EbpfListener(Arc<Inner>);

impl EbpfListener {
    pub fn new(name: &str, spec: InboundSpec, deps: ListenerDeps, self_bypass: Option<Tracker>) -> Self {
        EbpfListener(Arc::new(Inner {
            id: next_instance(),
            name: name.to_string(),
            spec,
            deps,
            owned: Mutex::new(Owned {
                resources: Resources::default(),
                self_bypass,
                self_bypass_cgroup: false,
                udp_nat: StartOnce::default(),
                redirect: None,
                start: {
                    let mut start = StartState::default();
                    start.listener_name = name.to_string();
                    start
                },
                runtime: RuntimeState::default(),
                fake6_diagnostics: None,
            }),
        }))
    }

    pub fn name(&self) -> &str {
        &self.0.name
    }
}

/// LN5 (`crate::local_udp_nat`): lifecycle_close.go:41, :129-135 `closeUDPResources` closes
/// `i.udpNat` after the listeners (`closeListeners`, :130), whose hooks
/// (`crate::cgroup_dataplane::CGROUP_LISTENERS`, the TC hook) have run by now; as upstream, also
/// on a close that retains a failed detach (:41 runs before the retention check at :46).
fn close_local_udp(owned: &Owned) {
    owned.start.local_udp.close();
}

impl Inner {
    fn lock(&self) -> MutexGuard<'_, Owned> {
        self.owned.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn local_socket_assign(&self) -> bool {
        self.spec.data_planes.local == DataPlaneKind::SocketAssign
    }
    fn local_cgroup(&self) -> bool {
        self.spec.data_planes.local == DataPlaneKind::Cgroup
    }
    fn shared_rewrite(&self) -> bool {
        self.spec.data_planes.shared == DataPlaneKind::PacketRewrite
    }

    /// lifecycle_close.go::closeResources: hooks first; the dependencies, the self-bypass
    /// included, only once every hook has detached.
    fn close_resources(&self, owned: &mut Owned) -> Result<(), SingError> {
        close_owned(owned, network())
    }
}

/// [`Inner::close_resources`] over the self-bypass slot `slot` ([`network`] in production).
///
/// Decision (fix/audit-selfbypass-slot): when a hook does not detach, the instance keeps its
/// self-bypass for the next close (as lifecycle_close.go:43-46), but the slot lets go of it.
/// Reference: sing-box e04d310 keeps the prepared self-bypass on the box's network manager
/// (route/network_ebpf.go `ebpfSelfBypassState`); a reload is a new box (cmd/sing-box/cmd_run.go
/// :202-206) whose `PrepareEBPFSelfBypass` (common/dialer/ebpf_self_bypass_linux.go:350-395) sets
/// its own tracker on an empty state, and the retained inbound waits in `ebpfcleanup` until the
/// next inbound's initialize retries it (lifecycle_start.go `retryRetainedInbounds`). NetProxy
/// dfa0788 runs exactly that core (host/lifecycle.go reloadPreparedService signals SIGHUP).
/// Reason: concord's slot is per process. Kept there, the retained tracker makes the next
/// listener's build (`prepare_self_bypass` → `set`) fail with `eBPF self-bypass tracker is
/// already configured` before its initialize, the only place the retained instance is retried
/// (`System::retry_retained`), so kite-ebpf never starts again until the core restarts.
fn close_owned(owned: &mut Owned, slot: &crate::socket_hook::NetworkSelfBypass) -> Result<(), SingError> {
    owned.start.stop_policy();
    // DP-1: no reset from a listener that is closing; the monitor pair goes with it
    owned.start.stop_network();
    owned.udp_nat.close();
    let resources_err = owned.resources.close().err();
    close_local_udp(owned);
    if !owned.resources.hooks.is_empty() {
        if let Some(tracker) = &owned.self_bypass {
            slot.clear(tracker);
        }
        return resources_err.map_or(Ok(()), Err);
    }
    let mut self_bypass_err = None;
    if let Some(tracker) = owned.self_bypass.take() {
        slot.clear(&tracker);
        tracker.set_local_socket_assign(false);
        let bypass = tracker.registry();
        self_bypass_err = bypass.close().err().map(|e| e.to_string());
        if !bypass.is_closed() {
            if self_bypass_err.is_none() {
                self_bypass_err = Some("eBPF self-bypass remained open after close".into());
            }
            owned.self_bypass = Some(tracker);
        } else {
            owned.self_bypass_cgroup = false;
        }
    }
    // E.Errors over the hooks' and dependencies' errors: Resources::close's `(a | b)` is
    // expanded into this one, as closeResources' single E.Errors (lifecycle_close.go:84).
    cleanup::join_errors([resources_err, self_bypass_err.map(SingError::new)]).map_or(Ok(()), Err)
}

impl Inner {
    /// The running parts GET /ebpf reads (diagnostics_snapshot.rs S13).
    fn diagnostics_runtime(&self) -> crate::diagnostics_snapshot::ListenerRuntime {
        let owned = self.lock();
        crate::diagnostics_snapshot::ListenerRuntime {
            interfaces: owned.start.interfaces.clone(),
            workers: owned.start.workers.clone(),
            local_socket_assign: self.local_socket_assign(),
            shared_socket_assign: self.spec.data_planes.shared == DataPlaneKind::SocketAssign,
            udp: owned.start.udp_stats.clone(),
            self_bypass: owned.self_bypass.as_ref().map(|t| t.registry().clone()),
            sweep: Some(owned.start.sweep_diagnostics.clone()),
            cgroup_overflow: owned.start.cgroup_udp.overflow.clone(),
            cgroup_stats: owned.start.cgroup_udp.stats.clone(),
            shared_udp: owned.start.shared_udp_stats.clone(),
            // C1: diagnostics_snapshot.go:100 (only a cgroup listener has a backend)
            cgroup: (self.spec.data_planes.local == DataPlaneKind::Cgroup).then(|| {
                crate::cgroup_dataplane::cgroup_diagnostics_reader(
                    self.spec.data_planes.cgroup_path.clone(),
                    owned.start.cgroup_backend.clone(),
                    owned.start.cgroup_udp.prod.clone(),
                )
            }),
            // CR4: diagnostics_snapshot.go:438 `i.processTracker`
            process_tracker: Some(owned.start.process_tracker.clone()),
            // LE1/LE2: diagnostics_snapshot.go:171-203 (e04d310)
            warnings: crate::diagnostics_snapshot::ListenerWarnings {
                policy: owned.start.policy_warnings.clone(),
                conn: owned.start.conn_warnings.clone(),
                shared: Some({
                    let owner = owned.start.shared_rewrite.clone();
                    let read: crate::diagnostics_snapshot::SharedWarningReader =
                        Arc::new(move || crate::shared_rewrite_prod::owned_shared_newest_warning(&owner));
                    read
                }),
            },
            // LC8: diagnostics_snapshot.go:326-327, :331 (8fcc403)
            receive: crate::diagnostics_snapshot::UdpReceiveListeners {
                cgroup: Some(owned.start.cgroup_listeners.clone()),
                socket_assign: Some(owned.start.tc_listeners.clone()),
                packet_rewrite: Some(owned.start.shared_listeners.clone()),
            },
            // F6 (kite Q8): the fake6 resource's concord6 entry
            fake6: owned.fake6_diagnostics.clone(),
        }
    }

    fn retains(owned: &Owned) -> bool {
        owned.resources.retains() || owned.self_bypass.is_some()
    }

    /// lifecycle_close.go::Close.
    fn close(self: &Arc<Self>) -> Result<(), SingError> {
        let entry: Arc<dyn CleanupEntry> = self.clone();
        cleanup::global().retain(&entry);
        let mut owned = self.lock();
        let result = self.close_resources(&mut owned);
        if !Self::retains(&owned) {
            cleanup::global().release(&entry);
        }
        result
    }

    /// The StartStateInitialize branch of lifecycle_start.go::Start.
    fn initialize(&self) -> Result<(), String> {
        let mut owned = self.lock();
        let tracker = owned.self_bypass.clone();
        let plan = InitializePlan {
            has_self_bypass: tracker.is_some(),
            local_cgroup: self.local_cgroup(),
            shared_rewrite: self.shared_rewrite(),
        };
        let claimer = tracker.as_ref().map(|t| Claimer(t));
        claim::initialize(plan, claimer.as_ref().map(|c| c as &dyn SelfBypassClaimer), self.id, &mut System)?;
        // ebpf_self_bypass_linux.go::PrepareEBPFSelfBypass → SetEBPFLocalSocketAssign: outbound
        // TCP source ports are reserved while local socket assignment runs.
        if let Some(t) = &tracker {
            t.set_local_socket_assign(self.local_socket_assign());
        }
        if self.spec.udp_nat {
            owned.udp_nat.start();
        }
        if self.local_cgroup() || self.shared_rewrite() {
            // redirect_route.go::selectRedirectPrefixes with SelectRedirectPrefix's
            // checkRedirectRouteConflict (interface addresses and routes of every table).
            let prefixes = select_redirect_prefixes_checked(&self.spec)?;
            owned.redirect = Some(prefixes);
        }
        if self.spec.data_planes.local_enabled() {
            if let Some(t) = &tracker {
                if !owned.self_bypass_cgroup {
                    // lifecycle_start.go::startSelfBypass
                    match t.registry().attach_cgroup(SelfBypassCgroupConfig {
                        enable_tcp: self.spec.enable_tcp,
                        enable_udp: self.spec.enable_udp,
                        enable_ipv6: self.spec.local_ipv6,
                        direct: self.local_cgroup(),
                        enable_socket_storage: self.local_socket_assign(),
                    }) {
                        Ok(()) => owned.self_bypass_cgroup = true,
                        Err(e) => {
                            tracing::debug!(
                                "eBPF cgroup self-bypass unavailable; using socket-cookie registration: {e}"
                            )
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// The StartStateStart branch: startInbound, then combineStartError(cleanupStartFailure).
    fn start(&self) -> Result<(), String> {
        let mut guard = self.lock();
        let owned = &mut *guard;
        let cfg = start_config(&self.spec, &self.deps);
        owned.start.redirect = owned.redirect;
        let mut exec = EbpfExecutor {
            spec: &self.spec,
            deps: &self.deps,
            self_bypass: owned.self_bypass.as_ref(),
            state: &mut owned.start,
            runtime: owned.runtime,
        };
        // start_inbound closes `resources` itself when a stage fails.
        let mut result = start_inbound(&cfg, &mut exec, &mut owned.resources);
        owned.runtime = exec.runtime;
        // kite local.fake6 (docs/ebpf-config.md §5): once the inbound runs, as a hook resource
        // (removed first on close); its failure fails the start like any capability (§5: no
        // silent off)
        if result.is_ok() {
            use crate::fake6::{fake6_plan, Fake6Egress, Fake6Plan, Fake6Resource};
            let started = match fake6_plan(self.spec.fake6, self.spec.data_planes.local) {
                Fake6Plan::Off => None,
                Fake6Plan::Apply(addr) => Some(Fake6Resource::start(addr, self.spec.fake6_core_mark, None, &self.deps)),
                // Q8: the local egress program of this start's TC backend also on concord6
                Fake6Plan::ApplyWithEgress(addr) => Some(match owned.start.started_backend.clone() {
                    Some(backend) => {
                        let egress = Fake6Egress { backend, priority: self.spec.tc_priority };
                        Fake6Resource::start(addr, self.spec.fake6_core_mark, Some(egress), &self.deps)
                    }
                    None => Err("local.fake6: the TC data plane has no backend for concord6".to_string()),
                }),
            };
            owned.fake6_diagnostics = None;
            match started {
                None => {}
                Some(Ok(resource)) => {
                    // F6: concord6 listed with role `fake6` in GET /ebpf (docs §5 Q8)
                    owned.fake6_diagnostics = Some(resource.diagnostics_reader());
                    owned.resources.hooks.push(Box::new(resource))
                }
                Some(Err(e)) => result = Err(e),
            }
        }
        // DP-1 (crate::network_reset): once everything runs, a real default-interface change
        // resets the engine's network (sing-box route/network.go:720-735 `ResetNetwork`), whose
        // notification reaches the TC monitor's `InterfaceUpdated` and fake6
        if result.is_ok() {
            owned.start.arm_network_reset(self.deps.engine.clone());
        }
        match result {
            Ok(()) => Ok(()),
            Err(e) => Err(combine_start_error(e, self.close_resources(owned).err())),
        }
    }
}

impl CleanupEntry for Inner {
    fn close_entry(self: Arc<Self>) -> Result<(), SingError> {
        Inner::close(&self)
    }
}

/// route/network_ebpf.go::ClaimEBPFSelfBypass for this instance's tracker.
struct Claimer<'a>(&'a Tracker);

impl SelfBypassClaimer for Claimer<'_> {
    fn claim(&self, _instance: u64) -> bool {
        network().claim(self.0)
    }
}

/// redirect_route.go:14-37 `selectRedirectPrefixes` over the system's routing state: the loopback
/// is looked up once (SelectRedirectPrefix's first step, `find loopback interface`), each
/// candidate is checked by `checkRedirectRouteConflict`.
fn select_redirect_prefixes_checked(
    spec: &core_ebpf_config::inbound::InboundSpec,
) -> Result<core_ebpf_config::redirect::RedirectPrefixes, String> {
    use core_ebpf_config::redirect::Family;
    use core_ebpf_tc::redirect_route_netlink::NetlinkRouteSet;
    use core_ebpf_tc::redirect_route_set::{check_redirect_route_conflict, RouteSetOps};
    // batch 40: B5's route set (review §170) carries the check; the A3 RR duplicate is not merged
    let mut sys = NetlinkRouteSet;
    let lo = sys.loopback_index();
    core_ebpf_config::redirect::select_redirect_prefixes(spec, |family, prefix| {
        let lo = lo.as_ref().map_err(|e| core_ebpf_config::Error::new(format!("find loopback interface: {e}")))?;
        let family = match family {
            Family::V4 => libc::AF_INET as u8,
            Family::V6 => libc::AF_INET6 as u8,
        };
        check_redirect_route_conflict(&mut sys, *lo, family, prefix)
            .map_err(|e| core_ebpf_config::Error::new(e.to_string()))
    })
    .map_err(|e| e.to_string())
}

/// The initialize phase's system calls.
struct System;

impl InitializeSys for System {
    fn retry_retained(&mut self) -> Result<(), String> {
        cleanup::global().retry_retained_inbounds()
    }
    /// commonEBPF.ReclaimRedirectRoutes (B1b b.5; sing-ebpf redirect_route_reclaim.go:37-53).
    fn reclaim_redirect_routes(&mut self) -> Result<(), String> {
        core_ebpf_tc::redirect_route_netlink::reclaim_redirect_routes().map_err(|e| e.to_string())
    }
    /// ebpfRuntime.ReclaimSharedRewriteLocalnet (B1b b.6, B6 K2; sing-ebpf localnet_restore.go:124-136):
    /// the restore records of crashed runtimes over rtnetlink and the route_localnet leases.
    fn reclaim_shared_rewrite_localnet(&mut self) -> Result<(), String> {
        use core_ebpf_tc::localnet_lease::{reclaim_shared_rewrite_localnet, ProdLocalnetLeaseSys, ProdRestoreNetlink};
        reclaim_shared_rewrite_localnet(&mut ProdRestoreNetlink, &mut ProdLocalnetLeaseSys::default())
            .map_err(|e| e.message)
    }
}

impl ExtensionListener for EbpfListener {
    fn initialize(&self) -> Result<(), ExtError> {
        self.0.initialize().map_err(|e| {
            // sing-box's lifecycle scope closes the inbound after a failed initialize.
            match self.0.close() {
                Ok(()) => e,
                Err(c) => combine_start_error(e, Some(c)),
            }
            .into()
        })
    }

    fn start(&self) -> Result<(), ExtError> {
        self.0.start().map_err(|e| -> ExtError {
            // Whatever the rollback could not release stays registered for a later retry.
            let _ = self.0.close();
            e.into()
        })?;
        // GET /ebpf (diagnostics_snapshot.rs S11).
        let spec = crate::diagnostics_snapshot::SnapshotSpec::from_inbound(&self.0.name, &self.0.spec);
        let runtime = self.0.diagnostics_runtime();
        let owners = runtime.clone();
        // K1: diagnostics_api.go:81-93, the owners snapshotted under the listener's locks
        crate::diagnostics_snapshot::register_listener_with_kernel_owners(
            crate::diagnostics::providers(),
            self.0.id,
            spec,
            move || runtime.view(),
            move || owners.kernel_owners(),
        );
        Ok(())
    }

    fn close(&self) -> Result<(), ExtError> {
        crate::diagnostics::providers().unregister(self.0.id);
        self.0.close().map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_tracker() -> Tracker {
        use core_ebpf_selfbypass::memory::MemoryCookieMap;
        use core_ebpf_selfbypass::{RawSock, SelfBypass, SelfBypassHook, SocketCookies};
        struct FdCookie;
        impl SocketCookies for FdCookie {
            fn cookie(&self, s: RawSock) -> std::io::Result<u64> {
                Ok(s as u64 + 1000)
            }
        }
        let bypass = SelfBypass::new(Box::new(MemoryCookieMap::new(8)), Box::new(FdCookie));
        Arc::new(SelfBypassHook::new(Arc::new(bypass)))
    }

    /// A hook whose detach fails while `fail` is set.
    struct StuckHook(Arc<std::sync::atomic::AtomicBool>);
    impl core_ebpf_runtime_core::lifecycle::Resource for StuckHook {
        fn name(&self) -> &str {
            "stuck hook"
        }
        fn close(&mut self) -> Result<(), String> {
            if self.0.load(Ordering::SeqCst) {
                Err("detach: device or resource busy".into())
            } else {
                Ok(())
            }
        }
    }

    /// fix/audit-selfbypass-slot (sing-box e04d310 route/network_ebpf.go per-box state,
    /// cmd/sing-box/cmd_run.go:202-206 new box per reload, lifecycle_close.go:43-46 retention): a
    /// close that retains a hook keeps the self-bypass on the instance but takes it out of the
    /// slot, so the next listener's build can set its own; the retry that detaches the hook then
    /// closes the retained self-bypass and leaves the successor's in the slot.
    #[test]
    fn retained_close_lets_the_slot_go_for_the_next_listener() {
        let slot = crate::socket_hook::NetworkSelfBypass::default();
        let old = test_tracker();
        slot.set(old.clone()).unwrap();
        assert!(slot.claim(&old));
        let fail = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let mut owned = Owned {
            resources: Resources::default(),
            self_bypass: Some(old.clone()),
            self_bypass_cgroup: true,
            udp_nat: StartOnce::default(),
            redirect: None,
            start: StartState::default(),
            runtime: RuntimeState::default(),

            fake6_diagnostics: None,
        };
        owned.resources.hooks.push(Box::new(StuckHook(fail.clone())));
        let err = close_owned(&mut owned, &slot).unwrap_err();
        assert!(err.to_string().contains("stuck hook: detach: device or resource busy"), "{err}");
        // retained: the hook and the self-bypass stay with the instance, the slot is empty
        assert_eq!(owned.resources.hooks.len(), 1);
        assert!(owned.self_bypass.as_ref().is_some_and(|t| Arc::ptr_eq(t, &old)));
        assert!(!old.registry().is_closed());
        assert!(slot.get().is_none());
        // the successor's build (factory::prepare_self_bypass) sets its own tracker
        let new = test_tracker();
        slot.set(new.clone()).unwrap();
        // the retry detaches the hook: the retained self-bypass closes, the successor's stays
        fail.store(false, Ordering::SeqCst);
        close_owned(&mut owned, &slot).unwrap();
        assert!(owned.resources.hooks.is_empty() && owned.self_bypass.is_none());
        assert!(old.registry().is_closed());
        assert!(slot.get().is_some_and(|t| Arc::ptr_eq(&t, &new)));
        assert!(!new.registry().is_closed());
    }

    /// LN5 — lifecycle_close.go:131: the listener's close closes the inbound's local UDP NAT,
    /// and the next start (`acquire`) gets a fresh NAT and table.
    #[test]
    fn ln5_listener_close_closes_the_local_udp_nat() {
        let owned = Owned {
            resources: Resources::default(),
            self_bypass: None,
            self_bypass_cgroup: false,
            udp_nat: StartOnce::default(),
            redirect: None,
            start: StartState::default(),
            runtime: RuntimeState::default(),
            fake6_diagnostics: None,
        };
        let timeout = std::time::Duration::from_secs(60);
        let (nat, table) = owned.start.local_udp.acquire(timeout);
        // RW3/RW5 (crate::local_udp_nat): the same close (Close and the start failure's cleanup,
        // lifecycle_close.go:23-41) stops the reply sweeper and closes the reply-socket pool
        let sockets = owned.start.local_udp.reply_sockets();
        owned.start.local_udp.start_reply_sweeper();
        close_local_udp(&owned);
        assert!(nat.is_closed());
        assert!(sockets.get("127.0.0.1:0".parse().unwrap(), |_| Err(std::io::Error::other("unused"))).is_err());
        assert!(!Arc::ptr_eq(&sockets, &owned.start.local_udp.reply_sockets()));
        let (nat2, table2) = owned.start.local_udp.acquire(timeout);
        assert!(!Arc::ptr_eq(&nat, &nat2) && !Arc::ptr_eq(&table, &table2));
        assert!(!nat2.is_closed());
    }
}
