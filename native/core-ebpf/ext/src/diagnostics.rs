//! The controller's `GET /ebpf` (native/core-patches 0001 `ext::DiagnosticsHook`, served by the
//! optional 0004): sing-box `daemon/started_service_ebpf.go::GetEBPFDiagnostics` behind
//! `cmd/sing-box/cmd_api_ebpf.go` (`sing-box api ebpf [--deep]`).
//!
//! The document, its caches and the response assembly are `core_ebpf_config::runtime_diagnostics`
//! (ported and tested there). What stays here: the slot the running listener's
//! [`EbpfDiagnosticsProvider`] sits in (upstream walks the inbound manager for providers), the 2s
//! request context and the JSON the hook answers with.
//!
//! Behaviour list (sing-box e04d310; each has a test below):
//! - H1 the route is `ebpf` (cmd_api_ebpf.go:13-14; docs/integration-ext-plan.md §2 item 6).
//! - H2 with no running eBPF listener the hook answers `None`, which the controller turns into 404
//!   (started_service_ebpf.go:16-18; `runtime_diagnostics::get_ebpf_diagnostics`).
//! - H3 a plain request answers the provider's runtime diagnostics without `kernel_runtime`
//!   (started_service_ebpf.go:23-28,33).
//! - H4 `deep` adds the provider's kernel runtime (started_service_ebpf.go:29-30).
//! - H5 the request runs under a 2s context: a provider still running then sees `context deadline
//!   exceeded` (started_service_ebpf.go:12).
//! - H6 the context is cancelled when the request returns (`defer cancel()`,
//!   started_service_ebpf.go:13), so a provider holding on to it sees `context canceled`.
//! - H7 the JSON keeps sing-box's snake_case keys and `schema_version` 40 (adapter/ebpf.go:10,
//!   cmd_api_ebpf.go:37-41 `UseProtoNames`); the provider stamps the version
//!   (`runtime_diagnostics::finish_diagnostics`).
//! - H8 decision (not upstream, which enumerates every inbound): one slot keyed by the listener
//!   instance, as kite runs a single `kite-ebpf` listener (config `get_ebpf_diagnostics`). A
//!   listener registering replaces the slot; one unregistering clears it only while the slot is
//!   still its own, so an old listener closing after its replacement started leaves the new one in
//!   place (inferred: patch 0002 `ExtensionListeners::reconcile` may start the new listener before
//!   closing the old one).
//!
//! The listener does not register a provider yet: its snapshot (`diagnostics_snapshot.go::
//! Diagnostics`) needs the executor's runtime state and is not ported, so the hook answers 404 until
//! then rather than a document that reports unknown state as known.

use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use concord_common::ext::DiagnosticsHook;
use core_ebpf_config::runtime_diagnostics::{
    get_ebpf_diagnostics, CancelToken, EbpfDiagnosticsProvider, CONTEXT_CANCELED, CONTEXT_DEADLINE_EXCEEDED,
    EBPF_DIAGNOSTICS_REQUEST_TIMEOUT,
};

/// The route the hook is served under (`GET /ebpf`).
pub const ROUTE: &str = "ebpf";

/// The slot of the running listener's provider (H8).
#[derive(Default)]
pub struct ProviderSlot {
    current: Mutex<Option<(u64, Arc<dyn EbpfDiagnosticsProvider>)>>,
}

impl ProviderSlot {
    pub const fn new() -> Self {
        ProviderSlot { current: Mutex::new(None) }
    }

    /// The listener `instance` serves the diagnostics from now on.
    pub fn register(&self, instance: u64, provider: Arc<dyn EbpfDiagnosticsProvider>) {
        *self.current.lock().unwrap_or_else(|e| e.into_inner()) = Some((instance, provider));
    }

    /// The listener `instance` stops serving them; a slot another instance took is left alone.
    pub fn unregister(&self, instance: u64) {
        let mut current = self.current.lock().unwrap_or_else(|e| e.into_inner());
        if current.as_ref().is_some_and(|(id, _)| *id == instance) {
            *current = None;
        }
    }

    /// The current provider, cloned out so a request never holds the slot's lock.
    pub fn provider(&self) -> Option<Arc<dyn EbpfDiagnosticsProvider>> {
        self.current.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|(_, p)| p.clone())
    }
}

static PROVIDERS: ProviderSlot = ProviderSlot::new();

/// The process-wide slot the hook reads.
pub fn providers() -> &'static ProviderSlot {
    &PROVIDERS
}

/// `context.WithTimeout(ctx, timeout)` with its `defer cancel()` around `f` (H5, H6). Without a
/// timer thread the request still runs, only without its deadline.
pub fn with_request_context<T>(timeout: Duration, f: impl FnOnce(&CancelToken) -> T) -> T {
    let ctx = CancelToken::default();
    let (done, wait) = mpsc::channel::<()>();
    let timer_ctx = ctx.clone();
    let timer = thread::Builder::new().name("ebpf-diagnostics-timeout".into()).spawn(move || {
        if let Err(RecvTimeoutError::Timeout) = wait.recv_timeout(timeout) {
            timer_ctx.cancel(CONTEXT_DEADLINE_EXCEEDED);
        }
    });
    let out = f(&ctx);
    drop(done);
    ctx.cancel(CONTEXT_CANCELED);
    if let Ok(timer) = timer {
        let _ = timer.join();
    }
    out
}

/// GetEBPFDiagnostics on `slot` as the hook's JSON body; `None` answers 404 (H2–H7).
pub fn snapshot_from(slot: &ProviderSlot, deep: bool, timeout: Duration) -> Option<serde_json::Value> {
    let provider = slot.provider()?;
    let entry = with_request_context(timeout, |ctx| get_ebpf_diagnostics(Some(provider.as_ref()), deep, ctx))?;
    serde_json::to_value(entry).ok()
}

/// `GET /ebpf` of the controller.
pub struct EbpfDiagnosticsHook;

impl DiagnosticsHook for EbpfDiagnosticsHook {
    fn route(&self) -> &'static str {
        ROUTE
    }

    fn snapshot(&self, deep: bool) -> Option<serde_json::Value> {
        snapshot_from(providers(), deep, EBPF_DIAGNOSTICS_REQUEST_TIMEOUT)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_ebpf_config::runtime_diagnostics::{
        finish_diagnostics, EbpfKernelRuntimeDiagnostics, EbpfRuntimeDiagnostics, Timestamp,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct Fake {
        tag: String,
        kernel_calls: AtomicUsize,
        /// how long ebpf_kernel_runtime waits for the context before answering
        wait: Option<Duration>,
        seen: Mutex<Option<CancelToken>>,
    }

    impl EbpfDiagnosticsProvider for Fake {
        fn ebpf_diagnostics(&self) -> EbpfRuntimeDiagnostics {
            let mut d = EbpfRuntimeDiagnostics { tag: self.tag.clone(), ..Default::default() };
            finish_diagnostics(&mut d);
            d
        }
        fn ebpf_kernel_runtime(&self, ctx: &CancelToken) -> EbpfKernelRuntimeDiagnostics {
            self.kernel_calls.fetch_add(1, Ordering::SeqCst);
            *self.seen.lock().unwrap() = Some(ctx.clone());
            if let Some(wait) = self.wait {
                let start = std::time::Instant::now();
                while ctx.err().is_none() && start.elapsed() < wait {
                    thread::sleep(Duration::from_millis(5));
                }
            }
            match ctx.err() {
                Some(e) => EbpfKernelRuntimeDiagnostics::unknown(Timestamp::now(), e),
                None => EbpfKernelRuntimeDiagnostics { observed_at: Timestamp::now(), ..Default::default() },
            }
        }
    }

    fn fake(tag: &str) -> Arc<Fake> {
        Arc::new(Fake { tag: tag.into(), ..Default::default() })
    }

    const LONG: Duration = Duration::from_secs(30);

    // H1: cmd_api_ebpf.go:13-14
    #[test]
    fn h1_route_is_ebpf() {
        assert_eq!(EbpfDiagnosticsHook.route(), "ebpf");
    }

    // H2: started_service_ebpf.go:16-18
    #[test]
    fn h2_no_listener_answers_none() {
        let slot = ProviderSlot::new();
        assert!(snapshot_from(&slot, false, LONG).is_none());
        assert!(snapshot_from(&slot, true, LONG).is_none());
    }

    // H3: started_service_ebpf.go:23-28,33
    #[test]
    fn h3_plain_request_has_no_kernel_runtime() {
        let slot = ProviderSlot::new();
        let p = fake("ebpf-in");
        slot.register(1, p.clone());
        let v = snapshot_from(&slot, false, LONG).unwrap();
        assert_eq!(v["tag"], "ebpf-in");
        assert!(v.get("kernel_runtime").is_none(), "{v}");
        assert_eq!(p.kernel_calls.load(Ordering::SeqCst), 0);
    }

    // H4: started_service_ebpf.go:29-30
    #[test]
    fn h4_deep_adds_kernel_runtime() {
        let slot = ProviderSlot::new();
        let p = fake("ebpf-in");
        slot.register(1, p.clone());
        let v = snapshot_from(&slot, true, LONG).unwrap();
        assert_eq!(p.kernel_calls.load(Ordering::SeqCst), 1);
        let k = &v["kernel_runtime"];
        assert!(k.is_object(), "{v}");
        assert_ne!(k["map_occupancy"]["status"], "unknown", "{v}");
    }

    // H5: started_service_ebpf.go:12 (context.WithTimeout)
    #[test]
    fn h5_request_deadline_reaches_the_provider() {
        let slot = ProviderSlot::new();
        let p = Arc::new(Fake { tag: "t".into(), wait: Some(LONG), ..Default::default() });
        slot.register(1, p.clone());
        let v = snapshot_from(&slot, true, Duration::from_millis(50)).unwrap();
        assert_eq!(v["kernel_runtime"]["map_occupancy"]["status"], "unknown", "{v}");
        assert_eq!(v["kernel_runtime"]["map_occupancy"]["error"], CONTEXT_DEADLINE_EXCEEDED, "{v}");
    }

    // H6: started_service_ebpf.go:13 (defer cancel())
    #[test]
    fn h6_context_is_cancelled_after_the_request() {
        let slot = ProviderSlot::new();
        let p = fake("t");
        slot.register(1, p.clone());
        snapshot_from(&slot, true, LONG).unwrap();
        let ctx = p.seen.lock().unwrap().clone().unwrap();
        assert_eq!(ctx.err().as_deref(), Some(CONTEXT_CANCELED));
        // and a request that returns quickly is not reported as timed out
        let fast = with_request_context(LONG, |ctx| ctx.err());
        assert_eq!(fast, None);
    }

    // H7: adapter/ebpf.go:10, cmd_api_ebpf.go:37-41
    #[test]
    fn h7_upstream_keys_and_schema_version() {
        let slot = ProviderSlot::new();
        slot.register(1, fake("t"));
        let v = snapshot_from(&slot, false, LONG).unwrap();
        assert_eq!(v["schema_version"], 40, "{v}");
        for key in ["instance_id", "counter_samples", "self_bypass", "waiting_roles", "fakeip_icmp_reply"] {
            assert!(v.get(key).is_some(), "{key}: {v}");
        }
    }

    // H8: decision, single slot keyed by listener instance
    #[test]
    fn h8_unregister_only_clears_its_own_slot() {
        let slot = ProviderSlot::new();
        slot.register(1, fake("old"));
        slot.register(2, fake("new"));
        slot.unregister(1);
        assert_eq!(snapshot_from(&slot, false, LONG).unwrap()["tag"], "new");
        slot.unregister(2);
        assert!(snapshot_from(&slot, false, LONG).is_none());
    }

    #[test]
    fn registered_with_the_extensions() {
        let ext = crate::extensions();
        assert_eq!(ext.diagnostics.len(), 1);
        assert_eq!(ext.diagnostics[0].route(), ROUTE);
    }
}
