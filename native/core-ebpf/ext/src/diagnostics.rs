//! The controller's `GET /ebpf` (native/core-patches 0001 `ext::DiagnosticsHook`, served by the
//! optional 0004): sing-box `daemon/started_service_ebpf.go::GetEBPFDiagnostics` behind
//! `cmd/sing-box/cmd_api_ebpf.go` (`sing-box api ebpf [--deep]`).
//!
//! The document, its caches and the per-listener entry are `core_ebpf_config::runtime_diagnostics`
//! (ported and tested there). What stays here: the slot the running listener's
//! [`EbpfDiagnosticsProvider`] sits in (upstream walks the inbound manager for providers), the 2s
//! request context, the response around the entries and the JSON the hook answers with.
//!
//! Behaviour list (sing-box e04d310; each has a test below):
//! - H1 the route is `ebpf` (cmd_api_ebpf.go:13-14; docs/integration-ext-plan.md §2 item 6).
//! - H2 decision: a started service with no eBPF listener answers `{schema_version: 40,
//!   inbounds: [], kernel_runtime: null}`, never 404 (started_service_ebpf.go:16-22). Reason: the
//!   hook is only reachable while the core's controller runs, i.e. the service is started, so the
//!   `os.ErrInvalid` of :16-18 (service not started) has no counterpart here and is left to the
//!   controller being absent; :19-22 then answer the schema version with no inbounds
//!   (started_service_ebpf_test.go:351-366), and a client can tell "no listener" from "no route".
//! - H3 a plain request answers the provider's entry under `inbounds` with `kernel_runtime: null`,
//!   both in the entry and in the response (started_service_ebpf.go:23-28,33; cmd_api_ebpf.go:37-41
//!   `EmitUnpopulated` prints unset fields instead of omitting them).
//! - H4 `deep` adds the provider's kernel runtime to its entry and merges it into the response's
//!   `kernel_runtime` (started_service_ebpf.go:29-31).
//! - H5 the request runs under a 2s context: a provider still running then sees `context deadline
//!   exceeded` (started_service_ebpf.go:12).
//! - H6 the context is cancelled when the request returns (`defer cancel()`,
//!   started_service_ebpf.go:13), so a provider holding on to it sees `context canceled`.
//! - H7 the response is `{schema_version, inbounds[], kernel_runtime}` with `schema_version` 40
//!   (started_service_ebpf.go:19, adapter/ebpf.go:10): the daemon's envelope
//!   (`EBPFDiagnosticsResponse`), with the keys and time text of the adapter's encoding/json tags
//!   (adapter/ebpf.go:94-110). Upstream's `sing-box api ebpf` prints protojson with
//!   `UseProtoNames` (cmd_api_ebpf.go:37-41), whose proto names are camelCase
//!   (daemon/started_service.proto:892-896: `schemaVersion`, `kernelRuntime`; int64 as strings).
//!   Decision (review §134.2; NetProxy reads neither form): keep the adapter's snake_case model,
//!   already ported and tested in `config::runtime_diagnostics`; registered in MIGRATION.md.
//! - H8 decision (not upstream, which enumerates every inbound): one slot keyed by the listener
//!   instance, as kite runs a single `kite-ebpf` listener (config `get_ebpf_diagnostics`). A
//!   listener registering replaces the slot; one unregistering clears it only while the slot is
//!   still its own. In the core an old listener never unregisters after its replacement
//!   registered: patch 0002 `ExtensionListeners::reconcile` closes every listener whose spec
//!   changed or that the profile dropped before it starts the new ones (and `ListenerSet::stop`
//!   closes them all), so the instance check is a guard for a caller that overlaps two listeners,
//!   not for the core's reload order (r13 ⑤; an earlier note here said the opposite).
//! - H9 merging kernel runtimes starts from `pass`, keeps the latest `observed_at`, keeps each
//!   program and map id once, takes the worst status (pass < unknown < warning < degraded) and the
//!   last non-empty errors, and leaves the entries it read untouched
//!   (started_service_ebpf.go:298-336, started_service_ebpf_test.go:420-433).
//!
//! The listener registers its provider once started (`crate::diagnostics_snapshot`, the port of
//! `diagnostics_snapshot.go::Diagnostics`); the parts of the snapshot that need the executor's
//! runtime state are listed there as not wired yet. Still different from upstream: each entry carries the runtime
//! diagnostics' own `schema_version` (the daemon's `EBPFInboundDiagnostics` has none).

use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use concord_common::ext::DiagnosticsHook;
use core_ebpf_config::runtime_diagnostics::{
    get_ebpf_diagnostics, CancelToken, EbpfDiagnosticsProvider, EbpfInboundDiagnostics, EbpfKernelRuntimeDiagnostics,
    EbpfMapOccupancyDiagnostics, Timestamp, CONTEXT_CANCELED, CONTEXT_DEADLINE_EXCEEDED,
    EBPF_DIAGNOSTICS_REQUEST_TIMEOUT, EBPF_DIAGNOSTICS_SCHEMA_VERSION,
};
use serde_json::Value;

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

/// GetEBPFDiagnostics on `slot` as the hook's JSON body (H2–H7). Always `Some`: the hook only runs
/// while the service is started (H2).
pub fn snapshot_from(slot: &ProviderSlot, deep: bool, timeout: Duration) -> Option<Value> {
    let entries: Vec<EbpfInboundDiagnostics> = match slot.provider() {
        Some(provider) => with_request_context(timeout, |ctx| get_ebpf_diagnostics(Some(provider.as_ref()), deep, ctx))
            .into_iter()
            .collect(),
        None => Vec::new(),
    };
    Some(response(entries))
}

/// `EBPFDiagnosticsResponse` as `protojson` prints it with `EmitUnpopulated` (H3, H4, H7).
fn response(entries: Vec<EbpfInboundDiagnostics>) -> Value {
    let mut kernel_runtime = None;
    let mut inbounds = Vec::with_capacity(entries.len());
    for entry in entries {
        if let Some(current) = &entry.kernel_runtime {
            kernel_runtime = Some(merge_kernel_runtime(kernel_runtime, current));
        }
        let mut value = serde_json::to_value(&entry).unwrap_or(Value::Null);
        if let Value::Object(fields) = &mut value {
            fields.entry("kernel_runtime").or_insert(Value::Null);
        }
        inbounds.push(value);
    }
    serde_json::json!({
        "schema_version": EBPF_DIAGNOSTICS_SCHEMA_VERSION,
        "inbounds": inbounds,
        "kernel_runtime": kernel_runtime,
    })
}

/// started_service_ebpf.go:332 `rank`; a status it does not list ranks as `pass`.
fn status_rank(status: &str) -> u8 {
    match status {
        "unknown" => 1,
        "warning" => 2,
        "degraded" => 3,
        _ => 0,
    }
}

/// An RFC 3339 UTC timestamp as a sortable key: seconds, then the fraction padded to nanoseconds.
fn timestamp_key(t: &Timestamp) -> (String, String) {
    let s = t.0.trim_end_matches('Z');
    match s.split_once('.') {
        Some((secs, frac)) => (secs.to_string(), format!("{frac:0<9}")),
        None => (s.to_string(), "0".repeat(9)),
    }
}

/// mergeEBPFKernelRuntime (H9).
pub fn merge_kernel_runtime(
    aggregate: Option<EbpfKernelRuntimeDiagnostics>,
    current: &EbpfKernelRuntimeDiagnostics,
) -> EbpfKernelRuntimeDiagnostics {
    let mut aggregate = aggregate.unwrap_or_else(|| EbpfKernelRuntimeDiagnostics {
        observed_at: current.observed_at.clone(),
        map_occupancy: EbpfMapOccupancyDiagnostics { status: "pass".into(), ..Default::default() },
        ..Default::default()
    });
    if timestamp_key(&current.observed_at) > timestamp_key(&aggregate.observed_at) {
        aggregate.observed_at = current.observed_at.clone();
    }
    for program in &current.programs {
        if !aggregate.programs.iter().any(|p| p.id == program.id) {
            aggregate.programs.push(program.clone());
        }
    }
    for item in &current.map_occupancy.maps {
        if !aggregate.map_occupancy.maps.iter().any(|m| m.id == item.id) {
            aggregate.map_occupancy.maps.push(item.clone());
        }
    }
    if !current.map_occupancy.error.is_empty() {
        aggregate.map_occupancy.error = current.map_occupancy.error.clone();
    }
    if status_rank(&current.map_occupancy.status) > status_rank(&aggregate.map_occupancy.status) {
        aggregate.map_occupancy.status = current.map_occupancy.status.clone();
    }
    if !current.programs_error.is_empty() {
        aggregate.programs_error = current.programs_error.clone();
    }
    aggregate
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

    // H2: started_service_ebpf.go:16-22, started_service_ebpf_test.go:351-366
    #[test]
    fn h2_no_listener_answers_the_schema_version_only() {
        let slot = ProviderSlot::new();
        let want = serde_json::json!({"schema_version": 40, "inbounds": [], "kernel_runtime": null});
        assert_eq!(snapshot_from(&slot, false, LONG).unwrap(), want);
        assert_eq!(snapshot_from(&slot, true, LONG).unwrap(), want);
        assert_eq!(EbpfDiagnosticsHook.snapshot(true).unwrap()["schema_version"], 40);
    }

    // H3: started_service_ebpf.go:23-28,33; cmd_api_ebpf.go:37-41 (EmitUnpopulated)
    #[test]
    fn h3_plain_request_prints_null_kernel_runtime() {
        let slot = ProviderSlot::new();
        let p = fake("ebpf-in");
        slot.register(1, p.clone());
        let v = snapshot_from(&slot, false, LONG).unwrap();
        assert_eq!(v["inbounds"][0]["tag"], "ebpf-in");
        assert_eq!(v.get("kernel_runtime"), Some(&Value::Null), "{v}");
        assert_eq!(v["inbounds"][0].get("kernel_runtime"), Some(&Value::Null), "{v}");
        assert_eq!(p.kernel_calls.load(Ordering::SeqCst), 0);
    }

    // H4: started_service_ebpf.go:29-31
    #[test]
    fn h4_deep_adds_and_merges_kernel_runtime() {
        let slot = ProviderSlot::new();
        let p = fake("ebpf-in");
        slot.register(1, p.clone());
        let v = snapshot_from(&slot, true, LONG).unwrap();
        assert_eq!(p.kernel_calls.load(Ordering::SeqCst), 1);
        let entry = &v["inbounds"][0]["kernel_runtime"];
        assert!(entry.is_object(), "{v}");
        assert_ne!(entry["map_occupancy"]["status"], "unknown", "{v}");
        // the aggregate starts from pass (started_service_ebpf.go:300)
        assert_eq!(v["kernel_runtime"]["map_occupancy"]["status"], "pass", "{v}");
        assert_eq!(v["kernel_runtime"]["observed_at"], entry["observed_at"], "{v}");
    }

    // H5: started_service_ebpf.go:12 (context.WithTimeout)
    #[test]
    fn h5_request_deadline_reaches_the_provider() {
        let slot = ProviderSlot::new();
        let p = Arc::new(Fake { tag: "t".into(), wait: Some(LONG), ..Default::default() });
        slot.register(1, p.clone());
        let v = snapshot_from(&slot, true, Duration::from_millis(50)).unwrap();
        for k in [&v["inbounds"][0]["kernel_runtime"], &v["kernel_runtime"]] {
            assert_eq!(k["map_occupancy"]["status"], "unknown", "{v}");
            assert_eq!(k["map_occupancy"]["error"], CONTEXT_DEADLINE_EXCEEDED, "{v}");
        }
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

    // H7: started_service_ebpf.go:19, adapter/ebpf.go:10, cmd_api_ebpf.go:37-41
    #[test]
    fn h7_response_shape_and_upstream_keys() {
        let slot = ProviderSlot::new();
        slot.register(1, fake("t"));
        let v = snapshot_from(&slot, false, LONG).unwrap();
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["inbounds", "kernel_runtime", "schema_version"], "{v}");
        assert_eq!(v["schema_version"], 40, "{v}");
        assert_eq!(v["inbounds"].as_array().map(Vec::len), Some(1), "{v}");
        for key in ["instance_id", "counter_samples", "self_bypass", "waiting_roles", "fakeip_icmp_reply"] {
            assert!(v["inbounds"][0].get(key).is_some(), "{key}: {v}");
        }
    }

    // H8: decision, single slot keyed by listener instance
    #[test]
    fn h8_unregister_only_clears_its_own_slot() {
        let slot = ProviderSlot::new();
        slot.register(1, fake("old"));
        slot.register(2, fake("new"));
        slot.unregister(1);
        assert_eq!(snapshot_from(&slot, false, LONG).unwrap()["inbounds"][0]["tag"], "new");
        slot.unregister(2);
        assert_eq!(snapshot_from(&slot, false, LONG).unwrap()["inbounds"], serde_json::json!([]));
    }

    // H9: started_service_ebpf.go:298-336, started_service_ebpf_test.go:420-433
    #[test]
    fn h9_merge_deduplicates_shared_resources() {
        use core_ebpf_config::runtime_diagnostics::{EbpfMapDiagnostics, EbpfProgramDiagnostics};
        let program = |id| EbpfProgramDiagnostics { id, ..Default::default() };
        let map = |id| EbpfMapDiagnostics { id, ..Default::default() };
        let first = EbpfKernelRuntimeDiagnostics {
            observed_at: Timestamp::from_unix(1, 0),
            programs: vec![program(1)],
            map_occupancy: EbpfMapOccupancyDiagnostics {
                status: "pass".into(),
                maps: vec![map(3)],
                ..Default::default()
            },
            ..Default::default()
        };
        let second = EbpfKernelRuntimeDiagnostics {
            observed_at: Timestamp::from_unix(1, 500_000_000),
            programs: vec![program(1), program(2)],
            programs_error: "partial".into(),
            map_occupancy: EbpfMapOccupancyDiagnostics {
                status: "warning".into(),
                maps: vec![map(3), map(4)],
                error: "scan".into(),
            },
        };
        let first_before = first.clone();
        let aggregate = merge_kernel_runtime(Some(merge_kernel_runtime(None, &first)), &second);
        assert_eq!(aggregate.programs.iter().map(|p| p.id).collect::<Vec<_>>(), [1, 2]);
        assert_eq!(aggregate.map_occupancy.maps.iter().map(|m| m.id).collect::<Vec<_>>(), [3, 4]);
        assert_eq!(aggregate.map_occupancy.status, "warning");
        assert_eq!(aggregate.map_occupancy.error, "scan");
        assert_eq!(aggregate.programs_error, "partial");
        assert_eq!(aggregate.observed_at, second.observed_at);
        assert_eq!(first, first_before, "aggregate mutated inbound snapshot");
        // a better status never replaces a worse one, nor does an earlier time a later one
        let back = merge_kernel_runtime(Some(aggregate.clone()), &first);
        assert_eq!(back.map_occupancy.status, "warning");
        assert_eq!(back.observed_at, second.observed_at);
    }

    #[test]
    fn registered_with_the_extensions() {
        let ext = crate::extensions();
        assert_eq!(ext.diagnostics.len(), 1);
        assert_eq!(ext.diagnostics[0].route(), ROUTE);
    }
}
