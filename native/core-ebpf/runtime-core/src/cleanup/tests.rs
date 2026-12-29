use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::Duration;

// ---- internal/ebpfcleanup/registry_test.go ----

// registry_test.go::TestRetryReleasesWithoutHoldingRegistry
#[test]
fn retry_releases_without_holding_registry() {
    let registry = Arc::new(CleanupRegistry::default());
    let me: Arc<OnceLock<Arc<dyn CleanupEntry>>> = Arc::new(OnceLock::new());
    let (r, m) = (registry.clone(), me.clone());
    let entry: Arc<dyn CleanupEntry> = Arc::new(FnEntry(move || {
        r.release(m.get().unwrap());
        Ok(())
    }));
    me.set(entry.clone()).ok().unwrap();
    registry.retain(&entry);
    registry.retain(&entry);
    assert_eq!(registry.len(), 1, "retaining the same entry twice keeps one");
    registry.retry().unwrap();
    assert!(!registry.contains(&entry), "successful cleanup remained retained");
}

// registry_test.go::TestRetryKeepsFailedCleanup
#[test]
fn retry_keeps_failed_cleanup() {
    let registry = CleanupRegistry::default();
    let entry: Arc<dyn CleanupEntry> = Arc::new(FnEntry(|| Err("injected cleanup failure".to_string())));
    registry.retain(&entry);
    assert_eq!(registry.retry().unwrap_err(), "injected cleanup failure");
    assert!(registry.contains(&entry), "failed cleanup was released");
    assert_eq!(
        registry.retry_retained_inbounds().unwrap_err(),
        "clean up resources retained by a previous eBPF inbound: injected cleanup failure"
    );
}

// registry_test.go::TestConcurrentRetainAndRetry
#[test]
fn concurrent_retain_and_retry() {
    let registry = Arc::new(CleanupRegistry::default());
    let attempts = Arc::new(AtomicUsize::new(0));
    let a = attempts.clone();
    let entry: Arc<dyn CleanupEntry> = Arc::new(FnEntry(move || {
        a.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }));
    registry.retain(&entry);
    let mut threads = Vec::new();
    for _ in 0..100 {
        let (r1, e1) = (registry.clone(), entry.clone());
        threads.push(std::thread::spawn(move || r1.retain(&e1)));
        let r2 = registry.clone();
        threads.push(std::thread::spawn(move || {
            let _ = r2.retry();
        }));
    }
    for t in threads {
        t.join().unwrap();
    }
    registry.release(&entry);
    assert!(attempts.load(Ordering::SeqCst) > 0, "retained cleanup was never retried");
}

#[test]
fn join_errors_matches_sing_exceptions() {
    assert_eq!(join_errors::<_, String>([None, None]), None);
    assert_eq!(join_errors([Some("a"), None]), Some("a".into()));
    assert_eq!(join_errors([Some("a"), Some("b"), Some("a")]), Some("(a | b)".into()));
}

// ---- protocol/ebpf/lifecycle_retry_test.go with an inbound whose shared runtime fails to close ----

/// lifecycle_retry_test.go::retainingSharedRuntime: fails `failures` closes; when `gate` is set,
/// the first Close signals `entered` and waits for `release`.
struct RetainingRuntime {
    failures: usize,
    attempts: Arc<AtomicUsize>,
    closed: Arc<std::sync::atomic::AtomicBool>,
    gate: Option<(mpsc::Sender<()>, Arc<Mutex<mpsc::Receiver<()>>>)>,
}

impl InboundResources for RetainingRuntime {
    fn close_resources(&mut self) -> Result<(), String> {
        if self.closed.load(Ordering::SeqCst) {
            return Ok(());
        }
        let attempt = self.attempts.fetch_add(1, Ordering::SeqCst) + 1;
        if attempt == 1 {
            if let Some((entered, release)) = self.gate.take() {
                entered.send(()).unwrap();
                let _ = release.lock().unwrap().recv();
            }
        }
        if attempt <= self.failures {
            return Err("injected detach failure".into());
        }
        self.closed.store(true, Ordering::SeqCst);
        Ok(())
    }
    fn retains_resources(&self) -> bool {
        !self.closed.load(Ordering::SeqCst)
    }
}

struct Handles {
    closed: Arc<std::sync::atomic::AtomicBool>,
}

/// lifecycle_retry_test.go::newRetainingTestInbound
fn new_retaining_test_inbound(
    registry: &Arc<CleanupRegistry>,
    failures: usize,
    gate: Option<(mpsc::Sender<()>, Arc<Mutex<mpsc::Receiver<()>>>)>,
) -> (Arc<InboundLifecycle<RetainingRuntime>>, Handles) {
    let closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let runtime = RetainingRuntime { failures, attempts: Arc::default(), closed: closed.clone(), gate };
    (InboundLifecycle::new(registry.clone(), runtime), Handles { closed })
}

/// The next inbound's Start(StartStateInitialize) as far as the registry is concerned
/// (lifecycle_start.go: claim, then retryRetainedInbounds).
fn initialize_next(registry: &CleanupRegistry) -> Result<(), String> {
    registry.retry_retained_inbounds()
}

// lifecycle_retry_test.go::TestRetainedInboundRetriedBeforeNextStart
#[test]
fn retained_inbound_retried_before_next_start() {
    let registry = Arc::new(CleanupRegistry::default());
    let (old, rt) = new_retaining_test_inbound(&registry, 1, None);
    assert!(old.close().is_err(), "injected failure was not propagated");
    assert!(old.is_retained(), "inbound with retained resources was not recorded for retry");
    initialize_next(&registry).unwrap();
    assert!(rt.closed.load(Ordering::SeqCst) && !old.is_retained());
}

// lifecycle_retry_test.go::TestStartFailsWhileRetainedResourcesRemain
#[test]
fn start_fails_while_retained_resources_remain() {
    let registry = Arc::new(CleanupRegistry::default());
    let (old, _rt) = new_retaining_test_inbound(&registry, 2, None);
    assert!(old.close().is_err());
    let err = initialize_next(&registry).unwrap_err();
    assert_eq!(err, "clean up resources retained by a previous eBPF inbound: injected detach failure");
    assert!(old.is_retained(), "inbound was dropped from the retry list while resources remain");
    old.close().unwrap();
    assert!(!old.is_retained());
}

// lifecycle_retry_test.go::TestStartWaitsForInProgressClose — a Close still releasing resources
// must be waited for; the next inbound would otherwise pass its retry check and attach while
// those resources remain.
#[test]
fn start_waits_for_in_progress_close() {
    let registry = Arc::new(CleanupRegistry::default());
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let gate = (entered_tx, Arc::new(Mutex::new(release_rx)));
    let (old, rt) = new_retaining_test_inbound(&registry, 1, Some(gate));

    let closer = old.clone();
    let close_done = std::thread::spawn(move || closer.close());
    entered_rx.recv().unwrap();

    let (start_tx, start_rx) = mpsc::channel();
    let r = registry.clone();
    let start = std::thread::spawn(move || start_tx.send(initialize_next(&r)).unwrap());
    if let Ok(result) = start_rx.recv_timeout(Duration::from_millis(100)) {
        panic!("initialized while a previous Close was still releasing resources: {result:?}");
    }
    release_tx.send(()).unwrap();
    assert!(close_done.join().unwrap().is_err(), "injected failure was not propagated");
    start_rx.recv().unwrap().unwrap();
    start.join().unwrap();
    assert!(
        rt.closed.load(Ordering::SeqCst) && !old.is_retained(),
        "resources retained by the in-progress Close were not released before the next start"
    );
}

#[test]
fn cleanup_start_failure_does_not_register() {
    let registry = Arc::new(CleanupRegistry::default());
    let (old, _rt) = new_retaining_test_inbound(&registry, 1, None);
    assert!(old.cleanup_start_failure().is_err());
    assert!(registry.is_empty());
}

// ---- protocol/ebpf/inbound_lifecycle_test.go: process tracker and cgroup reclaim ----

struct RetryTracker {
    closed: bool,
    attempts: usize,
}

impl ProcessTrackerOwner for RetryTracker {
    fn close(&mut self) -> Result<(), String> {
        self.attempts += 1;
        if self.attempts == 1 {
            return Err("injected process tracker close failure".into());
        }
        self.closed = true;
        Ok(())
    }
    fn is_closed(&self) -> bool {
        self.closed
    }
}

// inbound_lifecycle_test.go::TestCloseProcessTrackerOwnerRetainsFailedCleanup
#[test]
fn close_process_tracker_owner_retains_failed_cleanup() {
    let (retained, err) = close_process_tracker_owner(Some(RetryTracker { closed: false, attempts: 0 }));
    assert_eq!(err.as_deref(), Some("injected process tracker close failure"));
    let retained = retained.expect("process tracker owner was discarded after a failed close");
    let (again, err) = close_process_tracker_owner(Some(retained));
    assert!(err.is_none() && again.is_none());
}

/// A backend for the reclaim tests; `id` stands for the instance identity upstream compares.
#[derive(Debug, PartialEq)]
struct Backend {
    id: u32,
    closed: bool,
    close_err: Option<&'static str>,
    closes_on_retry: bool,
}

impl Backend {
    fn retained(id: u32) -> Self {
        Backend { id, closed: false, close_err: None, closes_on_retry: true }
    }
}

impl CgroupBackendCloser for Backend {
    fn close(&mut self) -> Result<(), String> {
        if self.closes_on_retry {
            self.closed = true;
        }
        self.close_err.map_or(Ok(()), |e| Err(e.to_string()))
    }
    fn is_closed(&self) -> bool {
        self.closed
    }
    fn cgroup_path(&self) -> String {
        "/sys/fs/cgroup/uid_0".into()
    }
}

/// inbound_lifecycle_test.go::installReclaimCgroupBackendState — a substituted decision that
/// records which backend it was asked about.
fn substituted<'a>(
    asked: &'a Mutex<Vec<u32>>,
    reclaimed: bool,
    err: Option<&'static str>,
) -> impl FnOnce(&mut Backend) -> (bool, Option<String>) + 'a {
    move |b: &mut Backend| {
        asked.lock().unwrap().push(b.id);
        (reclaimed, err.map(str::to_string))
    }
}

// inbound_lifecycle_test.go::TestReclaimCgroupBackendWithoutRetained
#[test]
fn reclaim_cgroup_backend_without_retained() {
    let slot = CgroupBackendSlot::<Backend>::default();
    let asked = Mutex::new(Vec::new());
    slot.reclaim(substituted(&asked, true, None)).unwrap();
    assert!(asked.lock().unwrap().is_empty(), "the reclaim ran with nothing retained");
    assert!(!slot.is_set(), "a backend appeared from nowhere");
}

// inbound_lifecycle_test.go::TestReclaimCgroupBackendReleasesRetained
#[test]
fn reclaim_cgroup_backend_releases_retained() {
    let slot = CgroupBackendSlot::default();
    slot.set(Some(Backend::retained(7)));
    let asked = Mutex::new(Vec::new());
    slot.reclaim(substituted(&asked, true, None)).unwrap();
    assert_eq!(*asked.lock().unwrap(), [7], "the reclaim was asked about the retained backend");
    assert!(!slot.is_set(), "the reclaimed backend is still owned");
}

// inbound_lifecycle_test.go::TestReclaimCgroupBackendKeepsRetainedWhenCloseFails
#[test]
fn reclaim_cgroup_backend_keeps_retained_when_close_fails() {
    let slot = CgroupBackendSlot::default();
    slot.set(Some(Backend::retained(7)));
    let asked = Mutex::new(Vec::new());
    let err = slot.reclaim(substituted(&asked, false, Some("still attached"))).unwrap_err();
    assert!(err.contains("still attached"));
    assert_eq!(slot.with_instance(|b| b.map(|b| b.id)), Some(7), "want the same instance back");
}

// inbound_lifecycle_test.go::TestPrepareCgroupBackendStopsWhenReclaimFails
#[test]
fn prepare_cgroup_backend_stops_when_reclaim_fails() {
    let slot = CgroupBackendSlot::default();
    slot.set(Some(Backend::retained(7)));
    let asked = Mutex::new(Vec::new());
    let mut prepared = false;
    let err = slot
        .prepare(substituted(&asked, false, Some("still attached")), || {
            prepared = true;
            Err("PrepareCgroup: no cgroup configured".into())
        })
        .unwrap_err();
    assert!(err.contains("still attached"), "want the reclaim failure rather than a preparation failure");
    assert!(!prepared, "preparation continued over a backend that is still attached");
    assert_eq!(slot.with_instance(|b| b.map(|b| b.id)), Some(7));
}

// inbound_lifecycle_test.go::TestReclaimCgroupBackendStateReleasesClosedBackend
#[test]
fn reclaim_cgroup_backend_state_releases_closed_backend() {
    let mut backend = Backend { id: 1, closed: true, close_err: None, closes_on_retry: false };
    assert!(backend.is_closed(), "a zero-value backend reports itself closed");
    assert_eq!(reclaim_cgroup_backend_state(&mut backend), (true, None));
}

// kite: the real decision for a backend that still will not close (the branch the substituted
// tests above stand in for): it is kept, and the error names the cgroup and the close failure.
#[test]
fn reclaim_cgroup_backend_state_reports_still_attached() {
    let slot = CgroupBackendSlot::default();
    slot.set(Some(Backend { id: 3, closed: false, close_err: Some("detach: EBUSY"), closes_on_retry: false }));
    let err = slot.prepare(|b| reclaim_cgroup_backend_state(b), || Ok(Backend::retained(4))).unwrap_err();
    assert_eq!(
        err,
        "(cgroup eBPF backend from a previous run is still attached to /sys/fs/cgroup/uid_0 | detach: EBUSY)"
    );
    assert_eq!(slot.with_instance(|b| b.map(|b| b.id)), Some(3));
    // once it closes, preparation proceeds and assigns the new backend
    slot.with_instance(|_| ());
    slot.set(Some(Backend { id: 3, closed: false, close_err: None, closes_on_retry: true }));
    slot.prepare(|b| reclaim_cgroup_backend_state(b), || Ok(Backend::retained(4))).unwrap();
    assert_eq!(slot.with_instance(|b| b.map(|b| b.id)), Some(4));
}

// ---- box_ebpf_cleanup.go ----

// retryRetainedEBPFResourcesOnClose: three attempts, the last error is returned with its cause.
#[test]
fn retry_retained_ebpf_resources_on_close_tries_three_times() {
    let registry = CleanupRegistry::default();
    let calls = Arc::new(AtomicUsize::new(0));
    let c = calls.clone();
    let entry: Arc<dyn CleanupEntry> = Arc::new(FnEntry(move || {
        c.fetch_add(1, Ordering::SeqCst);
        Err("injected cleanup failure".to_string())
    }));
    registry.retain(&entry);
    assert_eq!(
        retry_retained_ebpf_resources_on_close(&registry).unwrap_err(),
        "clean up resources retained by a previous eBPF inbound: injected cleanup failure"
    );
    assert_eq!(calls.load(Ordering::SeqCst), EBPF_CLOSE_RETRY_ATTEMPTS);
}

// a cleanup that succeeds on the second try stops the retries
#[test]
fn retry_retained_ebpf_resources_on_close_stops_on_success() {
    let registry = Arc::new(CleanupRegistry::default());
    let calls = Arc::new(AtomicUsize::new(0));
    let me: Arc<OnceLock<Arc<dyn CleanupEntry>>> = Arc::new(OnceLock::new());
    let (r, m, c) = (registry.clone(), me.clone(), calls.clone());
    let entry: Arc<dyn CleanupEntry> = Arc::new(FnEntry(move || {
        if c.fetch_add(1, Ordering::SeqCst) == 0 {
            return Err("busy".to_string());
        }
        r.release(m.get().unwrap());
        Ok(())
    }));
    me.set(entry.clone()).ok().unwrap();
    registry.retain(&entry);
    retry_retained_ebpf_resources_on_close(&registry).unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(registry.is_empty());
    retry_retained_ebpf_resources_on_close(&registry).unwrap();
}
