//! Process-level retry of retained cleanups, the inbound Close that a concurrent initialize waits
//! for, and the reclaim of a cgroup backend a previous close could not finish.
//!
//! Ported from reF1nd/sing-box @ 8fcc403:
//! - `internal/ebpfcleanup/registry.go` (Entry, Retain, Release, Contains, Retry)
//! - `protocol/ebpf/lifecycle_retry.go` (retainForRetry, releaseRetained, retainedCleanupEntry,
//!   retryRetainedInbounds)
//! - `protocol/ebpf/lifecycle_close.go::Close`, `::closeProcessTrackerOwner`
//! - `protocol/ebpf/lifecycle_resources.go::{prepareCgroupBackend, reclaimCgroupBackendState,
//!   reclaimCgroupBackend, cgroupBackendInstance, setCgroupBackend, takeCgroupBackend}`
//! - `box_ebpf_cleanup.go` (retryRetainedEBPFResources, retryRetainedEBPFResourcesOnClose)
//! - sing `common/exceptions` `Errors` / `Cause` texts.

use std::sync::{Arc, Mutex, OnceLock};

/// A sing `error` as the cleanup paths pass it on: one text, or a sing `multiError`
/// (sing `common/exceptions/multi.go:11-22`) whose parts a later [`join_errors`] expands instead of
/// nesting (`multi.go:40-50` Expand/ExpandAll). The text is the `Error()` string either way, so the
/// value reads, compares and derefs as that text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SingError {
    text: String,
    /// What `Expand` yields: the text itself for one error, the (expanded) members of a
    /// `multiError`, an `errors.Join` or an `E.Cause1`.
    parts: Vec<String>,
}

impl SingError {
    /// One error that `Expand` keeps whole: one without `Unwrap() []error` (sing `E.New`,
    /// `E.Cause` of anything, `cause.go:3-14`). A Go `errors.Join` or `E.Cause1` result
    /// implements `MultiError` (`error.go:21-23`) and is expanded: build it with [`Self::go_join`] /
    /// [`Self::cause1`], not from its text.
    pub fn new(text: impl Into<String>) -> Self {
        let text = text.into();
        SingError { parts: vec![text.clone()], text }
    }

    /// Go `errors.Join` (errors/join.go): nil dropped, no de-duplication, the members' texts
    /// joined by a newline; `E.Errors` expands it into its members' parts (multi.go:40-47, its
    /// `Unwrap() []error`). `None` when every member is nil, as `errors.Join` returns nil.
    pub fn go_join<I, E>(errors: I) -> Option<SingError>
    where
        I: IntoIterator<Item = Option<E>>,
        E: Into<SingError>,
    {
        let members: Vec<SingError> = errors.into_iter().flatten().map(Into::into).collect();
        if members.is_empty() {
            return None;
        }
        let text = members.iter().map(|m| m.text.as_str()).collect::<Vec<_>>().join("\n");
        Some(SingError { text, parts: members.into_iter().flat_map(|m| m.parts).collect() })
    }

    /// sing `E.Cause1(err, cause)` (error.go:36-41, cause.go:16-27): `err: cause`, expanded by
    /// `E.Errors` into both (its `Unwrap() []error` is `[err, cause]`).
    pub fn cause1(err: impl Into<SingError>, cause: impl Into<SingError>) -> SingError {
        let (err, cause) = (err.into(), cause.into());
        SingError { text: format!("{}: {}", err.text, cause.text), parts: [err.parts, cause.parts].concat() }
    }

    /// `multi.go::Expand`: the parts a joining `E.Errors` takes from this error.
    pub fn parts(&self) -> &[String] {
        &self.parts
    }

    /// Whether `Expand` opens this error into more than one part (a sing `multiError`, or a
    /// `go_join` / `cause1` of two or more errors).
    pub fn is_multi(&self) -> bool {
        self.parts.len() > 1
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }
}

impl std::fmt::Display for SingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

impl std::error::Error for SingError {}

impl std::ops::Deref for SingError {
    type Target = str;
    fn deref(&self) -> &str {
        &self.text
    }
}

impl From<String> for SingError {
    fn from(text: String) -> Self {
        SingError::new(text)
    }
}

impl From<&str> for SingError {
    fn from(text: &str) -> Self {
        SingError::new(text)
    }
}

impl From<SingError> for String {
    fn from(e: SingError) -> String {
        e.text
    }
}

impl PartialEq<str> for SingError {
    fn eq(&self, other: &str) -> bool {
        self.text == other
    }
}

impl PartialEq<&str> for SingError {
    fn eq(&self, other: &&str) -> bool {
        self.text == *other
    }
}

impl PartialEq<String> for SingError {
    fn eq(&self, other: &String) -> bool {
        &self.text == other
    }
}

/// sing `E.Errors` (`common/exceptions/multi.go:24-38`): nil dropped, every `multiError` expanded
/// into its parts (ExpandAll; a `Cause` of one stays whole, `cause.go:3-14` unwraps to a single
/// error), de-duplicated by text keeping the first, then none, the one error itself, or a
/// `multiError` printed `(a | b)`.
pub fn join_errors<I, E>(errors: I) -> Option<SingError>
where
    I: IntoIterator<Item = Option<E>>,
    E: Into<SingError>,
{
    let mut uniq: Vec<String> = Vec::new();
    for e in errors.into_iter().flatten() {
        for part in e.into().parts {
            if !uniq.contains(&part) {
                uniq.push(part);
            }
        }
    }
    match uniq.len() {
        0 => None,
        1 => uniq.pop().map(SingError::new),
        _ => Some(SingError { text: format!("({})", uniq.join(" | ")), parts: uniq }),
    }
}

/// sing `E.Cause(err, msg)` (`error.go:29-34`): one error again, whatever `err` was, so a later
/// `E.Errors` keeps it whole.
pub fn cause(err: impl std::fmt::Display, msg: &str) -> String {
    format!("{msg}: {err}")
}

// ---------------------------------------------------------------------------------------------
// internal/ebpfcleanup/registry.go
// ---------------------------------------------------------------------------------------------

/// A retryable cleanup kept alive independently of the owner that first attempted it
/// (registry.go::Entry). Identity is the allocation: the same `Arc` retained twice is one entry.
pub trait CleanupEntry: Send + Sync {
    /// registry.go::Entry.Close (named apart from the owners' own `close`).
    fn close_entry(self: Arc<Self>) -> Result<(), SingError>;
}

/// registry.go::New for a plain closure.
pub struct FnEntry<F: Fn() -> Result<(), SingError> + Send + Sync>(pub F);

impl<F: Fn() -> Result<(), SingError> + Send + Sync> CleanupEntry for FnEntry<F> {
    fn close_entry(self: Arc<Self>) -> Result<(), SingError> {
        (self.0)()
    }
}

fn same(a: &Arc<dyn CleanupEntry>, b: &Arc<dyn CleanupEntry>) -> bool {
    std::ptr::addr_eq(Arc::as_ptr(a), Arc::as_ptr(b))
}

/// The retained set (registry.go's package-level `retained`). The process has one, [`global`];
/// tests use their own.
#[derive(Default)]
pub struct CleanupRegistry {
    entries: Mutex<Vec<Arc<dyn CleanupEntry>>>,
}

impl CleanupRegistry {
    /// registry.go::Retain (idempotent).
    pub fn retain(&self, entry: &Arc<dyn CleanupEntry>) {
        let mut entries = self.entries.lock().unwrap();
        if !entries.iter().any(|e| same(e, entry)) {
            entries.push(entry.clone());
        }
    }

    /// registry.go::Release
    pub fn release(&self, entry: &Arc<dyn CleanupEntry>) {
        let mut entries = self.entries.lock().unwrap();
        if let Some(i) = entries.iter().position(|e| same(e, entry)) {
            entries.remove(i);
        }
    }

    /// registry.go::Contains
    pub fn contains(&self, entry: &Arc<dyn CleanupEntry>) -> bool {
        self.entries.lock().unwrap().iter().any(|e| same(e, entry))
    }

    pub fn len(&self) -> usize {
        self.entries.lock().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// registry.go::Retry — calls a snapshot without holding the registry lock; a successful
    /// callback releases its own entry as part of its owner's normal Close. Every entry's error
    /// goes through one `E.Errors`, so an inbound's `(a | b)` close error is expanded into the
    /// registry's error rather than nested in it.
    pub fn retry(&self) -> Result<(), SingError> {
        let snapshot: Vec<Arc<dyn CleanupEntry>> = self.entries.lock().unwrap().clone();
        let errors = snapshot.into_iter().map(|e| e.close_entry().err());
        join_errors(errors).map_or(Ok(()), Err)
    }

    /// lifecycle_retry.go::retryRetainedInbounds
    pub fn retry_retained_inbounds(&self) -> Result<(), String> {
        self.retry().map_err(|e| cause(e, "clean up resources retained by a previous eBPF inbound"))
    }
}

// ---------------------------------------------------------------------------------------------
// box_ebpf_cleanup.go
// ---------------------------------------------------------------------------------------------

/// box_ebpf_cleanup.go::ebpfCloseRetryAttempts
pub const EBPF_CLOSE_RETRY_ATTEMPTS: usize = 3;
/// box_ebpf_cleanup.go::ebpfCloseRetryDelay
pub const EBPF_CLOSE_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(25);

/// box_ebpf_cleanup.go::retryRetainedEBPFResources
pub fn retry_retained_ebpf_resources(registry: &CleanupRegistry) -> Result<(), String> {
    registry.retry().map_err(|e| cause(e, "clean up resources retained by a previous eBPF inbound"))
}

/// box_ebpf_cleanup.go::retryRetainedEBPFResourcesOnClose: up to three tries 25 ms apart; the last
/// error is returned. Run by the core's exit hook (`Extensions::on_exit`).
pub fn retry_retained_ebpf_resources_on_close(registry: &CleanupRegistry) -> Result<(), String> {
    let mut err = Ok(());
    for attempt in 0..EBPF_CLOSE_RETRY_ATTEMPTS {
        err = retry_retained_ebpf_resources(registry);
        if err.is_ok() {
            return err;
        }
        if attempt + 1 < EBPF_CLOSE_RETRY_ATTEMPTS {
            std::thread::sleep(EBPF_CLOSE_RETRY_DELAY);
        }
    }
    err
}

/// The process-wide registry (retried by every core start and at exit, like sing-box's Box).
pub fn global() -> &'static CleanupRegistry {
    static GLOBAL: OnceLock<CleanupRegistry> = OnceLock::new();
    GLOBAL.get_or_init(CleanupRegistry::default)
}

// ---------------------------------------------------------------------------------------------
// lifecycle_close.go::Close with lifecycle_retry.go's registration
// ---------------------------------------------------------------------------------------------

/// What an inbound owns, as `Close` sees it.
pub trait InboundResources: Send {
    /// lifecycle_close.go::closeResources
    fn close_resources(&mut self) -> Result<(), SingError>;
    /// lifecycle_retry.go::retainsResources
    fn retains_resources(&self) -> bool;
}

/// The part of an inbound that `Close` and `cleanupStartFailure` serialise on (`lifecycleAccess`).
pub struct InboundLifecycle<R: InboundResources> {
    registry: Arc<CleanupRegistry>,
    lifecycle: Mutex<R>,
}

impl<R: InboundResources + 'static> InboundLifecycle<R> {
    pub fn new(registry: Arc<CleanupRegistry>, resources: R) -> Arc<Self> {
        Arc::new(InboundLifecycle { registry, lifecycle: Mutex::new(resources) })
    }

    /// lifecycle_retry.go::retainedCleanupEntry — this inbound's identity in the registry.
    pub fn retained_cleanup_entry(self: &Arc<Self>) -> Arc<dyn CleanupEntry> {
        self.clone()
    }

    /// lifecycle_close.go::Close. The inbound is recorded before anything is released, so a
    /// concurrent initialize retrying the registry waits on `lifecycleAccess` for this Close instead
    /// of missing what it retains; it leaves the registry only once nothing is retained.
    pub fn close(self: &Arc<Self>) -> Result<(), SingError> {
        let entry = self.retained_cleanup_entry();
        self.registry.retain(&entry);
        let mut resources = self.lifecycle.lock().unwrap();
        let result = resources.close_resources();
        if !resources.retains_resources() {
            self.registry.release(&entry);
        }
        result
    }

    /// lifecycle_close.go::cleanupStartFailure — the same teardown under the lifecycle lock,
    /// without registration (startInbound's caller combines the error).
    pub fn cleanup_start_failure(&self) -> Result<(), SingError> {
        self.lifecycle.lock().unwrap().close_resources()
    }

    /// Run `f` under `lifecycleAccess` (startInbound and diagnostics hold it the same way).
    pub fn with_resources<T>(&self, f: impl FnOnce(&mut R) -> T) -> T {
        f(&mut self.lifecycle.lock().unwrap())
    }

    pub fn is_retained(self: &Arc<Self>) -> bool {
        self.registry.contains(&self.retained_cleanup_entry())
    }
}

impl<R: InboundResources + 'static> CleanupEntry for InboundLifecycle<R> {
    fn close_entry(self: Arc<Self>) -> Result<(), SingError> {
        InboundLifecycle::close(&self)
    }
}

// ---------------------------------------------------------------------------------------------
// lifecycle_close.go::closeProcessTrackerOwner
// ---------------------------------------------------------------------------------------------

/// The process tracker as its owner closes it.
pub trait ProcessTrackerOwner {
    fn close(&mut self) -> Result<(), String>;
    fn is_closed(&self) -> bool;
}

/// lifecycle_close.go::closeProcessTrackerOwner — a tracker that did not close is handed back.
pub fn close_process_tracker_owner<T: ProcessTrackerOwner>(tracker: Option<T>) -> (Option<T>, Option<String>) {
    let Some(mut tracker) = tracker else {
        return (None, None);
    };
    let close_err = tracker.close().err();
    if tracker.is_closed() {
        return (None, close_err);
    }
    let close_err = close_err.unwrap_or_else(|| "eBPF process tracker remained open after close".to_string());
    (Some(tracker), Some(close_err))
}

// ---------------------------------------------------------------------------------------------
// lifecycle_resources.go: the cgroup backend slot and its reclaim
// ---------------------------------------------------------------------------------------------

/// lifecycle_resources.go::cgroupBackendCloser — what the reclaim needs of a retained backend.
pub trait CgroupBackendCloser {
    fn close(&mut self) -> Result<(), SingError>;
    fn is_closed(&self) -> bool;
    fn cgroup_path(&self) -> String;
}

/// lifecycle_resources.go::reclaimCgroupBackendState — retries the close and reports whether it
/// finished. A backend that still will not close is reported as still attached.
pub fn reclaim_cgroup_backend_state<B: CgroupBackendCloser + ?Sized>(backend: &mut B) -> (bool, Option<SingError>) {
    let close_err = backend.close().err();
    if backend.is_closed() {
        return (true, close_err);
    }
    let still = format!("cgroup eBPF backend from a previous run is still attached to {}", backend.cgroup_path());
    (false, join_errors([Some(SingError::new(still)), close_err]))
}

/// The inbound's cgroup backend under `cgroupBackendAccess`.
pub struct CgroupBackendSlot<B> {
    backend: Mutex<Option<B>>,
}

impl<B> Default for CgroupBackendSlot<B> {
    fn default() -> Self {
        CgroupBackendSlot { backend: Mutex::new(None) }
    }
}

impl<B> CgroupBackendSlot<B> {
    /// lifecycle_resources.go::cgroupBackendInstance (as a predicate / inspector).
    pub fn with_instance<T>(&self, f: impl FnOnce(Option<&B>) -> T) -> T {
        f(self.backend.lock().unwrap().as_ref())
    }

    pub fn is_set(&self) -> bool {
        self.backend.lock().unwrap().is_some()
    }

    /// lifecycle_resources.go::setCgroupBackend
    pub fn set(&self, backend: Option<B>) {
        *self.backend.lock().unwrap() = backend;
    }

    /// lifecycle_resources.go::takeCgroupBackend
    pub fn take(&self) -> Option<B> {
        self.backend.lock().unwrap().take()
    }

    /// lifecycle_resources.go::reclaimCgroupBackend — finish with a backend a previous close could
    /// not, before a new one is prepared. One that still will not close is handed back (the same
    /// instance stays owned) and the error says what is actually wrong, instead of letting the
    /// cgroup lock failure of the next prepare report it as someone else's cgroup.
    /// `decide` is `reclaimCgroupBackendState` (a parameter so tests drive both outcomes).
    pub fn reclaim(&self, decide: impl FnOnce(&mut B) -> (bool, Option<SingError>)) -> Result<(), SingError> {
        let Some(mut retained) = self.take() else {
            return Ok(());
        };
        let (reclaimed, err) = decide(&mut retained);
        if !reclaimed {
            self.set(Some(retained));
        }
        err.map_or(Ok(()), Err)
    }

    /// lifecycle_resources.go::prepareCgroupBackend — reclaim first; a reclaim that did not finish
    /// stops the preparation, so nothing is built over a backend that is still attached. The new
    /// backend is assigned only once `prepare` (commonEBPF.PrepareCgroup) succeeded.
    pub fn prepare(
        &self,
        decide: impl FnOnce(&mut B) -> (bool, Option<SingError>),
        prepare: impl FnOnce() -> Result<B, SingError>,
    ) -> Result<(), SingError> {
        self.reclaim(decide)?;
        let backend = prepare()?;
        self.set(Some(backend));
        Ok(())
    }
}

#[cfg(test)]
mod tests;
