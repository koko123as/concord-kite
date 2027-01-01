//! Capability / runtime backend selection model.
//!
//! Ported from sing-ebpf `internal/selection/model.go` (FallbackAttempt, BackendSelection,
//! BackendSelections, SelectedBackend, Activate, Verify, Reject, NewFallbackAttempt, Snapshot)
//! and `internal/core/selection.go::selectedBackend`. JSON keys (snake_case) are listed on each
//! field; serialisation is left to the diagnostics crate (no serde here).
//!
//! Other runtimes (tc / cgroup / shared) use the same model upstream; at integration this module
//! moves into a shared crate (see the crate's remaining-work list).

use std::collections::BTreeMap;
use std::io;

/// sing-ebpf `selection.MaxFallbackAttempts`.
pub const MAX_FALLBACK_ATTEMPTS: usize = 16;
/// sing-ebpf `selection.MaxFallbackDetail`.
pub const MAX_FALLBACK_DETAIL: usize = 240;

/// sing-ebpf `selection.FallbackAttempt` (`candidate`, `stage`, `reason`, `detail,omitempty`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FallbackAttempt {
    pub candidate: String,
    pub stage: String,
    pub reason: String,
    pub detail: String,
}

/// sing-ebpf `selection.BackendSelection` (`requested`, `probed`, `verified`,
/// `selected,omitempty`, `stage`, `fallback_reason,omitempty`, `fallback_attempts,omitempty`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BackendSelection {
    pub requested: String,
    pub probed: String,
    pub verified: bool,
    pub selected: String,
    pub stage: String,
    pub fallback_reason: String,
    pub fallback_attempts: Vec<FallbackAttempt>,
}

/// sing-ebpf `selection.BackendSelections`: keyed by mechanism.
pub type BackendSelections = BTreeMap<String, BackendSelection>;

/// model.go::SelectedBackend (core `selectedBackend`).
pub fn selected_backend(requested: &str, selected: &str, stage: &str, verified: bool) -> BackendSelection {
    BackendSelection {
        requested: requested.into(),
        probed: "unknown".into(),
        verified,
        selected: if verified { selected.into() } else { String::new() },
        stage: stage.into(),
        ..Default::default()
    }
}

impl BackendSelection {
    /// model.go::BackendSelection.Activate
    pub fn activate(&mut self, backend: &str, stage: &str) {
        self.selected = backend.into();
        self.stage = stage.into();
        self.verified = true;
    }
    /// model.go::BackendSelection.Verify
    pub fn verify(&mut self, backend: &str, stage: &str) {
        self.activate(backend, stage)
    }
    /// model.go::BackendSelection.Reject
    pub fn reject(&mut self, candidate: &str, stage: &str, reason: &str, err: Option<&io::Error>) {
        let text = err.map(|e| e.to_string());
        self.reject_text(candidate, stage, reason, text.as_deref());
    }
    /// model.go::BackendSelection.Reject with the error already rendered (`err.Error()`); `None`
    /// is a nil error. For owners that keep only the error text of a rejection.
    pub fn reject_text(&mut self, candidate: &str, stage: &str, reason: &str, err: Option<&str>) {
        self.fallback_reason = reason.into();
        if self.fallback_attempts.len() >= MAX_FALLBACK_ATTEMPTS {
            return;
        }
        self.fallback_attempts.push(new_fallback_attempt_text(candidate, stage, reason, err));
    }
}

/// model.go::NewFallbackAttempt / fallbackAttempt: whitespace collapsed, detail bounded to
/// [`MAX_FALLBACK_DETAIL`] bytes on a char boundary plus `...`.
pub fn new_fallback_attempt(candidate: &str, stage: &str, reason: &str, err: Option<&io::Error>) -> FallbackAttempt {
    let text = err.map(|e| e.to_string());
    new_fallback_attempt_text(candidate, stage, reason, text.as_deref())
}

/// model.go::fallbackAttempt over `err.Error()` (`None` is a nil error).
pub fn new_fallback_attempt_text(candidate: &str, stage: &str, reason: &str, err: Option<&str>) -> FallbackAttempt {
    let mut detail = String::new();
    if let Some(e) = err {
        detail = e.split_whitespace().collect::<Vec<_>>().join(" ");
        if detail.len() > MAX_FALLBACK_DETAIL {
            let mut end = MAX_FALLBACK_DETAIL;
            while !detail.is_char_boundary(end) {
                end -= 1;
            }
            detail.truncate(end);
            detail.push_str("...");
        }
    }
    FallbackAttempt { candidate: candidate.into(), stage: stage.into(), reason: reason.into(), detail }
}
