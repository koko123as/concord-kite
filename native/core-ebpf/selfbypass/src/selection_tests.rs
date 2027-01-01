//! sing-ebpf `internal/selection/model_test.go`.
use super::selection::*;
use std::io;

/// model_test.go::TestBackendSelectionTransitions
#[test]
fn backend_selection_transitions() {
    let mut state = BackendSelection {
        requested: "sk_storage".into(),
        probed: "pass".into(),
        stage: "probe".into(),
        ..Default::default()
    };
    assert!(!state.verified && state.selected.is_empty(), "preflight advertised an active backend");
    state.reject("sk_storage", "object_load", "verifier_rejected", Some(&io::Error::other("x".repeat(4096))));
    state.verify("cookie_hash", "object_load");
    assert!(state.verified && state.selected == "cookie_hash" && state.fallback_reason == "verifier_rejected");
    assert_eq!(state.fallback_attempts.len(), 1);
    let mut snapshot = state.clone();
    snapshot.fallback_attempts[0].reason = "changed".into();
    assert_eq!(state.fallback_attempts[0].reason, "verifier_rejected");
    assert!(state.fallback_attempts[0].detail.len() <= MAX_FALLBACK_DETAIL + 3);
}

/// model_test.go::TestBackendSelectionsSnapshotCopiesHistory
#[test]
fn backend_selections_snapshot_copies_history() {
    let mut states = BackendSelections::new();
    states.insert("cgroup".into(), BackendSelection { requested: "direct_tgid".into(), ..Default::default() });
    states.get_mut("cgroup").unwrap().reject("direct_tgid", "object_load", "unsupported", None);
    let mut snapshot = states.clone();
    snapshot.get_mut("cgroup").unwrap().fallback_attempts[0].reason = "changed".into();
    assert_eq!(states["cgroup"].fallback_attempts[0].reason, "unsupported");
}

/// Detail is bounded on a UTF-8 boundary and whitespace collapses (fallbackAttempt).
#[test]
fn fallback_detail_is_bounded_on_char_boundary() {
    let e = io::Error::other(format!("a  b\n{}", "é".repeat(300)));
    let a = new_fallback_attempt("c", "s", "r", Some(&e));
    assert!(a.detail.starts_with("a b "));
    assert!(a.detail.ends_with("..."));
    assert!(a.detail.len() <= MAX_FALLBACK_DETAIL + 3);
    assert_eq!(selected_backend("x", "y", "z", false).selected, "");
    assert_eq!(selected_backend("x", "y", "z", true).selected, "y");
    assert_eq!(selected_backend("x", "y", "z", true).probed, "unknown");
}

/// model.go:68-74 Reject and :90-103 fallbackAttempt over the rendered error text: the same
/// bounding and whitespace collapse as the `error` form, `None` (a nil error) has no detail.
#[test]
fn reject_text_matches_the_error_form() {
    let text = format!("x  y\t{}", "z".repeat(400));
    let mut by_error = BackendSelection::default();
    by_error.reject("c", "s", "r", Some(&io::Error::other(text.clone())));
    let mut by_text = BackendSelection::default();
    by_text.reject_text("c", "s", "r", Some(&text));
    assert_eq!(by_error, by_text);
    let nil = new_fallback_attempt_text("c", "s", "r", None);
    assert_eq!(nil.detail, "");
    for _ in 0..MAX_FALLBACK_ATTEMPTS + 2 {
        by_text.reject_text("c", "s", "last", None);
    }
    assert_eq!(by_text.fallback_attempts.len(), MAX_FALLBACK_ATTEMPTS);
    assert_eq!(by_text.fallback_reason, "last");
}
