//! The 10-second warning limiter and the state tracker of the eBPF listener's logs
//! (docs/ebpf-config.md §11: structured events and repeated warnings are rate limited).
//!
//! Ported from reF1nd/sing-box @ 8fcc403 `protocol/ebpf/warning_limiter.go`
//! (`warningInterval`, `warningLimiter.{allow, observe, allowLocked, record, last, warn,
//! errorContext}`, `stateTracker.{transition, reset}`). The logger is the caller's: `warn` and
//! `error_context` hand the final message to a closure. Go's zero `time.Time` ("never") is `None`.

use std::sync::Mutex;
use std::time::{Duration, Instant};

/// warning_limiter.go::warningInterval
pub const WARNING_INTERVAL: Duration = Duration::from_secs(10);

#[derive(Debug, Default)]
struct LimiterState {
    next: Option<Instant>,
    suppressed: u64,
    last_message: String,
    last_at: Option<Instant>,
}

/// warning_limiter.go::warningLimiter — one reminder per [`WARNING_INTERVAL`], counting the
/// suppressed repeats in between.
#[derive(Debug, Default)]
pub struct WarningLimiter {
    state: Mutex<LimiterState>,
}

/// warning_limiter.go::stateTracker — reports only transitions of a condition, so a topology
/// change logs one warning and one recovery instead of periodic reminders.
#[derive(Debug, Default)]
pub struct StateTracker {
    state: Mutex<String>,
}

impl StateTracker {
    /// stateTracker.transition — the previous state and whether it changed.
    pub fn transition(&self, state: &str) -> (String, bool) {
        let mut current = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let previous = current.clone();
        if previous == state {
            return (previous, false);
        }
        *current = state.to_string();
        (previous, true)
    }

    /// stateTracker.reset
    pub fn reset(&self) {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

impl LimiterState {
    /// warningLimiter.allowLocked
    fn allow(&mut self, now: Instant) -> (bool, u64) {
        if self.next.is_some_and(|next| now < next) {
            self.suppressed += 1;
            return (false, 0);
        }
        let suppressed = self.suppressed;
        self.suppressed = 0;
        self.next = Some(now + WARNING_INTERVAL);
        (true, suppressed)
    }
}

impl WarningLimiter {
    fn lock(&self) -> std::sync::MutexGuard<'_, LimiterState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// warningLimiter.allow — whether to log now, and how many were suppressed since the last.
    pub fn allow(&self, now: Instant) -> (bool, u64) {
        self.lock().allow(now)
    }

    /// warningLimiter.observe — records the message, then [`WarningLimiter::allow`].
    pub fn observe(&self, now: Instant, message: &str) -> (bool, u64) {
        let mut state = self.lock();
        state.last_message = message.to_string();
        state.last_at = Some(now);
        state.allow(now)
    }

    /// warningLimiter.record — keeps the newest occurrence for diagnostics even when its log line
    /// is suppressed.
    pub fn record(&self, now: Instant, message: &str) {
        let mut state = self.lock();
        state.last_message = message.to_string();
        state.last_at = Some(now);
    }

    /// warningLimiter.last — the newest recorded message and when; `("", None)` before any.
    pub fn last(&self) -> (String, Option<Instant>) {
        let state = self.lock();
        match state.last_at {
            None => (String::new(), None),
            Some(at) => (state.last_message.clone(), Some(at)),
        }
    }

    fn emit(&self, now: Instant, message: &str, noun: &str, log: impl FnOnce(String)) {
        let (allowed, suppressed) = self.observe(now, message);
        if !allowed {
            return;
        }
        if suppressed > 0 {
            log(format!("{message} ({suppressed} similar {noun} suppressed)"));
        } else {
            log(message.to_string());
        }
    }

    /// warningLimiter.warn — `log` receives the Warn line when the limiter lets it through.
    pub fn warn(&self, message: &str, log: impl FnOnce(String)) {
        self.emit(Instant::now(), message, "warnings", log);
    }

    /// warningLimiter.warn with an explicit clock. Go always uses `time.Now()`
    /// (warning_limiter.go:104-113); test-only so a product build has only the real clock.
    #[cfg(test)]
    pub fn warn_at(&self, now: Instant, message: &str, log: impl FnOnce(String)) {
        self.emit(now, message, "warnings", log);
    }

    /// warningLimiter.errorContext — `log` receives the Error line when let through.
    pub fn error_context(&self, message: &str, log: impl FnOnce(String)) {
        self.emit(Instant::now(), message, "errors", log);
    }

    /// warningLimiter.errorContext with an explicit clock. Go always uses `time.Now()`
    /// (warning_limiter.go:115-124); test-only so a product build has only the real clock.
    #[cfg(test)]
    pub fn error_context_at(&self, now: Instant, message: &str, log: impl FnOnce(String)) {
        self.emit(now, message, "errors", log);
    }
}

/// One limiter's [`WarningLimiter::last`] as an option: `None` before anything was recorded.
pub type RecordedWarning = Option<(String, Instant)>;

impl WarningLimiter {
    /// [`WarningLimiter::last`] as a [`RecordedWarning`].
    pub fn recorded(&self) -> RecordedWarning {
        let (message, at) = self.last();
        at.map(|at| (message, at))
    }
}

/// diagnostics_snapshot.go:193-203 (e04d310): the running pick replaced only by a strictly newer
/// record (`at.After(lastErrorAt)`), so on a tie the limiter listed first keeps it.
pub fn newer_warning(pick: RecordedWarning, candidate: RecordedWarning) -> RecordedWarning {
    match (pick, candidate) {
        (Some(p), Some(c)) => Some(if c.1 > p.1 { c } else { p }),
        (None, c) => c,
        (p, None) => p,
    }
}

/// diagnostics_snapshot.go:171-203 (e04d310): the newest record over `limiters`, walked in order.
pub fn newest_warning<'a>(limiters: impl IntoIterator<Item = &'a WarningLimiter>) -> RecordedWarning {
    limiters.into_iter().fold(None, |pick, limiter| newer_warning(pick, limiter.recorded()))
}

/// diagnostics_snapshot.go:199-206 (e04d310): `Recovery.LastError` / `LastErrorAt` from the newest
/// record; with none both stay unset (Go's "" and nil). The limiters keep a monotonic [`Instant`],
/// turned into wall-clock time by subtracting its age from now (decision: Go keeps `time.Now()`,
/// whose wall clock reads the same up to clock steps in between).
pub fn apply_last_error(recovery: &mut crate::runtime_diagnostics::EbpfRecoveryStatus, newest: RecordedWarning) {
    let Some((message, at)) = newest else { return };
    let age = Instant::now().saturating_duration_since(at);
    let wall = std::time::SystemTime::now().checked_sub(age).unwrap_or(std::time::UNIX_EPOCH);
    recovery.last_error = message;
    recovery.last_error_at = Some(crate::runtime_diagnostics::Timestamp::from_system_time(wall));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;

    // warning_limiter_test.go::TestWarningLimiter
    #[test]
    fn warning_limiter() {
        let limiter = WarningLimiter::default();
        let base = Instant::now();
        assert_eq!(limiter.allow(base), (true, 0));
        assert_eq!(limiter.allow(base + WARNING_INTERVAL / 2), (false, 0));
        assert_eq!(limiter.allow(base + WARNING_INTERVAL), (true, 1));
    }

    // warning_limiter_test.go::TestWarningLimiterConcurrent
    #[test]
    fn warning_limiter_concurrent() {
        const ATTEMPTS: u64 = 32;
        let limiter = Arc::new(WarningLimiter::default());
        let allowed = Arc::new(AtomicU32::new(0));
        let base = Instant::now();
        let handles: Vec<_> = (0..ATTEMPTS)
            .map(|_| {
                let (limiter, allowed) = (limiter.clone(), allowed.clone());
                std::thread::spawn(move || {
                    if limiter.allow(base).0 {
                        allowed.fetch_add(1, Ordering::SeqCst);
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(allowed.load(Ordering::SeqCst), 1);
        assert_eq!(limiter.allow(base + WARNING_INTERVAL), (true, ATTEMPTS - 1));
    }

    // warning_limiter_test.go::TestWarningLimitersAreIndependent
    #[test]
    fn warning_limiters_are_independent() {
        let (first, second) = (WarningLimiter::default(), WarningLimiter::default());
        let base = Instant::now();
        first.allow(base);
        assert!(!first.allow(base).0, "first limiter did not limit a repeated warning");
        assert_eq!(second.allow(base), (true, 0), "second limiter inherited state");
    }

    // warning_limiter_test.go::TestWarningLimiterRecordsSuppressedWarnings
    #[test]
    fn warning_limiter_records_suppressed_warnings() {
        let limiter = WarningLimiter::default();
        let mut count = 0;
        limiter.warn("first: 1", |_| count += 1);
        limiter.warn("second: 2", |_| count += 1);
        assert_eq!(count, 1);
        let (message, at) = limiter.last();
        assert_eq!(message, "second: 2");
        assert!(at.is_some());
    }

    // warning_limiter_test.go::TestWarningLimiterLastIsEmptyBeforeAnyWarning
    #[test]
    fn warning_limiter_last_is_empty_before_any_warning() {
        assert_eq!(WarningLimiter::default().last(), (String::new(), None));
    }

    // warning_limiter_test.go::TestStateTrackerOnlyReportsTransitions
    #[test]
    fn state_tracker_only_reports_transitions() {
        let tracker = StateTracker::default();
        assert_eq!(tracker.transition("unavailable"), (String::new(), true));
        assert_eq!(tracker.transition("unavailable"), ("unavailable".into(), false));
        assert_eq!(tracker.transition("available"), ("unavailable".into(), true));
        tracker.reset();
        assert_eq!(tracker.transition("available"), (String::new(), true));
    }

    // warningLimiter.warn / errorContext: the suppressed count rides on the next line let through.
    #[test]
    fn suppressed_count_is_appended_to_the_next_line() {
        let limiter = WarningLimiter::default();
        let base = Instant::now();
        let mut lines = Vec::new();
        limiter.warn_at(base, "update interfaces for TC eBPF: x", |l| lines.push(l));
        limiter.warn_at(base + Duration::from_secs(1), "update interfaces for TC eBPF: y", |l| lines.push(l));
        limiter.warn_at(base + Duration::from_secs(2), "update interfaces for TC eBPF: z", |l| lines.push(l));
        limiter.warn_at(base + WARNING_INTERVAL, "update interfaces for TC eBPF: w", |l| lines.push(l));
        assert_eq!(
            lines,
            ["update interfaces for TC eBPF: x", "update interfaces for TC eBPF: w (2 similar warnings suppressed)"]
        );
        let errors = WarningLimiter::default();
        let mut out = Vec::new();
        errors.error_context_at(base, "e", |l| out.push(l));
        errors.error_context_at(base, "e", |l| out.push(l));
        errors.error_context_at(base + WARNING_INTERVAL, "e", |l| out.push(l));
        assert_eq!(out, ["e", "e (1 similar errors suppressed)"]);
    }

    // warning_limiter.go:63: `now.Before(next)` suppresses, so a line exactly one interval
    // later is let through (boundary inclusive); one nanosecond earlier it is suppressed.
    #[test]
    fn interval_boundary_is_inclusive() {
        let limiter = WarningLimiter::default();
        let base = Instant::now();
        let mut lines = Vec::new();
        limiter.warn_at(base, "a", |l| lines.push(l));
        limiter.warn_at(base + WARNING_INTERVAL - Duration::from_nanos(1), "b", |l| lines.push(l));
        limiter.warn_at(base + WARNING_INTERVAL, "c", |l| lines.push(l));
        assert_eq!(lines, ["a", "c (1 similar warnings suppressed)"]);
    }

    // warning_limiter.go:54-60, 104-124: warn and errorContext observe the same limiter state, so
    // an error line suppresses a following warning on that limiter and is counted in it.
    #[test]
    fn warn_and_error_context_share_one_limiter() {
        let limiter = WarningLimiter::default();
        let base = Instant::now();
        let mut lines = Vec::new();
        limiter.error_context_at(base, "e", |l| lines.push(l));
        limiter.warn_at(base + Duration::from_secs(1), "w", |l| lines.push(l));
        limiter.warn_at(base + WARNING_INTERVAL, "w", |l| lines.push(l));
        assert_eq!(lines, ["e", "w (1 similar warnings suppressed)"]);
    }

    // warning_limiter.go:57-58 and 84-89: observe records even a suppressed line; record keeps
    // the message without touching the interval or the suppressed count.
    #[test]
    fn suppressed_lines_are_recorded_and_record_does_not_consume() {
        let limiter = WarningLimiter::default();
        let base = Instant::now();
        let mut lines = Vec::new();
        limiter.record(base, "r");
        limiter.warn_at(base, "a", |l| lines.push(l));
        let late = base + Duration::from_secs(3);
        limiter.warn_at(late, "b", |l| lines.push(l));
        assert_eq!(limiter.last(), ("b".to_string(), Some(late)));
        limiter.record(base + Duration::from_secs(4), "r2");
        limiter.warn_at(base + WARNING_INTERVAL, "c", |l| lines.push(l));
        assert_eq!(lines, ["a", "c (1 similar warnings suppressed)"]);
    }

    // warning_limiter.go:105,116: the clockless warn/error_context read the real clock.
    #[test]
    fn real_clock_entries_use_now() {
        let limiter = WarningLimiter::default();
        let mut lines = Vec::new();
        limiter.warn("a", |l| lines.push(l));
        limiter.error_context("b", |l| lines.push(l));
        limiter.warn_at(Instant::now() + WARNING_INTERVAL, "c", |l| lines.push(l));
        assert_eq!(lines, ["a", "c (1 similar warnings suppressed)"]);
    }
    // diagnostics_test.go:643-652 TestDiagnosticsLastErrorPicksTheMostRecentAcrossCategories:
    // the newer record wins whatever the limiter's position.
    #[test]
    fn newest_warning_picks_the_most_recent_across_limiters() {
        let (topology, policy) = (WarningLimiter::default(), WarningLimiter::default());
        let now = Instant::now();
        topology.record(now - Duration::from_secs(60), "older: topology issue");
        policy.record(now, "newer: policy issue");
        assert_eq!(newest_warning([&topology, &policy]), Some(("newer: policy issue".into(), now)));
        assert_eq!(newest_warning([&policy, &topology]), Some(("newer: policy issue".into(), now)));
    }

    // diagnostics_snapshot.go:199 `at.After(lastErrorAt)`: a tie keeps the earlier limiter, an
    // unrecorded limiter (zero time) never wins, and none recorded gives nothing.
    #[test]
    fn newest_warning_tie_keeps_the_first_and_skips_unrecorded() {
        let (a, b, empty) = (WarningLimiter::default(), WarningLimiter::default(), WarningLimiter::default());
        let now = Instant::now();
        a.record(now, "a");
        b.record(now, "b");
        assert_eq!(newest_warning([&empty, &a, &b]), Some(("a".into(), now)));
        assert_eq!(newest_warning([&empty]), None);
        assert_eq!(newest_warning(std::iter::empty()), None);
    }

    // diagnostics_snapshot.go:193-203: the shared packet-rewrite limiters are walked after the
    // listener's, so a later pick only replaces an earlier one when strictly newer.
    #[test]
    fn newer_warning_replaces_only_when_strictly_newer() {
        let now = Instant::now();
        let old = Some(("old".to_string(), now - Duration::from_secs(1)));
        let new = Some(("new".to_string(), now));
        assert_eq!(newer_warning(old.clone(), new.clone()), new);
        assert_eq!(newer_warning(new.clone(), old.clone()), new);
        assert_eq!(newer_warning(new.clone(), Some(("tie".into(), now))), new);
        assert_eq!(newer_warning(None, old.clone()), old);
        assert_eq!(newer_warning(old.clone(), None), old);
    }

    // diagnostics_snapshot.go:199-206: the pick sets LastError and LastErrorAt; nothing recorded
    // leaves both unset.
    #[test]
    fn apply_last_error_sets_both_fields_or_neither() {
        let mut r = crate::runtime_diagnostics::EbpfRecoveryStatus::default();
        apply_last_error(&mut r, None);
        assert_eq!((r.last_error.as_str(), r.last_error_at.is_none()), ("", true));
        apply_last_error(&mut r, Some(("boom".into(), Instant::now())));
        assert_eq!(r.last_error, "boom");
        let at = r.last_error_at.expect("LastErrorAt set").0;
        assert!(at.ends_with('Z') && at.starts_with("20"), "wall-clock RFC3339 time: {at}");
    }
}
