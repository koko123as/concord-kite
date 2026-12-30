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
}
