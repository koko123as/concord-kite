//! What the interface loop records for the listener's diagnostics (I3): sing-box
//! `protocol/ebpf/diagnostics_state.go` (`tcOutcomeHistory`, `recordTCHealthCheck`,
//! `recordTCReconcile`, `recordNextRetryDeadline`, `recordTCUpdateOutcome` with the recovery
//! counters of `ebpfCounters`) and how `diagnostics_snapshot.go:205-281` reads it.
//!
//! Callers, as upstream: the health check records its answer when it returns, the cancelled answer
//! (healthy) included (interface_reconcile.go:19); an update round records its time when it returns,
//! unless it was cancelled before taking the lifecycle lock (:84-88); every update round and every
//! policy round records its outcome (interface_retry.go:150-160, the policy round as
//! {Unknown, Unknown, policy}); the loop records each arm / disarm of its timer (:162).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::SystemTime;

use core_ebpf_config::runtime_diagnostics::{EbpfCounters, EbpfRecoveryStatus, EbpfTcStatus, Timestamp};
use core_ebpf_runtime_core::retry::{ComponentOutcome, TcUpdateOutcome};

#[derive(Debug, Default, Clone)]
struct History {
    have_outcome: bool,
    last_outcome: TcUpdateOutcome,
    last_outcome_at: Option<SystemTime>,
    last_recovery_at: Option<SystemTime>,
    next_retry_at: Option<SystemTime>,
    last_health_check_at: Option<SystemTime>,
    last_health_healthy: bool,
    last_reconcile_at: Option<SystemTime>,
}

/// diagnostics_state.go `tcOutcomeHistory` plus `counters.recovery{Attempts,Successes,Failures}`.
#[derive(Debug, Default)]
pub struct TcOutcomeHistory {
    access: Mutex<History>,
    recovery_attempts: AtomicU64,
    recovery_successes: AtomicU64,
    recovery_failures: AtomicU64,
}

fn components(o: &TcUpdateOutcome) -> [ComponentOutcome; 3] {
    [o.shared_rewrite, o.general, o.bypass_rule_set]
}

impl TcOutcomeHistory {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, History> {
        self.access.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// diagnostics_state.go:28 `recordTCHealthCheck`
    pub fn record_health_check(&self, healthy: bool, now: SystemTime) {
        let mut h = self.lock();
        h.last_health_check_at = Some(now);
        h.last_health_healthy = healthy;
    }

    /// diagnostics_state.go:35 `recordTCReconcile`
    pub fn record_reconcile(&self, now: SystemTime) {
        self.lock().last_reconcile_at = Some(now);
    }

    /// diagnostics_state.go:46 `recordNextRetryDeadline`: `None` (Go's zero time) when disarmed.
    pub fn record_next_retry_deadline(&self, deadline: Option<SystemTime>) {
        self.lock().next_retry_at = deadline;
    }

    /// diagnostics_state.go:60 `recordTCUpdateOutcome`: one recovery attempt per round in which any
    /// component is Recoverable; once an outcome is known, one success per component going
    /// Recoverable → Settled (stamping the recovery time) and one failure per component going to
    /// Unrecoverable from anything else; an Unknown component keeps the last value it had.
    pub fn record_update_outcome(&self, outcome: TcUpdateOutcome, now: SystemTime) {
        let mut h = self.lock();
        let current = components(&outcome);
        let previous = if h.have_outcome { components(&h.last_outcome) } else { [ComponentOutcome::Unknown; 3] };
        let (mut recovered, mut attempted) = (false, false);
        let mut stored = current;
        for (index, c) in current.iter().enumerate() {
            if *c == ComponentOutcome::Recoverable {
                attempted = true;
            }
            if h.have_outcome {
                if previous[index] == ComponentOutcome::Recoverable && *c == ComponentOutcome::Settled {
                    self.recovery_successes.fetch_add(1, Ordering::Relaxed);
                    recovered = true;
                } else if previous[index] != ComponentOutcome::Unrecoverable && *c == ComponentOutcome::Unrecoverable {
                    self.recovery_failures.fetch_add(1, Ordering::Relaxed);
                }
                if *c == ComponentOutcome::Unknown {
                    stored[index] = previous[index];
                }
            }
        }
        if attempted {
            self.recovery_attempts.fetch_add(1, Ordering::Relaxed);
        }
        if recovered {
            h.last_recovery_at = Some(now);
        }
        h.last_outcome = TcUpdateOutcome { shared_rewrite: stored[0], general: stored[1], bypass_rule_set: stored[2] };
        h.last_outcome_at = Some(now);
        h.have_outcome = true;
    }

    /// diagnostics_snapshot.go:205-281, the parts read from this history: the health and reconcile
    /// times (an unhealthy last check turns "attached" into "degraded"), the recovery counters,
    /// pending / unrecoverable from the last outcome (which then turn a non-empty health status
    /// into "needs_reconcile" / "recovering"), the last recovery and the next retry.
    pub fn fill(&self, tc: &mut EbpfTcStatus, recovery: &mut EbpfRecoveryStatus, counters: &mut EbpfCounters) {
        let h = self.lock().clone();
        if let Some(at) = h.last_health_check_at {
            tc.last_health_check_at = Some(Timestamp::from_system_time(at));
            if !h.last_health_healthy && tc.health_status == "attached" {
                tc.health_status = "degraded".into();
            }
        }
        if let Some(at) = h.last_reconcile_at {
            tc.last_reconcile_at = Some(Timestamp::from_system_time(at));
        }
        counters.recovery_attempts = self.recovery_attempts.load(Ordering::Relaxed);
        counters.recovery_successes = self.recovery_successes.load(Ordering::Relaxed);
        counters.recovery_failures = self.recovery_failures.load(Ordering::Relaxed);
        if h.have_outcome {
            let c = components(&h.last_outcome);
            recovery.pending = c.contains(&ComponentOutcome::Recoverable);
            recovery.unrecoverable = c.contains(&ComponentOutcome::Unrecoverable);
        }
        if !tc.health_status.is_empty() {
            if recovery.unrecoverable {
                tc.health_status = "needs_reconcile".into();
            } else if recovery.pending {
                tc.health_status = "recovering".into();
            }
        }
        recovery.last_recovery_at = h.last_recovery_at.map(Timestamp::from_system_time);
        recovery.next_retry_at = h.next_retry_at.map(Timestamp::from_system_time);
    }
}

#[cfg(test)]
mod tests {
    //! | # | behaviour | Go source | test |
    //! |---|---|---|---|
    //! | I3a | health check and reconcile times are stored; an unhealthy check degrades "attached" only | diagnostics_state.go:28-39, diagnostics_snapshot.go:209-219 | `health_and_reconcile` |
    //! | I3b | recovery attempts per round with a Recoverable component; successes per Recoverable→Settled (stamps the recovery); failures per transition to Unrecoverable; none before the first outcome but attempts | diagnostics_state.go:60-104 | `recovery_counters` |
    //! | I3c | an Unknown component keeps the last value (a still-open Unrecoverable keeps reporting) | diagnostics_state.go:89-99 | `unknown_keeps_last` |
    //! | I3d | pending / unrecoverable from the last outcome override a non-empty health status; next retry follows the timer | diagnostics_snapshot.go:257-281, diagnostics_state.go:46 | `snapshot_status` |
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};
    use ComponentOutcome::*;

    fn t(s: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(s)
    }
    fn o(s: ComponentOutcome, g: ComponentOutcome, b: ComponentOutcome) -> TcUpdateOutcome {
        TcUpdateOutcome { shared_rewrite: s, general: g, bypass_rule_set: b }
    }
    fn snap(h: &TcOutcomeHistory, status: &str) -> (EbpfTcStatus, EbpfRecoveryStatus, EbpfCounters) {
        let mut tc = EbpfTcStatus { health_status: status.into(), ..Default::default() };
        let (mut r, mut c) = (EbpfRecoveryStatus::default(), EbpfCounters::default());
        h.fill(&mut tc, &mut r, &mut c);
        (tc, r, c)
    }

    #[test]
    fn health_and_reconcile() {
        let h = TcOutcomeHistory::new();
        let (tc, _, _) = snap(&h, "attached");
        assert_eq!((tc.last_health_check_at, tc.health_status.as_str()), (None, "attached"));
        h.record_health_check(false, t(5));
        h.record_reconcile(t(6));
        let (tc, _, _) = snap(&h, "attached");
        assert_eq!(tc.health_status, "degraded");
        assert_eq!(tc.last_health_check_at, Some(Timestamp::from_system_time(t(5))));
        assert_eq!(tc.last_reconcile_at, Some(Timestamp::from_system_time(t(6))));
        let (tc, _, _) = snap(&h, "detached");
        assert_eq!(tc.health_status, "detached");
        h.record_health_check(true, t(7));
        assert_eq!(snap(&h, "attached").0.health_status, "attached");
    }

    #[test]
    fn recovery_counters() {
        let h = TcOutcomeHistory::new();
        h.record_update_outcome(o(Recoverable, Unrecoverable, Settled), t(1));
        let (_, r, c) = snap(&h, "");
        assert_eq!((c.recovery_attempts, c.recovery_successes, c.recovery_failures), (1, 0, 0), "first outcome");
        assert_eq!(r.last_recovery_at, None);
        h.record_update_outcome(o(Settled, Unrecoverable, Recoverable), t(2));
        h.record_update_outcome(o(Settled, Settled, Unrecoverable), t(3));
        let (_, r, c) = snap(&h, "");
        assert_eq!((c.recovery_attempts, c.recovery_successes, c.recovery_failures), (2, 1, 1));
        assert_eq!(r.last_recovery_at, Some(Timestamp::from_system_time(t(2))));
    }

    #[test]
    fn unknown_keeps_last() {
        let h = TcOutcomeHistory::new();
        h.record_update_outcome(o(Settled, Unrecoverable, Settled), t(1));
        // a policy round: only the rule-set component was evaluated
        h.record_update_outcome(o(Unknown, Unknown, Settled), t(2));
        let (_, r, c) = snap(&h, "");
        assert!(r.unrecoverable && !r.pending);
        assert_eq!(c.recovery_failures, 0, "Unknown is no transition");
    }

    #[test]
    fn snapshot_status() {
        let h = TcOutcomeHistory::new();
        h.record_update_outcome(o(Settled, Recoverable, Settled), t(1));
        h.record_next_retry_deadline(Some(t(9)));
        let (tc, r, _) = snap(&h, "attached");
        assert_eq!(
            (tc.health_status.as_str(), r.pending, r.next_retry_at.clone()),
            ("recovering", true, Some(Timestamp::from_system_time(t(9))))
        );
        assert_eq!(snap(&h, "").0.health_status, "", "an empty status stays empty");
        h.record_update_outcome(o(Unrecoverable, Recoverable, Settled), t(2));
        h.record_next_retry_deadline(None);
        let (tc, r, _) = snap(&h, "attached");
        assert_eq!((tc.health_status.as_str(), r.next_retry_at), ("needs_reconcile", None));
    }
}
