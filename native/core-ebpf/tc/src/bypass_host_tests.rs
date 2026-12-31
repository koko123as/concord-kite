//! §42 (docs/port-review-round5.md) for the rule sets the TC interface loop carries; upstream
//! reF1nd/sing-box @ e04d310 lines in each test's comment.

use super::*;
use core_ebpf_config::bypass_rule_set::{BypassRuleSetScopes, ScopeState};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// A backend whose applies fail while `fail` is set.
struct Be(Arc<AtomicBool>);

impl PolicyBackend for Be {
    fn name(&self) -> &str {
        "TC"
    }
    fn apply(&mut self, _policy: &[CidrDecision]) -> Result<(), String> {
        if self.0.load(Ordering::SeqCst) {
            return Err("boom".into());
        }
        Ok(())
    }
}

struct Fixture {
    sets: BypassRuleSets<RuleSetHost>,
    fail: Arc<AtomicBool>,
    notified: Arc<AtomicUsize>,
    logged: Arc<Mutex<Vec<String>>>,
    limiter: Arc<WarningLimiter>,
}

/// One local rule set `cn` whose prefix changes on every read, so each refresh writes the backend.
fn fixture() -> Fixture {
    let fail = Arc::new(AtomicBool::new(false));
    let notified = Arc::new(AtomicUsize::new(0));
    let logged = Arc::new(Mutex::new(Vec::new()));
    let limiter = Arc::new(WarningLimiter::default());
    let notify = NotifySlot::default();
    let n = notified.clone();
    notify.set(Arc::new(move || {
        n.fetch_add(1, Ordering::SeqCst);
    }));
    let reads = AtomicUsize::new(0);
    let extract = Box::new(move |_: &str| {
        let i = reads.fetch_add(1, Ordering::SeqCst) as u8;
        vec![Prefix::new(std::net::IpAddr::from([10, i, 0, 0]), 16).unwrap()]
    });
    let l = logged.clone();
    let log: Arc<dyn Fn(String) + Send + Sync> = Arc::new(move |line| l.lock().unwrap().push(line));
    let mut host = RuleSetHost::new(extract, log, limiter.clone(), notify);
    host.local_backends.push(Box::new(Be(fail.clone())));
    let local = ScopeState { rule_sets: vec!["cn".into()], ..Default::default() };
    let sets = BypassRuleSets::new(BypassRuleSetScopes::new(local, ScopeState::default()), host);
    sets.start().unwrap();
    Fixture { sets, fail, notified, logged, limiter }
}

fn wait_until(what: &str, f: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

// §42 ①: inbound_policy.go:147-161 — a failed worker refresh wakes the loop once
// (`notifyTCInterfaceUpdate`, :158); the loop's retry (:203-234) wakes nothing.
#[test]
fn failed_refresh_wakes_the_loop_exactly_once() {
    let f = fixture();
    f.fail.store(true, Ordering::SeqCst);
    f.sets.update_rule_set(false);
    wait_until("the worker's wake", || f.notified.load(Ordering::SeqCst) == 1);
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(f.notified.load(Ordering::SeqCst), 1);
    assert!(f.sets.lock().0.local.needs_retry);
    let mut rs = LoopRuleSets(f.sets.clone());
    let mut loop_lines = Vec::new();
    assert_eq!(rs.reconcile(true, &mut |l| loop_lines.push(l)), PolicyOutcome::Recoverable);
    assert_eq!(f.notified.load(Ordering::SeqCst), 1);
    f.fail.store(false, Ordering::SeqCst);
    assert_eq!(rs.reconcile(true, &mut |l| loop_lines.push(l)), PolicyOutcome::Settled);
    assert_eq!(f.notified.load(Ordering::SeqCst), 1);
    assert!(loop_lines.is_empty(), "the loop's lines go through the host's limiter");
    f.sets.stop();
}

// §42 ①: interface_events.go:302-312 — with no loop running the wake is dropped.
#[test]
fn wake_without_a_loop_is_dropped() {
    let slot = NotifySlot::default();
    slot.notify();
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    slot.set(Arc::new(move || {
        h.fetch_add(1, Ordering::SeqCst);
    }));
    slot.notify();
    slot.clear();
    slot.notify();
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

// §42 ②: inbound.go:106, inbound_policy.go:156, :224 — the worker's refresh line and the loop's
// retry line go through one `policyWarnings` limiter: the second, within 10 s, is suppressed.
#[test]
fn worker_and_loop_warnings_share_one_limiter() {
    let f = fixture();
    f.fail.store(true, Ordering::SeqCst);
    f.sets.update_rule_set(false);
    wait_until("the worker's wake", || f.notified.load(Ordering::SeqCst) == 1);
    let mut rs = LoopRuleSets(f.sets.clone());
    assert_eq!(rs.reconcile(true, &mut |_| {}), PolicyOutcome::Recoverable);
    let logged = f.logged.lock().unwrap().clone();
    assert_eq!(logged, vec!["refresh local.bypass-rule-set: boom".to_string()]);
    assert_eq!(f.limiter.last().0, "retry local.bypass-rule-set: boom");
    f.sets.stop();
}

// §42 ③: interface_reconcile.go:84-96 — the round holds `lifecycleAccess` (ext `Interfaces`) while
// it retries the rule sets; the retry takes only `bypassRuleSetAccess` and its own backends, so it
// finishes with the interfaces lock held (a re-lock would deadlock this thread).
#[test]
fn loop_retry_runs_under_the_interfaces_lock() {
    let f = fixture();
    f.fail.store(true, Ordering::SeqCst);
    f.sets.update_rule_set(false);
    wait_until("the worker's wake", || f.notified.load(Ordering::SeqCst) == 1);
    f.fail.store(false, Ordering::SeqCst);
    let interfaces = Arc::new(Mutex::new(()));
    let (tx, rx) = mpsc::channel();
    let (sets, ifs) = (f.sets.clone(), interfaces.clone());
    std::thread::spawn(move || {
        let _round = ifs.lock().unwrap();
        let outcome = LoopRuleSets(sets).reconcile(true, &mut |_| {});
        tx.send(outcome).unwrap();
    });
    assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), PolicyOutcome::Settled);
    assert!(!f.sets.lock().0.local.needs_retry);
    f.sets.stop();
}

/// A backend handle that records which backend instance received each apply.
struct Instance {
    id: u32,
    writes: Arc<Mutex<Vec<u32>>>,
}

impl PolicyBackend for Instance {
    fn name(&self) -> &str {
        "TC"
    }
    fn apply(&mut self, _policy: &[CidrDecision]) -> Result<(), String> {
        self.writes.lock().unwrap().push(self.id);
        Ok(())
    }
}

// B2d: inbound_policy.go:49-69 `policyBackends` reads `i.tcBackend()` on every call — after the TC
// backend is rebuilt, the next rule-set write goes to the new backend, never the old one.
#[test]
fn rebuilt_backend_receives_the_next_write() {
    let writes = Arc::new(Mutex::new(Vec::new()));
    let current = Arc::new(std::sync::atomic::AtomicU32::new(1));
    let reads = AtomicUsize::new(0);
    let extract = Box::new(move |_: &str| {
        let i = reads.fetch_add(1, Ordering::SeqCst) as u8;
        vec![Prefix::new(std::net::IpAddr::from([10, i, 0, 0]), 16).unwrap()]
    });
    let log: Arc<dyn Fn(String) + Send + Sync> = Arc::new(|_| {});
    let mut host = RuleSetHost::new(extract, log, Arc::new(WarningLimiter::default()), NotifySlot::default());
    let (w, c) = (writes.clone(), current.clone());
    host.backends = Some(Box::new(move |shared| {
        if shared {
            return Vec::new();
        }
        vec![Box::new(Instance { id: c.load(Ordering::SeqCst), writes: w.clone() }) as SharedPolicyBackend]
    }));
    let local = ScopeState { rule_sets: vec!["cn".into()], ..Default::default() };
    let sets = BypassRuleSets::new(BypassRuleSetScopes::new(local, ScopeState::default()), host);
    sets.start().unwrap();
    sets.update_rule_set(false);
    wait_until("the first write", || !writes.lock().unwrap().is_empty());
    assert!(writes.lock().unwrap().iter().all(|&id| id == 1));
    // the backend is rebuilt: the inbound now holds backend 2
    current.store(2, Ordering::SeqCst);
    let before = writes.lock().unwrap().len();
    sets.update_rule_set(false);
    wait_until("a write after the rebuild", || writes.lock().unwrap().len() > before);
    assert!(writes.lock().unwrap()[before..].iter().all(|&id| id == 2), "{:?}", writes.lock().unwrap());
    sets.stop();
}
