//! Differential test: [`PolicyUpdater`] (with [`PolicyInputs::build_candidate_policy`], as ext's
//! `SpecCandidates` drives it) against the real reF1nd/sing-box @ 8fcc403 `*Inbound` policy half
//! (`protocol/ebpf/inbound_policy.go` + `action_policy.go`), driven by the test-only Go driver
//! `policyupdate/zz_goref_policy_update_test.go` (Go reference drivers are maintained outside this
//! repository; the repository contains no Go code; built by their `build-policy-update.sh`; its
//! header lists what is the driver's own).
//!
//! Two properties:
//! - `reconcile_state_machine_matches_go`: a random configuration (which scopes are enabled, their
//!   explicit rule sets, bypass-private, an always-failing TC backend or none) and a random run of
//!   rule-set updates (some over the destination map capacity, so the candidate compile fails),
//!   route-rule status changes and reconciles (wake or retry). After every step both sides must
//!   agree on the outcome, every per-scope field (started, dirty, needs-retry, inconsistent, retry
//!   count, generations, confirmed and expected policy and version, rule sets, subscriptions, the
//!   TC backend version), whether the expected / confirmed fingerprint is the zero value (P5,
//!   docs/port-review-policy-update.md), the pending wake and the live subscriptions per provider.
//! - `apply_to_backends_matches_go`: `applyCompiledPolicyToBackends` with 1–3 scripted backends
//!   (forward and revert each succeed, fail, or fail with a capacity error; a backend may require a
//!   rebuild): outcome, error text, call order and every backend version / scope flag.
//!
//! Skips without `CK_GOREF_BIN`; `CK_GOREF_REQUIRED=1` makes a missing driver fail. Not compared:
//! WARN lines (Go logs them through the inbound logger; P2 / P6 are covered by unit tests and the
//! review table) and `stop()` (P3 / P4 are registered differences).
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::rc::Rc;
use std::sync::atomic::AtomicUsize;
use std::sync::Mutex;

use proptest::prelude::*;
use serde_json::{json, Value};

use super::*;
use crate::action_policy::PolicyInputs;
use crate::config::{DataPlaneKind, DataPlanePlan};
use crate::pre_match::PacketPolicy;
use crate::ruleset_retry::PolicyErrorKind;

struct Oracle {
    _child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Oracle {
    fn call(&mut self, op: &Value) -> Value {
        writeln!(self.stdin, "{op}").unwrap();
        self.stdin.flush().unwrap();
        loop {
            let mut line = String::new();
            assert!(self.stdout.read_line(&mut line).unwrap() > 0, "goref-policy-update exited");
            if let Some(answer) = line.strip_prefix("GOREF ") {
                return serde_json::from_str(answer).unwrap();
            }
        }
    }
}

fn oracle() -> Option<&'static Mutex<Oracle>> {
    static ORACLE: std::sync::OnceLock<Option<Mutex<Oracle>>> = std::sync::OnceLock::new();
    ORACLE
        .get_or_init(|| {
            let Ok(dir) = std::env::var("CK_GOREF_BIN") else {
                assert!(
                    std::env::var("CK_GOREF_REQUIRED").as_deref() != Ok("1"),
                    "CK_GOREF_REQUIRED=1 but CK_GOREF_BIN is unset"
                );
                return None;
            };
            let mut child = Command::new(format!("{dir}/goref-policy-update"))
                .args(["-test.run", "^TestGorefPolicyUpdateDriver$"])
                .env("GOREF_DRIVER", "1")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .expect("start goref-policy-update");
            let stdin = child.stdin.take().unwrap();
            let stdout = BufReader::new(child.stdout.take().unwrap());
            Some(Mutex::new(Oracle { _child: child, stdin, stdout }))
        })
        .as_ref()
}

/// How many Go answers had a non-zero expected fingerprint with some nil and some non-nil slices
/// (the P5 situation where `reflect.DeepEqual` could tell nil from empty).
static MIXED_NIL_FINGERPRINTS: AtomicUsize = AtomicUsize::new(0);
/// Compared steps by Go outcome (coverage report): settled, recoverable, unrecoverable; then
/// steps where the Go expected fingerprint was the zero value.
static OUTCOMES: [AtomicUsize; 4] =
    [AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0)];
static STEPS: AtomicUsize = AtomicUsize::new(0);

// ---------------------------------------------------------------------------------------------
// inputs
// ---------------------------------------------------------------------------------------------

const TAGS: [&str; 3] = ["a", "b", "c"];
const POOL: [&str; 6] =
    ["198.51.100.0/24", "203.0.113.0/24", "203.0.113.128/25", "2001:db8::/32", "10.0.0.0/8", "192.0.2.1/32"];

fn huge_prefixes() -> Vec<Prefix> {
    (0u32..65537).map(|n| Prefix::new(IpAddr::V4(Ipv4Addr::from((10u32 << 24) + 2 * n)), 32).unwrap()).collect()
}

#[derive(Clone, Debug)]
struct Config {
    local: bool,
    shared: bool,
    local_private: bool,
    shared_private: bool,
    local_sets: Vec<usize>,
    shared_sets: Vec<usize>,
    sets: [Vec<usize>; 3],
    tc: bool,
}

#[derive(Clone, Debug)]
enum Step {
    Set { tag: usize, prefixes: Vec<usize>, huge: bool },
    Status,
    Reconcile { retry: bool },
}

fn pool(idx: &[usize]) -> Vec<&'static str> {
    idx.iter().map(|&i| POOL[i]).collect()
}

fn config_strategy() -> impl Strategy<Value = Config> {
    let set = || proptest::collection::vec(0..POOL.len(), 0..3);
    (
        any::<(bool, bool, bool, bool, bool)>(),
        proptest::collection::vec(0..TAGS.len(), 0..4),
        proptest::collection::vec(0..TAGS.len(), 0..4),
        (set(), set(), set()),
    )
        .prop_map(|((local, shared, local_private, shared_private, tc), local_sets, shared_sets, (a, b, c))| {
            // at least one scope (Go: normalizeEnablement)
            let local = local || !shared;
            Config { local, shared, local_private, shared_private, local_sets, shared_sets, sets: [a, b, c], tc }
        })
}

fn step_strategy() -> impl Strategy<Value = Step> {
    prop_oneof![
        4 => (0..TAGS.len(), proptest::collection::vec(0..POOL.len(), 0..3), proptest::bool::weighted(0.12))
            .prop_map(|(tag, prefixes, huge)| Step::Set { tag, prefixes, huge }),
        2 => Just(Step::Status),
        4 => any::<bool>().prop_map(|retry| Step::Reconcile { retry }),
    ]
}

// ---------------------------------------------------------------------------------------------
// the Rust side
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct Source(RefCell<HashMap<String, Vec<Prefix>>>);

impl RuleSetSource for Source {
    fn destination_prefixes(&self, tag: &str) -> Option<Vec<Prefix>> {
        self.0.borrow().get(tag).cloned()
    }
}

/// ext executor.rs `SpecCandidates` over these inputs.
struct Candidates(PolicyInputs);

impl CandidateBuilder for Candidates {
    fn build(
        &self,
        local_dynamic: &[CidrDecision],
        shared_dynamic: &[CidrDecision],
        local_has_rule_sets: bool,
        shared_has_rule_sets: bool,
    ) -> Result<CompiledPolicyCandidate, PolicyError> {
        self.0
            .build_candidate_policy(
                PacketPolicy::default(),
                local_dynamic,
                shared_dynamic,
                local_has_rule_sets,
                shared_has_rule_sets,
            )
            .map_err(|e| PolicyError::new(PolicyErrorKind::Other, e.to_string()))
    }
}

/// The zero-value sing-ebpf TCBackend: every UpdatePolicy fails, never needs a rebuild.
struct DeadTc {
    local: bool,
    shared: bool,
}

impl CompiledPolicyTarget for DeadTc {
    fn name(&self) -> &str {
        "TC"
    }
    fn local(&self) -> bool {
        self.local
    }
    fn shared(&self) -> bool {
        self.shared
    }
    fn apply(&mut self, _: &CompiledPolicy) -> Result<(), PolicyError> {
        Err(PolicyError::new(PolicyErrorKind::Other, "uninitialized TC eBPF backend"))
    }
}

fn strings(ds: &[CidrDecision]) -> Vec<String> {
    ds.iter().map(|d| d.prefix.to_string()).collect()
}

fn backend_json(s: &Scope, name: &str) -> Value {
    let b = s.backends.get(name).copied().unwrap_or_default();
    json!({"known": b.known, "version": b.version})
}

fn scope_json(s: &Scope) -> Value {
    json!({
        "started": s.retry.started,
        "dirty": s.retry.dirty,
        "needs_retry": s.retry.needs_retry,
        "inconsistent": s.retry.inconsistent,
        "retry_count": s.retry.retry_count,
        "generation": s.retry.generation,
        "applied_generation": s.retry.applied_generation,
        "policy": strings(&s.policy),
        "expected_policy": strings(&s.expected_policy),
        "policy_version": s.policy_version,
        "expected_version": s.expected_version,
        "rule_sets": s.rule_sets,
        "subscribed": s.subscriptions.keys().collect::<Vec<_>>(),
        "expected_fp_zero": s.expected_fingerprint.is_none(),
        "confirmed_fp_zero": s.confirmed_fingerprint.is_none(),
        "tc": backend_json(s, "TC"),
        "cgroup": backend_json(s, "cgroup"),
        "rewrite": backend_json(s, "packet_rewrite"),
    })
}

fn rust_state(u: &PolicyUpdater, tags: &[&str]) -> Value {
    let woke = u.wait_for_wake(Some(Duration::ZERO)) == Wake::Woken;
    let inner = lock(&u.inner);
    let mut refs = BTreeMap::new();
    for tag in tags {
        let n = [&inner.local, &inner.shared]
            .iter()
            .map(|s| s.live.iter().filter(|l| l.tag == *tag && l.active()).count())
            .sum::<usize>();
        refs.insert(tag.to_string(), n);
    }
    json!({
        "local": scope_json(&inner.local),
        "shared": scope_json(&inner.shared),
        "woke": woke,
        "refs": refs,
    })
}

fn outcome_str(o: PolicyOutcome) -> &'static str {
    match o {
        PolicyOutcome::Settled => "settled",
        PolicyOutcome::Recoverable => "recoverable",
        PolicyOutcome::Unrecoverable => "unrecoverable",
    }
}

/// Drops the Go-only `expected_fp_nil` detail (counted for the report) before the comparison.
fn strip_go(mut go: Value) -> Value {
    STEPS.fetch_add(1, Ordering::Relaxed);
    match go.get("outcome").and_then(Value::as_str) {
        Some("settled") => OUTCOMES[0].fetch_add(1, Ordering::Relaxed),
        Some("recoverable") => OUTCOMES[1].fetch_add(1, Ordering::Relaxed),
        Some("unrecoverable") => OUTCOMES[2].fetch_add(1, Ordering::Relaxed),
        _ => 0,
    };
    if go["local"]["expected_fp_zero"] == json!(true) || go["shared"]["expected_fp_zero"] == json!(true) {
        OUTCOMES[3].fetch_add(1, Ordering::Relaxed);
    }
    for scope in ["local", "shared"] {
        let s = go[scope].as_object_mut().unwrap();
        let nil = s.remove("expected_fp_nil").unwrap();
        let zero = s["expected_fp_zero"].as_bool().unwrap();
        let flags: Vec<bool> = nil.as_object().unwrap().values().map(|v| v.as_bool().unwrap()).collect();
        if !zero && flags.iter().any(|f| *f) && flags.iter().any(|f| !*f) {
            MIXED_NIL_FINGERPRINTS.fetch_add(1, Ordering::Relaxed);
        }
    }
    go
}

fn run_case(oracle: &mut Oracle, cfg: &Config, steps: &[Step]) -> Result<(), TestCaseError> {
    let tags = |idx: &[usize]| idx.iter().map(|&i| TAGS[i].to_string()).collect::<Vec<_>>();
    let mut sets = serde_json::Map::new();
    let source = Source::default();
    for (i, tag) in TAGS.iter().enumerate() {
        sets.insert(tag.to_string(), json!(pool(&cfg.sets[i])));
        source.0.borrow_mut().insert(tag.to_string(), pool(&cfg.sets[i]).iter().map(|p| Prefix::must(p)).collect());
    }
    let go = oracle.call(&json!({
        "op": "new", "local": cfg.local, "shared": cfg.shared,
        "local_private": cfg.local_private, "shared_private": cfg.shared_private,
        "local_sets": tags(&cfg.local_sets), "shared_sets": tags(&cfg.shared_sets),
        "sets": sets, "tc": cfg.tc,
    }));
    prop_assert!(go.get("error").is_none(), "Go initial compile failed: {go}");

    let kind = |on| if on { DataPlaneKind::SocketAssign } else { DataPlaneKind::Disabled };
    let mut inputs = PolicyInputs {
        data_planes: DataPlanePlan { local: kind(cfg.local), shared: kind(cfg.shared), ..Default::default() },
        enable_tcp: true,
        enable_udp: true,
        shared_bypass_private: cfg.shared_private,
        ..Default::default()
    };
    inputs.local_policy.bypass_private_address = cfg.local_private;
    let builder = Candidates(inputs);
    let u = PolicyUpdater::new(cfg.local, cfg.shared, &tags(&cfg.local_sets), &tags(&cfg.shared_sets));
    let session = u.start_subscriptions();
    let plan = u.prepare_policy_plan(true, &source, &builder).expect("initial plan");
    u.commit_initial(plan);
    let mut tc = DeadTc { local: cfg.local, shared: cfg.shared };
    if cfg.tc {
        u.record_initial_backends(&[&tc]);
    }
    let rust = rust_state(&u, &TAGS);
    prop_assert_eq!(&strip_go(go), &rust, "after new {:?}", cfg);

    for (n, step) in steps.iter().enumerate() {
        let (go, rust) = match step {
            Step::Set { tag, prefixes, huge } => {
                let go =
                    oracle.call(&json!({"op": "set", "tag": TAGS[*tag], "prefixes": pool(prefixes), "huge": huge}));
                let list =
                    if *huge { huge_prefixes() } else { pool(prefixes).iter().map(|p| Prefix::must(p)).collect() };
                source.0.borrow_mut().insert(TAGS[*tag].to_string(), list);
                u.on_rule_set_updated(session, TAGS[*tag]);
                (go, rust_state(&u, &TAGS))
            }
            Step::Status => {
                let go = oracle.call(&json!({"op": "status"}));
                u.on_route_rule_status_changed(session);
                (go, rust_state(&u, &TAGS))
            }
            Step::Reconcile { retry } => {
                let go = oracle.call(&json!({"op": "reconcile", "retry": retry}));
                let (outcome, _warnings) = if cfg.tc {
                    u.reconcile(*retry, &source, &builder, &mut [&mut tc])
                } else {
                    u.reconcile(*retry, &source, &builder, &mut [])
                };
                let mut rust = rust_state(&u, &TAGS);
                rust["outcome"] = json!(outcome_str(outcome));
                (go, rust)
            }
        };
        prop_assert_eq!(&strip_go(go), &rust, "step {} {:?} of {:?} / {:?}", n, step, cfg, steps);
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// applyCompiledPolicyToBackends
// ---------------------------------------------------------------------------------------------

const TARGET_NAMES: [&str; 3] = ["TC", "cgroup", "packet_rewrite"];
const KINDS: [&str; 3] = ["", "other", "capacity"];

#[derive(Clone, Debug)]
struct TargetSpec {
    name: &'static str,
    local: bool,
    shared: bool,
    forward: &'static str,
    revert: &'static str,
    rebuild: bool,
}

struct Scripted {
    spec: TargetSpec,
    count: usize,
    calls: Rc<RefCell<Vec<String>>>,
}

fn scripted_error(kind: &str, name: &str) -> PolicyError {
    match kind {
        "capacity" => {
            PolicyError::new(PolicyErrorKind::Capacity, format!("{name} cap: eBPF policy exceeds map capacity"))
        }
        _ => PolicyError::new(PolicyErrorKind::Other, format!("boom {name}")),
    }
}

impl CompiledPolicyTarget for Scripted {
    fn name(&self) -> &str {
        self.spec.name
    }
    fn local(&self) -> bool {
        self.spec.local
    }
    fn shared(&self) -> bool {
        self.spec.shared
    }
    fn apply(&mut self, _: &CompiledPolicy) -> Result<(), PolicyError> {
        self.count += 1;
        let (kind, label) = if self.count > 1 { (self.spec.revert, "revert") } else { (self.spec.forward, "forward") };
        self.calls.borrow_mut().push(format!("{}:{label}", self.spec.name));
        if kind.is_empty() {
            Ok(())
        } else {
            Err(scripted_error(kind, self.spec.name))
        }
    }
    fn requires_rebuild(&self) -> bool {
        self.spec.rebuild
    }
}

fn targets_strategy() -> impl Strategy<Value = Vec<TargetSpec>> {
    (
        Just(TARGET_NAMES.to_vec()).prop_shuffle(),
        1..=3usize,
        proptest::collection::vec((any::<(bool, bool, bool)>(), 0..3usize, 0..3usize), 3),
    )
        .prop_map(|(names, n, specs)| {
            names
                .into_iter()
                .take(n)
                .zip(specs)
                .map(|(name, ((local, shared, rebuild), f, r))| TargetSpec {
                    name,
                    local,
                    shared,
                    forward: KINDS[f],
                    revert: KINDS[r],
                    rebuild,
                })
                .collect()
        })
}

fn run_apply(oracle: &mut Oracle, local: bool, shared: bool, specs: &[TargetSpec]) -> Result<(), TestCaseError> {
    let go = oracle.call(&json!({
        "op": "apply", "local": local, "shared": shared,
        "targets": specs.iter().map(|s| json!({
            "name": s.name, "local": s.local, "shared": s.shared,
            "forward": s.forward, "revert": s.revert, "rebuild": s.rebuild,
        })).collect::<Vec<_>>(),
    }));

    let u = PolicyUpdater::new(local, shared, &[], &[]);
    {
        let mut guard = lock(&u.inner);
        let inner = &mut *guard;
        for s in [&mut inner.local, &mut inner.shared] {
            s.policy_version = 1;
            s.expected_version = 2;
            for name in TARGET_NAMES {
                s.backends.insert(name.to_string(), BackendVersion { version: 1, known: true });
            }
        }
    }
    let calls = Rc::new(RefCell::new(Vec::new()));
    let mut scripted: Vec<Scripted> =
        specs.iter().map(|s| Scripted { spec: s.clone(), count: 0, calls: calls.clone() }).collect();
    let mut targets: Vec<&mut dyn CompiledPolicyTarget> =
        scripted.iter_mut().map(|t| t as &mut dyn CompiledPolicyTarget).collect();
    let mut warnings = Vec::new();
    let zero = CompiledPolicy::default();
    let result = u.apply_to_backends(&mut targets, &zero, &zero, (1, 1), (2, 2), &mut warnings);
    let (outcome, error) = match result {
        Ok(()) => (PolicyOutcome::Settled, String::new()),
        Err((o, e)) => (o, e.to_string()),
    };
    let mut rust = rust_state(&u, &[]);
    rust["outcome"] = json!(outcome_str(outcome));
    rust["error"] = json!(error);
    rust["calls"] = json!(*calls.borrow());
    prop_assert_eq!(&strip_go(go), &rust, "apply local={} shared={} {:?}", local, shared, specs);
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    #[test]
    fn reconcile_state_machine_matches_go(
        cfg in config_strategy(),
        steps in proptest::collection::vec(step_strategy(), 1..14),
    ) {
        let Some(oracle) = oracle() else { return Ok(()) };
        let mut oracle = oracle.lock().unwrap_or_else(|e| e.into_inner());
        run_case(&mut oracle, &cfg, &steps)?;
    }

    #[test]
    fn apply_to_backends_matches_go(
        local in any::<bool>(),
        shared in any::<bool>(),
        specs in targets_strategy(),
    ) {
        let Some(oracle) = oracle() else { return Ok(()) };
        let mut oracle = oracle.lock().unwrap_or_else(|e| e.into_inner());
        run_apply(&mut oracle, local, shared, &specs)?;
    }
}

#[test]
fn report_mixed_nil_fingerprints() {
    // informational: printed with --nocapture after the properties ran in the same process
    let n = |a: &AtomicUsize| a.load(Ordering::Relaxed);
    eprintln!(
        "goref policy update: {} compared answers; outcomes settled/recoverable/unrecoverable {}/{}/{}; \
         zero expected fingerprint in {}; P5 mixed nil/empty Go fingerprints {}",
        n(&STEPS),
        n(&OUTCOMES[0]),
        n(&OUTCOMES[1]),
        n(&OUTCOMES[2]),
        n(&OUTCOMES[3]),
        n(&MIXED_NIL_FINGERPRINTS)
    );
}
