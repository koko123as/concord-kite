//! Differential test (B1): [`BypassRuleSetScopes`] against the real per-scope bypass rule-set
//! runtime of reF1nd/sing-box @e04d310 `protocol/ebpf/inbound_policy.go` (the core NetProxy
//! ships): `startBypassRuleSets` (:78-99), `stopBypassRuleSets` (:101-106), `updateRuleSet`
//! (:179-193), `refreshDirtyRuleSets` (:147-161), `retryBypassRuleSetIfNeededLocked` (:195-199),
//! `retryLocalBypassRuleSetIfNeededLocked` (:200-202), `retryRuleSetLocked` (:203-234),
//! `refreshRuleSetsLocked` (:242-266) and `applyRuleSetPolicyToBackends` (:303-337).
//!
//! Random runs (proptest): both scopes get rule sets (tags, possibly shared between the scopes or
//! listed twice), initial destinations and backends in `policyBackends` order (local: TC, cgroup;
//! shared: TC, packet_rewrite); then start / stop, rule-set content changes and callbacks,
//! dirty refreshes, retries (both and local only), direct refreshes and `reconcile` (N1b), each with scripted
//! backend answers (every apply call takes the next result: success or an error; then
//! `RequiresRebuild` flags). After every step both sides must agree on the result, the backend
//! calls in order with the policy each got, the warnings (logger and policy limiter apart), the
//! interface-update notifications, both scopes' state (started, dirty, needsRetry, inconsistent,
//! generations, retry count, confirmed / expected policy and versions, per-backend versions),
//! the rule-set references and the published shared policy.
//!
//! The Go side is a test-only driver (`goref-b1`, built outside this repository from a sing-box
//! e04d310 checkout with three seams: `policyBackends` returns the scripted backends, the warning
//! limiter hands every message over unthrottled, `notifyTCInterfaceUpdate` is counted; the
//! repository contains no Go code). It runs no worker: the test calls `refreshDirtyRuleSets` where
//! the worker would. Registered difference not compared: the startup warning names a
//! rule-provider where Go names a rule-set (docs/port-review-policy-update.md P6); the test maps
//! the word. Second registered difference: the scope names are written kebab-case
//! (`local.bypass-rule-set`, docs/ebpf-config.md §3) where Go writes `local.bypass_rule_set`; the test
//! maps them back. Without `CK_GOREF_BIN` the test skips; `CK_GOREF_REQUIRED=1` turns a missing driver
//! into a failure.
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::rc::Rc;
use std::sync::Mutex;

use core_ebpf_config::bypass_rule_set::{BypassRuleSetHost, BypassRuleSetScopes, ScopeState};
use core_ebpf_config::policy::{CidrDecision, Decision};
use core_ebpf_config::ruleset::{BypassRuleSetState, PolicyBackend};
use core_ebpf_config::ruleset_retry::PolicyOutcome;
use core_ebpf_config::Prefix;
use proptest::prelude::*;
use serde_json::{json, Value};

struct Oracle {
    _child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Oracle {
    fn call(&mut self, op: &Value) -> Value {
        writeln!(self.stdin, "{op}").unwrap();
        self.stdin.flush().unwrap();
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap_or_else(|e| panic!("oracle answer {line:?}: {e}"))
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
            let mut child = Command::new(format!("{dir}/goref-b1"))
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .expect("start goref-b1");
            let stdin = child.stdin.take().unwrap();
            let stdout = BufReader::new(child.stdout.take().unwrap());
            Some(Mutex::new(Oracle { _child: child, stdin, stdout }))
        })
        .as_ref()
}

const POOL: [&str; 11] = [
    "10.0.0.0/8",
    "10.1.0.0/16",
    "10.0.0.0/9",
    "10.128.0.0/9",
    "192.168.1.0/24",
    "192.168.0.0/16",
    "fd00::/8",
    "2001:db8::/32",
    "0.0.0.0/0",
    "::/0",
    "10.0.0.1/32",
];
const TAGS: [&str; 3] = ["a", "b", "c"];

type Calls = Rc<RefCell<Vec<String>>>;

struct Backend {
    scope: &'static str,
    name: &'static str,
    results: Vec<String>,
    rebuild: bool,
    calls: Calls,
}

impl PolicyBackend for Backend {
    fn name(&self) -> &str {
        self.name
    }
    fn apply(&mut self, policy: &[CidrDecision]) -> Result<(), String> {
        let p: Vec<String> = policy.iter().map(|d| d.prefix.to_string()).collect();
        self.calls.borrow_mut().push(format!("{}/{} {}", self.scope, self.name, p.join(",")));
        if self.results.is_empty() {
            return Ok(());
        }
        let r = self.results.remove(0);
        if r.is_empty() {
            Ok(())
        } else {
            Err(r)
        }
    }
    fn requires_rebuild(&self) -> bool {
        self.rebuild
    }
}

struct Host {
    sets: BTreeMap<String, Vec<Prefix>>,
    refs: BTreeMap<String, i64>,
    /// registered callbacks in registration order: (tag, shared)
    callbacks: Vec<(String, bool)>,
    local: Vec<Backend>,
    shared: Vec<Backend>,
    calls: Calls,
    lines: Vec<String>,
    notify: u64,
    published: Option<Vec<String>>,
}

impl BypassRuleSetHost for Host {
    fn extract_ip_set(&mut self, tag: &str) -> Vec<Prefix> {
        self.sets.get(tag).cloned().unwrap_or_default()
    }
    fn subscribe(&mut self, shared: bool, tag: &str) {
        *self.refs.entry(tag.to_string()).or_default() += 1;
        self.callbacks.push((tag.to_string(), shared));
    }
    fn unsubscribe(&mut self, shared: bool, tag: &str) {
        *self.refs.entry(tag.to_string()).or_default() -= 1;
        if let Some(i) = self.callbacks.iter().position(|(t, s)| t == tag && *s == shared) {
            self.callbacks.remove(i);
        }
    }
    fn policy_backends(&mut self, shared: bool) -> Vec<&mut dyn PolicyBackend> {
        let list = if shared { &mut self.shared } else { &mut self.local };
        list.iter_mut().map(|b| b as &mut dyn PolicyBackend).collect()
    }
    fn publish_shared_destination_policy(&mut self, policy: &[CidrDecision]) {
        self.published = Some(policy.iter().map(|d| d.prefix.to_string()).collect());
    }
    fn warn(&mut self, line: String) {
        // P6: concord names the rule-provider the scope references
        self.lines.push(format!("W {}", line.replace("rule-provider: ", "rule-set: ")));
    }
    fn policy_warn(&mut self, line: String) {
        self.lines.push(format!("P {line}"));
    }
    fn notify_tc_interface_update(&mut self) {
        self.notify += 1;
    }
}

#[derive(Clone, Debug)]
struct Setup {
    local: Vec<usize>,
    shared: Vec<usize>,
    local_initial: Vec<usize>,
    shared_initial: Vec<usize>,
    sets: [Vec<usize>; 3],
    local_backends: (bool, bool),
    shared_backends: (bool, bool),
}

#[derive(Clone, Debug)]
enum Op {
    Start,
    Stop,
    Set { tag: usize, prefixes: Vec<usize> },
    Fire { tag: usize },
    RefreshDirty,
    Retry,
    RetryLocal,
    Refresh { shared: bool, startup: bool },
    // N1b: `reconcile(is_retry)`, the tc monitor's `UpdaterRuleSet` contract. Go: `true` is
    // `retryBypassRuleSetIfNeededLocked`, `false` the worker's `refreshDirtyRuleSets`, whose only
    // failure signal is `notifyTCInterfaceUpdate` (:157-159), read as `recoverable`.
    Reconcile { is_retry: bool },
}

/// One step: the op plus the scripted answers ("scope/name" -> results) and RequiresRebuild flags.
#[derive(Clone, Debug)]
struct Step {
    op: Op,
    script: Vec<(usize, Vec<bool>)>,
    rebuild: Vec<(usize, bool)>,
}

const BACKENDS: [(&str, &str); 4] =
    [("local", "TC"), ("local", "cgroup"), ("shared", "TC"), ("shared", "packet_rewrite")];

fn setup() -> impl Strategy<Value = Setup> {
    let tags = || prop::collection::vec(0usize..3, 0..3);
    let pre = || prop::collection::vec(0usize..POOL.len(), 0..3);
    (tags(), tags(), pre(), pre(), [pre(), pre(), pre()], any::<(bool, bool)>(), any::<(bool, bool)>()).prop_map(
        |(local, shared, local_initial, shared_initial, sets, local_backends, shared_backends)| Setup {
            local,
            shared,
            local_initial,
            shared_initial,
            sets,
            local_backends,
            shared_backends,
        },
    )
}

fn step() -> impl Strategy<Value = Step> {
    let op = prop_oneof![
        2 => Just(Op::Start),
        1 => Just(Op::Stop),
        2 => (0usize..3, prop::collection::vec(0usize..POOL.len(), 0..3)).prop_map(|(tag, prefixes)| Op::Set { tag, prefixes }),
        3 => (0usize..3).prop_map(|tag| Op::Fire { tag }),
        3 => Just(Op::RefreshDirty),
        3 => Just(Op::Retry),
        1 => Just(Op::RetryLocal),
        1 => any::<(bool, bool)>().prop_map(|(shared, startup)| Op::Refresh { shared, startup }),
        3 => any::<bool>().prop_map(|is_retry| Op::Reconcile { is_retry }),
    ];
    let script = prop::collection::vec((0usize..4, prop::collection::vec(prop::bool::weighted(0.4), 0..3)), 0..3);
    let rebuild = prop::collection::vec((0usize..4, prop::bool::weighted(0.2)), 0..2);
    (op, script, rebuild).prop_map(|(op, script, rebuild)| Step { op, script, rebuild })
}

fn pfx(i: &[usize]) -> Vec<String> {
    i.iter().map(|&i| POOL[i].to_string()).collect()
}

fn decisions(i: &[usize]) -> Vec<CidrDecision> {
    i.iter().map(|&i| CidrDecision::new(POOL[i].parse().unwrap(), Decision::PASS)).collect()
}

fn names(i: &[usize]) -> Vec<String> {
    i.iter().map(|&i| TAGS[i].to_string()).collect()
}

fn outcome(o: PolicyOutcome) -> Value {
    json!(match o {
        PolicyOutcome::Settled => "settled",
        PolicyOutcome::Recoverable => "recoverable",
        PolicyOutcome::Unrecoverable => "unrecoverable",
    })
}

fn strings(ds: &[CidrDecision]) -> Vec<String> {
    ds.iter().map(|d| d.prefix.to_string()).collect()
}

fn scope_json(s: &ScopeState) -> Value {
    let p: &BypassRuleSetState = &s.policy;
    let backends: serde_json::Map<String, Value> = p
        .backends
        .iter()
        .filter(|(_, v)| v.known || v.version != 0)
        .map(|(k, v)| (k.clone(), json!([v.version, v.known])))
        .collect();
    json!({
        "started": s.started, "dirty": s.dirty, "needs_retry": s.needs_retry, "inconsistent": p.inconsistent,
        "generation": s.generation, "applied_generation": s.applied_generation, "retry_count": s.retry_count,
        "policy": strings(&p.policy), "policy_version": p.policy_version,
        "expected": strings(&p.expected_policy), "expected_version": p.expected_version,
        "backends": backends,
    })
}

fn nullable(v: Vec<String>) -> Value {
    if v.is_empty() {
        Value::Null
    } else {
        json!(v)
    }
}

fn run(setup: &Setup, steps: &[Step]) -> Result<(), TestCaseError> {
    let Some(oracle) = oracle() else { return Ok(()) };
    let mut go = oracle.lock().unwrap_or_else(|e| e.into_inner());
    let calls: Calls = Rc::default();
    let backend = |scope: &'static str, name: &'static str| Backend {
        scope,
        name,
        results: Vec::new(),
        rebuild: false,
        calls: calls.clone(),
    };
    let mut local = Vec::new();
    let mut shared = Vec::new();
    let mut go_backends = json!({"local": [], "shared": []});
    if setup.local_backends.0 {
        local.push(backend("local", "TC"));
    }
    if setup.local_backends.1 {
        local.push(backend("local", "cgroup"));
    }
    if setup.shared_backends.0 {
        shared.push(backend("shared", "TC"));
    }
    if setup.shared_backends.1 {
        shared.push(backend("shared", "packet_rewrite"));
    }
    go_backends["local"] = json!(local.iter().map(|b| b.name).collect::<Vec<_>>());
    go_backends["shared"] = json!(shared.iter().map(|b| b.name).collect::<Vec<_>>());
    let mut sets = BTreeMap::new();
    let mut go_sets = serde_json::Map::new();
    for (i, s) in setup.sets.iter().enumerate() {
        sets.insert(TAGS[i].to_string(), s.iter().map(|&p| POOL[p].parse().unwrap()).collect::<Vec<Prefix>>());
        go_sets.insert(TAGS[i].to_string(), json!(pfx(s)));
    }
    let mut host = Host {
        sets,
        refs: TAGS.iter().map(|t| (t.to_string(), 0)).collect(),
        callbacks: Vec::new(),
        local,
        shared,
        calls: calls.clone(),
        lines: Vec::new(),
        notify: 0,
        published: None,
    };
    let scope = |tags: &[usize], initial: &[usize]| ScopeState {
        rule_sets: names(tags),
        initial: decisions(initial),
        ..Default::default()
    };
    let mut scopes = BypassRuleSetScopes::new(
        scope(&setup.local, &setup.local_initial),
        scope(&setup.shared, &setup.shared_initial),
    );
    go.call(&json!({
        "op": "init", "local": names(&setup.local), "shared": names(&setup.shared),
        "local_initial": pfx(&setup.local_initial), "shared_initial": pfx(&setup.shared_initial),
        "sets": go_sets, "backends": go_backends,
    }));

    for (n, s) in steps.iter().enumerate() {
        host.calls.borrow_mut().clear();
        host.lines.clear();
        host.notify = 0;
        let mut go_script = serde_json::Map::new();
        for (b, results) in &s.script {
            let (scope, name) = BACKENDS[*b];
            let r: Vec<String> =
                results.iter().map(|fail| if *fail { "apply failed".into() } else { String::new() }).collect();
            let list = if scope == "shared" { &mut host.shared } else { &mut host.local };
            for be in list.iter_mut().filter(|be| be.name == name) {
                be.results = r.clone();
            }
            go_script.insert(format!("{scope}/{name}"), json!(r));
        }
        let mut go_rebuild = serde_json::Map::new();
        for (b, v) in &s.rebuild {
            let (scope, name) = BACKENDS[*b];
            let list = if scope == "shared" { &mut host.shared } else { &mut host.local };
            for be in list.iter_mut().filter(|be| be.name == name) {
                be.rebuild = *v;
            }
            go_rebuild.insert(format!("{scope}/{name}"), json!(v));
        }
        let mut req = json!({"script": go_script, "rebuild": go_rebuild});
        let res = match &s.op {
            Op::Start => {
                req["op"] = json!("start");
                scopes.start(&mut host).err().map_or(Value::Null, |e| json!(e.to_string()))
            }
            Op::Stop => {
                req["op"] = json!("stop");
                scopes.stop(&mut host);
                Value::Null
            }
            Op::Set { tag, prefixes } => {
                req["op"] = json!("set");
                req["tag"] = json!(TAGS[*tag]);
                req["prefixes"] = json!(pfx(prefixes));
                host.sets.insert(TAGS[*tag].to_string(), prefixes.iter().map(|&p| POOL[p].parse().unwrap()).collect());
                Value::Null
            }
            Op::Fire { tag } => {
                req["op"] = json!("fire");
                req["tag"] = json!(TAGS[*tag]);
                let fired: Vec<bool> =
                    host.callbacks.iter().filter(|(t, _)| t == TAGS[*tag]).map(|(_, shared)| *shared).collect();
                for shared in fired {
                    scopes.update_rule_set(shared);
                }
                Value::Null
            }
            Op::RefreshDirty => {
                req["op"] = json!("refresh_dirty");
                scopes.refresh_dirty(&mut host);
                Value::Null
            }
            Op::Retry => {
                req["op"] = json!("retry");
                outcome(scopes.retry_if_needed(&mut host))
            }
            Op::RetryLocal => {
                req["op"] = json!("retry_local");
                outcome(scopes.retry_local_if_needed(&mut host))
            }
            Op::Refresh { shared, startup } => {
                req["op"] = json!("refresh");
                req["shared_scope"] = json!(shared);
                req["startup"] = json!(startup);
                scopes.refresh(*shared, *startup, &mut host).err().map_or(Value::Null, |e| json!(e.to_string()))
            }
            Op::Reconcile { is_retry } => {
                req["op"] = json!("reconcile");
                req["is_retry"] = json!(is_retry);
                outcome(scopes.reconcile(*is_retry, &mut host))
            }
        };
        let theirs = go.call(&req);
        let ours = json!({
            "res": res,
            "calls": nullable(host.calls.borrow().clone()),
            "lines": nullable(host.lines.clone()),
            "notify": host.notify,
            "state": {
                "local": scope_json(&scopes.local),
                "shared": scope_json(&scopes.shared),
                "refs": host.refs,
                "published": host.published.clone(),
            },
        });
        // N4: kite names the scope field kebab-case (`local.bypass-rule-set`), Go snake_case
        let ours: Value =
            serde_json::from_str(&ours.to_string().replace(".bypass-rule-set", ".bypass_rule_set")).unwrap();
        prop_assert_eq!(&ours, &theirs, "step {} {:?}\nsetup {:?}\nsteps {:?}", n, s, setup, steps);
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    #[test]
    fn bypass_rule_sets_match_go(setup in setup(), steps in prop::collection::vec(step(), 1..14)) {
        run(&setup, &steps)?;
    }
}
