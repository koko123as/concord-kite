//! Differential test: [`LifetimeLru`] against sing `contrab/freelru` as sing-box
//! `protocol/ebpf/udp_nat.go:100-126` configures it (capacity, `SetLifetime`, `SetHealthCheck`,
//! `SetOnEvict`). Random operation sequences (proptest) go to both; every call's result, the
//! entries it evicted, `Len()` and `Metrics().Evictions` must match.
//!
//! The Go side is a test-only driver (`lru/main.go`, Go reference drivers are maintained outside
//! this repository and built from an external sing-box checkout; the repository contains no Go
//! code). Without `CK_GOREF_BIN` the test skips; `CK_GOREF_REQUIRED=1` turns a missing driver into
//! a failure.
use std::collections::HashSet;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use core_ebpf_udp_nat::lru::{millis, LifetimeLru};
use proptest::prelude::*;
use serde_json::{json, Value};

const T0: i64 = 1_000_000;
const CAP: usize = 4;
const LIFE_MS: u64 = 100;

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
            let mut child = Command::new(format!("{dir}/goref-lru"))
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .expect("start goref-lru");
            let stdin = child.stdin.take().unwrap();
            let stdout = BufReader::new(child.stdout.take().unwrap());
            Some(Mutex::new(Oracle { _child: child, stdin, stdout }))
        })
        .as_ref()
}

#[derive(Clone, Debug)]
enum Op {
    Get { key: u32, create: bool },
    Update { key: u32, pick: u8, life: u64 },
    Peek { key: u32 },
    Remove { key: u32 },
    Purge,
    Close { pick: u8 },
    Advance { ms: u64 },
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        6 => (0u32..6, prop::bool::weighted(0.9)).prop_map(|(key, create)| Op::Get { key, create }),
        2 => (0u32..6, any::<u8>(), prop_oneof![Just(0u64), Just(50), Just(100), Just(200)])
            .prop_map(|(key, pick, life)| Op::Update { key, pick, life }),
        2 => (0u32..6).prop_map(|key| Op::Peek { key }),
        1 => (0u32..6).prop_map(|key| Op::Remove { key }),
        1 => Just(Op::Purge),
        1 => any::<u8>().prop_map(|pick| Op::Close { pick }),
        3 => prop_oneof![Just(0u64), Just(1), Just(49), Just(50), Just(99), Just(100), Just(101), 0u64..150]
            .prop_map(|ms| Op::Advance { ms }),
    ]
}

fn run(ops: &[Op]) -> Result<(), TestCaseError> {
    let Some(oracle) = oracle() else { return Ok(()) };
    let mut go = oracle.lock().unwrap_or_else(|e| e.into_inner());
    go.call(&json!({"op": "init", "cap": CAP, "life": LIFE_MS}));

    let base = Instant::now();
    let mut now_ms: u64 = 0;
    let mut lru: LifetimeLru<u32, u32> = LifetimeLru::new(CAP, Duration::from_millis(LIFE_MS));
    let mut closed: HashSet<u32> = HashSet::new();
    let mut vals: Vec<u32> = Vec::new();
    let mut next_val = 1u32;
    let pick = |vals: &Vec<u32>, p: u8| if vals.is_empty() { 0 } else { vals[p as usize % vals.len()] };

    for (step, o) in ops.iter().enumerate() {
        let now = base + Duration::from_millis(now_ms);
        let mut removed = Vec::new();
        let mut mine = json!({});
        let req = match o {
            Op::Get { key, create } => {
                let val = next_val;
                next_val += 1;
                let r = lru.get_and_refresh_or_add(
                    *key,
                    now,
                    |v| !closed.contains(v),
                    || create.then_some(val),
                    &mut removed,
                );
                if let Some((v, false)) = r {
                    vals.push(v);
                }
                mine = match r {
                    Some((v, updated)) => json!({"val": v, "updated": updated, "ok": true}),
                    // Go returns the declined constructor's value too; only `ok` means anything
                    None => json!({"ok": false}),
                };
                json!({"op": "get", "key": key, "val": val, "create": create})
            }
            Op::Update { key, pick: p, life } => {
                let val = pick(&vals, *p);
                let ok = lru.update_lifetime(key, |v| *v == val, Duration::from_millis(*life), now, &mut removed);
                mine["ok"] = json!(ok);
                json!({"op": "update", "key": key, "val": val, "life": life})
            }
            Op::Peek { key } => {
                let r = lru.peek_with_lifetime(key, now, |v| !closed.contains(v), &mut removed);
                mine = match r {
                    Some((v, e)) => {
                        // freelru's raw expiry on the same millisecond clock (0 = never)
                        let expire = if e == 0 { 0 } else { T0 + (e - millis(base)) };
                        json!({"val": v, "ok": true, "expire": expire})
                    }
                    None => json!({"val": 0, "ok": false, "expire": 0}),
                };
                json!({"op": "peek", "key": key})
            }
            Op::Remove { key } => {
                // Go's return value is not compared: udp_nat.go ignores every Remove result
                // (port-review-udp-nat.md U4)
                if let Some(r) = lru.remove(key) {
                    removed.push(r);
                }
                json!({"op": "remove", "key": key})
            }
            Op::Purge => {
                removed = lru.purge();
                json!({"op": "purge"})
            }
            Op::Close { pick: p } => {
                let val = pick(&vals, *p);
                closed.insert(val);
                json!({"op": "close", "val": val})
            }
            Op::Advance { ms } => {
                now_ms += ms;
                json!({"op": "advance", "ms": ms})
            }
        };
        let theirs = go.call(&req);
        let mut evicted: Vec<[u32; 2]> = removed.iter().map(|(k, v, _)| [*k, *v]).collect();
        evicted.sort();
        let ctx = format!("step {step} {o:?}\nops {ops:?}");
        prop_assert_eq!(&json!(evicted), &theirs["evicted"], "evicted at {}", ctx);
        prop_assert_eq!(json!(lru.len()), theirs["len"].clone(), "len at {}", ctx);
        prop_assert_eq!(json!(lru.metrics().evictions), theirs["evictions"].clone(), "evictions at {}", ctx);
        if let Some(m) = mine.as_object() {
            for (k, v) in m {
                prop_assert_eq!(v, &theirs[k], "{} at {}", k, ctx);
            }
        }
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, failure_persistence: None, ..ProptestConfig::default() })]
    #[test]
    fn lru_matches_freelru(ops in prop::collection::vec(op(), 1..60)) {
        run(&ops)?;
    }
}
