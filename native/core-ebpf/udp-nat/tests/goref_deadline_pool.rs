//! Differential test: [`DeadlinePool`] against sing-ebpf `runtime/deadline_pool.go`
//! (reF1nd/sing-ebpf @ c897f17), the store behind the UDP reply socket pool. Random operation
//! sequences (proptest) of acquire (with or without a failing create), release, time steps,
//! sweeps, reset and close go to both; every call's result, which value a lease holds, whether
//! create ran, which values were closed, the next sweep deadline and the snapshot (count, peak,
//! evicted, capacity_rejected) must match after every step.
//!
//! Both sides run on a fake nanosecond clock. Each acquire first advances it by 1ns on both sides
//! so no two uses share a `lastUsed`: on a tie Go's eviction picks by heap/shard order and the
//! Rust port by hash order (port-review-udp-nat-2.md DP-T, not compared).
//!
//! The Go side is a test-only driver (`deadlinepool/main.go`, Go reference drivers are maintained
//! outside this repository and built from an external sing-ebpf checkout; the repository contains
//! no Go code). Without `CK_GOREF_BIN` the test skips; `CK_GOREF_REQUIRED=1` turns a missing driver
//! into a failure.
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use core_ebpf_udp_nat::deadline_pool::{Config, DeadlinePool, Lease, PoolError};
use proptest::prelude::*;
use serde_json::{json, Value};

const T0: i64 = 1_000_000_000;
const SHARDS: usize = 4;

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
            let mut child = Command::new(format!("{dir}/goref-deadline-pool"))
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .expect("start goref-deadline-pool");
            let stdin = child.stdin.take().unwrap();
            let stdout = BufReader::new(child.stdout.take().unwrap());
            Some(Mutex::new(Oracle { _child: child, stdin, stdout }))
        })
        .as_ref()
}

#[derive(Clone, Debug)]
enum Op {
    Acquire { key: u32, fail: bool },
    Release { lease: u8 },
    Advance { ns: i64 },
    Sweep,
    Reset,
    Close,
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        8 => (0u32..7, prop::bool::weighted(0.1)).prop_map(|(key, fail)| Op::Acquire { key, fail }),
        5 => any::<u8>().prop_map(|lease| Op::Release { lease }),
        4 => prop_oneof![Just(0i64), Just(1), Just(9), Just(10), Just(99), Just(100), Just(101), 0i64..250]
            .prop_map(|ns| Op::Advance { ns }),
        4 => Just(Op::Sweep),
        1 => Just(Op::Reset),
        1 => prop::bool::weighted(0.3).prop_filter_map("rare close", |c| c.then_some(Op::Close)),
    ]
}

#[derive(Clone, Debug)]
struct Setup {
    capacity: i64,
    idle: i64,
    retry: i64,
}

fn setup() -> impl Strategy<Value = Setup> {
    (1i64..5, prop_oneof![Just(100i64), Just(37)], prop_oneof![Just(0i64), Just(10), Just(100), Just(500)])
        .prop_map(|(capacity, idle, retry)| Setup { capacity, idle, retry })
}

fn run(setup: &Setup, ops: &[Op]) -> Result<(), TestCaseError> {
    let Some(oracle) = oracle() else { return Ok(()) };
    let mut go = oracle.lock().unwrap_or_else(|e| e.into_inner());
    go.call(&json!({"op": "init", "cap": setup.capacity, "shards": SHARDS, "idle": setup.idle, "retry": setup.retry}));

    let now = Arc::new(AtomicI64::new(T0));
    let closed: Arc<Mutex<Vec<u32>>> = Arc::new(Mutex::new(Vec::new()));
    let c = closed.clone();
    let n = now.clone();
    let pool: DeadlinePool<u32, u32> = DeadlinePool::with_clock(
        Config {
            capacity: setup.capacity,
            shards: SHARDS,
            idle_timeout: Duration::from_nanos(setup.idle as u64),
            in_use_retry: Duration::from_nanos(setup.retry as u64),
            shard: Some(Box::new(|k: &u32, shards| *k as usize % shards)),
            close: Some(Box::new(move |v: &u32| c.lock().unwrap().push(*v))),
        },
        Box::new(move || n.load(Ordering::SeqCst)),
    );
    let mut leases: Vec<Lease<u32, u32>> = Vec::new();
    let mut next_val = 1u32;

    for (step, o) in ops.iter().enumerate() {
        let mut mine = json!({"created": false, "val": 0, "next": null});
        let req = match o {
            Op::Acquire { key, fail } => {
                // the 1ns tick that keeps lastUsed values distinct (module docs)
                now.fetch_add(1, Ordering::SeqCst);
                go.call(&json!({"op": "advance", "ns": 1}));
                let val = next_val;
                next_val += 1;
                let mut created = false;
                let r = pool.acquire(key, |_| {
                    created = true;
                    if *fail {
                        Err("create failed")
                    } else {
                        Ok(val)
                    }
                });
                mine["created"] = json!(created);
                mine["res"] = json!(match r {
                    Ok(l) => {
                        mine["val"] = json!(**l.value());
                        leases.push(l);
                        "ok"
                    }
                    Err(PoolError::Capacity) => "capacity",
                    Err(PoolError::Closed) => "closed",
                    Err(PoolError::Create(_)) => "create",
                });
                json!({"op": "acquire", "key": key, "val": val, "fail": fail})
            }
            Op::Release { lease } => {
                if !leases.is_empty() {
                    let i = *lease as usize % leases.len();
                    leases[i].release();
                }
                json!({"op": "release", "lease": lease})
            }
            Op::Advance { ns } => {
                now.fetch_add(*ns, Ordering::SeqCst);
                json!({"op": "advance", "ns": ns})
            }
            Op::Sweep => {
                mine["next"] = json!(pool.sweep_idle_at_nanos(now.load(Ordering::SeqCst)));
                json!({"op": "sweep"})
            }
            Op::Reset => {
                pool.reset();
                json!({"op": "reset"})
            }
            Op::Close => {
                pool.close();
                json!({"op": "close"})
            }
        };
        let theirs = go.call(&req);
        let mut gone = std::mem::take(&mut *closed.lock().unwrap());
        gone.sort();
        let s = pool.snapshot();
        let ctx = format!("step {step} {o:?}\nsetup {setup:?}\nops {ops:?}");
        prop_assert_eq!(&json!(gone), &theirs["closed"], "closed at {}", ctx);
        prop_assert_eq!(
            json!([s.count, s.peak, s.evicted, s.capacity_rejected]),
            json!([theirs["count"], theirs["peak"], theirs["evicted"], theirs["rejected"]]),
            "snapshot at {}",
            ctx
        );
        for (k, v) in mine.as_object().unwrap() {
            prop_assert_eq!(v, &theirs[k], "{} at {}", k, ctx);
        }
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, failure_persistence: None, ..ProptestConfig::default() })]
    #[test]
    fn deadline_pool_matches_go(setup in setup(), ops in prop::collection::vec(op(), 1..80)) {
        run(&setup, &ops)?;
    }
}
