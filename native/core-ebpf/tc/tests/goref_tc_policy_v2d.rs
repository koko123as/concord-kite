//! Differential test (V2-d): TC destination decision updates (`policy::update_destination_decisions`,
//! W1–W8 of docs/next-gaps/07-w3-behaviour-list.md) against sing-ebpf @57b271b
//! `(*TCBackend).UpdateLocalDestinationDecisions` / `UpdateSharedDestinationDecisions` /
//! `updateDestinationCIDRPolicy` (internal/core/tc.go:1089-1196, decision.go:11-26,
//! policy_runtime.go:158-190).
//!
//! The Go side is a test-only driver (`goref-tc-policy-v2d.test`, `GOREF_DRIVER=1`, test
//! `TestGorefV2dDriver`) built outside this repository from a sing-ebpf 57b271b copy (the
//! repository contains no Go code). It runs the real backend method over real kernel LPM tries
//! and a real control array map, so it needs root. Faults are the kernel's own: a trie created
//! with a small `max_entries` (an insert past it fails with ENOSPC) and a frozen control map
//! (writes fail with EPERM). The Rust side runs the same sequence over in-memory tries with the
//! same capacity rule and a control writer that fails with EPERM.
//!
//! Compared after every update: error or not, the error text, `changed`, usable / rebuild
//! required, control `enabled` and `flags`, the in-memory record of both scopes, and the content
//! of all four tries. Not covered: a failed rollback (W8 invalidate path; real maps cannot be
//! made to fail the put-back), the LPM refusal, and the 256-entry capacity error.
//!
//! Without `CK_GOREF_BIN` the test skips; `CK_GOREF_REQUIRED=1` makes a missing driver fail.
//! `CK_V2D_CASES` sets the number of cases (default 256).
use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use core_ebpf_abi::tc::{TcBypassPolicy, TcControl};
use core_ebpf_config::policy::{CidrDecision, Decision, DualStackCidrPrefixes};
use core_ebpf_config::prefix::Prefix;
use core_ebpf_config::ruleset::{PrefixMapError, PrefixSetMap};
use core_ebpf_tc::control::{ControlWriter, TcControlState};
use core_ebpf_tc::error::KernelError;
use core_ebpf_tc::policy::{update_destination_decisions, BypassTries, DestinationScope};
use proptest::prelude::*;
use serde_json::{json, Value};

struct Driver {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Driver {
    fn start(dir: &str) -> Self {
        let mut child = Command::new(format!("{dir}/goref-tc-policy-v2d.test"))
            .args(["-test.run", "^TestGorefV2dDriver$"])
            .env("GOREF_DRIVER", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("start goref-tc-policy-v2d");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self { child, stdin, stdout }
    }

    fn call(&mut self, op: &Value) -> Value {
        writeln!(self.stdin, "{op}").unwrap();
        self.stdin.flush().unwrap();
        loop {
            let mut line = String::new();
            assert!(self.stdout.read_line(&mut line).unwrap() > 0, "goref-tc-policy-v2d exited");
            if let Some(answer) = line.strip_prefix("GOREF ") {
                return serde_json::from_str(answer).unwrap();
            }
        }
    }
}

impl Drop for Driver {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// An LPM trie with the kernel's rules: BPF_NOEXIST on a present key is EEXIST, an insert of a
/// new key into a full trie is ENOSPC, deleting an absent key is ENOENT.
struct Trie {
    set: BTreeSet<Prefix>,
    cap: usize,
}

impl PrefixSetMap for Trie {
    fn capacity(&self) -> u32 {
        // Known difference V2d-1 (review §130): with a non-zero capacity the Rust
        // `replace_cidr_policy_map_with_capacity` deletes removals before the additions when
        // `current + additions` exceeds it; sing-ebpf 57b271b `replaceCIDRPolicyMap`
        // (policy_runtime.go:192-244) always inserts first and fails with ENOSPC. Set
        // `CK_V2D_CAPACITY=1` to report the capacity and see the difference.
        if std::env::var("CK_V2D_CAPACITY").as_deref() == Ok("1") {
            self.cap as u32
        } else {
            0
        }
    }
    fn insert(&mut self, p: &Prefix, no_exist: bool) -> Result<(), PrefixMapError> {
        if self.set.contains(p) {
            return if no_exist { Err(PrefixMapError::Exist) } else { Ok(()) };
        }
        if self.set.len() >= self.cap {
            return Err(PrefixMapError::Other("no space left on device".into()));
        }
        self.set.insert(*p);
        Ok(())
    }
    fn delete(&mut self, p: &Prefix) -> Result<(), PrefixMapError> {
        if self.set.remove(p) {
            Ok(())
        } else {
            Err(PrefixMapError::NotExist)
        }
    }
}

#[derive(Default)]
struct Writer {
    fail: bool,
}

impl ControlWriter for Writer {
    fn write_bypass_policy(&mut self, _: &TcBypassPolicy) -> Result<(), KernelError> {
        self.fail.then(|| KernelError::errno(libc::EPERM)).map_or(Ok(()), Err)
    }
    fn write_control(&mut self, _: &TcControl) -> Result<(), KernelError> {
        self.fail.then(|| KernelError::errno(libc::EPERM)).map_or(Ok(()), Err)
    }
}

const PREFIXES: [&str; 9] = [
    "10.0.0.0/8",
    "10.1.0.0/16",
    "11.0.0.0/8",
    "192.0.2.0/24",
    "192.0.3.0/24",
    "198.18.0.0/15",
    "2001:db8::/32",
    "2001:db9::/32",
    "fc00::/7",
];

#[derive(Clone, Debug)]
struct Update {
    shared: bool,
    decisions: Vec<(usize, u8)>,
    fail_control: bool,
}

#[derive(Clone, Debug)]
struct Case {
    caps: [u32; 4],
    flags: u32,
    updates: Vec<Update>,
}

fn case() -> impl Strategy<Value = Case> {
    let cap = prop_oneof![6 => Just(0u32), 4 => 1u32..4];
    let update = (
        any::<bool>(),
        prop::collection::vec(
            (0usize..PREFIXES.len(), prop_oneof![20 => Just(0u8), 1 => Just(1u8), 1 => Just(7u8)]),
            0..6,
        ),
        prop::bool::weighted(0.15),
    )
        .prop_map(|(shared, decisions, fail_control)| Update { shared, decisions, fail_control });
    ([cap.clone(), cap.clone(), cap.clone(), cap], any::<u32>(), prop::collection::vec(update, 1..8))
        .prop_map(|(caps, flags, updates)| Case { caps, flags, updates })
}

fn list(p: &[Prefix]) -> Value {
    json!(p.iter().map(|p| p.to_string()).collect::<Vec<_>>())
}

fn dump(t: &Trie) -> Value {
    let mut l: Vec<String> = t.set.iter().map(|p| p.to_string()).collect();
    l.sort();
    json!(l)
}

fn ok(_: &str, _: usize) -> Result<(), String> {
    Ok(())
}

fn run(go: &mut Driver, c: &Case) -> Result<(), TestCaseError> {
    go.call(&json!({"op": "init", "Caps": c.caps, "Flags": c.flags}));
    let cap = |i: usize| if c.caps[i] == 0 { 256 } else { c.caps[i] as usize };
    let mut tries: Vec<Trie> = (0..4).map(|i| Trie { set: BTreeSet::new(), cap: cap(i) }).collect();
    let mut local = DualStackCidrPrefixes::default();
    let mut shared = DualStackCidrPrefixes::default();
    let mut state = TcControlState::new(
        TcControl { enabled: 1, flags: c.flags, ..Default::default() },
        TcBypassPolicy::default(),
        false,
    );
    // the driver's backend has no pending bypass mark policy (its load published it)
    state.publish(&mut Writer::default()).unwrap();
    for (step, u) in c.updates.iter().enumerate() {
        let theirs = go.call(&json!({
            "op": "update", "Shared": u.shared, "fail_control": u.fail_control,
            "Decisions": u.decisions.iter().map(|&(p, a)| json!({"Prefix": PREFIXES[p], "Action": a})).collect::<Vec<_>>(),
        }));
        let decisions: Vec<CidrDecision> = u
            .decisions
            .iter()
            .map(|&(p, a)| CidrDecision {
                prefix: PREFIXES[p].parse().unwrap(),
                action: Decision(a),
                echo_reply: false,
            })
            .collect();
        let mut writer = Writer { fail: u.fail_control };
        let (lo, hi) = tries.split_at_mut(2);
        let (pair, current, which) = if u.shared {
            (hi, &mut shared, DestinationScope::Shared)
        } else {
            (lo, &mut local, DestinationScope::Local)
        };
        let (t4, t6) = pair.split_at_mut(1);
        let r = update_destination_decisions(
            &mut state,
            &mut writer,
            BypassTries { ipv4: &mut t4[0], ipv6: &mut t6[0] },
            current,
            &decisions,
            which,
            &ok,
        );
        let ctx = format!("step {step} of {c:?}\ngo: {theirs}\nrust: {r:?}");
        prop_assert_eq!(json!(r.is_err()), theirs["err"].clone(), "err at {}", ctx);
        match &r {
            Ok(changed) => prop_assert_eq!(json!(changed), theirs["changed"].clone(), "changed at {}", ctx),
            Err(e) => prop_assert_eq!(json!(e.message), theirs["msg"].clone(), "msg at {}", ctx),
        }
        prop_assert_eq!(json!(state.require_usable().is_ok()), theirs["usable"].clone(), "usable at {}", ctx);
        prop_assert_eq!(json!(state.requires_rebuild()), theirs["rebuild"].clone(), "rebuild at {}", ctx);
        prop_assert_eq!(json!(state.flags()), theirs["flags"].clone(), "flags at {}", ctx);
        prop_assert_eq!(json!(state.control().enabled), theirs["enabled"].clone(), "enabled at {}", ctx);
        let record = json!({
            "local4": list(&local.ipv4), "local6": list(&local.ipv6),
            "shared4": list(&shared.ipv4), "shared6": list(&shared.ipv6),
        });
        prop_assert_eq!(record, theirs["record"].clone(), "record at {}", ctx);
        let maps = json!({
            "tc_local_bypass_ipv4": dump(&tries[0]), "tc_local_bypass_ipv6": dump(&tries[1]),
            "tc_shared_bypass_ipv4": dump(&tries[2]), "tc_shared_bypass_ipv6": dump(&tries[3]),
        });
        prop_assert_eq!(maps, theirs["maps"].clone(), "maps at {}", ctx);
    }
    Ok(())
}

#[test]
fn destination_decisions_match_sing_ebpf() {
    let Ok(dir) = std::env::var("CK_GOREF_BIN") else {
        assert!(
            std::env::var("CK_GOREF_REQUIRED").as_deref() != Ok("1"),
            "CK_GOREF_REQUIRED=1 but CK_GOREF_BIN is unset"
        );
        eprintln!("skipped: CK_GOREF_BIN unset");
        return;
    };
    let cases = std::env::var("CK_V2D_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(256);
    let go = std::cell::RefCell::new(Driver::start(&dir));
    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig {
        cases,
        failure_persistence: None,
        ..Default::default()
    });
    runner.run(&case(), |c| run(&mut go.borrow_mut(), &c)).unwrap();
}
