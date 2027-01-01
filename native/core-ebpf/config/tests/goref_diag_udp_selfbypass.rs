//! Differential test (verify r19, B1d N1-N8 @bc509e6): the `GET /ebpf` JSON of the `udp`
//! (session count, NAT, reply sockets) and `self_bypass` blocks and the `self.` selections against
//! reF1nd/sing-box @e04d310: `adapter/ebpf.go:72-157, :311-358` (JSON shape and tags),
//! `protocol/ebpf/diagnostics_model.go:68-92` (`addUDPNATDiagnostics`) and
//! `protocol/ebpf/diagnostics_snapshot.go:69-99, :326, :328, :376, :472-484`.
//!
//! The Rust side builds the blocks the way `core-ebpf-ext` `diagnostics_snapshot.rs`
//! (`build_snapshot`, `self_bypass_diagnostics`, `append_backend_selections`) does: with no
//! self-bypass registry (or the local path disabled) `d.self_bypass` stays
//! `EbpfSelfBypassDiagnostics::default()`; otherwise every field is copied. The ext crate is not
//! a dependency of this crate, so the copy is restated here field for field.
//!
//! The Go side is a test-only driver (`goref-diag-udp-selfbypass`, built outside this repository
//! with the upstream types and the snapshot lines above copied verbatim; the repository contains
//! no Go code). `reclaim_last_at` is compared in UTC (the driver calls `.UTC()`; upstream
//! `time.Unix` uses the process's local zone, a registered difference of `Timestamp`).
//! Without `CK_GOREF_BIN` the test skips; `CK_GOREF_REQUIRED=1` turns a missing driver into a
//! failure.
//!
//! verify r19 D1 (fixed on wip/feat/r19-d1-null): with no registry, Go leaves
//! `SelfBypass.FallbackAttempts` nil and marshals `"fallback_attempts": null`, with a registry it
//! is always made (`[]` when empty) (diagnostics_snapshot.go:70-72, :82; diagnostics_model.go:94-100;
//! adapter/ebpf.go:139). Rust now keeps the two apart with `Option<Vec<_>>`.
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Mutex;

use core_ebpf_config::runtime_diagnostics::{
    EbpfBackendSelection, EbpfSelfBypassDiagnostics, EbpfSelfBypassFallbackAttempt, EbpfUdpNatDiagnostics,
    EbpfUdpReplySocketDiagnostics, Timestamp,
};
use proptest::prelude::*;
use serde_json::{json, Value};

struct Oracle {
    _child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Oracle {
    fn call(&mut self, input: &Value) -> Value {
        writeln!(self.stdin, "{input}").unwrap();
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
            let mut child = Command::new(format!("{dir}/goref-diag-udp-selfbypass"))
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .expect("start goref-diag-udp-selfbypass");
            let stdin = child.stdin.take().unwrap();
            let stdout = BufReader::new(child.stdout.take().unwrap());
            Some(Mutex::new(Oracle { _child: child, stdin, stdout }))
        })
        .as_ref()
}

#[derive(Debug, Clone)]
struct Attempt([String; 4]);

#[derive(Debug, Clone)]
struct Selection {
    strings: [String; 5],
    verified: bool,
    attempts: Vec<Attempt>,
}

#[derive(Debug, Clone)]
struct Registry {
    selections: BTreeMap<String, Selection>,
    backends: [String; 7],
    attempts: Vec<Attempt>,
    counters: [u64; 5],
    reclaim_last_at: i64,
}

#[derive(Debug, Clone)]
struct Case {
    local_enabled: bool,
    registry: Option<Registry>,
    session_count: i64,
    nat: [u64; 23],
    reply: [i64; 4],
}

fn word() -> impl Strategy<Value = String> {
    prop_oneof![Just(String::new()), "[a-z_]{1,6}"]
}

fn attempt() -> impl Strategy<Value = Attempt> {
    [word(), word(), word(), word()].prop_map(Attempt)
}

fn registry() -> impl Strategy<Value = Registry> {
    (
        proptest::collection::btree_map(
            "[a-z]{1,5}",
            ([word(), word(), word(), word(), word()], any::<bool>(), proptest::collection::vec(attempt(), 0..3))
                .prop_map(|(strings, verified, attempts)| Selection { strings, verified, attempts }),
            0..3,
        ),
        [word(), word(), word(), word(), word(), word(), word()],
        proptest::collection::vec(attempt(), 0..3),
        [0..1000u64, 0..1000u64, 0..1000u64, 0..1000u64, 0..1000u64],
        prop_oneof![Just(0i64), 1i64..4_000_000_000_000_000_000],
    )
        .prop_map(|(selections, backends, attempts, counters, reclaim_last_at)| Registry {
            selections,
            backends,
            attempts,
            counters,
            reclaim_last_at,
        })
}

fn case() -> impl Strategy<Value = Case> {
    (
        any::<bool>(),
        proptest::option::of(registry()),
        0..1000i64,
        proptest::array::uniform23(prop_oneof![Just(0u64), 0..1_000_000u64]),
        proptest::array::uniform4(0..1000i64),
    )
        .prop_map(|(local_enabled, registry, session_count, nat, reply)| Case {
            local_enabled,
            registry,
            session_count,
            nat,
            reply,
        })
}

const NAT_KEYS: [&str; 23] = [
    "active_sessions",
    "created_sessions",
    "capacity_evictions",
    "queue_drops",
    "queue_depth",
    "queue_capacity",
    "queue_bytes",
    "queue_byte_capacity",
    "write_calls",
    "write_batches",
    "write_packets",
    "send_busy_drops",
    "send_too_large_drops",
    "reply_rejected_drops",
    "socket_release_events",
    "socket_release_matched",
    "pending_release_capacity_rejected",
    "redirect_admission_failures",
    "udp_token_admission_failures",
    "udp_token_reverse_failures",
    "udp_peer_admission_failures",
    "tcp_peer_admission_failures",
    "udp_recovery_admission_failures",
];

fn nat_json(n: &[u64; 23]) -> Value {
    Value::Object(NAT_KEYS.iter().zip(n).map(|(k, v)| (k.to_string(), json!(v))).collect())
}

fn go_attempt(a: &Attempt) -> Value {
    json!({"Candidate": a.0[0], "Stage": a.0[1], "Reason": a.0[2], "Detail": a.0[3]})
}

fn go_input(c: &Case) -> Value {
    let registry = c.registry.as_ref().map(|r| {
        let selections: serde_json::Map<String, Value> = r
            .selections
            .iter()
            .map(|(k, s)| {
                (
                    k.clone(),
                    json!({
                        "Requested": s.strings[0], "Probed": s.strings[1], "Verified": s.verified,
                        "Selected": s.strings[2], "Stage": s.strings[3], "FallbackReason": s.strings[4],
                        "FallbackAttempts": s.attempts.iter().map(go_attempt).collect::<Vec<_>>(),
                    }),
                )
            })
            .collect();
        json!({
            "Selections": selections,
            "DecisionBackend": r.backends[0], "ProducerBackend": r.backends[1],
            "VisibilityBackend": r.backends[2], "CleanupBackend": r.backends[3],
            "AttachmentBackend": r.backends[4], "ReclaimBackend": r.backends[5],
            "FallbackReason": r.backends[6],
            "FallbackAttempts": r.attempts.iter().map(go_attempt).collect::<Vec<_>>(),
            "ReclaimAttempts": r.counters[0], "ReclaimedSockets": r.counters[1],
            "ReclaimFailures": r.counters[2], "StorageWriteFails": r.counters[3],
            "CookieFallbacks": r.counters[4], "ReclaimLastAt": r.reclaim_last_at,
        })
    });
    json!({
        "LocalEnabled": c.local_enabled,
        "SelfBypass": registry,
        "SessionCount": c.session_count,
        "NAT": nat_json(&c.nat),
        "Reply": {"count": c.reply[0], "peak": c.reply[1], "evicted": c.reply[2], "capacity_rejected": c.reply[3]},
    })
}

fn rust_attempt(a: &Attempt) -> EbpfSelfBypassFallbackAttempt {
    EbpfSelfBypassFallbackAttempt {
        candidate: a.0[0].clone(),
        stage: a.0[1].clone(),
        reason: a.0[2].clone(),
        detail: a.0[3].clone(),
    }
}

/// ext diagnostics_snapshot.rs `build_snapshot` (the self-bypass, selections and `udp` lines).
fn rust_output(c: &Case) -> Value {
    let mut selections = BTreeMap::new();
    let mut self_bypass = EbpfSelfBypassDiagnostics::default();
    if c.local_enabled {
        if let Some(r) = &c.registry {
            for (name, s) in &r.selections {
                selections.insert(
                    format!("self.{name}"),
                    EbpfBackendSelection {
                        requested: s.strings[0].clone(),
                        probed: s.strings[1].clone(),
                        verified: s.verified,
                        selected: s.strings[2].clone(),
                        stage: s.strings[3].clone(),
                        fallback_reason: s.strings[4].clone(),
                        fallback_attempts: s.attempts.iter().map(rust_attempt).collect(),
                    },
                );
            }
            const NS: i64 = 1_000_000_000;
            self_bypass = EbpfSelfBypassDiagnostics {
                decision: r.backends[0].clone(),
                producer: r.backends[1].clone(),
                visibility: r.backends[2].clone(),
                cleanup: r.backends[3].clone(),
                attachment: r.backends[4].clone(),
                reclaim: r.backends[5].clone(),
                fallback_reason: r.backends[6].clone(),
                fallback_attempts: Some(r.attempts.iter().map(rust_attempt).collect()),
                reclaim_attempts: r.counters[0],
                reclaimed_sockets: r.counters[1],
                reclaim_failures: r.counters[2],
                storage_failures: r.counters[3],
                cookie_fallbacks: r.counters[4],
                reclaim_last_at: (r.reclaim_last_at != 0).then(|| {
                    Timestamp::from_unix(r.reclaim_last_at.div_euclid(NS), r.reclaim_last_at.rem_euclid(NS) as u32)
                }),
            };
        }
    }
    let local: EbpfUdpNatDiagnostics = serde_json::from_value(nat_json(&c.nat)).unwrap();
    let mut nat = EbpfUdpNatDiagnostics::default();
    nat.add(&local);
    let reply = EbpfUdpReplySocketDiagnostics {
        count: c.reply[0],
        peak: c.reply[1],
        evicted: c.reply[2],
        capacity_rejected: c.reply[3],
    };
    json!({
        "selections": selections,
        "self_bypass": self_bypass,
        "udp": {"session_count": c.session_count, "nat": nat, "reply_sockets": reply},
    })
}

fn check(c: &Case) -> Result<(), String> {
    let Some(oracle) = oracle() else { return Ok(()) };
    let go = oracle.lock().unwrap().call(&go_input(c));
    let rust = rust_output(c);
    if go != rust {
        return Err(format!("case {c:?}\n go:   {go}\n rust: {rust}"));
    }
    Ok(())
}

/// D1 — diagnostics_snapshot.go:70-72 + diagnostics_model.go:94-100 + adapter/ebpf.go:139: no
/// registry (or the local path disabled) leaves Go's `FallbackAttempts` nil (`null`); Rust's
/// `None` marshals `null` as well.
#[test]
fn d1_no_registry_fallback_attempts_null() {
    let base = Case { local_enabled: true, registry: None, session_count: 0, nat: [0; 23], reply: [0; 4] };
    check(&base).unwrap();
    check(&Case { local_enabled: false, ..base }).unwrap();
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    /// Random registries, NAT counters and reply-socket snapshots (registry present and local
    /// path enabled, the shape Go and Rust are expected to agree on).
    #[test]
    fn random_with_registry(mut c in case(), r in registry()) {
        c.local_enabled = true;
        c.registry = Some(r);
        if let Err(e) = check(&c) {
            return Err(TestCaseError::fail(e));
        }
    }

    /// Fully random cases, including no registry / local disabled (the D1 shape).
    #[test]
    fn random_any(c in case()) {
        if let Err(e) = check(&c) {
            return Err(TestCaseError::fail(e));
        }
    }
}
