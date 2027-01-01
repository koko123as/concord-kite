//! L1-L9 of [`super`] (sing-ebpf @57b271b line numbers).

use super::*;
use crate::backend::TcObjects;
use crate::control::ControlWriter;
use crate::prepare::{slot, SHARED_PEER_SECTION};

/// A scripted loader: which attempts' maps / programs fail, and a log of every call.
#[derive(Default)]
struct Fake {
    log: Vec<String>,
    fail_maps: Vec<TcAttempt>,
    fail_programs: Vec<TcAttempt>,
    fail_close: bool,
    fail_sk_lookup: bool,
    fail_peer: bool,
    probe: bool,
}

#[derive(Debug, PartialEq)]
struct Maps {
    attempt: TcAttempt,
    programs: Vec<String>,
}

fn name(a: TcAttempt) -> String {
    format!("legacy={} storage={} sockmap={}", a.legacy_tcp as u8, a.storage as u8, a.sockmap as u8)
}

impl TcObjectLoader for Fake {
    type Maps = Maps;
    fn load_maps(&mut self, attempt: TcAttempt) -> Result<Maps, TcError> {
        self.log.push(format!("maps {}", name(attempt)));
        if self.fail_maps.contains(&attempt) {
            return Err(TcError::kernel(format!("maps {}", name(attempt))));
        }
        Ok(Maps { attempt, programs: Vec::new() })
    }
    fn load_programs(&mut self, maps: &mut Maps, attempt: TcAttempt, p: &[TcProgramSelection]) -> Result<(), TcError> {
        let sections: Vec<String> = p.iter().map(|s| s.section.clone()).collect();
        self.log.push(format!("programs {}", sections.join(",")));
        if sections == ["sk_lookup"] {
            if self.fail_sk_lookup {
                return Err(TcError::kernel("sk_lookup refused"));
            }
        } else if self.fail_peer && sections.iter().any(|s| s == SHARED_PEER_SECTION) {
            return Err(TcError::kernel("peer refused"));
        } else if self.fail_programs.contains(&attempt) {
            return Err(TcError::kernel(format!("programs {}", name(attempt))));
        }
        maps.programs.extend(sections);
        Ok(())
    }
    fn probe_redirect_peer(&mut self) -> bool {
        self.log.push("probe".into());
        self.probe
    }
    fn close_maps(&mut self, maps: Maps) -> Result<(), TcError> {
        self.log.push(format!("close {}", name(maps.attempt)));
        if self.fail_close {
            return Err(TcError::kernel("close failed"));
        }
        Ok(())
    }
}

fn inputs() -> TcLoadInputs {
    TcLoadInputs {
        programs: TcProgramInputs {
            enable_local: true,
            enable_shared: false,
            track_process: false,
            enable_tcp: true,
            enable_udp: true,
        },
        force_legacy_tcp: false,
        self_bypass_map: true,
        self_bypass_storage: true,
    }
}

const fn at(legacy_tcp: bool, storage: bool, sockmap: bool) -> TcAttempt {
    TcAttempt { legacy_tcp, storage, sockmap }
}

fn run(i: &TcLoadInputs, f: &mut Fake) -> (Result<TcLoadOutcome<Maps>, TcError>, Vec<(Rejection, Option<String>)>) {
    let mut rejections = Vec::new();
    let r = load_tc_resources(i, f, |r, e| rejections.push((r, e.map(|e| e.message.clone()))));
    (r, rejections)
}

/// L1: tc.go:350 `legacyTCP := forceLegacyTCP || !config.EnableTCP`, 355 `useStorage :=
/// config.EnableLocal && config.SelfBypassStorage != nil`, 365 `selectTCResources(.., true, ..)`.
#[test]
fn l1_requested_variant() {
    assert_eq!(requested_tc_attempt(&inputs()), at(false, true, true));
    let mut i = inputs();
    i.force_legacy_tcp = true;
    assert_eq!(requested_tc_attempt(&i), at(true, true, true));
    let mut i = inputs();
    i.programs.enable_tcp = false;
    assert_eq!(requested_tc_attempt(&i), at(true, true, true));
    let mut i = inputs();
    i.programs.enable_local = false;
    assert_eq!(requested_tc_attempt(&i), at(false, false, true));
    let mut i = inputs();
    i.self_bypass_storage = false;
    assert_eq!(requested_tc_attempt(&i), at(false, false, true));
}

/// L2: tc.go:357-364.
#[test]
fn l2_selection_seeds() {
    let base = vec![("tcp_listener", "sockmap"), ("udp_listener", "sockmap"), ("udp_sk_lookup", "sk_lookup")];
    assert_eq!(tc_selection_seeds(false), base);
    let mut with = base.clone();
    with.push(("self_visibility", "sk_storage"));
    assert_eq!(tc_selection_seeds(true), with);
}

/// L3: tc.go:509-512: a failed map load returns its error unchanged; nothing is closed, no
/// program is loaded for that attempt.
#[test]
fn l3_map_failure_is_the_attempt_error() {
    let mut f = Fake { fail_maps: vec![at(false, true, true)], ..Fake::default() };
    let (r, rej) = run(&inputs(), &mut f);
    let o = r.unwrap();
    assert_eq!(o.attempt, at(false, false, true));
    assert_eq!(f.log[0], "maps legacy=0 storage=1 sockmap=1");
    assert_eq!(f.log[1], "maps legacy=0 storage=0 sockmap=1");
    assert!(!f.log.iter().any(|l| l.starts_with("close")));
    assert_eq!(rej[0].1.as_deref(), Some("maps legacy=0 storage=1 sockmap=1"));
}

/// L4: tc.go:529-567: the attempt's program selection; with the shared Ethernet program the
/// peer probe runs and the peer section is tried first (tc_redirect.go:22-44).
#[test]
fn l4_programs_of_the_attempt_with_peer_probe() {
    let mut f = Fake::default();
    let (r, _) = run(&inputs(), &mut f);
    let o = r.unwrap();
    let want: Vec<String> =
        tc_program_selections(&inputs().programs, false, true).into_iter().map(|s| s.section).collect();
    assert_eq!(o.maps.programs[..want.len()], want[..]);
    assert!(!f.log.contains(&"probe".to_string()), "no shared program, no probe");

    let mut i = inputs();
    i.programs.enable_shared = true;
    let mut f = Fake { probe: true, ..Fake::default() };
    let (r, _) = run(&i, &mut f);
    let o = r.unwrap();
    assert!(o.maps.programs.iter().any(|s| s == SHARED_PEER_SECTION));
    assert_eq!(f.log[1], "probe");
    assert!(o.peer_redirect_available());
}

/// L5: tc.go:567-580: a failed program load closes that attempt's maps and its error is
/// `E.Errors(err, closeMaps(maps))`; the retry then continues (L7).
#[test]
fn l5_program_failure_closes_maps_and_joins_close_error() {
    let mut f = Fake { fail_programs: vec![at(false, true, true)], fail_close: true, ..Fake::default() };
    let (r, rej) = run(&inputs(), &mut f);
    assert_eq!(r.unwrap().attempt, at(false, false, true));
    assert_eq!(f.log[2], "close legacy=0 storage=1 sockmap=1");
    assert_eq!(rej[0].1.as_deref(), Some("(programs legacy=0 storage=1 sockmap=1 | close failed)"));
    let mut f = Fake { fail_programs: vec![at(false, true, true)], ..Fake::default() };
    let (_, rej) = run(&inputs(), &mut f);
    assert_eq!(rej[0].1.as_deref(), Some("programs legacy=0 storage=1 sockmap=1"));
}

/// L6: tc.go:585-597: `sk_lookup` only with UDP and SOCKMAP, loaded after the attempt's
/// programs; its failure rejects udp_sk_lookup (sk_lookup_program_load_failed) and the load
/// succeeds with that attempt.
#[test]
fn l6_optional_sk_lookup() {
    let mut f = Fake { fail_sk_lookup: true, ..Fake::default() };
    let (r, rej) = run(&inputs(), &mut f);
    let o = r.unwrap();
    assert_eq!(o.attempt, at(false, true, true));
    assert_eq!(f.log.last().map(String::as_str), Some("programs sk_lookup"));
    assert_eq!(rej, vec![(OPTIONAL_SK_LOOKUP_REJECTION, Some("sk_lookup refused".into()))]);
    assert!(!o.maps.programs.iter().any(|s| s == "sk_lookup"));
    let _ = slot::UDP_SK_LOOKUP;

    let mut i = inputs();
    i.programs.enable_udp = false;
    let mut f = Fake::default();
    let (r, _) = run(&i, &mut f);
    r.unwrap();
    assert!(!f.log.iter().any(|l| l == "programs sk_lookup"));
}

/// L7: selection.go:17-46 over whole attempts: storage off, then legacy TCP (storage back),
/// then no SOCKMAP (legacy, storage back); the last error when every variant failed.
#[test]
fn l7_retry_order_and_last_error() {
    let all = vec![
        at(false, true, true),
        at(false, false, true),
        at(true, true, true),
        at(true, false, true),
        at(true, true, false),
        at(true, false, false),
    ];
    let mut f = Fake { fail_maps: all.clone(), ..Fake::default() };
    let (r, rej) = run(&inputs(), &mut f);
    assert_eq!(r.unwrap_err().message, "maps legacy=1 storage=0 sockmap=0");
    let tried: Vec<String> = f.log.iter().filter(|l| l.starts_with("maps")).cloned().collect();
    assert_eq!(tried, all.iter().map(|a| format!("maps {}", name(*a))).collect::<Vec<_>>());
    let reasons: Vec<&str> = rej.iter().map(|(r, _)| r.reason).collect();
    assert_eq!(
        reasons,
        [
            "tc_storage_object_load_failed",
            "tcp_sockmap_object_load_failed",
            "tc_storage_object_load_failed",
            "tcp_sockmap_unavailable",
            "udp_sockmap_unavailable",
            "sockmap_unavailable",
            "tc_storage_object_load_failed",
        ]
    );
    assert_eq!(rej[5].1, None, "selection.go:37: the udp_sk_lookup rejection carries no error");
}

/// L8: tc.go:418, 432-441.
#[test]
fn l8_outcome_flags() {
    let mut f = Fake::default();
    let o = run(&inputs(), &mut f).0.unwrap();
    assert!(o.tcp_listener_map && o.udp_listener_map && o.self_storage_external);
    assert_eq!(o.self_storage_fallback, None);

    // storage dropped, then legacy TCP
    let mut f = Fake { fail_maps: vec![at(false, true, true), at(false, false, true)], ..Fake::default() };
    let o = run(&inputs(), &mut f).0.unwrap();
    assert_eq!(o.attempt, at(true, true, true));
    assert!(!o.tcp_listener_map && o.udp_listener_map && o.self_storage_external);
    assert_eq!(o.self_storage_fallback, None, "storage loaded in the end");

    let mut f = Fake { fail_maps: vec![at(false, true, true)], ..Fake::default() };
    let o = run(&inputs(), &mut f).0.unwrap();
    assert!(!o.self_storage_external);
    assert_eq!(o.self_storage_fallback, Some("tc_storage_object_load_failed"));

    // not attempted: no fallback reason
    let mut i = inputs();
    i.self_bypass_storage = false;
    let o = run(&i, &mut Fake::default()).0.unwrap();
    assert_eq!(o.self_storage_fallback, None);

    // no SOCKMAP: neither listener map
    let mut f = Fake {
        fail_maps: vec![at(false, true, true), at(false, false, true), at(true, true, true), at(true, false, true)],
        ..Fake::default()
    };
    let o = run(&inputs(), &mut f).0.unwrap();
    assert_eq!(o.attempt, at(true, true, false));
    assert!(!o.tcp_listener_map && !o.udp_listener_map);
}

/// L9: tc.go:412-413 the last recorded `shared_redirect`; tc_redirect.go:47-49 peer redirect
/// only on probe pass without fallback; tc.go:431-432 the external flags in [`LoadedTc`].
#[test]
fn l9_shared_redirect_and_loaded_tc() {
    let mut i = inputs();
    i.programs.enable_shared = true;
    // every attempt probes (pass) and has its peer load refused; the first attempt's plain load
    // fails too, the second loads: the state kept is the second attempt's
    let mut f = Fake { probe: true, fail_peer: true, fail_programs: vec![at(false, true, true)], ..Fake::default() };
    let o = run(&i, &mut f).0.unwrap();
    assert_eq!(o.attempt, at(false, false, true));
    let s = o.shared_redirect.clone().unwrap();
    assert_eq!(s.fallback_reason, Some("redirect_peer_load_failed"));
    assert!(!o.peer_redirect_available());

    let mut f = Fake { probe: false, ..Fake::default() };
    let o = run(&i, &mut f).0.unwrap();
    assert_eq!(o.shared_redirect.as_ref().unwrap().fallback_reason, Some("redirect_peer_unavailable"));
    assert!(!o.peer_redirect_available());

    let o = run(&inputs(), &mut Fake::default()).0.unwrap();
    assert!(o.shared_redirect.is_none() && !o.peer_redirect_available());

    let mut f = Fake { probe: true, ..Fake::default() };
    let o = run(&i, &mut f).0.unwrap();
    assert!(o.peer_redirect_available());
    let loaded = o.into_loaded(&i, |_| parts());
    assert!(loaded.peer_redirect_available && loaded.self_map_external && loaded.self_storage_external);
    let mut j = i;
    j.programs.enable_local = false;
    let o = run(&j, &mut Fake { probe: true, ..Fake::default() }).0.unwrap();
    let loaded = o.into_loaded(&j, |_| parts());
    assert!(!loaded.self_map_external && !loaded.self_storage_external);
}

struct Nop;

impl TcObjects for Nop {
    fn close(&mut self, _: bool, _: bool) -> Result<(), TcError> {
        Ok(())
    }
}

impl ControlWriter for Nop {
    fn write_bypass_policy(&mut self, _: &core_ebpf_abi::tc::TcBypassPolicy) -> Result<(), crate::error::KernelError> {
        Ok(())
    }
    fn write_control(&mut self, _: &core_ebpf_abi::tc::TcControl) -> Result<(), crate::error::KernelError> {
        Ok(())
    }
}

fn parts() -> TcObjectParts {
    use crate::assignment_store::tests::FakeMap;
    TcObjectParts {
        objects: Box::new(Nop),
        control_maps: Box::new(Nop),
        assignment: Box::new(FakeMap::new()),
        udp_lookup: Box::new(FakeMap::new()),
        claim: None,
        returns: None,
        return_fragments: None,
        host_addresses: Box::new(crate::host_policy::tests::FakeHost::default()),
        listener_sockets: None,
    }
}

/// L10: tc.go:356-364 seeds, 415 `selections: selections`, 595 the optional `sk_lookup`
/// rejection recorded with its error (`rejectBackend`, selection.go:51-58; `Reject` sets
/// `FallbackReason` and appends the attempt, model.go:68-74).
#[test]
fn l10_selections_carry_the_load_rejections() {
    // a clean load: only the seeds
    let o = run(&inputs(), &mut Fake::default()).0.unwrap();
    assert_eq!(o.selections, seeded_tc_selections(true));
    let s = &o.selections["self_visibility"];
    assert_eq!((s.requested.as_str(), s.probed.as_str(), s.stage.as_str()), ("sk_storage", "unknown", "object_load"));
    assert!(s.fallback_reason.is_empty() && s.fallback_attempts.is_empty() && !s.verified);
    let mut i = inputs();
    i.self_bypass_storage = false;
    let o = run(&i, &mut Fake::default()).0.unwrap();
    assert!(!o.selections.contains_key("self_visibility"), "tc.go:362: only when storage is attempted");

    // tc.go:595: the optional sk_lookup failure lands on udp_sk_lookup
    let mut f = Fake { fail_sk_lookup: true, ..Fake::default() };
    let o = run(&inputs(), &mut f).0.unwrap();
    let s = &o.selections["udp_sk_lookup"];
    assert_eq!(s.requested, "sk_lookup");
    assert_eq!(s.fallback_reason, "sk_lookup_program_load_failed");
    assert_eq!(s.fallback_attempts.len(), 1);
    let a = &s.fallback_attempts[0];
    assert_eq!(
        (a.candidate.as_str(), a.stage.as_str(), a.reason.as_str(), a.detail.as_str()),
        ("sk_lookup", "object_load", "sk_lookup_program_load_failed", "sk_lookup refused")
    );
    assert!(o.selections["tcp_listener"].fallback_attempts.is_empty());

    // selection.go:28-36: the retry's rejections, the error-less udp_sk_lookup one with no detail
    let mut f = Fake { fail_maps: vec![at(false, true, true), at(false, false, true)], ..Fake::default() };
    let o = run(&inputs(), &mut f).0.unwrap();
    assert_eq!(o.attempt, at(true, true, true));
    let sv = &o.selections["self_visibility"];
    assert_eq!(sv.fallback_reason, "tc_storage_object_load_failed");
    assert_eq!(sv.fallback_attempts[0].detail, "maps legacy=0 storage=1 sockmap=1");
    let tl = &o.selections["tcp_listener"];
    assert_eq!(tl.fallback_reason, "tcp_sockmap_object_load_failed");
    assert_eq!(tl.fallback_attempts[0].detail, "maps legacy=0 storage=0 sockmap=1");

    let mut f = Fake { fail_maps: vec![at(false, false, true), at(true, false, true)], ..Fake::default() };
    let mut i = inputs();
    i.self_bypass_storage = false;
    let o = run(&i, &mut f).0.unwrap();
    assert_eq!(o.attempt, at(true, false, false));
    assert_eq!(o.selections["udp_listener"].fallback_reason, "udp_sockmap_unavailable");
    let sk = &o.selections["udp_sk_lookup"];
    assert_eq!(sk.fallback_reason, "sockmap_unavailable");
    assert_eq!(sk.fallback_attempts[0].detail, "", "selection.go:36: nil error");
    assert_eq!(o.selections["tcp_listener"].fallback_attempts.len(), 2);
}

/// L10 / selection.go:51-58: a name that was not seeded is added from the zero selection.
#[test]
fn l10_rejection_of_an_unseeded_name() {
    let mut s = BackendSelections::new();
    record_rejection(&mut s, OPTIONAL_SK_LOOKUP_REJECTION, None);
    let got = &s["udp_sk_lookup"];
    assert!(got.requested.is_empty() && got.probed.is_empty());
    assert_eq!(got.fallback_reason, "sk_lookup_program_load_failed");
}
