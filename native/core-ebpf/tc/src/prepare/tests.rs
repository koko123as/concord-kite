//! Behaviour list of [`super`] (sing-ebpf @57b271b), one test per item.
//!
//! | # | behaviour | upstream | test |
//! |---|-----------|----------|------|
//! | P1 | local: ethernet + raw-IP isolated, `_process` with TrackProcess, slots 0/1 | tc.go:528-535 | `local_and_shared_programs` |
//! | P2 | shared: ethernet + raw-IP isolated, slots 2/3, after local | tc.go:536-539 | `local_and_shared_programs` |
//! | P3 | delivery section: no TCP+sockmap `_udp` (sk_lookup `_udp` too); no TCP `_udp_direct`; legacy+sockmap+UDP `_legacy`; legacy `_direct`; else plain; first match wins | tc.go:540-551 | `delivery_variants` |
//! | P4 | delivery sk_lookup only with UDP and SOCKMAP; isolated_return always last as sb_tc_return | tc.go:552-560 | `delivery_variants` |
//! | P5 | optional sk_lookup (slot 6, sb_udp_lookup) only with UDP and SOCKMAP; its failure rejects udp_sk_lookup | tc.go:581-595 | `optional_sk_lookup` |
//! | S1 | first success returns that attempt, no rejection | selection.go:21-25 | `selection_first_success` |
//! | S2 | failure order: storage off → legacy (storage restored) → storage off → no sockmap (legacy, storage restored) → storage off → error | selection.go:26-44 | `selection_full_fallback_chain` |
//! | S3 | the rejections each step records, sk_lookup's without an error | selection.go:28-38 | `selection_full_fallback_chain` |
//! | S4 | without storage requested the chain skips the storage step; last error is returned | selection.go:43-44 | `selection_without_storage_returns_last_error` |
//! | R1 | no shared isolated ethernet program: one plain load, nothing recorded | tc_redirect.go:23-26, 43 | `redirect_peer_absent` |
//! | R2 | probe fails: plain load, fail/probe/redirect_peer_unavailable | tc_redirect.go:27, 37-39 | `redirect_peer_probe_fails` |
//! | R3 | probe passes: peer section loaded; success keeps it, pass/object_load, peer loaded | tc_redirect.go:28-35 | `redirect_peer_loads` |
//! | N1 | netns filter: disabled → 0 with nothing probed; probe failure wrapped; a listener cookie wins without reading; read failure wrapped; zero cookie refused | tc_netns.go:19-37 | `netns_filter_order` |
//! | N2 | currentNetnsCookie on this kernel: non-zero, stable | cgroup_netns.go:26-36 | `current_netns_cookie_reads` |
//! | R4 | peer load fails: rejection redirect_peer_load_failed with the error, then the plain load | tc_redirect.go:36, 41-43 | `redirect_peer_load_fails` |

use super::*;
use std::cell::RefCell;

fn sections(v: &[TcProgramSelection]) -> Vec<(usize, &str, &str)> {
    v.iter().map(|p| (p.slot, p.section.as_str(), p.kernel_name)).collect()
}

#[test]
fn local_and_shared_programs() {
    let i = TcProgramInputs { enable_local: true, enable_shared: true, enable_tcp: true, ..Default::default() };
    let v = tc_program_selections(&i, false, true);
    assert_eq!(
        sections(&v),
        vec![
            (0, "classifier/local_egress_ethernet_isolated", "sb_tc_local_l2"),
            (1, "classifier/local_egress_raw_ip_isolated", "sb_tc_local_l3"),
            (2, "classifier/shared_ingress_ethernet_isolated", "sb_tc_share_l2"),
            (3, "classifier/shared_ingress_raw_ip_isolated", "sb_tc_share_l3"),
            (4, "classifier/isolated_delivery", "sb_tc_deliver"),
            (7, "classifier/isolated_return", "sb_tc_return"),
        ]
    );
    let v = tc_program_selections(&TcProgramInputs { track_process: true, enable_shared: false, ..i }, false, true);
    assert_eq!(v[0].section, "classifier/local_egress_ethernet_isolated_process");
    assert_eq!(v[1].section, "classifier/local_egress_raw_ip_isolated_process");
    assert_eq!(v.len(), 4);
    // track_process without local changes nothing
    let v = tc_program_selections(&TcProgramInputs { enable_local: false, track_process: true, ..i }, false, true);
    assert_eq!(v[0].slot, slot::SHARED_INGRESS_ETHERNET);
}

#[test]
fn delivery_variants() {
    let d = |tcp: bool, udp: bool, legacy: bool, sockmap: bool| {
        let i = TcProgramInputs { enable_tcp: tcp, enable_udp: udp, ..Default::default() };
        let v = tc_program_selections(&i, legacy, sockmap);
        assert_eq!(v.last().unwrap().section, "classifier/isolated_return");
        let delivery = v.iter().find(|p| p.slot == slot::DELIVERY_INGRESS).unwrap().section.clone();
        let sk = v.iter().find(|p| p.slot == slot::DELIVERY_INGRESS_SK_LOOKUP).map(|p| p.section.clone());
        (delivery, sk)
    };
    let s = |x: &str| x.to_owned();
    // !tcp && sockmap -> _udp (both), legacy ignored
    assert_eq!(
        d(false, true, true, true),
        (s("classifier/isolated_delivery_udp"), Some(s("classifier/isolated_delivery_sk_lookup_udp")))
    );
    // !tcp, no sockmap -> _udp_direct, no sk_lookup
    assert_eq!(d(false, true, false, false), (s("classifier/isolated_delivery_udp_direct"), None));
    // legacy && sockmap && udp -> _legacy, sk_lookup plain
    assert_eq!(
        d(true, true, true, true),
        (s("classifier/isolated_delivery_legacy"), Some(s("classifier/isolated_delivery_sk_lookup")))
    );
    // legacy without udp -> _direct
    assert_eq!(d(true, false, true, true), (s("classifier/isolated_delivery_direct"), None));
    // legacy without sockmap -> _direct
    assert_eq!(d(true, true, true, false), (s("classifier/isolated_delivery_direct"), None));
    // not legacy -> plain
    assert_eq!(
        d(true, true, false, true),
        (s("classifier/isolated_delivery"), Some(s("classifier/isolated_delivery_sk_lookup")))
    );
    assert_eq!(d(true, false, false, true), (s("classifier/isolated_delivery"), None));
}

#[test]
fn optional_sk_lookup() {
    let i = TcProgramInputs { enable_udp: true, ..Default::default() };
    let p = tc_optional_sk_lookup(&i, true).unwrap();
    assert_eq!((p.slot, p.section.as_str(), p.kernel_name), (6, "sk_lookup", "sb_udp_lookup"));
    assert!(tc_optional_sk_lookup(&i, false).is_none());
    assert!(tc_optional_sk_lookup(&TcProgramInputs::default(), true).is_none());
    assert_eq!(
        OPTIONAL_SK_LOOKUP_REJECTION,
        Rejection {
            name: "udp_sk_lookup",
            candidate: "sk_lookup",
            stage: "object_load",
            reason: "sk_lookup_program_load_failed"
        }
    );
}

fn att(legacy_tcp: bool, storage: bool, sockmap: bool) -> TcAttempt {
    TcAttempt { legacy_tcp, storage, sockmap }
}

#[test]
fn selection_first_success() {
    let rejected = RefCell::new(Vec::new());
    let r = select_tc_resources(att(false, true, true), |a| Ok::<_, String>(a), |r, _| rejected.borrow_mut().push(r));
    assert_eq!(r.unwrap(), (att(false, true, true), att(false, true, true)));
    assert!(rejected.borrow().is_empty());
}

#[test]
fn selection_full_fallback_chain() {
    let tried = RefCell::new(Vec::new());
    let rejected = RefCell::new(Vec::new());
    let r = select_tc_resources(
        att(false, true, true),
        |a| {
            tried.borrow_mut().push(a);
            Err::<(), _>(format!("e{}", tried.borrow().len()))
        },
        |r, e: Option<&String>| rejected.borrow_mut().push((r.name, r.candidate, r.reason, e.cloned())),
    );
    assert_eq!(r.unwrap_err(), "e6");
    assert_eq!(
        *tried.borrow(),
        vec![
            att(false, true, true),
            att(false, false, true),
            att(true, true, true),
            att(true, false, true),
            att(true, true, false),
            att(true, false, false),
        ]
    );
    let s = |x: &str| Some(x.to_owned());
    assert_eq!(
        *rejected.borrow(),
        vec![
            ("self_visibility", "sk_storage", "tc_storage_object_load_failed", s("e1")),
            ("tcp_listener", "sockmap", "tcp_sockmap_object_load_failed", s("e2")),
            ("self_visibility", "sk_storage", "tc_storage_object_load_failed", s("e3")),
            ("tcp_listener", "sockmap", "tcp_sockmap_unavailable", s("e4")),
            ("udp_listener", "sockmap", "udp_sockmap_unavailable", s("e4")),
            ("udp_sk_lookup", "sk_lookup", "sockmap_unavailable", None),
            ("self_visibility", "sk_storage", "tc_storage_object_load_failed", s("e5")),
        ]
    );
}

#[test]
fn selection_chain_continues_after_no_sockmap() {
    // after the no-sockmap step storage is restored, so a storage failure there steps it off once
    // more before giving up (selection.go:27-29 then 43-44)
    let tried = RefCell::new(Vec::new());
    let r = select_tc_resources(
        att(false, true, true),
        |a| {
            tried.borrow_mut().push(a);
            if a == att(true, false, false) {
                Ok(())
            } else {
                Err("no")
            }
        },
        |_, _| {},
    );
    assert_eq!(r.unwrap().1, att(true, false, false));
    assert_eq!(
        *tried.borrow(),
        vec![
            att(false, true, true),
            att(false, false, true),
            att(true, true, true),
            att(true, false, true),
            att(true, true, false),
            att(true, false, false),
        ]
    );
}

#[test]
fn selection_without_storage_returns_last_error() {
    let tried = RefCell::new(Vec::new());
    let r = select_tc_resources(
        att(false, false, true),
        |a| {
            tried.borrow_mut().push(a);
            Err::<(), _>(tried.borrow().len())
        },
        |_, _| {},
    );
    assert_eq!(r.unwrap_err(), 3);
    assert_eq!(*tried.borrow(), vec![att(false, false, true), att(true, false, true), att(true, false, false)]);
    // already legacy and no sockmap: one attempt, its error
    let r = select_tc_resources(att(true, false, false), |_| Err::<(), _>("only"), |_, _| panic!("no rejection"));
    assert_eq!(r.unwrap_err(), "only");
}

fn shared_programs() -> Vec<TcProgramSelection> {
    tc_program_selections(&TcProgramInputs { enable_shared: true, enable_tcp: true, ..Default::default() }, false, true)
}

#[test]
fn redirect_peer_absent() {
    let local = tc_program_selections(
        &TcProgramInputs { enable_local: true, enable_tcp: true, ..Default::default() },
        false,
        true,
    );
    let calls = RefCell::new(0);
    let (r, state) = load_tc_ingress_programs(
        &local,
        || panic!("no probe without the shared ethernet program"),
        |p| {
            *calls.borrow_mut() += 1;
            Ok::<_, String>(p.len())
        },
    );
    assert_eq!((r.unwrap(), state, *calls.borrow()), (local.len(), None, 1));
}

#[test]
fn redirect_peer_probe_fails() {
    let programs = shared_programs();
    let seen = RefCell::new(Vec::new());
    let (r, state) = load_tc_ingress_programs(
        &programs,
        || false,
        |p| {
            seen.borrow_mut().push(p[0].section.clone());
            Err::<(), _>("plain failed")
        },
    );
    assert_eq!(r.unwrap_err(), "plain failed");
    assert_eq!(*seen.borrow(), vec![SHARED_ISOLATED_SECTION.to_owned()]);
    let state = state.unwrap();
    assert_eq!(
        state,
        SharedRedirectState {
            probed: "fail",
            stage: "probe",
            fallback_reason: Some("redirect_peer_unavailable"),
            load_error: None
        }
    );
    assert!(!state.peer_program_loaded());
}

#[test]
fn redirect_peer_loads() {
    let programs = shared_programs();
    let seen = RefCell::new(Vec::new());
    let (r, state) = load_tc_ingress_programs(
        &programs,
        || true,
        |p| {
            seen.borrow_mut().push(p[0].section.clone());
            Ok::<_, String>(p[0].section.clone())
        },
    );
    assert_eq!(r.unwrap(), SHARED_PEER_SECTION);
    assert_eq!(seen.borrow().len(), 1);
    let state = state.unwrap();
    assert_eq!((state.probed, state.stage, state.fallback_reason), ("pass", "object_load", None));
    assert!(state.peer_program_loaded());
    // the caller's selection is untouched (tc_redirect.go:33 restores it)
    assert_eq!(programs[0].section, SHARED_ISOLATED_SECTION);
}

#[test]
fn redirect_peer_load_fails() {
    let programs = shared_programs();
    let seen = RefCell::new(Vec::new());
    let (r, state) = load_tc_ingress_programs(
        &programs,
        || true,
        |p| {
            seen.borrow_mut().push(p[0].section.clone());
            if p[0].section == SHARED_PEER_SECTION {
                Err("peer refused".to_owned())
            } else {
                Ok(())
            }
        },
    );
    assert!(r.is_ok());
    assert_eq!(*seen.borrow(), vec![SHARED_PEER_SECTION.to_owned(), SHARED_ISOLATED_SECTION.to_owned()]);
    let state = state.unwrap();
    assert_eq!(
        state,
        SharedRedirectState {
            probed: "pass",
            stage: "object_load",
            fallback_reason: Some("redirect_peer_load_failed"),
            load_error: Some("peer refused".into())
        }
    );
    assert!(!state.peer_program_loaded());
}

#[test]
fn netns_filter_order() {
    let never_probe = || -> Result<(), String> { panic!("probed") };
    let never_read = || -> Result<u64, String> { panic!("read") };
    assert_eq!(prepare_tc_netns_filter(false, 9, never_probe, never_read).unwrap(), 0);
    let e = prepare_tc_netns_filter(true, 9, || Err("operation not supported".into()), never_read).unwrap_err();
    assert_eq!(
        e.message,
        "TC netns filter requires bpf_get_netns_cookie for classifier programs (Linux 5.7+ or a backport): operation not supported"
    );
    assert_eq!(prepare_tc_netns_filter(true, 9, || Ok(()), never_read).unwrap(), 9);
    let e = prepare_tc_netns_filter(true, 0, || Ok(()), || Err("protocol not available".into())).unwrap_err();
    assert_eq!(e.message, "TC netns filter requires SO_NETNS_COOKIE: protocol not available");
    let e = prepare_tc_netns_filter(true, 0, || Ok(()), || Ok(0)).unwrap_err();
    assert_eq!(e.message, "TC netns filter received a zero network namespace cookie");
    assert_eq!(prepare_tc_netns_filter(true, 0, || Ok(()), || Ok(42)).unwrap(), 42);
}

#[test]
fn current_netns_cookie_reads() {
    // SO_NETNS_COOKIE needs Linux 5.14; an older test kernel answers ENOPROTOOPT
    match current_netns_cookie() {
        Ok(c) => {
            assert_ne!(c, 0);
            assert_eq!(current_netns_cookie().unwrap(), c);
        }
        Err(e) => assert_eq!(e, "protocol not available"),
    }
}
