use super::*;

// sing-ebpf map_test.go::TestBatchScanResumesWithinBudget
#[test]
fn test_batch_scan_resumes_within_budget() {
    let mut scratch = MapScanScratch::<u32, u32>::new();
    let mut position = 0u32;
    let mut visited = 0u32;
    let mut lookup = |cursor: &mut BatchCursor, keys: &mut [u32], values: &mut [u32]| {
        // the cursor is retained across passes: only the first call starts without a token
        assert_eq!(cursor.token.is_none(), position == 0, "batch cursor was not retained");
        cursor.token = Some(position.to_ne_bytes().to_vec());
        let count = (keys.len() as u32).min(11 - position);
        for index in 0..count {
            keys[index as usize] = position + index;
            values[index as usize] = keys[index as usize];
        }
        position += count;
        if position == 11 {
            return (count, Err(Errno(libc::ENOENT)));
        }
        (count, Ok(()))
    };
    for pass in 0..3 {
        let result = scratch
            .scan_batch(20, 4, &mut lookup, |key, value| {
                assert!(key == visited && value == key, "revisited/skipped entry");
                visited += 1;
            })
            .unwrap();
        assert!(result.scanned <= 4 && result.complete == (pass == 2), "pass {pass}: {result:?}");
        if result.complete {
            assert_eq!(result.entries, 11, "lost traversal occupancy: {result:?}");
        }
    }
    assert!(visited == 11 && scratch.batch_entries() == 0, "incomplete traversal/reset");
    let s = scratch.lookup_support.selection();
    assert!(s.verified && s.selected == "batch", "successful batch scan not verified: {s:?}");
}

// sing-ebpf map_test.go::TestBatchScanYieldsAfterShortNonterminalBatch
#[test]
fn test_batch_scan_yields_after_short_nonterminal_batch() {
    let mut scratch = MapScanScratch::<u32, u32>::new();
    let mut calls = 0;
    let mut lookup = |_: &mut BatchCursor, keys: &mut [u32], _: &mut [u32]| {
        calls += 1;
        assert_eq!(keys.len(), MAP_BATCH_MAX_ENTRIES as usize, "tiny remainder batch");
        if calls == 1 {
            return (keys.len() as u32 - 1, Ok(()));
        }
        (1, Err(Errno(libc::ENOENT)))
    };
    let first = scratch.scan_batch(4096, MAP_BATCH_MAX_ENTRIES, &mut lookup, |_, _| {}).unwrap();
    assert!(!first.complete && first.scanned == MAP_BATCH_MAX_ENTRIES - 1, "first scan: {first:?}");
    let last = scratch.scan_batch(4096, MAP_BATCH_MAX_ENTRIES, &mut lookup, |_, _| {}).unwrap();
    assert!(last.complete && last.entries == MAP_BATCH_MAX_ENTRIES, "terminal scan: {last:?}");
    assert_eq!(calls, 2);
}

// sing-ebpf selection_test.go::TestBatchSelectionUsesObservedCommandResult
#[test]
fn test_batch_selection_uses_observed_command_result() {
    let support = CommandSupport::new();
    assert!(!support.selection().verified, "unknown batch support advertised as active");
    support.mark_supported();
    let s = support.selection();
    assert!(s.verified && s.selected == "batch", "wrong supported selection: {s:?}");
    support.mark_unsupported();
    let s = support.selection();
    assert!(s.verified && s.selected == "per_key" && s.rejected == Some(("batch", "batch_unavailable")), "{s:?}");
    assert_eq!(CommandSupport::default().mode(), SupportMode::Unknown, "zero value is unknown");
}

// map.go::mapBatchUnsupportedError / updateMapBatchChunk: an unsupported command falls back to
// per-entry updates for good; a short successful batch is EIO; other errors return as is.
#[test]
fn batch_chunk_falls_back_only_for_unsupported_commands() {
    let keys = [1u32, 2, 3];
    let values = [10u64, 20, 30];
    let support = CommandSupport::new();
    let mut written = Vec::new();
    let (n, r) = update_map_batch_chunk(
        |_, _| (0, Err(Errno(LINUX_ERRNO_NOT_SUPPORTED))),
        |k, v| {
            written.push((*k, *v));
            Ok(())
        },
        &keys,
        &values,
        &support,
    );
    assert_eq!((n, r), (3, Ok(())));
    assert_eq!(written, vec![(1, 10), (2, 20), (3, 30)]);
    assert_eq!(support.mode(), SupportMode::Unsupported);
    // once unsupported, the batch command is not tried again
    let (n, r) = update_map_batch_chunk(|_, _| panic!("batch retried"), |_, _| Ok(()), &keys, &values, &support);
    assert_eq!((n, r), (3, Ok(())));

    let support = CommandSupport::new();
    let (n, r) = update_map_batch_chunk(|_, _| (2, Ok(())), |_, _| panic!("fell back"), &keys, &values, &support);
    assert_eq!((n, r), (2, Err(Errno(libc::EIO))));
    let (n, r) = update_map_batch_chunk(
        |_, _| (1, Err(Errno(libc::E2BIG))),
        |_, _| panic!("fell back"),
        &keys,
        &values,
        &support,
    );
    assert_eq!((n, r), (1, Err(Errno(libc::E2BIG))));
    assert_eq!(support.mode(), SupportMode::Unknown);
    let (_, r) = update_map_batch_chunk(|_, _| (3, Ok(())), |_, _| panic!(), &keys, &values, &support);
    assert!(r.is_ok());
    assert_eq!(support.mode(), SupportMode::Supported);

    // the per-entry fallback reports how many succeeded before the failure
    let support = CommandSupport::new();
    support.mark_unsupported();
    let (n, r) = delete_map_batch_chunk(
        |_| panic!(),
        |k: &u32| if *k == 3 { Err(Errno(libc::ENOENT)) } else { Ok(()) },
        &keys,
        &support,
    );
    assert_eq!((n, r), (2, Err(Errno(libc::ENOENT))));
    for e in [libc::ENOSYS, libc::EINVAL, libc::EOPNOTSUPP, 524] {
        assert!(map_batch_unsupported_error(Errno(e)));
    }
    assert!(!map_batch_unsupported_error(Errno(libc::ENOSPC)));
    assert_eq!(update_map_batch::<u32, u64>(None, &keys, &values, 0, &support), (0, Err(ERR_BACKEND_CLOSED)));
}

// map.go::consumeMapElementWith: the actual command result selects LOOKUP_AND_DELETE or a plain
// lookup that leaves the value; ENOENT still proves support.
#[test]
fn consume_uses_the_observed_command_result() {
    let support = CommandSupport::new();
    let mut commands = Vec::new();
    let r = consume_map_element_with(&support, |c| {
        commands.push(c);
        Err(Errno(libc::ENOENT))
    });
    assert_eq!(r, Err(Errno(libc::ENOENT)));
    assert_eq!(support.mode(), SupportMode::Supported);

    let support = CommandSupport::new();
    commands.clear();
    let r = consume_map_element_with(&support, |c| {
        commands.push(c);
        if c == sys::BPF_MAP_LOOKUP_AND_DELETE_ELEM {
            Err(Errno(libc::EINVAL))
        } else {
            Ok(())
        }
    });
    assert_eq!(r, Ok(false), "a plain lookup does not consume");
    assert_eq!(commands, vec![sys::BPF_MAP_LOOKUP_AND_DELETE_ELEM, sys::BPF_MAP_LOOKUP_ELEM]);
    assert_eq!(support.mode(), SupportMode::Unsupported);
    let r = consume_map_element_with(&support, |c| {
        assert_eq!(c, sys::BPF_MAP_LOOKUP_ELEM);
        Ok(())
    });
    assert_eq!(r, Ok(false));
    let support = CommandSupport::new();
    assert_eq!(consume_map_element_with(&support, |_| Err(Errno(libc::EPERM))), Err(Errno(libc::EPERM)));
    assert_eq!(support.mode(), SupportMode::Unknown);
}

// mapScanScratch::scanFallback: GET_NEXT_KEY iteration, a vanished value is skipped, the cursor
// survives across budgets and completion resets the traversal.
#[test]
fn fallback_scan_resumes_and_skips_vanished_values() {
    let keys: Vec<u32> = (0..10).collect();
    let next_key = |cur: Option<&u32>, next: &mut u32| -> Result<(), Errno> {
        let i = cur.map_or(0, |c| keys.iter().position(|k| k == c).unwrap() + 1);
        match keys.get(i) {
            Some(k) => {
                *next = *k;
                Ok(())
            }
            None => Err(Errno(libc::ENOENT)),
        }
    };
    let lookup = |k: &u32, v: &mut u32| {
        if *k == 4 {
            return Err(Errno(libc::ENOENT));
        }
        *v = k * 2;
        Ok(())
    };
    let mut scratch = MapScanScratch::<u32, u32>::new();
    let mut seen = Vec::new();
    let first = scratch.scan_fallback(next_key, lookup, 64, 6, |k, v| seen.push((k, v))).unwrap();
    assert_eq!(first, MapScanResult { scanned: 6, ..Default::default() });
    let last = scratch.scan_fallback(next_key, lookup, 64, 6, |k, v| seen.push((k, v))).unwrap();
    assert_eq!(last, MapScanResult { scanned: 4, entries: 10, complete: true, restarted: false });
    assert_eq!(seen.len(), 9);
    assert!(!seen.iter().any(|(k, _)| *k == 4));
    // capacity reached completes without waiting for ENOENT
    let again = scratch.scan_fallback(next_key, lookup, 3, 10, |_, _| {}).unwrap();
    assert!(again.complete && again.entries == 3);
}

// mapScanScratch::scan: invalid arguments and a closed map.
#[test]
fn scan_rejects_invalid_arguments() {
    let mut scratch = MapScanScratch::<u32, u32>::new();
    assert_eq!(scratch.scan(None, 1, 1, |_, _| {}).unwrap_err().1, ERR_BACKEND_CLOSED);
}

fn privileged() -> bool {
    if std::env::var("KITE_EBPF_PRIV").as_deref() == Ok("1") {
        return true;
    }
    eprintln!("skipped: set KITE_EBPF_PRIV=1 (needs CAP_BPF)");
    false
}

fn count_entries(map: &MapFd) -> u32 {
    let mut cur: Option<u32> = None;
    let mut n = 0;
    loop {
        let mut next = 0u32;
        match map.next_key(cur.as_ref(), &mut next) {
            Ok(()) => {
                n += 1;
                cur = Some(next);
            }
            Err(e) if e.0 == libc::ENOENT => return n,
            Err(e) => panic!("next key: {e}"),
        }
    }
}

// sing-ebpf map_integration_test.go::TestMapBatchIntegration (kernel and forced fallback).
#[test]
#[ignore]
fn test_map_batch_integration() {
    if !privileged() {
        return;
    }
    for force_fallback in [false, true] {
        let map = MapFd::create(sys::BPF_MAP_TYPE_HASH, 4, 8, 8, 0).expect("create map");
        let keys = [1u32, 2, 3, 4];
        let values = [10u64, 20, 30, 40];
        let update_support = CommandSupport::new();
        let delete_support = CommandSupport::new();
        if force_fallback {
            update_support.mark_unsupported();
            delete_support.mark_unsupported();
        }
        let (processed, r) = update_map_batch(Some(&map), &keys, &values, 0, &update_support);
        assert!(r.is_ok() && processed == 4, "batch update: processed={processed} err={r:?}");
        for (key, want) in keys.iter().zip(values) {
            let mut value = 0u64;
            map.lookup(key, &mut value).unwrap();
            assert_eq!(value, want, "unexpected value for key {key}");
        }
        assert_eq!(count_entries(&map), 4);
        let (processed, r) = delete_map_batch(Some(&map), &keys, &delete_support);
        assert!(r.is_ok() && processed == 4, "batch delete: processed={processed} err={r:?}");
        for key in keys {
            let mut value = 0u64;
            assert_eq!(map.lookup(&key, &mut value), Err(Errno(libc::ENOENT)), "deleted key {key} remains");
        }
        assert_eq!(count_entries(&map), 0);
    }
}

// sing-ebpf map_integration_test.go::TestLRUFallbackBoundedIntegration
#[test]
#[ignore]
fn test_lru_fallback_bounded_integration() {
    if !privileged() {
        return;
    }
    let map = MapFd::create(sys::BPF_MAP_TYPE_LRU_HASH, 8, 8, 8, 0).expect("create LRU map");
    for key in 0u64..256 {
        map.update(&key, &(key + 1), sys::BPF_ANY).unwrap_or_else(|e| panic!("update LRU at key {key}: {e}"));
    }
    let mut cur: Option<u64> = None;
    let mut n = 0;
    loop {
        let mut next = 0u64;
        match map.next_key(cur.as_ref(), &mut next) {
            Ok(()) => {
                n += 1;
                cur = Some(next);
            }
            Err(e) if e.0 == libc::ENOENT => break,
            Err(e) => panic!("{e}"),
        }
    }
    assert_eq!(n, 8, "unexpected bounded LRU entry count");
}

// sing-ebpf map_integration_test.go::TestMapScanBudgetIntegration
#[test]
#[ignore]
fn test_map_scan_budget_integration() {
    if !privileged() {
        return;
    }
    for fallback in [false, true] {
        let map = MapFd::create(sys::BPF_MAP_TYPE_HASH, 4, 4, 512, 0).expect("create map");
        for key in 0u32..300 {
            map.update(&key, &key, sys::BPF_ANY).unwrap();
        }
        let mut scratch = MapScanScratch::<u32, u32>::new();
        if fallback {
            scratch.lookup_support.mark_unsupported();
        }
        let mut visited = std::collections::HashSet::new();
        let mut complete = false;
        for _ in 0..40 {
            let result = scratch
                .scan(Some(&map), 512, 32, |key, value| {
                    assert_eq!(key, value, "corrupt value");
                    visited.insert(key);
                })
                .unwrap_or_else(|(r, e)| panic!("scan: {r:?} {e}"));
            assert!(result.scanned <= 32, "budget exceeded: {result:?}");
            if result.complete {
                assert!(result.entries == 300 && visited.len() == 300, "incomplete scan: {result:?} {}", visited.len());
                complete = true;
                break;
            }
        }
        assert!(complete, "scan never completed (fallback={fallback})");
    }
}

// N-E1: Errno Display is Go syscall.Errno.Error() — syscall_unix.go:110-118 over
// zerrors_linux_arm64.go:1633-1765 (EBADF :1642, EOPNOTSUPP :1726, ENOMEM :1645), and
// `errno N` outside the table (524 = ENOTSUPP, map.go::linuxErrnoNotSupported).
#[test]
fn errno_display_is_go_text() {
    assert_eq!(ERR_BACKEND_CLOSED.to_string(), "bad file descriptor");
    assert_eq!(Errno(libc::EOPNOTSUPP).to_string(), "operation not supported");
    assert_eq!(Errno(libc::ENOMEM).to_string(), "cannot allocate memory");
    assert_eq!(Errno(524).to_string(), "errno 524");
    assert_eq!(format!("update: {}", Errno(libc::ENOENT)), "update: no such file or directory");
}
