//! Behaviour list of [`super`] (W1-W11), sing-ebpf @57b271b `internal/core/shared_network_flow.go`.

use std::cell::Cell;
use std::collections::{HashMap, HashSet};

use core_ebpf_abi::shared_network::{SharedListenerKey, SharedOriginalValue, SharedTokenValue};
use core_ebpf_maps::{BatchCursor, Errno, ScanSource};

use super::*;
use crate::error::KernelError;
use crate::shared_flow::SharedFlowMaps;
use crate::shared_flow_release::FlowBook;
use crate::shared_network::{FlowHandle, OriginalKey};

#[derive(Default)]
struct Maps {
    original: HashMap<OriginalKey, SharedTokenValue>,
    token: HashMap<(u16, [u8; 16], u16), SharedOriginalValue>,
    gone: HashSet<u16>,
    changed: HashSet<u16>,
    fail_lookup: HashSet<u16>,
    fail_delete: HashSet<u16>,
    fail_lookup_errno: HashMap<u16, i32>,
    fail_token_delete: bool,
    batch_error: Cell<Option<i32>>,
    deleted: Vec<u16>,
}

fn tk(k: &SharedListenerKey) -> (u16, [u8; 16], u16) {
    (k.listener_port, k.token_addr, k.client_port)
}

impl Maps {
    fn sorted(&self) -> Vec<(OriginalKey, SharedTokenValue)> {
        let mut v: Vec<_> = self.original.iter().map(|(k, v)| (*k, *v)).collect();
        v.sort_by_key(|(k, _)| (k.ifindex, k.client_port));
        v
    }
    /// a flow of client port `n` on `ifindex`, last seen at `seen`, in both maps
    fn add(&mut self, n: u16, ifindex: u32, seen: u64) -> FlowHandle {
        let key =
            OriginalKey { ifindex, family: 2, protocol: 6, client_port: n, original_port: 443, ..Default::default() };
        let mut token = [0u8; 16];
        token[..4].copy_from_slice(&[198, 18, 0, n as u8]);
        let flow = FlowHandle::from_original(key, token, 7895, n as u64 + 100);
        self.original.insert(
            key,
            SharedTokenValue { token_addr: token, generation: flow.generation, last_seen_ns: seen, reserved: 0 },
        );
        self.token.insert(
            tk(&flow.listener_key()),
            SharedOriginalValue { generation: flow.generation, ..Default::default() },
        );
        flow
    }
}

impl SharedFlowMaps for Maps {
    fn lookup_token(&self, key: &SharedListenerKey) -> Result<SharedOriginalValue, KernelError> {
        self.token.get(&tk(key)).copied().ok_or_else(|| KernelError::errno(libc::ENOENT))
    }
    fn insert_token(&mut self, _: &SharedListenerKey, _: &SharedOriginalValue) -> Result<(), KernelError> {
        unreachable!()
    }
    fn delete_token(&mut self, key: &SharedListenerKey) -> Result<(), KernelError> {
        if self.fail_token_delete {
            return Err(KernelError::errno(libc::EPERM));
        }
        self.token.remove(&tk(key)).map(|_| ()).ok_or_else(|| KernelError::errno(libc::ENOENT))
    }
    fn lookup_original(&self, key: &OriginalKey) -> Result<SharedTokenValue, KernelError> {
        let n = key.client_port;
        if self.fail_lookup.contains(&n) {
            return Err(KernelError::errno(libc::EPERM));
        }
        if let Some(errno) = self.fail_lookup_errno.get(&n) {
            return Err(KernelError::errno(*errno));
        }
        if self.gone.contains(&n) {
            return Err(KernelError::errno(libc::ENOENT));
        }
        let mut v = self.original.get(key).copied().ok_or_else(|| KernelError::errno(libc::ENOENT))?;
        if self.changed.contains(&n) {
            v.last_seen_ns += 1;
        }
        Ok(v)
    }
    fn insert_original(&mut self, _: &OriginalKey, _: &SharedTokenValue) -> Result<(), KernelError> {
        unreachable!()
    }
    fn delete_original(&mut self, key: &OriginalKey) -> Result<(), KernelError> {
        if self.fail_delete.contains(&key.client_port) {
            return Err(KernelError::errno(libc::EPERM));
        }
        self.deleted.push(key.client_port);
        self.original.remove(key).map(|_| ()).ok_or_else(|| KernelError::errno(libc::ENOENT))
    }
}

impl ScanSource<OriginalKey, SharedTokenValue> for Maps {
    fn batch_lookup(
        &self,
        cursor: &mut BatchCursor,
        keys: &mut [OriginalKey],
        values: &mut [SharedTokenValue],
    ) -> (u32, Result<(), Errno>) {
        if let Some(e) = self.batch_error.take() {
            return (0, Err(Errno(e)));
        }
        let all = self.sorted();
        // the cursor is the last key returned, as the kernel's: entries deleted meanwhile do not
        // shift it
        let start = match &cursor.token {
            None => 0,
            Some(t) => {
                let last =
                    (u32::from_ne_bytes(t[..4].try_into().unwrap()), u16::from_ne_bytes(t[4..6].try_into().unwrap()));
                all.iter().position(|(k, _)| (k.ifindex, k.client_port) > last).unwrap_or(all.len())
            }
        };
        let n = keys.len().min(all.len() - start);
        for i in 0..n {
            keys[i] = all[start + i].0;
            values[i] = all[start + i].1;
        }
        if n > 0 {
            let last = all[start + n - 1].0;
            let mut t = last.ifindex.to_ne_bytes().to_vec();
            t.extend_from_slice(&last.client_port.to_ne_bytes());
            cursor.token = Some(t);
        }
        if start + n >= all.len() {
            (n as u32, Err(Errno(libc::ENOENT)))
        } else {
            (n as u32, Ok(()))
        }
    }
    fn next_key(&self, current: Option<&OriginalKey>, next: &mut OriginalKey) -> Result<(), Errno> {
        let all = self.sorted();
        let index = match current {
            None => 0,
            Some(c) => match all.iter().position(|(k, _)| k == c) {
                Some(i) => i + 1,
                None => 0,
            },
        };
        match all.get(index) {
            Some((k, _)) => {
                *next = *k;
                Ok(())
            }
            None => Err(Errno(libc::ENOENT)),
        }
    }
    fn lookup(&self, key: &OriginalKey, value: &mut SharedTokenValue) -> Result<(), Errno> {
        self.original.get(key).map(|v| *value = *v).ok_or(Errno(libc::ENOENT))
    }
}

fn book() -> FlowBook {
    FlowBook::new(1 << 20, Box::new(|| {}))
}

const IDLE: i64 = 1_000;

/// W1 — shared_network_flow.go:334-336
#[test]
fn w1_invalid_arguments() {
    let mut s = FlowSweeps::default();
    let mut m = Maps::default();
    for (idle, budget) in [(0, 10), (-1, 10), (IDLE, 0)] {
        let (r, e) = s.sweep_orphaned(&mut m, &book(), 7895, 64, 5_000, idle, budget);
        assert_eq!((r, e.unwrap().errno), (SweepResult::default(), Some(libc::EINVAL)));
    }
}

/// W2 — shared_network_flow.go:343-350
#[test]
fn w2_clock_not_past_max_idle() {
    let mut s = FlowSweeps::default();
    let mut m = Maps::default();
    m.add(1, 1, 1);
    let (r, e) = s.sweep_orphaned(&mut m, &book(), 7895, 64, 1_000, IDLE, 10);
    assert_eq!(e, None);
    assert_eq!(
        r,
        SweepResult {
            usage: MapUsage { entries: 0, capacity: 64 },
            complete: true,
            usage_known: true,
            ..Default::default()
        }
    );
    assert!(m.deleted.is_empty());
}

/// W3 — shared_network_flow.go:363-370
#[test]
fn w3_candidates_are_stale_seen_entries() {
    let mut s = FlowSweeps::default();
    let mut m = Maps::default();
    m.add(1, 1, 0); // never seen
    m.add(2, 1, 3_999); // stale
    m.add(3, 1, 4_000); // exactly now - idle
    m.add(4, 1, 4_001); // fresh
    let (r, e) = s.sweep_orphaned(&mut m, &book(), 7895, 64, 5_000, IDLE, 100);
    assert_eq!(e, None);
    assert_eq!(m.deleted, vec![2, 3]);
    assert_eq!((r.scanned, r.removed, r.retained, r.complete, r.usage_known), (4, 2, 0, true, true));
    assert_eq!(r.usage, MapUsage { entries: 2, capacity: 64 });
    assert_eq!(m.token.len(), 2, "the token entries of the removed generations go too");
}

/// W4 — shared_network_flow.go:373-375
#[test]
fn w4_scan_error() {
    let mut s = FlowSweeps::default();
    let mut m = Maps::default();
    m.add(1, 1, 1);
    m.batch_error.set(Some(libc::EBADF));
    let (r, e) = s.sweep_orphaned(&mut m, &book(), 7895, 64, 5_000, IDLE, 100);
    assert_eq!(r, SweepResult { failure: "scan", ..Default::default() });
    assert_eq!(e.unwrap().message, "bad file descriptor");
}

/// W5 — shared_network_flow.go:479-481, 386-388
#[test]
fn w5_referenced_candidates_are_retained() {
    let mut s = FlowSweeps::default();
    let mut m = Maps::default();
    let held = m.add(1, 1, 1);
    let released = m.add(2, 1, 1);
    let mut b = book();
    b.retain(held);
    b.retain(released);
    b.release(&released, 5);
    let (r, _) = s.sweep_orphaned(&mut m, &b, 7895, 64, 5_000, IDLE, 100);
    assert_eq!((r.retained, r.removed), (1, 1));
    assert_eq!(m.deleted, vec![2]);
}

/// W6 — shared_network_flow.go:482-498, 389-398
#[test]
fn w6_gone_or_changed_candidates_are_skipped() {
    let mut s = FlowSweeps::default();
    let mut m = Maps::default();
    m.add(1, 1, 1);
    m.add(2, 1, 1);
    m.add(3, 1, 1);
    m.gone.insert(1);
    m.changed.insert(2);
    let (r, e) = s.sweep_orphaned(&mut m, &book(), 7895, 64, 5_000, IDLE, 100);
    assert_eq!((r.removed, r.failure, e), (1, "", None));
    assert_eq!(m.deleted, vec![3]);
}

/// W7 — shared_network_flow.go:389-395
#[test]
fn w7_delete_errors_are_joined() {
    let mut s = FlowSweeps::default();
    let mut m = Maps::default();
    for n in 1..=4 {
        m.add(n, 1, 1);
    }
    m.fail_lookup.insert(1);
    m.fail_delete.insert(2);
    m.fail_delete.insert(3);
    let (r, e) = s.sweep_orphaned(&mut m, &book(), 7895, 64, 5_000, IDLE, 100);
    assert_eq!((r.removed, r.failure), (1, "delete"));
    assert_eq!(e.unwrap().message, "operation not permitted", "the same text is joined once");
    assert_eq!(m.deleted, vec![4]);
}

/// W8 — shared_network_flow.go:382-384, 400-411
#[test]
fn w8_usage_across_partial_passes() {
    let mut s = FlowSweeps::default();
    let mut m = Maps::default();
    m.add(1, 1, 1);
    m.add(2, 1, 9_000);
    m.add(3, 1, 9_000);
    // pass 1: two entries (one removed), not complete
    let (r, _) = s.sweep_orphaned(&mut m, &book(), 7895, 64, 5_000, IDLE, 2);
    assert_eq!((r.scanned, r.removed, r.complete, r.usage_known, r.usage.entries), (2, 1, false, false, 0));
    // pass 2 completes: the batch counted 3 entries, 1 removed earlier
    let (r, _) = s.sweep_orphaned(&mut m, &book(), 7895, 64, 5_000, IDLE, 2);
    assert_eq!((r.complete, r.usage_known, r.usage.entries), (true, true, 2));
    // more removed than counted floors at 0
    let mut s = FlowSweeps::default();
    let mut m = Maps::default();
    m.add(1, 1, 1);
    let (r, _) = s.sweep_orphaned(&mut m, &book(), 7895, 64, 5_000, IDLE, 100);
    assert_eq!((r.removed, r.usage.entries), (1, 0));
    // a restart (batch lookup dropped for per-key iteration) forgets earlier removals
    let mut s = FlowSweeps::default();
    let mut m = Maps::default();
    for n in 1..=4 {
        m.add(n, 1, if n == 1 { 1 } else { 9_000 });
    }
    let (r, _) = s.sweep_orphaned(&mut m, &book(), 7895, 64, 5_000, IDLE, 2);
    assert_eq!(r.removed, 1);
    m.batch_error.set(Some(libc::ENOSPC));
    let (r, _) = s.sweep_orphaned(&mut m, &book(), 7895, 64, 5_000, IDLE, 2);
    assert!(!r.complete);
    let (r, _) = s.sweep_orphaned(&mut m, &book(), 7895, 64, 5_000, IDLE, 100);
    assert!(r.complete);
    assert_eq!(r.usage.entries, 3, "the per-key pass counted 3 and nothing removed since the restart");
}

/// W9 — shared_network_flow.go:425-440
#[test]
fn w9_purge_arguments_and_reset() {
    let mut s = FlowSweeps::default();
    let mut m = Maps::default();
    assert_eq!(s.purge_interface_flows(&mut m, 7895, 64, 0, 10).2.unwrap().errno, Some(libc::EINVAL));
    assert_eq!(s.purge_interface_flows(&mut m, 7895, 64, 3, 0).2.unwrap().errno, Some(libc::EINVAL));
    for n in 1..=3 {
        m.add(n, 7, 1);
    }
    m.add(9, 8, 1);
    // a partial pass on interface 7, then interface 8 starts over and sees its flow
    let (removed, complete, err) = s.purge_interface_flows(&mut m, 7895, 64, 7, 2);
    assert_eq!((removed, complete, err), (2, false, None));
    let (removed, complete, err) = s.purge_interface_flows(&mut m, 7895, 64, 8, 100);
    assert_eq!((removed, complete, err), (1, true, None));
    assert_eq!(m.deleted, vec![1, 2, 9]);
}

/// W10 — shared_network_flow.go:441-469
#[test]
fn w10_purge_deletes_the_interface_flows() {
    let mut s = FlowSweeps::default();
    let mut m = Maps::default();
    for n in 1..=3 {
        m.add(n, 7, 9_999);
    }
    m.add(4, 2, 1);
    m.fail_delete.insert(2);
    let (removed, complete, err) = s.purge_interface_flows(&mut m, 7895, 64, 7, 100);
    assert_eq!((removed, complete, err.unwrap().message.as_str()), (1, true, "operation not permitted"));
    assert_eq!(m.deleted, vec![1]);
    m.fail_delete.clear();
    let (removed, _, err) = s.purge_interface_flows(&mut m, 7895, 64, 7, 100);
    assert_eq!((removed, err), (2, None));
    assert!(m.original.keys().all(|k| k.ifindex == 2));
    m.batch_error.set(Some(libc::EBADF));
    let (removed, complete, err) = s.purge_interface_flows(&mut m, 7895, 64, 7, 100);
    assert_eq!((removed, complete, err.unwrap().errno), (0, false, Some(libc::EBADF)));
}

/// W11 — shared_network_flow.go:512-519, 544-566
#[test]
fn w11_stats() {
    assert_eq!(stat_total(&[]), 0);
    assert_eq!(stat_total(&[1, 2, 3]), 6);
    assert_eq!(stat_total(&[u64::MAX, 2]), 1);
    assert_eq!(
        [STAT_TOKEN_RESERVATION_FAILURE, STAT_REWRITE_FAILURE, STAT_INGRESS_FRAGMENT_PASS, STAT_EGRESS_FRAGMENT_PASS],
        [0, 1, 2, 3]
    );
}

/// W7, W-2 — shared_network_flow.go:396, sing common/exceptions/multi.go:23-49: the errors of a
/// pass are one flat, de-duplicated set: three different and one repeated read `(a | b | c)`.
#[test]
fn w7_errors_join_flat_and_unique() {
    let mut s = FlowSweeps::default();
    let mut m = Maps::default();
    for n in 1..=5 {
        m.add(n, 1, 1);
    }
    m.fail_lookup.insert(1); // operation not permitted
    m.fail_delete.insert(2); // operation not permitted (repeat)
    m.fail_lookup_errno.insert(3, libc::EIO);
    m.fail_lookup_errno.insert(4, libc::EBADF);
    let (r, e) = s.sweep_orphaned(&mut m, &book(), 7895, 64, 5_000, IDLE, 100);
    assert_eq!((r.removed, r.failure), (1, "delete"));
    assert_eq!(e.unwrap().message, "(operation not permitted | input/output error | bad file descriptor)");
}

/// W6/W7 with SF-1 — shared_network_flow.go:389-398: a candidate whose original entry went but
/// whose token delete failed is the `delete` failure and not counted.
#[test]
fn w7_removed_with_error_is_not_counted() {
    let mut s = FlowSweeps::default();
    let mut m = Maps::default();
    m.add(1, 1, 1);
    m.fail_token_delete = true;
    let (r, e) = s.sweep_orphaned(&mut m, &book(), 7895, 64, 5_000, IDLE, 100);
    assert_eq!((r.removed, r.failure), (0, "delete"));
    assert_eq!(e.unwrap().message, "operation not permitted");
    assert_eq!(m.deleted, vec![1]);
}
