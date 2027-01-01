//! TS1–TS3 of [`super`] (sing-ebpf c897f17 internal/core/tc.go:1047-1110).

use super::*;
use crate::backend::tests::{loaded, prepared, Shared};
use crate::backend::{TcBackend, TcObjects};
use crate::TcErrorKind;

/// TS1/TS2 — tc.go:1073-1109: every counter from its own index, the return-lookup aggregate the
/// wrapping sum of the four classified return failures.
#[test]
fn ts1_ts2_stats_by_index_and_the_return_lookup_aggregate() {
    let s = read_tc_stats(|i| Ok(u64::from(i) + 1)).unwrap();
    assert_eq!(
        s,
        TcStats {
            socket_lookup_failures: 1,
            sk_assign_failures: 2,
            assignment_update_failures: 3,
            local_fragment_passes: 4,
            shared_fragment_passes: 5,
            return_update_failures: 6,
            return_conflicts: 7,
            return_flow_missing: 8,
            return_generation_mismatch: 9,
            return_fragment_missing: 10,
            return_fragment_expired: 11,
            return_lookup_failures: 8 + 9 + 10 + 11,
        }
    );
    let wrapped = read_tc_stats(|i| {
        Ok(if i == stat::RETURN_FLOW_MISSING { u64::MAX } else { u64::from(i == stat::RETURN_FRAGMENT_EXPIRED) * 2 })
    })
    .unwrap();
    assert_eq!(wrapped.return_lookup_failures, 1, "Go's uint64 sum wraps");
}

/// TS1 — tc.go:1075-1107: the first failed read is the call's error; nothing after it is read.
#[test]
fn ts1_first_failed_read_is_the_error() {
    let mut read = Vec::new();
    let e = read_tc_stats(|i| {
        read.push(i);
        if i == stat::RETURN_UPDATE_FAILURE {
            Err(TcError::kernel("lookup failed"))
        } else {
            Ok(0)
        }
    })
    .unwrap_err();
    assert_eq!(e.message, "lookup failed");
    assert_eq!(read, (0..=stat::RETURN_UPDATE_FAILURE).collect::<Vec<_>>());
}

/// An object whose `tc_stats` holds `index * 10`.
struct Counting(Shared);

impl TcObjects for Counting {
    fn close(&mut self, external_self_map: bool, external_self_storage: bool) -> Result<(), TcError> {
        self.0.close(external_self_map, external_self_storage)
    }
    fn tc_stat(&self, index: u32) -> Result<u64, TcError> {
        Ok(u64::from(index) * 10)
    }
}

/// TS3 — tc.go:1049-1060: the backend reads its object's `tc_stats`; an object without the map
/// and a closed backend are `errBackendClosed` (EBADF).
#[test]
fn ts3_backend_stats_read_the_object_and_closed_is_ebadf() {
    let s = Shared::default();
    let mut l = loaded(&s);
    l.objects = Box::new(Counting(s.clone()));
    let b = TcBackend::assemble(&prepared(), l, || Ok(())).unwrap();
    let stats = b.stats().unwrap();
    assert_eq!(stats.sk_assign_failures, 10);
    assert_eq!(stats.return_fragment_expired, 100);
    b.close().unwrap();
    let e = b.stats().unwrap_err();
    assert_eq!((e.kind, e.message.as_str()), (TcErrorKind::Closed, "bad file descriptor"));

    let plain = TcBackend::assemble(&prepared(), loaded(&Shared::default()), || Ok(())).unwrap();
    assert_eq!(plain.stats().unwrap_err().kind, TcErrorKind::Closed, "no tc_stats map");
}
