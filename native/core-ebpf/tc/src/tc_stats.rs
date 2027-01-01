//! `TCBackend.Stats` (sing-ebpf c897f17 internal/core/tc.go:1047-1110; `TCStats` :61-76, the
//! `tcStat*` indices :43-56 = [`core_ebpf_abi::tc::stat`]): the native TC error counters read on
//! demand, one per-CPU lookup per counter, for the diagnostics snapshot's `tc` counter source
//! (sing-box 8fcc403 protocol/ebpf/diagnostics_snapshot.go:420-436).
//!
//! Behaviour list (each has a test in `tc_stats_tests.rs`):
//! - TS1 the eleven counters are read in the index order of tc.go:1075-1107; the first failed read
//!   is the whole call's error (no partial stats).
//! - TS2 `return_lookup_failures` is the sum of flow-missing, generation-mismatch,
//!   fragment-missing and fragment-expired (tc.go:1108; Go uint64, so it wraps).
//! - TS3 a closed backend (no runtime) or an object without `tc_stats` is `errBackendClosed`
//!   (EBADF, tc.go:1049-1059), read through [`crate::backend::TcObjects::tc_stat`].

use crate::error::TcError;
use core_ebpf_abi::tc::stat;

/// tc.go:61-76 `TCStats`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TcStats {
    pub socket_lookup_failures: u64,
    pub sk_assign_failures: u64,
    pub assignment_update_failures: u64,
    pub local_fragment_passes: u64,
    pub shared_fragment_passes: u64,
    pub return_update_failures: u64,
    pub return_conflicts: u64,
    pub return_flow_missing: u64,
    pub return_generation_mismatch: u64,
    pub return_fragment_missing: u64,
    pub return_fragment_expired: u64,
    /// The compatibility aggregate of the classified return lookup failures above.
    pub return_lookup_failures: u64,
}

/// TS1/TS2: tc.go:1073-1109 over `read(index)` (one summed per-CPU element).
pub fn read_tc_stats(mut read: impl FnMut(u32) -> Result<u64, TcError>) -> Result<TcStats, TcError> {
    let mut s = TcStats {
        socket_lookup_failures: read(stat::SOCKET_LOOKUP_FAILURE)?,
        sk_assign_failures: read(stat::SK_ASSIGN_FAILURE)?,
        assignment_update_failures: read(stat::ASSIGNMENT_UPDATE_FAILURE)?,
        local_fragment_passes: read(stat::LOCAL_FRAGMENT_PASS)?,
        shared_fragment_passes: read(stat::SHARED_FRAGMENT_PASS)?,
        return_update_failures: read(stat::RETURN_UPDATE_FAILURE)?,
        return_conflicts: read(stat::RETURN_CONFLICT)?,
        return_flow_missing: read(stat::RETURN_FLOW_MISSING)?,
        return_generation_mismatch: read(stat::RETURN_GENERATION_MISMATCH)?,
        return_fragment_missing: read(stat::RETURN_FRAGMENT_MISSING)?,
        return_fragment_expired: read(stat::RETURN_FRAGMENT_EXPIRED)?,
        return_lookup_failures: 0,
    };
    s.return_lookup_failures = s
        .return_flow_missing
        .wrapping_add(s.return_generation_mismatch)
        .wrapping_add(s.return_fragment_missing)
        .wrapping_add(s.return_fragment_expired);
    Ok(s)
}

/// TS3: tc.go:1062-1072 `read(index)`: the per-CPU `tc_stats` element summed over the possible
/// CPUs (Go's uint64 sum wraps); the fd is the caller's for the borrow.
pub fn read_tc_stat_fd(fd: std::os::fd::RawFd, index: u32) -> Result<u64, TcError> {
    use std::os::fd::BorrowedFd;
    // SAFETY: the fd stays open for the borrow (the duplicate the caller holds).
    let owned =
        unsafe { BorrowedFd::borrow_raw(fd) }.try_clone_to_owned().map_err(|e| TcError::kernel(e.to_string()))?;
    let data = aya::maps::MapData::from_fd(owned).map_err(|e| TcError::kernel(e.to_string()))?;
    let array = aya::maps::PerCpuArray::<_, u64>::try_from(aya::maps::Map::PerCpuArray(data))
        .map_err(|e| TcError::kernel(e.to_string()))?;
    let values = array.get(&index, 0).map_err(|e| TcError::kernel(e.to_string()))?;
    Ok(values.iter().fold(0u64, |total, v| total.wrapping_add(*v)))
}

#[cfg(test)]
#[path = "tc_stats_tests.rs"]
mod tests;
