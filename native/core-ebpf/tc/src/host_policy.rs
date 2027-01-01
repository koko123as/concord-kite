//! The TC backend's host-address policy (b.2 B2-R part 4): `tc_host_ipv4` / `tc_host_ipv6`
//! replaced incrementally from the addresses the backend last wrote, its own partial work rolled
//! back on failure, and a failed rollback reported apart so `TCBackend.UpdateHostAddresses` marks
//! the backend unusable.
//!
//! sing-ebpf @57b271b `internal/core/policy_runtime.go::{replaceHostAddressPolicy (342-363),
//! replaceHostAddressMap (365-400)}`, `map.go::{policyRollbackError, policyUpdateError,
//! policyRollbackFailed}` (442-465), `host_policy.go::compileHostAddresses` (9-37, ported as
//! `core_ebpf_config::policy::compile_host_addresses`); the backend half
//! (`TCBackend.UpdateHostAddresses`, tc.go:1198-1267) is
//! [`TcBackend::update_host_addresses`](crate::backend::TcBackend::update_host_addresses).
//!
//! Behaviour list (one test each, in `host_policy_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | HA1 | the map diff: keys of `next` not in `current` are added (value 1, `UpdateAny`) in `next` order, then keys of `current` not in `next` deleted in `current` order; unchanged keys are not written | policy_runtime.go:365-385, 386-388 |
//! | HA2 | a failed add deletes the keys this call added before it; the error is `update: <e>`; a failed rollback is joined as `rollback added host addresses: <e>` and marks the rollback failed | policy_runtime.go:389-396, map.go:455-460 |
//! | HA3 | a delete of a key that is already gone (ENOENT) is not an error; another failed delete re-adds the keys removed before it and deletes every added key; the error is `delete: <e>`, a failed rollback joined as `rollback host address update: <e>` | policy_runtime.go:397-408 |
//! | HA4 | the policy: IPv4 first, its error caused `update TC eBPF IPv4 host addresses`; an IPv6 failure is caused `update TC eBPF IPv6 host addresses` and puts IPv4 back; that rollback failing is joined as `rollback TC eBPF IPv4 host addresses: <e>` and marks the rollback failed; a rollback failure of either map's own step keeps its mark through the cause | policy_runtime.go:342-363, map.go:462-465 |
//! | HA5 | `TCBackend.UpdateHostAddresses`: more than 4096 addresses of a family is `TC eBPF host address policy exceeds map capacity` before anything else; a closed / rebuild-required backend refuses; the maps are replaced from the recorded lists; a failed replace is returned as it is, a failed rollback invalidates the backend (`host address policy`) | tc.go:1198-1227 |
//! | HA6 | after the maps, the lists are recorded and the control flags HOST_IPV4 (1<<16) / HOST_IPV6 (1<<17) set exactly for a non-empty family, then the control published | tc.go:1228-1244 |
//! | HA7 | a failed control publish puts the maps back to the previous lists and returns the publish error with the lists and flags as before; when that restore fails, the backend is invalidated with the publish error and the restore error joined | tc.go:1245-1266 |
//! | HA8 | `Close` drops the recorded lists (with the rest of the runtime state, after the object close) | tc.go:1479-1480 |
//!
//! Divergences (推断):
//! - HA2/HA3: Go calls `E.Cause(rollbackErr, …)` also when every rollback step succeeded (or there
//!   was none, i.e. the first add failed); sing's `E.Cause` panics on a nil error
//!   (sagernet/sing@c2d2d0790875 common/exceptions/error.go:29-33). Decision (NetProxy runs this
//!   runtime as it is, so a panic there takes the whole sing-box process down, which is not a
//!   behaviour to keep): the error is the update error alone, with no rollback mark, which is what
//!   `policyUpdateError(err, nil)` means (map.go:455-458). Tests `ha2_first_add_failure_*` and
//!   `ha3_*_rollback_ok`.
//! - HA7: when the restore fails Go leaves `b.hostIPv4/6` and `b.control.Flags` at the new
//!   values (tc.go:1229-1264), so `invalidateLocked` writes `{enabled 0, new host flags}`; the
//!   port does the same (`TcControlState::set_unpublished` before the invalidate). Test
//!   `ha7_failed_restore_invalidates_with_the_new_flags`.

use std::collections::HashSet;
use std::hash::Hash;

use core_ebpf_maps::Errno;

use crate::populate_sys::cilium_map_error;
use crate::TcError;

/// tc.go / cgroup_maps.go `maxHostAddressPolicyEntries`
pub const MAX_HOST_ADDRESS_POLICY_ENTRIES: usize = 4096;

/// The `tc_host_ipv4` / `tc_host_ipv6` hash maps (value `uint8(1)`).
pub trait HostAddressMaps: Send {
    /// `Update(&key, &1, UpdateAny)` on the family's map.
    fn update(&mut self, ipv6: bool, key: &[u8]) -> Result<(), Errno>;
    /// `Delete(&key)` on the family's map.
    fn delete(&mut self, ipv6: bool, key: &[u8]) -> Result<(), Errno>;
}

/// `policyUpdateError` / `policyRollbackError`: the text, and whether a rollback failed
/// (`policyRollbackFailed`).
#[derive(Debug, Clone, PartialEq, Eq)]
///
/// HA7-1: `parts` are the `[update, rollback]` members of a top-level `policyRollbackError`
/// (map.go:451-453), empty for a single error or one wrapped by `E.Cause`.
pub struct HostPolicyError {
    pub message: String,
    pub rollback_failed: bool,
    pub parts: Vec<String>,
}

impl HostPolicyError {
    fn new(message: String) -> Self {
        HostPolicyError { message, rollback_failed: false, parts: Vec::new() }
    }

    /// map.go:455-460 with a failed rollback.
    fn rolled_back(update: String, rollback: String) -> Self {
        HostPolicyError {
            message: format!("{update}\n{rollback}"),
            rollback_failed: true,
            parts: vec![update, rollback],
        }
    }

    /// The backend error: a `policyRollbackError` keeps its two members (see [`TcError::rollback`]).
    pub fn into_tc_error(self) -> TcError {
        match <[String; 2]>::try_from(self.parts) {
            Ok([update, rollback]) => TcError::rollback(TcError::kernel(update), TcError::kernel(rollback)),
            Err(_) => TcError::kernel(self.message),
        }
    }

    /// map.go:455-460 `policyUpdateError(update, E.Cause(rollback, what))`; a rollback that did not
    /// fail leaves the update error as it is (see the divergences).
    fn with_rollback(update: String, rollback: Option<String>, what: &str) -> Self {
        match rollback {
            None => HostPolicyError::new(update),
            // errors.Join: one per line
            Some(r) => HostPolicyError::rolled_back(update, format!("{what}: {r}")),
        }
    }

    /// `E.Cause(err, what)`: the rollback mark survives (`errors.As` unwraps through the cause).
    fn cause(self, what: &str) -> Self {
        HostPolicyError {
            message: format!("{what}: {}", self.message),
            rollback_failed: self.rollback_failed,
            parts: Vec::new(),
        }
    }
}

impl std::fmt::Display for HostPolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// sing `E.Errors` of the rollback steps: none is `None`, one its text, several (distinct texts)
/// `(a | b)`.
fn errors(texts: Vec<String>) -> Option<String> {
    let mut uniq: Vec<String> = Vec::new();
    for t in texts {
        if !uniq.contains(&t) {
            uniq.push(t);
        }
    }
    match uniq.len() {
        0 => None,
        1 => uniq.pop(),
        _ => Some(format!("({})", uniq.join(" | "))),
    }
}

fn update_text(e: Errno) -> String {
    // cilium map.go:1072-1074 "update: %w" over wrapMapError
    format!("update: {}", cilium_map_error(e))
}

fn delete_text(e: Errno) -> String {
    // cilium map.go:1093-1095 "delete: %w" over wrapMapError
    format!("delete: {}", cilium_map_error(e))
}

/// HA1-HA3: policy_runtime.go:365-400 `replaceHostAddressMap`.
pub fn replace_host_address_map<K: AsRef<[u8]> + Eq + Hash + Copy>(
    maps: &mut dyn HostAddressMaps,
    ipv6: bool,
    current: &[K],
    next: &[K],
) -> Result<(), HostPolicyError> {
    let current_set: HashSet<K> = current.iter().copied().collect();
    let next_set: HashSet<K> = next.iter().copied().collect();
    let added: Vec<K> = next.iter().filter(|k| !current_set.contains(k)).copied().collect();
    let removed: Vec<K> = current.iter().filter(|k| !next_set.contains(k)).copied().collect();
    for (index, key) in added.iter().enumerate() {
        if let Err(e) = maps.update(ipv6, key.as_ref()) {
            let rollback = added[..index].iter().filter_map(|k| maps.delete(ipv6, k.as_ref()).err().map(delete_text));
            let rollback = errors(rollback.collect());
            return Err(HostPolicyError::with_rollback(update_text(e), rollback, "rollback added host addresses"));
        }
    }
    for (index, key) in removed.iter().enumerate() {
        match maps.delete(ipv6, key.as_ref()) {
            Ok(()) => {}
            // errors.Is(err, unix.ENOENT) / ErrKeyNotExist
            Err(e) if e.0 == libc::ENOENT => {}
            Err(e) => {
                let mut rollback: Vec<String> = Vec::new();
                for k in &removed[..index] {
                    rollback.extend(maps.update(ipv6, k.as_ref()).err().map(update_text));
                }
                for k in &added {
                    rollback.extend(maps.delete(ipv6, k.as_ref()).err().map(delete_text));
                }
                return Err(HostPolicyError::with_rollback(
                    delete_text(e),
                    errors(rollback),
                    "rollback host address update",
                ));
            }
        }
    }
    Ok(())
}

/// HA4: policy_runtime.go:342-363 `replaceHostAddressPolicy`.
pub fn replace_host_address_policy(
    maps: &mut dyn HostAddressMaps,
    current_ipv4: &[[u8; 4]],
    current_ipv6: &[[u8; 16]],
    next_ipv4: &[[u8; 4]],
    next_ipv6: &[[u8; 16]],
) -> Result<(), HostPolicyError> {
    replace_host_address_map(maps, false, current_ipv4, next_ipv4)
        .map_err(|e| e.cause("update TC eBPF IPv4 host addresses"))?;
    if let Err(e) = replace_host_address_map(maps, true, current_ipv6, next_ipv6) {
        let update = e.cause("update TC eBPF IPv6 host addresses");
        if let Err(rollback) = replace_host_address_map(maps, false, next_ipv4, current_ipv4) {
            // policy_runtime.go:359
            return Err(HostPolicyError::rolled_back(
                update.message,
                format!("rollback TC eBPF IPv4 host addresses: {}", rollback.message),
            ));
        }
        return Err(update);
    }
    Ok(())
}

#[cfg(test)]
#[path = "host_policy_tests.rs"]
pub(crate) mod tests;
