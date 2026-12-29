//! The process-wide LPM trie compatibility gate every LPM map writer calls first.
//!
//! Ported from reF1nd/sing-ebpf @ c897f17c110c `internal/core/kernel_compat.go`:
//! `checkLPMTriePolicyCompatibility` with its `lpmTrieSafetyOnce` / `lpmTrieProbeOnce` pair.
//! Upstream keeps one pair of `sync.Once` per process, shared by the kernel probe
//! (`kernel_probe.go::probeLPMTrieUpdateSafety`, scope "policy") and every backend that writes an
//! LPM trie (TC, shared network, cgroup, process tracker); [`LpmTrieChecker`] is that pair and
//! [`check_lpm_trie_policy_compatibility`] the process-wide instance. The pure parts
//! (`knownUnsafeLPMTrieRelease`, `detectLPMTrieKernelSafety`, the message text) are in the crate
//! root; `probeLPMTrieUpdate` is [`crate::bpf::probe_lpm_trie_update`].
//!
//! This is the single copy: core-ebpf-selfbypass re-exports it and core-ebpf-runtime-core no
//! longer keeps its own.

use std::sync::OnceLock;

use crate::{check_lpm_trie_policy_compatibility_with, detect_lpm_trie_kernel_safety, known_unsafe_lpm_trie_release};

/// The upstream `lpmTrieSafetyOnce` / `lpmTrieProbeOnce` pair: kernel detection and the real
/// update probe each run at most once, the first time a non-empty update is checked.
pub struct LpmTrieChecker {
    safety: OnceLock<(String, bool)>,
    probe: OnceLock<Result<(), String>>,
}

impl Default for LpmTrieChecker {
    fn default() -> Self {
        Self::new()
    }
}

impl LpmTrieChecker {
    pub const fn new() -> Self {
        Self { safety: OnceLock::new(), probe: OnceLock::new() }
    }

    /// checkLPMTriePolicyCompatibility with the kernel detection and the update probe injected.
    pub fn check_with(
        &self,
        scope: &str,
        entries: usize,
        detect: impl FnOnce() -> (String, bool),
        probe: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), String> {
        if entries == 0 {
            return Ok(());
        }
        let safety = self.safety.get_or_init(detect).clone();
        check_lpm_trie_policy_compatibility_with(scope, entries, safety, || self.probe.get_or_init(probe).clone())
    }
}

/// kernel_compat.go::detectLPMTrieKernelSafety reading /proc/sys/kernel/osrelease and, only for a
/// release in the affected range, /sys/kernel/btf/vmlinux.
pub fn detect_running_lpm_trie_kernel_safety() -> (String, bool) {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").ok();
    let btf = release
        .as_deref()
        .filter(|r| known_unsafe_lpm_trie_release(r.trim()))
        .and_then(|_| std::fs::read("/sys/kernel/btf/vmlinux").ok());
    detect_lpm_trie_kernel_safety(release.as_deref(), btf.as_deref())
}

static PROCESS_CHECKER: LpmTrieChecker = LpmTrieChecker::new();

/// kernel_compat.go::checkLPMTriePolicyCompatibility(scope, entries): call before writing
/// `entries` keys into an LPM trie map. The scope text is the upstream call site's, verbatim
/// (see [`scope`]).
pub fn check_lpm_trie_policy_compatibility(scope: &str, entries: usize) -> Result<(), String> {
    PROCESS_CHECKER.check_with(scope, entries, detect_running_lpm_trie_kernel_safety, crate::bpf::probe_lpm_trie_update)
}

/// The scope strings of the upstream call sites, verbatim, so every writer reports the same text.
pub mod scope {
    /// kernel_probe.go::probeLPMTrieUpdateSafety
    pub const PROBE: &str = "policy";
    /// cgroup_backend.go (UID policy table of the cgroup backend)
    pub const CGROUP_UID: &str = "UID";
    /// cgroup_backend.go::updateDestinationCIDRPolicy / cgroup_policy_runtime.go
    pub const CGROUP_BYPASS_CIDR: &str = "eBPF cgroup bypass CIDR";
    /// process_tracker.go
    pub const PROCESS_UID: &str = "eBPF process UID policy";
    /// tc.go::prepareTC
    pub const TC_UID_AND_SOURCE_CIDR: &str = "TC eBPF UID and source CIDR";
    /// tc.go::updateDestinationCIDRPolicy
    pub const TC_BYPASS_CIDR: &str = "TC eBPF bypass CIDR";
    /// shared_network_policy_runtime.go::initializeSourceCIDRPolicy
    pub const SHARED_SOURCE_CIDR: &str = "shared-network source CIDR";
    /// shared_network_policy_runtime.go::updateDestinationCIDRPolicy
    pub const SHARED_BYPASS_CIDR: &str = "shared-network bypass CIDR";

    /// policy_runtime.go::populatePolicyMaps: `scope + " " + entry.name` per LPM target.
    pub fn policy_entry(scope: &str, entry: &str) -> String {
        format!("{scope} {entry}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    // Moved from core-ebpf-runtime-core kernel.rs (lpm_refused_on_affected_kernel_without_fix_btf):
    // an affected kernel without the fix fails closed before any probe update.
    #[test]
    fn refused_on_affected_kernel_without_fix_btf() {
        let probes = Cell::new(0);
        let c = LpmTrieChecker::new();
        let err = c
            .check_with(
                "destination",
                3,
                || detect_lpm_trie_kernel_safety(Some("6.6.30-android15\n"), None),
                || {
                    probes.set(probes.get() + 1);
                    Ok(())
                },
            )
            .unwrap_err();
        assert!(err.contains("refusing to update destination LPM trie on kernel 6.6.30-android15"));
        assert_eq!(probes.get(), 0, "must fail closed before any LPM update");
        let c = LpmTrieChecker::new();
        assert!(c
            .check_with("s", 1, || detect_lpm_trie_kernel_safety(Some("6.6.30"), Some(b"xx no fix here")), || Ok(()))
            .is_err());
    }

    // Moved from runtime-core (lpm_allowed_when_btf_carries_fix_or_release_unaffected).
    #[test]
    fn allowed_when_btf_carries_fix_or_release_unaffected() {
        for (release, btf) in
            [(Some("6.6.30"), Some(&b"..bpf_lpm_trie_key_u8.."[..])), (Some("6.6.47"), None), (None, None)]
        {
            let c = LpmTrieChecker::new();
            assert!(c.check_with("s", 1, || detect_lpm_trie_kernel_safety(release, btf), || Ok(())).is_ok());
        }
    }

    // Moved from runtime-core (lpm_zero_entries_skips_and_probe_runs_once): entries == 0 never
    // detects or probes; the probe result is cached like lpmTrieProbeOnce.
    #[test]
    fn zero_entries_skip_and_probe_runs_once() {
        let c = LpmTrieChecker::new();
        assert!(c.check_with("s", 0, || panic!("detected"), || panic!("probed")).is_ok());
        let probes = Cell::new(0);
        let probe = || {
            probes.set(probes.get() + 1);
            Err("EPERM".to_string())
        };
        assert_eq!(
            c.check_with("a", 1, || ("6.1.0".into(), false), probe).unwrap_err(),
            "probe a LPM trie update: EPERM"
        );
        assert_eq!(
            c.check_with("b", 1, || panic!("detected twice"), || panic!("probed twice")).unwrap_err(),
            "probe b LPM trie update: EPERM"
        );
        assert_eq!(probes.get(), 1);
    }

    // Moved from core-ebpf-selfbypass kernel_compat.rs (lpm_policy_check): message text verbatim.
    #[test]
    fn message_text() {
        let c = LpmTrieChecker::new();
        assert_eq!(
            c.check_with(scope::PROCESS_UID, 3, || ("6.6.30".into(), true), || Ok(())).unwrap_err(),
            "refusing to update eBPF process UID policy LPM trie on kernel 6.6.30: this release may panic under the Linux \
             LPM trie UBSAN defect; update to 6.6.47 or a kernel containing bpf_lpm_trie_key_u8"
        );
        let c = LpmTrieChecker::new();
        assert_eq!(
            c.check_with("x", 1, || (String::new(), false), || Err("operation not permitted".into())).unwrap_err(),
            "probe x LPM trie update: operation not permitted"
        );
        assert_eq!(scope::policy_entry("TC eBPF", "local bypass IPv4"), "TC eBPF local bypass IPv4");
    }
}
