//! Kernel capability checks.
//!
//! Ported from sing-ebpf internal/core/kernel_compat.go and kernel_probe.go
//! (knownUnsafeLPMTrieRelease, leadingVersionNumber, detectLPMTrieKernelSafety,
//! checkLPMTriePolicyCompatibility, classifyKernelProbeError, memlockProbeResult,
//! KernelProbeReport).

/// BTF type name added by the upstream fix for the 6.6.0–6.6.46 LPM trie UBSAN defect.
pub const LPM_TRIE_FLEXIBLE_KEY_FIX: &str = "bpf_lpm_trie_key_u8";

/// Host reads the checks need; the real implementation reads /proc and /sys, tests use fakes.
pub trait KernelHost {
    /// Contents of /proc/sys/kernel/osrelease, or None when unreadable.
    fn os_release(&self) -> Option<String>;
    /// Contents of /sys/kernel/btf/vmlinux, or None when unreadable.
    fn vmlinux_btf(&self) -> Option<Vec<u8>>;
    /// Try one LPM trie update on a throwaway map.
    fn probe_lpm_trie_update(&self) -> Result<(), String>;
}

fn leading_version_number(value: &str) -> Option<u64> {
    let end = value.bytes().take_while(u8::is_ascii_digit).count();
    if end == 0 {
        return None;
    }
    value[..end].parse().ok()
}

/// kernel_compat.go::knownUnsafeLPMTrieRelease — 6.6.0 through 6.6.46.
pub fn known_unsafe_lpm_trie_release(release: &str) -> bool {
    let version = release.split('-').next().unwrap_or("");
    let parts: Vec<&str> = version.split('.').collect();
    if parts.len() < 3 {
        return false;
    }
    match (
        leading_version_number(parts[0]),
        leading_version_number(parts[1]),
        leading_version_number(parts[2]),
    ) {
        (Some(6), Some(6), Some(patch)) => patch < 47,
        _ => false,
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LpmTrieKernelSafety {
    pub release: String,
    pub unsafe_: bool,
}

/// kernel_compat.go::detectLPMTrieKernelSafety — BTF carrying the fix type is a positive
/// signal; without BTF on an affected release, fail closed.
pub fn detect_lpm_trie_kernel_safety(host: &dyn KernelHost) -> LpmTrieKernelSafety {
    let Some(raw) = host.os_release() else {
        return LpmTrieKernelSafety::default();
    };
    let release = raw.trim().to_string();
    let mut safety = LpmTrieKernelSafety { release, unsafe_: false };
    if !known_unsafe_lpm_trie_release(&safety.release) {
        return safety;
    }
    let fixed = host
        .vmlinux_btf()
        .map(|btf| contains(&btf, LPM_TRIE_FLEXIBLE_KEY_FIX.as_bytes()))
        .unwrap_or(false);
    safety.unsafe_ = !fixed;
    safety
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// kernel_compat.go::checkLPMTriePolicyCompatibility. Detection and the probe run once per
/// checker, as the upstream sync.Once pair does.
pub struct LpmTrieChecker {
    safety: Option<LpmTrieKernelSafety>,
    probe: Option<Result<(), String>>,
}

impl Default for LpmTrieChecker {
    fn default() -> Self {
        Self::new()
    }
}

impl LpmTrieChecker {
    pub fn new() -> Self {
        Self { safety: None, probe: None }
    }

    pub fn check(&mut self, host: &dyn KernelHost, scope: &str, entries: usize) -> Result<(), String> {
        if entries == 0 {
            return Ok(());
        }
        let safety = self.safety.get_or_insert_with(|| detect_lpm_trie_kernel_safety(host));
        if safety.unsafe_ {
            return Err(format!(
                "refusing to update {scope} LPM trie on kernel {}: this release may panic under the Linux LPM trie UBSAN defect; update to 6.6.47 or a kernel containing {LPM_TRIE_FLEXIBLE_KEY_FIX}",
                safety.release
            ));
        }
        let probe = self.probe.get_or_insert_with(|| host.probe_lpm_trie_update());
        probe.clone().map_err(|e| format!("probe {scope} LPM trie update: {e}"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProbeStatus {
    Pass,
    Warn,
    Fail,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeLevel {
    /// Missing means the listener cannot start.
    Required,
    /// Missing means an optional fast path falls back.
    Performance,
}

/// Probe error class, the errno-independent view of kernel_probe.go::classifyKernelProbeError.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeError {
    NotSupported,
    Enosys,
    Einval,
    Eopnotsupp,
    Enoprotoopt,
    /// Android/Linux ENOTSUPP (524).
    LinuxNotSupported,
    Other,
}

pub fn classify_probe_error(err: Option<ProbeError>) -> ProbeStatus {
    match err {
        None => ProbeStatus::Pass,
        Some(ProbeError::Other) => ProbeStatus::Unknown,
        Some(_) => ProbeStatus::Fail,
    }
}

/// kernel_probe.go::memlockProbeResult.
pub fn memlock_probe_result(
    limit: Result<(u64, u64), String>,
    raise_err: Option<&str>,
) -> (ProbeStatus, String) {
    match limit {
        Err(read_err) => {
            let mut d = format!("The process limit could not be read: {read_err}");
            if let Some(r) = raise_err {
                d.push_str(&format!("; automatic adjustment also failed: {r}"));
            }
            (ProbeStatus::Unknown, d)
        }
        Ok((cur, _)) if cur == u64::MAX => {
            (ProbeStatus::Pass, "RLIMIT_MEMLOCK is unlimited after automatic adjustment.".into())
        }
        Ok((cur, max)) => {
            let mut d = format!("Automatic adjustment left RLIMIT_MEMLOCK at soft={cur}, hard={max} bytes.");
            if let Some(r) = raise_err {
                d.push_str(&format!(" Adjustment failed: {r}."));
            }
            d.push_str(" EPERM from subsequent BPF probes may be inconclusive on kernels that charge BPF objects against this limit.");
            (ProbeStatus::Warn, d)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeItem {
    pub status: ProbeStatus,
    pub scope: String,
    pub level: ProbeLevel,
    pub feature: String,
    pub detail: String,
}

/// kernel_probe.go::KernelProbeReport.
#[derive(Debug, Default, Clone)]
pub struct ProbeReport {
    pub items: Vec<ProbeItem>,
}

impl ProbeReport {
    pub fn add(&mut self, status: ProbeStatus, scope: &str, level: ProbeLevel, feature: &str, detail: &str) {
        self.items.push(ProbeItem {
            status,
            scope: scope.into(),
            level,
            feature: feature.into(),
            detail: detail.into(),
        });
    }
    fn count(&self, level: ProbeLevel, status: ProbeStatus) -> usize {
        self.items.iter().filter(|i| i.level == level && i.status == status).count()
    }
    pub fn required_failures(&self) -> usize {
        self.count(ProbeLevel::Required, ProbeStatus::Fail)
    }
    pub fn required_unknowns(&self) -> usize {
        self.count(ProbeLevel::Required, ProbeStatus::Unknown)
    }
    pub fn required_issues(&self) -> usize {
        self.required_failures() + self.required_unknowns()
    }
    pub fn count_status(&self, status: ProbeStatus) -> usize {
        self.items.iter().filter(|i| i.status == status).count()
    }
    /// Optional capabilities that failed: the runtime falls back instead of refusing.
    pub fn fallbacks(&self) -> Vec<&str> {
        self.items
            .iter()
            .filter(|i| i.level == ProbeLevel::Performance && i.status == ProbeStatus::Fail)
            .map(|i| i.feature.as_str())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    // kernel_probe_test.go::TestKnownUnsafeLPMTrieRelease
    #[test]
    fn known_unsafe_lpm_trie_release_table() {
        for (release, want) in [
            ("6.6.0", true),
            ("6.6.30-android15-8-g9d08353fa520", true),
            ("6.6.46+", true),
            ("6.6.47", false),
            ("6.6.99-vendor", false),
            ("6.1.107", false),
            ("5.15.165-android14", false),
            ("6.6", false),
            ("unknown", false),
        ] {
            assert_eq!(known_unsafe_lpm_trie_release(release), want, "{release}");
        }
    }

    struct Fake {
        release: Option<&'static str>,
        btf: Option<&'static [u8]>,
        probe: Result<(), String>,
        probes: Cell<usize>,
    }
    impl KernelHost for Fake {
        fn os_release(&self) -> Option<String> {
            self.release.map(|s| format!("{s}\n"))
        }
        fn vmlinux_btf(&self) -> Option<Vec<u8>> {
            self.btf.map(|b| b.to_vec())
        }
        fn probe_lpm_trie_update(&self) -> Result<(), String> {
            self.probes.set(self.probes.get() + 1);
            self.probe.clone()
        }
    }
    fn fake(release: Option<&'static str>, btf: Option<&'static [u8]>) -> Fake {
        Fake { release, btf, probe: Ok(()), probes: Cell::new(0) }
    }

    #[test]
    fn lpm_refused_on_affected_kernel_without_fix_btf() {
        let host = fake(Some("6.6.30-android15"), None);
        let err = LpmTrieChecker::new().check(&host, "destination", 3).unwrap_err();
        assert!(err.contains("refusing to update destination LPM trie on kernel 6.6.30-android15"));
        assert_eq!(host.probes.get(), 0, "must fail closed before any LPM update");
        let host = fake(Some("6.6.30"), Some(b"xx no fix here"));
        assert!(LpmTrieChecker::new().check(&host, "s", 1).is_err());
    }

    #[test]
    fn lpm_allowed_when_btf_carries_fix_or_release_unaffected() {
        let host = fake(Some("6.6.30"), Some(b"..bpf_lpm_trie_key_u8.."));
        assert!(LpmTrieChecker::new().check(&host, "s", 1).is_ok());
        let host = fake(Some("6.6.47"), None);
        assert!(LpmTrieChecker::new().check(&host, "s", 1).is_ok());
        let host = fake(None, None);
        assert!(LpmTrieChecker::new().check(&host, "s", 1).is_ok());
    }

    #[test]
    fn lpm_zero_entries_skips_and_probe_runs_once() {
        let mut host = fake(Some("6.6.30"), None);
        assert!(LpmTrieChecker::new().check(&host, "s", 0).is_ok());
        host.release = Some("6.1.0");
        host.probe = Err("EPERM".into());
        let mut c = LpmTrieChecker::new();
        assert_eq!(c.check(&host, "a", 1).unwrap_err(), "probe a LPM trie update: EPERM");
        assert!(c.check(&host, "b", 1).is_err());
        assert_eq!(host.probes.get(), 1);
    }

    // kernel_probe_test.go::TestClassifyKernelProbeError
    #[test]
    fn classify_probe_errors() {
        assert_eq!(classify_probe_error(None), ProbeStatus::Pass);
        assert_eq!(classify_probe_error(Some(ProbeError::NotSupported)), ProbeStatus::Fail);
        assert_eq!(classify_probe_error(Some(ProbeError::Eopnotsupp)), ProbeStatus::Fail);
        assert_eq!(classify_probe_error(Some(ProbeError::LinuxNotSupported)), ProbeStatus::Fail);
        assert_eq!(classify_probe_error(Some(ProbeError::Other)), ProbeStatus::Unknown);
    }

    // kernel_probe_test.go::TestKernelProbeReportCounts
    #[test]
    fn report_counts() {
        let mut r = ProbeReport::default();
        r.add(ProbeStatus::Pass, "common", ProbeLevel::Required, "one", "");
        r.add(ProbeStatus::Fail, "local", ProbeLevel::Required, "two", "");
        r.add(ProbeStatus::Fail, "local", ProbeLevel::Performance, "three", "");
        r.add(ProbeStatus::Unknown, "shared", ProbeLevel::Required, "four", "");
        assert_eq!(r.required_failures(), 1);
        assert_eq!(r.required_unknowns(), 1);
        assert_eq!(r.required_issues(), 2);
        assert_eq!(r.count_status(ProbeStatus::Fail), 2);
        assert_eq!(r.fallbacks(), vec!["three"]);
    }

    #[test]
    fn memlock_results() {
        assert_eq!(memlock_probe_result(Ok((u64::MAX, u64::MAX)), None).0, ProbeStatus::Pass);
        let (s, d) = memlock_probe_result(Ok((65536, 65536)), Some("EPERM"));
        assert_eq!(s, ProbeStatus::Warn);
        assert!(d.contains("soft=65536") && d.contains("Adjustment failed: EPERM."));
        assert_eq!(memlock_probe_result(Err("x".into()), None).0, ProbeStatus::Unknown);
    }
}
