//! Kernel capability checks.
//!
//! Ported from sing-ebpf internal/core/kernel_probe.go
//! (classifyKernelProbeError, memlockProbeResult, KernelProbeReport).

// The LPM trie gate (knownUnsafeLPMTrieRelease, leadingVersionNumber, detectLPMTrieKernelSafety,
// checkLPMTriePolicyCompatibility) lives once, process-wide, in core-ebpf-probe::kernel_compat.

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
pub fn memlock_probe_result(limit: Result<(u64, u64), String>, raise_err: Option<&str>) -> (ProbeStatus, String) {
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

    // The LPM trie tests moved to core-ebpf-probe (lib.rs table, kernel_compat.rs checker).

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
