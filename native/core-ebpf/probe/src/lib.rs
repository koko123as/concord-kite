//! core-ebpf-probe: the real [`KernelProber`] of `concord tools ebpf status` and of the listener's
//! startup capability check (docs/ebpf-config.md §11).
//!
//! Ported from reF1nd/sing-ebpf @ c897f17c110c: `internal/core/kernel_probe.go`
//! (kernelProbePlatform, kernelProbeRelease, probeSocketOption, probeMemlockLimit, probeBPFJIT,
//! the netlink and stat calls), `internal/core/bpf_runtime.go::raiseMemlockLimit`,
//! `internal/core/kernel_compat.go` (checkLPMTriePolicyCompatibility, detectLPMTrieKernelSafety,
//! knownUnsafeLPMTrieRelease, leadingVersionNumber, probeLPMTrieUpdate) and
//! `internal/core/cgroup_mount.go` (DetectCgroup2Root, DetectProcessCgroup2Path and helpers). The
//! cilium/ebpf `features.Have*` probes are in [`bpf`], the vishvananda/netlink queries in
//! [`netlink`]. Read-only: nothing is attached and no qdisc, route, sysctl or traffic changes.
//!
//! Loading the exact selected objects (`kernel_probe_object.go`) needs the generated eBPF objects,
//! which the loader owns; it plugs in through [`ObjectLoader`]. Without one, [`NoObjects`] reports
//! the load as failed with a plain reason rather than claiming success.

pub mod bpf;
pub mod cgroup;
pub mod default_iface;
pub mod go_errno;
pub mod kernel_compat;
pub mod netlink;
pub mod tc;

use core_ebpf_config::kernel_probe::{
    BpfHelper, BpfMapType, BpfProgramType, KernelProbePlan, KernelProber, ProbeError, ProbeLink, ProbeObject, Rlimit,
    SocketOptionProbe, RLIM_INFINITY,
};

/// Loads and closes one selected eBPF object without attaching it (kernel_probe_object.go).
pub trait ObjectLoader {
    /// The success detail (which variants loaded), or the error.
    fn load_object(&mut self, object: ProbeObject, plan: &KernelProbePlan) -> Result<String, ProbeError>;
}

/// No eBPF objects in this build: every exact load fails, saying why.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoObjects;

impl ObjectLoader for NoObjects {
    fn load_object(&mut self, _: ProbeObject, _: &KernelProbePlan) -> Result<String, ProbeError> {
        Err(ProbeError::other("the eBPF objects are not built into this binary"))
    }
}

/// The prober that asks the running kernel.
#[derive(Debug, Default)]
pub struct SystemProber<L = NoObjects> {
    pub objects: L,
}

impl<L: ObjectLoader> SystemProber<L> {
    pub fn new(objects: L) -> Self {
        SystemProber { objects }
    }
}

fn last_errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// kernel_probe.go::kernelProbePlatform
pub fn kernel_probe_platform() -> &'static str {
    if cfg!(target_os = "android") {
        "Android"
    } else if std::path::Path::new("/etc/openwrt_release").exists() {
        "OpenWrt"
    } else {
        "Linux"
    }
}

/// kernel_probe.go::kernelProbeRelease
pub fn kernel_probe_release() -> String {
    // SAFETY: uname fills the zeroed struct.
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    if unsafe { libc::uname(&mut uts) } != 0 {
        return "unknown".into();
    }
    // SAFETY: release is NUL-terminated by the kernel.
    unsafe { std::ffi::CStr::from_ptr(uts.release.as_ptr()) }.to_string_lossy().into_owned()
}

/// Go `runtime.GOARCH` for this build.
pub fn go_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "amd64",
        "x86" => "386",
        "arm" => "arm",
        "riscv64" => "riscv64",
        "mips" => "mips",
        "mipsel" => "mipsle",
        "mips64" => "mips64",
        "powerpc64" => "ppc64",
        "s390x" => "s390x",
        "loongarch64" => "loong64",
        other => other,
    }
}

fn getrlimit_memlock() -> Result<Rlimit, i32> {
    // SAFETY: getrlimit fills the zeroed struct.
    let mut r: libc::rlimit = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut r) } != 0 {
        return Err(last_errno());
    }
    let conv = |v: libc::rlim_t| if v == libc::RLIM_INFINITY { RLIM_INFINITY } else { v as u64 };
    Ok(Rlimit { cur: conv(r.rlim_cur), max: conv(r.rlim_max) })
}

fn setrlimit_memlock(cur: libc::rlim_t, max: libc::rlim_t) -> Result<(), i32> {
    let r = libc::rlimit { rlim_cur: cur, rlim_max: max };
    // SAFETY: plain setrlimit.
    if unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &r) } != 0 {
        return Err(last_errno());
    }
    Ok(())
}

/// bpf_runtime.go::raiseMemlockLimit — unlimited, else at least the soft limit up to the hard one.
pub fn raise_memlock_limit() -> Result<(), ProbeError> {
    let unlimited = match setrlimit_memlock(libc::RLIM_INFINITY, libc::RLIM_INFINITY) {
        Ok(()) => return Ok(()),
        Err(e) => e,
    };
    let unlimited_err = bpf::errno_error("setrlimit", unlimited);
    let mut r: libc::rlimit = unsafe { std::mem::zeroed() };
    // SAFETY: getrlimit fills the struct.
    if unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut r) } != 0 {
        let e = last_errno();
        return Err(ProbeError::errno(
            unlimited,
            format!("{} | read memlock limit: {}", unlimited_err.message, bpf::errno_text(e)),
        ));
    }
    if r.rlim_cur < r.rlim_max {
        if let Err(e) = setrlimit_memlock(r.rlim_max, r.rlim_max) {
            return Err(ProbeError::errno(
                unlimited,
                format!("{} | raise soft memlock limit: {}", unlimited_err.message, bpf::errno_text(e)),
            ));
        }
    }
    Err(unlimited_err)
}

/// kernel_compat.go::lpmTrieFlexibleKeyFix
pub const LPM_TRIE_FLEXIBLE_KEY_FIX: &str = "bpf_lpm_trie_key_u8";

/// kernel_compat.go::leadingVersionNumber
pub fn leading_version_number(value: &str) -> Option<u64> {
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
    matches!(
        (leading_version_number(parts[0]), leading_version_number(parts[1]), leading_version_number(parts[2])),
        (Some(6), Some(6), Some(patch)) if patch < 47
    )
}

/// kernel_compat.go::detectLPMTrieKernelSafety — (release, unsafe). BTF naming the upstream fix
/// is the positive signal; without readable BTF a kernel in the range fails closed.
pub fn detect_lpm_trie_kernel_safety(release: Option<&str>, btf: Option<&[u8]>) -> (String, bool) {
    let Some(release) = release.map(str::trim) else {
        return (String::new(), false);
    };
    if !known_unsafe_lpm_trie_release(release) {
        return (release.to_string(), false);
    }
    let fixed = btf.is_some_and(|data| {
        data.windows(LPM_TRIE_FLEXIBLE_KEY_FIX.len()).any(|w| w == LPM_TRIE_FLEXIBLE_KEY_FIX.as_bytes())
    });
    (release.to_string(), !fixed)
}

/// kernel_compat.go::checkLPMTriePolicyCompatibility(scope, entries) with the safety and probe
/// given; the process-wide gate is [`kernel_compat::check_lpm_trie_policy_compatibility`].
pub fn check_lpm_trie_policy_compatibility_with(
    scope: &str,
    entries: usize,
    safety: (String, bool),
    probe_update: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    if entries == 0 {
        return Ok(());
    }
    let (release, unsafe_release) = safety;
    if unsafe_release {
        return Err(format!(
            "refusing to update {scope} LPM trie on kernel {release}: this release may panic under the Linux LPM trie UBSAN defect; update to 6.6.47 or a kernel containing {LPM_TRIE_FLEXIBLE_KEY_FIX}"
        ));
    }
    probe_update().map_err(|e| format!("probe {scope} LPM trie update: {e}"))
}

/// (family, type, level, option) of a socket option probe (kernel_probe.go::probeSocketCapabilities).
pub fn socket_option_args(probe: SocketOptionProbe) -> (i32, i32, i32, i32) {
    use SocketOptionProbe::*;
    const IP_TRANSPARENT: i32 = 19;
    const IP_RECVORIGDSTADDR: i32 = 20;
    const IPV6_TRANSPARENT: i32 = 75;
    const IPV6_RECVORIGDSTADDR: i32 = 74;
    let (inet, inet6, stream, dgram) = (libc::AF_INET, libc::AF_INET6, libc::SOCK_STREAM, libc::SOCK_DGRAM);
    match probe {
        Ipv4TransparentTcp => (inet, stream, libc::SOL_IP, IP_TRANSPARENT),
        Ipv4TransparentUdp => (inet, dgram, libc::SOL_IP, IP_TRANSPARENT),
        Ipv4ReuseAddr => (inet, dgram, libc::SOL_SOCKET, libc::SO_REUSEADDR),
        Ipv4PacketInfo => (inet, dgram, libc::IPPROTO_IP, libc::IP_PKTINFO),
        Ipv4OriginalDestination => (inet, dgram, libc::SOL_IP, IP_RECVORIGDSTADDR),
        Ipv6TransparentTcp => (inet6, stream, libc::SOL_IPV6, IPV6_TRANSPARENT),
        Ipv6TransparentUdp => (inet6, dgram, libc::SOL_IPV6, IPV6_TRANSPARENT),
        Ipv6Only => (inet6, stream, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY),
        Ipv6ReuseAddr => (inet6, dgram, libc::SOL_SOCKET, libc::SO_REUSEADDR),
        Ipv6PacketInfo => (inet6, dgram, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO),
        Ipv6OriginalDestination => (inet6, dgram, libc::SOL_IPV6, IPV6_RECVORIGDSTADDR),
    }
}

/// kernel_probe.go::probeSocketOption
pub fn probe_socket_option(probe: SocketOptionProbe) -> Result<(), ProbeError> {
    let (family, ty, level, option) = socket_option_args(probe);
    // SAFETY: plain socket(2); closed below.
    let fd = unsafe { libc::socket(family, ty | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(bpf::errno_error("socket", last_errno()));
    }
    let one: libc::c_int = 1;
    // SAFETY: one outlives the call.
    let r = unsafe {
        libc::setsockopt(
            fd,
            level,
            option,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    let err = (r != 0).then(last_errno);
    // SAFETY: fd is ours.
    unsafe { libc::close(fd) };
    match err {
        Some(e) => Err(bpf::errno_error("setsockopt", e)),
        None => Ok(()),
    }
}

fn io_error(e: std::io::Error) -> ProbeError {
    match e.raw_os_error() {
        Some(n) => ProbeError::errno(n, e.to_string()),
        None => ProbeError::other(e.to_string()),
    }
}

impl<L: ObjectLoader> KernelProber for SystemProber<L> {
    fn platform(&self) -> String {
        kernel_probe_platform().into()
    }
    fn kernel_release(&self) -> String {
        kernel_probe_release()
    }
    fn architecture(&self) -> String {
        go_arch().into()
    }
    fn raise_memlock_limit(&mut self) -> Result<(), ProbeError> {
        raise_memlock_limit()
    }
    fn memlock_limit(&self) -> Result<Rlimit, ProbeError> {
        getrlimit_memlock().map_err(|e| bpf::errno_error("getrlimit", e))
    }
    fn have_map_type(&mut self, map: BpfMapType) -> Result<(), ProbeError> {
        bpf::have_map_type(map)
    }
    fn have_program_type(&mut self, program: BpfProgramType) -> Result<(), ProbeError> {
        bpf::have_program_type(program)
    }
    fn have_program_helper(&mut self, program: BpfProgramType, helper: BpfHelper) -> Result<(), ProbeError> {
        bpf::have_program_helper(program, helper)
    }
    fn lpm_trie_policy_compatibility(&mut self) -> Result<(), String> {
        // kernel_probe.go::probeLPMTrieUpdateSafety shares the process-wide sync.Once pair with
        // every LPM writer.
        kernel_compat::check_lpm_trie_policy_compatibility(kernel_compat::scope::PROBE, 1)
    }
    fn socket_option(&mut self, probe: SocketOptionProbe) -> Result<(), ProbeError> {
        probe_socket_option(probe)
    }
    fn link_list(&mut self) -> Result<(), ProbeError> {
        netlink::link_list().map(drop).map_err(netlink::NlError::into_probe_error)
    }
    fn bpf_jit_enable(&self) -> Option<String> {
        std::fs::read_to_string("/proc/sys/net/core/bpf_jit_enable").ok()
    }
    fn cgroup2_root(&self) -> Result<String, ProbeError> {
        cgroup::detect_cgroup2_root().map_err(ProbeError::other)
    }
    fn process_cgroup2_path(&self) -> Result<String, ProbeError> {
        cgroup::detect_process_cgroup2_path().map_err(ProbeError::other)
    }
    fn stat_is_dir(&self, path: &str) -> Result<bool, ProbeError> {
        std::fs::metadata(path).map(|m| m.is_dir()).map_err(io_error)
    }
    fn link_by_name(&self, name: &str) -> Result<ProbeLink, ProbeError> {
        netlink::link_by_name(name).map(|(_, link)| link).map_err(netlink::NlError::into_probe_error)
    }
    fn qdisc_kinds(&self, name: &str) -> Result<Vec<String>, ProbeError> {
        let (index, _) = netlink::link_by_name(name).map_err(netlink::NlError::into_probe_error)?;
        netlink::qdisc_kinds(index).map_err(netlink::NlError::into_probe_error)
    }
    fn load_object(&mut self, object: ProbeObject, plan: &KernelProbePlan) -> Result<String, ProbeError> {
        self.objects.load_object(object, plan)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_ebpf_config::kernel_probe::{probe_kernel, KernelProbeOptions};

    // knownUnsafeLPMTrieRelease boundaries: 6.6.0 through 6.6.46
    #[test]
    fn known_unsafe_lpm_trie_releases() {
        for (release, want) in [
            ("6.6.0", true),
            ("6.6.46-android15-8-g1234", true),
            ("6.6.47", false),
            ("6.6.100", false),
            ("6.1.25", false),
            ("6.7.0", false),
            ("5.15.123-android14", false),
            ("6.6", false),
            ("6.6.30+", true),
            ("x.6.30", false),
            // merged from core-ebpf-selfbypass kernel_compat.rs::unsafe_lpm_releases and
            // core-ebpf-runtime-core kernel.rs::known_unsafe_lpm_trie_release_table
            ("6.6.46-android15-8", true),
            ("6.6.30-android15-8-g9d08353fa520", true),
            ("6.6.46+", true),
            ("6.6.99-vendor", false),
            ("6.1.75-android14-11", false),
            ("6.1.107", false),
            ("6.7.1", false),
            ("unknown", false),
            ("", false),
        ] {
            assert_eq!(known_unsafe_lpm_trie_release(release), want, "{release}");
        }
        assert_eq!(leading_version_number("46abc"), Some(46));
        assert_eq!(leading_version_number("abc"), None);
    }

    #[test]
    fn lpm_trie_safety_fails_closed_without_btf_evidence() {
        assert_eq!(detect_lpm_trie_kernel_safety(Some("6.6.30\n"), None), ("6.6.30".into(), true));
        assert_eq!(
            detect_lpm_trie_kernel_safety(Some("6.6.30"), Some(b"xx bpf_lpm_trie_key_u8 yy")),
            ("6.6.30".into(), false)
        );
        assert_eq!(detect_lpm_trie_kernel_safety(Some("6.6.30"), Some(b"bpf_lpm_trie_key")), ("6.6.30".into(), true));
        assert_eq!(detect_lpm_trie_kernel_safety(Some("6.1.0"), None), ("6.1.0".into(), false));
        assert_eq!(detect_lpm_trie_kernel_safety(None, None), (String::new(), false));

        let refused =
            check_lpm_trie_policy_compatibility_with("policy", 1, ("6.6.30".into(), true), || panic!("must not probe"));
        assert_eq!(
            refused.unwrap_err(),
            "refusing to update policy LPM trie on kernel 6.6.30: this release may panic under the Linux LPM trie UBSAN defect; update to 6.6.47 or a kernel containing bpf_lpm_trie_key_u8"
        );
        assert_eq!(
            check_lpm_trie_policy_compatibility_with("policy", 1, ("6.1.0".into(), false), || Err(
                "update: operation not permitted".into()
            ))
            .unwrap_err(),
            "probe policy LPM trie update: update: operation not permitted"
        );
        assert!(check_lpm_trie_policy_compatibility_with("policy", 0, ("6.6.30".into(), true), || panic!()).is_ok());
    }

    #[test]
    fn socket_option_arguments() {
        assert_eq!(
            socket_option_args(SocketOptionProbe::Ipv4TransparentTcp),
            (libc::AF_INET, libc::SOCK_STREAM, 0, 19)
        );
        assert_eq!(
            socket_option_args(SocketOptionProbe::Ipv6OriginalDestination),
            (libc::AF_INET6, libc::SOCK_DGRAM, 41, 74)
        );
        assert_eq!(socket_option_args(SocketOptionProbe::Ipv6PacketInfo), (libc::AF_INET6, libc::SOCK_DGRAM, 41, 49));
    }

    #[test]
    fn platform_and_arch() {
        assert!(["Android", "OpenWrt", "Linux"].contains(&kernel_probe_platform()));
        assert!(!go_arch().is_empty());
        assert_ne!(kernel_probe_release(), "");
        assert!(NoObjects.load_object(ProbeObject::Tc, &KernelProbePlan::default()).is_err());
    }

    /// Runs the whole preflight against this kernel. Read-only, but it needs privileges for the
    /// bpf(2) probes to mean anything: KITE_EBPF_PRIV=1 cargo test -p core-ebpf-probe -- --ignored
    #[test]
    #[ignore]
    fn preflight_on_this_kernel() {
        if std::env::var("KITE_EBPF_PRIV").as_deref() != Ok("1") {
            return;
        }
        let options = KernelProbeOptions {
            mode: Some("all".into()),
            network: vec!["tcp".into(), "udp".into()],
            enable_ipv6: true,
            ..Default::default()
        };
        let report = probe_kernel(&options, &mut SystemProber::<NoObjects>::default()).unwrap();
        let text = core_ebpf_config::kernel_probe::write_kernel_probe_report(&report);
        assert!(text.starts_with("sing-ebpf kernel capability preflight\n"), "{text}");
        eprintln!("{text}");
    }
}
