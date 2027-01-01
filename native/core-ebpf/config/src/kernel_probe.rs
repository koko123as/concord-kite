//! eBPF kernel capability preflight (`concord tools ebpf status`, and the startup capability check).
//!
//! Ported from reF1nd/sing-ebpf @ c897f17c110c `internal/core/kernel_probe.go`,
//! `kernel_probe_plan.go`, `kernel_probe_render.go` and `kernel_probe_object.go` (the selection of
//! which objects to load; loading itself is the prober's job). Every system access upstream makes
//! (cilium/ebpf `features.Have*`, sockets, netlink, rlimit, procfs, cgroupfs, object loads) goes
//! through [`KernelProber`], so the plan, the order of findings, the texts and the rendering are pure
//! and tested here; the real prober (bpf(2) via aya, netlink, libc) lives with the loader.

use serde::Serialize;
use std::fmt::Write as _;

// ---------------------------------------------------------------------------------------------
// kernel_probe_plan.go: modes, data planes, statuses
// ---------------------------------------------------------------------------------------------

/// kernel_probe_plan.go::KernelProbeMode
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum KernelProbeMode {
    #[default]
    All,
    Local,
    Shared,
}

impl KernelProbeMode {
    pub fn as_str(self) -> &'static str {
        match self {
            KernelProbeMode::All => "all",
            KernelProbeMode::Local => "local",
            KernelProbeMode::Shared => "shared",
        }
    }
}

/// kernel_probe_plan.go::KernelProbeDataPlane (an empty value is `None` at the use sites).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KernelProbeDataPlane {
    Cgroup,
    SocketAssign,
    PacketRewrite,
}

impl KernelProbeDataPlane {
    pub fn as_str(self) -> &'static str {
        match self {
            KernelProbeDataPlane::Cgroup => "cgroup",
            KernelProbeDataPlane::SocketAssign => "socket_assign",
            KernelProbeDataPlane::PacketRewrite => "packet_rewrite",
        }
    }
}

fn plane_str(p: Option<KernelProbeDataPlane>) -> &'static str {
    p.map(KernelProbeDataPlane::as_str).unwrap_or("")
}

/// kernel_probe_plan.go::KernelProbeStatus
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum KernelProbeStatus {
    #[serde(rename = "PASS")]
    Pass,
    #[serde(rename = "WARN")]
    Warn,
    #[serde(rename = "FAIL")]
    Fail,
    #[serde(rename = "UNKNOWN")]
    Unknown,
}

impl KernelProbeStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            KernelProbeStatus::Pass => "PASS",
            KernelProbeStatus::Warn => "WARN",
            KernelProbeStatus::Fail => "FAIL",
            KernelProbeStatus::Unknown => "UNKNOWN",
        }
    }
}

/// kernel_probe_plan.go::KernelProbeImportance
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum KernelProbeImportance {
    Required,
    Performance,
}

impl KernelProbeImportance {
    pub fn as_str(self) -> &'static str {
        match self {
            KernelProbeImportance::Required => "required",
            KernelProbeImportance::Performance => "performance",
        }
    }
}

use KernelProbeImportance::{Performance, Required};
use KernelProbeStatus::{Fail, Pass, Unknown, Warn};

/// kernel_probe_plan.go::KernelProbeOptions. `mode: None` is upstream's empty mode (defaults to all).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelProbeOptions {
    pub mode: Option<String>,
    /// Raw `--local-data-plane` text ("" when not given); validated by [`normalize_probe_data_planes`].
    pub local_data_plane: String,
    pub shared_data_plane: String,
    pub network: Vec<String>,
    pub interface_names: Vec<String>,
    /// Inspected read-only; status never creates or changes a qdisc.
    pub local_interface: String,
    /// When empty, the current process cgroup is inspected.
    pub cgroup_path: String,
    pub enable_ipv6: bool,
    pub need_lpm_policy: bool,
    pub need_process_tracking: bool,
    /// Load and immediately close the exact selected objects; never attach.
    pub verify_object_load: bool,
    pub icmp_echo_reply: bool,
}

/// kernel_probe_plan.go::kernelProbePlan
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelProbePlan {
    pub local_tc: bool,
    pub local_cgroup: bool,
    pub shared_socket_assign: bool,
    pub shared_packet_rewrite: bool,
    pub enable_tcp: bool,
    pub enable_udp: bool,
    pub enable_ipv6: bool,
    pub need_lpm_policy: bool,
    pub need_process_tracking: bool,
    pub icmp_echo_reply: bool,
    pub interface_names: Vec<String>,
}

impl KernelProbePlan {
    /// kernel_probe_plan.go::newKernelProbePlan
    pub fn new(
        local: Option<KernelProbeDataPlane>,
        shared: Option<KernelProbeDataPlane>,
        enable_tcp: bool,
        enable_udp: bool,
        options: &KernelProbeOptions,
    ) -> Self {
        KernelProbePlan {
            local_tc: local == Some(KernelProbeDataPlane::SocketAssign),
            local_cgroup: local == Some(KernelProbeDataPlane::Cgroup),
            shared_socket_assign: shared == Some(KernelProbeDataPlane::SocketAssign),
            shared_packet_rewrite: shared == Some(KernelProbeDataPlane::PacketRewrite),
            enable_tcp,
            enable_udp,
            enable_ipv6: options.enable_ipv6,
            need_lpm_policy: options.need_lpm_policy,
            need_process_tracking: options.need_process_tracking,
            icmp_echo_reply: options.icmp_echo_reply,
            interface_names: options.interface_names.clone(),
        }
    }

    /// kernel_probe_plan.go::needsSocketAssignment
    pub fn needs_socket_assignment(&self) -> bool {
        self.local_tc || self.shared_socket_assign
    }

    /// kernel_probe_plan.go::needsTCProgram
    pub fn needs_tc_program(&self) -> bool {
        self.needs_socket_assignment() || self.shared_packet_rewrite
    }
}

/// kernel_probe_plan.go::KernelProbeFinding
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KernelProbeFinding {
    pub status: KernelProbeStatus,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub reason: String,
    pub scope: String,
    pub importance: KernelProbeImportance,
    pub feature: String,
    pub detail: String,
}

/// kernel_probe_plan.go::KernelProbeReport
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelProbeReport {
    pub platform: String,
    pub kernel_release: String,
    pub architecture: String,
    pub mode: KernelProbeMode,
    pub local_data_plane: Option<KernelProbeDataPlane>,
    pub shared_data_plane: Option<KernelProbeDataPlane>,
    pub network: Vec<String>,
    pub ipv6: bool,
    pub findings: Vec<KernelProbeFinding>,
    pub exact_object_load: bool,
}

/// kernel_probe_plan.go::classifyKernelProbeReason
pub fn classify_kernel_probe_reason(detail: &str) -> &'static str {
    let has = |s: &str| detail.contains(s);
    if has("verifier") {
        "verifier_rejected"
    } else if has("permission") || has("denied") || has("EPERM") || has("EACCES") {
        "not_permitted"
    } else if has("busy") || has("owner") || has("conflict") {
        "attach_conflict"
    } else if has("temporarily") || has("absent") {
        "temporarily_unavailable"
    } else if has("unsupported") || has("unavailable") || has("not supported") {
        "unsupported"
    } else {
        ""
    }
}

impl KernelProbeReport {
    /// kernel_probe_plan.go::KernelProbeReport.Add
    pub fn add(
        &mut self,
        status: KernelProbeStatus,
        scope: &str,
        importance: KernelProbeImportance,
        feature: &str,
        detail: &str,
    ) {
        self.findings.push(KernelProbeFinding {
            status,
            reason: classify_kernel_probe_reason(detail).to_string(),
            scope: scope.to_string(),
            importance,
            feature: feature.to_string(),
            detail: detail.to_string(),
        });
    }

    fn count_required(&self, status: KernelProbeStatus) -> usize {
        self.findings.iter().filter(|f| f.status == status && f.importance == Required).count()
    }

    /// kernel_probe_plan.go::RequiredFailures
    pub fn required_failures(&self) -> usize {
        self.count_required(Fail)
    }

    /// kernel_probe_plan.go::RequiredUnknowns
    pub fn required_unknowns(&self) -> usize {
        self.count_required(Unknown)
    }

    /// kernel_probe_plan.go::RequiredIssues
    pub fn required_issues(&self) -> usize {
        self.required_failures() + self.required_unknowns()
    }

    /// kernel_probe_plan.go::RequiredError — the first required FAIL / UNKNOWN finding.
    pub fn required_error(&self) -> Option<String> {
        self.findings
            .iter()
            .find(|f| f.importance == Required && matches!(f.status, Fail | Unknown))
            .map(|f| format!("eBPF capability {}: {} ({})", f.status.as_str(), f.feature, f.detail))
    }

    /// kernel_probe_plan.go::Counts
    pub fn count(&self, status: KernelProbeStatus) -> usize {
        self.findings.iter().filter(|f| f.status == status).count()
    }
}

// ---------------------------------------------------------------------------------------------
// The system boundary
// ---------------------------------------------------------------------------------------------

/// Error class of a probe (the parts of an upstream `error` that `classifyKernelProbeError` looks at).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeErrorKind {
    /// cilium/ebpf `ErrNotSupported`.
    NotSupported,
    /// A raw errno (Linux numbering).
    Errno(i32),
    Other,
}

/// A failed probe: its class and its `err.Error()` text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeError {
    pub kind: ProbeErrorKind,
    pub message: String,
}

impl ProbeError {
    pub fn new(kind: ProbeErrorKind, message: impl Into<String>) -> Self {
        ProbeError { kind, message: message.into() }
    }
    pub fn errno(errno: i32, message: impl Into<String>) -> Self {
        Self::new(ProbeErrorKind::Errno(errno), message)
    }
    pub fn other(message: impl Into<String>) -> Self {
        Self::new(ProbeErrorKind::Other, message)
    }
}

impl std::fmt::Display for ProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// Linux errno values `classifyKernelProbeError` treats as "unsupported".
pub mod errno {
    pub const EPERM: i32 = 1;
    pub const EIO: i32 = 5;
    pub const EINVAL: i32 = 22;
    pub const ENOSYS: i32 = 38;
    pub const ENOPROTOOPT: i32 = 92;
    pub const EOPNOTSUPP: i32 = 95;
    /// sing-ebpf `internal/core/map.go::linuxErrnoNotSupported` (ENOTSUPP, kernel-internal 524).
    pub const ENOTSUPP: i32 = 524;
}

/// cilium/ebpf map types the probe asks about; `as_str` is cilium's `MapType.String()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BpfMapType {
    Array,
    Hash,
    LruHash,
    LpmTrie,
    PerCpuArray,
    SockMap,
}

impl BpfMapType {
    pub fn as_str(self) -> &'static str {
        match self {
            BpfMapType::Array => "Array",
            BpfMapType::Hash => "Hash",
            BpfMapType::LruHash => "LRUHash",
            BpfMapType::LpmTrie => "LPMTrie",
            BpfMapType::PerCpuArray => "PerCPUArray",
            BpfMapType::SockMap => "SockMap",
        }
    }
}

/// cilium/ebpf program types the probe asks about; `as_str` is cilium's `ProgramType.String()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BpfProgramType {
    SchedCls,
    CgroupSock,
    CgroupSockAddr,
    SkLookup,
}

impl BpfProgramType {
    pub fn as_str(self) -> &'static str {
        match self {
            BpfProgramType::SchedCls => "SchedCLS",
            BpfProgramType::CgroupSock => "CGroupSock",
            BpfProgramType::CgroupSockAddr => "CGroupSockAddr",
            BpfProgramType::SkLookup => "SkLookup",
        }
    }
}

/// BPF helpers the probe asks about; `as_str` is the kernel's `bpf_*` name (the finding text).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BpfHelper {
    MapLookupElem,
    MapUpdateElem,
    MapDeleteElem,
    KtimeGetNs,
    KtimeGetCoarseNs,
    SkbStoreBytes,
    SkbLoadBytes,
    SkbPullData,
    SkbChangeHead,
    SkbChangeType,
    L3CsumReplace,
    L4CsumReplace,
    CsumDiff,
    Redirect,
    GetCurrentPidTgid,
    GetCurrentUidGid,
    GetSocketCookie,
    GetSocketUid,
    SkcLookupTcp,
    SkLookupUdp,
    SkAssign,
    SkRelease,
    /// tc_netns.go:20 `asm.FnGetNetnsCookie` (prepareTCNetnsFilter's probe)
    GetNetnsCookie,
    /// tc_redirect.go:17 `asm.FnRedirectPeer` (loadTCIngressPrograms' probe)
    RedirectPeer,
}

impl BpfHelper {
    pub fn as_str(self) -> &'static str {
        use BpfHelper::*;
        match self {
            MapLookupElem => "bpf_map_lookup_elem",
            MapUpdateElem => "bpf_map_update_elem",
            MapDeleteElem => "bpf_map_delete_elem",
            KtimeGetNs => "bpf_ktime_get_ns",
            KtimeGetCoarseNs => "bpf_ktime_get_coarse_ns",
            SkbStoreBytes => "bpf_skb_store_bytes",
            SkbLoadBytes => "bpf_skb_load_bytes",
            SkbPullData => "bpf_skb_pull_data",
            SkbChangeHead => "bpf_skb_change_head",
            SkbChangeType => "bpf_skb_change_type",
            L3CsumReplace => "bpf_l3_csum_replace",
            L4CsumReplace => "bpf_l4_csum_replace",
            CsumDiff => "bpf_csum_diff",
            Redirect => "bpf_redirect",
            GetCurrentPidTgid => "bpf_get_current_pid_tgid",
            GetCurrentUidGid => "bpf_get_current_uid_gid",
            GetSocketCookie => "bpf_get_socket_cookie",
            GetSocketUid => "bpf_get_socket_uid",
            SkcLookupTcp => "bpf_skc_lookup_tcp",
            SkLookupUdp => "bpf_sk_lookup_udp",
            SkAssign => "bpf_sk_assign",
            SkRelease => "bpf_sk_release",
            GetNetnsCookie => "bpf_get_netns_cookie",
            RedirectPeer => "bpf_redirect_peer",
        }
    }
}

/// One `socket(family, type)` + `setsockopt(level, option, 1)` probe (kernel_probe.go::probeSocketOption).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SocketOptionProbe {
    /// AF_INET SOCK_STREAM SOL_IP IP_TRANSPARENT
    Ipv4TransparentTcp,
    /// AF_INET SOCK_DGRAM SOL_IP IP_TRANSPARENT
    Ipv4TransparentUdp,
    /// AF_INET SOCK_DGRAM SOL_SOCKET SO_REUSEADDR
    Ipv4ReuseAddr,
    /// AF_INET SOCK_DGRAM IPPROTO_IP IP_PKTINFO
    Ipv4PacketInfo,
    /// AF_INET SOCK_DGRAM SOL_IP IP_RECVORIGDSTADDR
    Ipv4OriginalDestination,
    /// AF_INET6 SOCK_STREAM SOL_IPV6 IPV6_TRANSPARENT
    Ipv6TransparentTcp,
    /// AF_INET6 SOCK_DGRAM SOL_IPV6 IPV6_TRANSPARENT
    Ipv6TransparentUdp,
    /// AF_INET6 SOCK_STREAM IPPROTO_IPV6 IPV6_V6ONLY
    Ipv6Only,
    /// AF_INET6 SOCK_DGRAM SOL_SOCKET SO_REUSEADDR
    Ipv6ReuseAddr,
    /// AF_INET6 SOCK_DGRAM IPPROTO_IPV6 IPV6_RECVPKTINFO
    Ipv6PacketInfo,
    /// AF_INET6 SOCK_DGRAM SOL_IPV6 IPV6_RECVORIGDSTADDR
    Ipv6OriginalDestination,
}

/// `getrlimit(RLIMIT_MEMLOCK)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rlimit {
    pub cur: u64,
    pub max: u64,
}

/// `RLIM_INFINITY`
pub const RLIM_INFINITY: u64 = u64::MAX;

/// What the probe reads of a link (netlink `LinkByName`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProbeLink {
    /// `IFF_UP` set (and attributes present).
    pub up: bool,
    /// netlink `EncapType` ("ether", "none", "rawip", ...).
    pub encap_type: String,
    pub hardware_addr_len: usize,
}

/// Objects `probeSelectedObjectLoads` loads (kernel_probe_object.go).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProbeObject {
    /// loadTCProbeObject
    Tc,
    /// loadCgroupProbeObject
    Cgroup,
    /// loadProcessTrackerProbeObject
    ProcessTracker,
    /// loadSharedNetworkProbeObject
    SharedPacketRewrite,
    /// loadICMPEchoReplyProbeObject
    IcmpEchoReply,
}

impl ProbeObject {
    /// The detail upstream reports when the object fails to load (its "Loads ..." sentence).
    pub fn load_detail(self) -> &'static str {
        match self {
            ProbeObject::Tc => "Loads the generated TC programs and their real map specifications without attaching a classifier.",
            ProbeObject::Cgroup => "Loads the generated cgroup programs without attaching cgroup hooks.",
            ProbeObject::ProcessTracker => "Loads the process-tracking hooks without attaching them.",
            ProbeObject::SharedPacketRewrite => "Loads the generated shared packet-rewrite programs and their real map specifications without attaching a classifier.",
            ProbeObject::IcmpEchoReply => "Loads the generated ForceIntercept ICMP programs without attaching a classifier.",
        }
    }
}

/// Every system access of the preflight. The real implementation uses bpf(2), netlink, libc and
/// procfs / cgroupfs; tests use fakes. Nothing here may attach a program or change qdiscs, routes,
/// sysctls or traffic.
pub trait KernelProber {
    /// kernel_probe.go::kernelProbePlatform ("Android" / "OpenWrt" / "Linux").
    fn platform(&self) -> String;
    /// kernel_probe.go::kernelProbeRelease (uname release, "unknown" on failure).
    fn kernel_release(&self) -> String;
    /// Go `runtime.GOARCH` spelling ("arm64", "amd64").
    fn architecture(&self) -> String;
    /// bpf_runtime.go::raiseMemlockLimit
    fn raise_memlock_limit(&mut self) -> Result<(), ProbeError>;
    fn memlock_limit(&self) -> Result<Rlimit, ProbeError>;
    /// cilium `features.HaveMapType`
    fn have_map_type(&mut self, map: BpfMapType) -> Result<(), ProbeError>;
    /// cilium `features.HaveProgramType`
    fn have_program_type(&mut self, program: BpfProgramType) -> Result<(), ProbeError>;
    /// cilium `features.HaveProgramHelper`
    fn have_program_helper(&mut self, program: BpfProgramType, helper: BpfHelper) -> Result<(), ProbeError>;
    /// kernel_compat.go::checkLPMTriePolicyCompatibility("policy", 1); the error text is the finding detail.
    fn lpm_trie_policy_compatibility(&mut self) -> Result<(), String>;
    fn socket_option(&mut self, probe: SocketOptionProbe) -> Result<(), ProbeError>;
    /// netlink `LinkList` (read access only).
    fn link_list(&mut self) -> Result<(), ProbeError>;
    /// Contents of /proc/sys/net/core/bpf_jit_enable, None when unreadable.
    fn bpf_jit_enable(&self) -> Option<String>;
    /// cgroup.go::DetectCgroup2Root
    fn cgroup2_root(&self) -> Result<String, ProbeError>;
    /// cgroup.go::DetectProcessCgroup2Path
    fn process_cgroup2_path(&self) -> Result<String, ProbeError>;
    /// `os.Stat(path)`: Ok(is_dir).
    fn stat_is_dir(&self, path: &str) -> Result<bool, ProbeError>;
    /// netlink `LinkByName`
    fn link_by_name(&self, name: &str) -> Result<ProbeLink, ProbeError>;
    /// netlink `QdiscList(link)`: the qdisc kinds ("clsact", ...).
    fn qdisc_kinds(&self, name: &str) -> Result<Vec<String>, ProbeError>;
    /// Load and close one selected object (kernel_probe_object.go::load*ProbeObject). Returns the
    /// success detail (including which variants loaded) or the error; on error the caller reports
    /// [`ProbeObject::load_detail`].
    fn load_object(&mut self, object: ProbeObject, plan: &KernelProbePlan) -> Result<String, ProbeError>;
}

// ---------------------------------------------------------------------------------------------
// kernel_probe.go
// ---------------------------------------------------------------------------------------------

/// kernel_probe.go::classifyKernelProbeError
pub fn classify_kernel_probe_error(err: Option<&ProbeError>) -> KernelProbeStatus {
    match err {
        None => Pass,
        Some(e) => match e.kind {
            ProbeErrorKind::NotSupported => Fail,
            ProbeErrorKind::Errno(
                errno::ENOSYS | errno::EINVAL | errno::EOPNOTSUPP | errno::ENOPROTOOPT | errno::ENOTSUPP,
            ) => Fail,
            _ => Unknown,
        },
    }
}

/// kernel_probe.go::shortProbeError
pub fn short_probe_error(message: &str) -> String {
    let message = message.replace('\n', " ");
    const LIMIT: usize = 240;
    if message.len() > LIMIT {
        let mut end = LIMIT;
        while !message.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &message[..end])
    } else {
        message
    }
}

/// kernel_probe.go::reportFeatureResult
fn report_feature_result(
    report: &mut KernelProbeReport,
    scope: &str,
    importance: KernelProbeImportance,
    feature: &str,
    detail: &str,
    err: Result<(), ProbeError>,
) {
    let err = err.err();
    let status = classify_kernel_probe_error(err.as_ref());
    let mut detail = detail.to_string();
    if let (Some(e), Unknown) = (&err, status) {
        detail.push_str(" Probe was inconclusive: ");
        detail.push_str(&short_probe_error(&e.message));
    }
    report.add(status, scope, importance, feature, &detail);
}

fn probe_map_type(
    report: &mut KernelProbeReport,
    p: &mut dyn KernelProber,
    scope: &str,
    importance: KernelProbeImportance,
    map: BpfMapType,
    detail: &str,
) {
    let r = p.have_map_type(map);
    report_feature_result(report, scope, importance, &format!("BPF map type {}", map.as_str()), detail, r);
}

fn probe_program_type(
    report: &mut KernelProbeReport,
    p: &mut dyn KernelProber,
    scope: &str,
    importance: KernelProbeImportance,
    program: BpfProgramType,
    detail: &str,
) {
    let r = p.have_program_type(program);
    report_feature_result(report, scope, importance, &format!("BPF program type {}", program.as_str()), detail, r);
}

fn probe_program_helper(
    report: &mut KernelProbeReport,
    p: &mut dyn KernelProber,
    scope: &str,
    importance: KernelProbeImportance,
    program: BpfProgramType,
    helper: BpfHelper,
    detail: &str,
) {
    let r = p.have_program_helper(program, helper);
    report_feature_result(
        report,
        scope,
        importance,
        &format!("{} for {}", helper.as_str(), program.as_str()),
        detail,
        r,
    );
}

type HelperEntry = (BpfHelper, &'static str);

/// kernel_probe.go::cgroupRequiredHelpers
pub fn cgroup_required_helpers(enable_udp: bool) -> Vec<HelperEntry> {
    let mut helpers = vec![
        (BpfHelper::GetCurrentUidGid, "Applies UID and Android package policy."),
        (BpfHelper::GetSocketCookie, "Correlates redirect and recovery state by socket."),
        (BpfHelper::MapLookupElem, "Reads cgroup controls, policy, and redirect state."),
        (BpfHelper::MapUpdateElem, "Publishes cgroup redirect and recovery state."),
        (BpfHelper::MapDeleteElem, "Consumes and expires cgroup redirect state."),
    ];
    if enable_udp {
        helpers.push((BpfHelper::KtimeGetNs, "Tracks UDP state expiry."));
    }
    helpers
}

/// kernel_probe.go::probeCommonCapabilities
fn probe_common_capabilities(
    report: &mut KernelProbeReport,
    p: &mut dyn KernelProber,
    memlock_err: Option<ProbeError>,
    plan: &KernelProbePlan,
) {
    use BpfHelper as H;
    use BpfProgramType as P;
    let need_local = plan.local_tc || plan.local_cgroup;
    let need_socket_assignment = plan.needs_socket_assignment();
    let need_packet_rewrite = plan.shared_packet_rewrite;
    let need_cgroup = plan.local_cgroup;
    let need_self_bypass = need_local;
    let need_tc_program = plan.needs_tc_program();
    probe_lpm_trie_update_safety(report, p, plan.need_lpm_policy);

    probe_map_type(report, p, "common", Required, BpfMapType::Array, "Stores runtime controls.");
    if need_socket_assignment || need_packet_rewrite || need_cgroup {
        probe_map_type(
            report,
            p,
            "common",
            Required,
            BpfMapType::Hash,
            "Stores source MAC, host-address, and port policies.",
        );
        probe_map_type(
            report,
            p,
            "common",
            Required,
            BpfMapType::LruHash,
            "Stores bounded flow, redirect, and socket metadata.",
        );
        probe_map_type(
            report,
            p,
            "common",
            Required,
            BpfMapType::LpmTrie,
            "Stores UID, source CIDR, and destination bypass policies.",
        );
    }
    if need_packet_rewrite || need_socket_assignment {
        probe_map_type(
            report,
            p,
            "shared",
            Required,
            BpfMapType::PerCpuArray,
            "Provides per-CPU TC counters and packet-rewrite scratch.",
        );
    }
    if plan.enable_tcp && need_socket_assignment {
        probe_map_type(
            report,
            p,
            "common",
            Performance,
            BpfMapType::SockMap,
            "Enables the preferred TCP listener fallback; TC loading falls back to direct socket lookup when unavailable.",
        );
    }
    if need_tc_program {
        probe_program_type(report, p, "common", Required, P::SchedCls, "Runs the selected TC classifier data path.");
    }
    let mut helpers: Vec<HelperEntry> = vec![
        (H::MapLookupElem, "Reads controls, policy, listeners, and assignment state."),
        (H::MapUpdateElem, "Publishes original-flow assignment metadata."),
        (H::MapDeleteElem, "Removes failed assignments."),
    ];
    if plan.local_tc {
        helpers.push((H::Redirect, "Redirects selected local packets into the internal delivery veth."));
        helpers.push((H::SkbStoreBytes, "Addresses selected local packets to the internal delivery peer."));
        helpers.push((H::GetSocketCookie, "Checks the local socket-cookie self-bypass map."));
    }
    if need_packet_rewrite {
        helpers.extend([
            (H::SkbPullData, "Pulls packet headers a driver left in page fragments into the linear area."),
            (H::SkbLoadBytes, "Reads UDP checksums without assuming linear packet data."),
            (H::CsumDiff, "Recomputes checksums after packet tuple rewriting."),
            (H::L3CsumReplace, "Updates IPv4 checksums after packet tuple rewriting."),
            (H::L4CsumReplace, "Updates transport checksums after packet tuple rewriting."),
            (H::SkbStoreBytes, "Writes rewritten addresses and ports into packet data."),
            (H::KtimeGetNs, "Timestamps packet-rewrite flow activity."),
        ]);
    }
    if need_socket_assignment {
        for helper in [
            (H::Redirect, "Transfers original tuples across the private veth and back to their original interface."),
            (
                H::SkbStoreBytes,
                "Updates Ethernet framing only; socket-assignment IP addresses and ports remain unchanged.",
            ),
            (H::SkbChangeHead, "Adds delivery Ethernet framing for raw-IP interfaces."),
            (H::SkbChangeType, "Marks isolated delivery and return packets as PACKET_HOST."),
            (H::KtimeGetNs, "Timestamps TC assignment and independently retained return-route state."),
        ] {
            if !helpers.iter().any(|existing| existing.0 == helper.0) {
                helpers.push(helper);
            }
        }
        report.add(
            Warn,
            "common",
            Required,
            "TC namespace isolation",
            "Socket assignment needs CONFIG_NET_NS, CONFIG_VETH, CAP_SYS_ADMIN for unshare/setns, and CAP_NET_ADMIN for veth/routes/transparent sockets. Creation and reentry are verified at startup; no netkit, redirect_peer or TCX requirement is added.",
        );
    }
    if need_cgroup && plan.enable_udp {
        probe_program_helper(
            report,
            p,
            "local",
            Performance,
            P::CgroupSockAddr,
            H::KtimeGetCoarseNs,
            "Uses coarse monotonic time for the UDP flow-cache expiry fast path when available; the precise helper remains the fallback.",
        );
    }
    if need_self_bypass {
        // Optional: userspace socket-cookie registration is the fallback.
        probe_program_type(
            report,
            p,
            "local",
            Performance,
            P::CgroupSock,
            "Registers and releases consumer socket cookies for self-bypass.",
        );
        probe_program_helper(
            report,
            p,
            "local",
            Performance,
            P::CgroupSock,
            H::GetSocketCookie,
            "Identifies sockets for the optional cgroup self-bypass tracker.",
        );
        probe_program_helper(
            report,
            p,
            "local",
            Performance,
            P::CgroupSock,
            H::MapUpdateElem,
            "Registers socket cookies in the optional cgroup self-bypass tracker.",
        );
        probe_program_helper(
            report,
            p,
            "local",
            Performance,
            P::CgroupSock,
            H::MapDeleteElem,
            "Releases socket cookies in the optional cgroup self-bypass tracker.",
        );
        if plan.local_cgroup {
            probe_program_type(
                report,
                p,
                "local",
                Required,
                P::CgroupSockAddr,
                "Applies local TCP connect and UDP sendmsg interception in the selected cgroup.",
            );
            probe_program_helper(
                report,
                p,
                "local",
                Performance,
                P::CgroupSockAddr,
                H::GetCurrentPidTgid,
                "Bypasses the daemon directly by TGID without per-socket cookie state when the selected object loads.",
            );
            for (helper, detail) in cgroup_required_helpers(plan.enable_udp) {
                probe_program_helper(report, p, "local", Required, P::CgroupSockAddr, helper, detail);
            }
        }
    }
    if plan.need_process_tracking {
        probe_program_type(
            report,
            p,
            "local",
            Performance,
            P::CgroupSockAddr,
            "Tracks socket ownership at connect and UDP sendmsg for process-aware routing without a procfs descriptor scan.",
        );
        for (helper, detail) in [
            (H::GetCurrentPidTgid, "Records the process that operates the socket."),
            (H::GetCurrentUidGid, "Records the socket process user."),
            (H::GetSocketCookie, "Correlates cgroup socket ownership with the TC flow."),
            (H::MapUpdateElem, "Publishes bounded socket ownership state."),
        ] {
            probe_program_helper(report, p, "local", Performance, P::CgroupSockAddr, helper, detail);
        }
        probe_program_type(
            report,
            p,
            "local",
            Performance,
            P::CgroupSock,
            "Removes socket process ownership at release; the bounded LRU owner map remains the fallback.",
        );
        probe_program_helper(
            report,
            p,
            "local",
            Performance,
            P::CgroupSock,
            H::GetSocketCookie,
            "Identifies the process-owner entry to remove at socket release.",
        );
        probe_program_helper(
            report,
            p,
            "local",
            Performance,
            P::CgroupSock,
            H::MapDeleteElem,
            "Removes released sockets from the process-owner map.",
        );
    }
    if plan.enable_tcp && need_socket_assignment {
        helpers.push((H::SkcLookupTcp, "Finds transparent TCP listeners and established sockets."));
    }
    if plan.enable_udp && need_socket_assignment {
        probe_program_type(
            report,
            p,
            "common",
            Performance,
            P::SkLookup,
            "Selects the registered UDP listener during private-namespace socket lookup; TC delivery remains the fallback.",
        );
        probe_program_helper(
            report,
            p,
            "common",
            Performance,
            P::SkLookup,
            H::MapLookupElem,
            "Reads the UDP listener SOCKMAP.",
        );
        probe_program_helper(
            report,
            p,
            "common",
            Performance,
            P::SkLookup,
            H::SkAssign,
            "Assigns the redirected datagram to the transparent UDP listener.",
        );
        probe_program_helper(
            report,
            p,
            "common",
            Performance,
            P::SkLookup,
            H::SkRelease,
            "Releases the selected listener reference.",
        );
        helpers.push((H::SkLookupUdp, "Finds the transparent UDP listener."));
    }
    if (plan.enable_tcp || plan.enable_udp) && need_socket_assignment {
        helpers.push((H::SkAssign, "Assigns packets to transparent TCP and UDP sockets without rewriting tuples."));
        helpers.push((H::SkRelease, "Releases socket references returned by lookup helpers."));
    }
    if plan.local_tc {
        helpers.push((H::GetSocketUid, "Applies configured local UID or Android package policy."));
    }
    if need_tc_program {
        let scope = if need_packet_rewrite && !need_socket_assignment { "shared" } else { "common" };
        for (helper, detail) in helpers {
            probe_program_helper(report, p, scope, Required, P::SchedCls, helper, detail);
        }
    }
    probe_socket_capabilities(report, p, plan.enable_ipv6, plan.enable_tcp, plan.enable_udp);
    let r = p.link_list();
    report_feature_result(
        report,
        "common",
        Required,
        "route netlink access",
        "Reads the links used by TC and policy-routing setup. Write permissions are checked by the real startup operations.",
        r,
    );
    let limit = p.memlock_limit();
    let (status, detail) = memlock_probe_result(limit, memlock_err.as_ref());
    report.add(status, "common", Required, "locked-memory limit", &detail);
    probe_bpf_jit(report, p);
}

/// kernel_probe.go::probeLPMTrieUpdateSafety
fn probe_lpm_trie_update_safety(report: &mut KernelProbeReport, p: &mut dyn KernelProber, needed: bool) {
    if !needed {
        report.add(
            Pass,
            "common",
            Performance,
            "LPM trie policy updates",
            "No configured UID, application, or CIDR policy requires an LPM trie update.",
        );
        return;
    }
    match p.lpm_trie_policy_compatibility() {
        Err(e) => report.add(Fail, "common", Required, "LPM trie policy updates", &e),
        Ok(()) => report.add(
            Pass,
            "common",
            Required,
            "LPM trie policy updates",
            "The running kernel accepted a real LPM trie map update.",
        ),
    }
}

/// kernel_probe.go::probeSocketCapabilities
fn probe_socket_capabilities(
    report: &mut KernelProbeReport,
    p: &mut dyn KernelProber,
    enable_ipv6: bool,
    enable_tcp: bool,
    enable_udp: bool,
) {
    use SocketOptionProbe as S;
    let mut probe = |report: &mut KernelProbeReport, feature: &str, s: SocketOptionProbe, detail: &str| {
        let r = p.socket_option(s);
        report_feature_result(report, "common", Required, feature, detail, r);
    };
    if enable_tcp {
        probe(
            report,
            "IPv4 transparent TCP sockets",
            S::Ipv4TransparentTcp,
            "Transparent TCP listeners and socket assignment.",
        );
    }
    if enable_udp {
        probe(
            report,
            "IPv4 transparent UDP sockets",
            S::Ipv4TransparentUdp,
            "Transparent UDP listeners and reply sockets.",
        );
        probe(
            report,
            "SO_REUSEADDR socket option",
            S::Ipv4ReuseAddr,
            "Allows transparent UDP reply sockets to bind their original source address.",
        );
        probe(
            report,
            "IPv4 packet information",
            S::Ipv4PacketInfo,
            "Receives the local address of intercepted UDP packets.",
        );
        probe(
            report,
            "IPv4 original destination",
            S::Ipv4OriginalDestination,
            "Receives the original destination of intercepted UDP packets.",
        );
    }
    if !enable_ipv6 || (!enable_tcp && !enable_udp) {
        return;
    }
    if enable_tcp {
        probe(
            report,
            "IPv6 transparent TCP sockets",
            S::Ipv6TransparentTcp,
            "Transparent IPv6 TCP listeners and socket assignment.",
        );
    }
    if enable_udp {
        probe(
            report,
            "IPv6 transparent UDP sockets",
            S::Ipv6TransparentUdp,
            "Transparent IPv6 UDP listeners and reply sockets.",
        );
    }
    probe(report, "IPv6-only listeners", S::Ipv6Only, "Keeps the IPv6 listener separate from the IPv4 listener.");
    if enable_udp {
        probe(
            report,
            "IPv6 SO_REUSEADDR socket option",
            S::Ipv6ReuseAddr,
            "Allows transparent IPv6 UDP reply sockets to bind their original source address.",
        );
        probe(
            report,
            "IPv6 packet information",
            S::Ipv6PacketInfo,
            "Receives the local address of intercepted IPv6 UDP packets.",
        );
        probe(
            report,
            "IPv6 original destination",
            S::Ipv6OriginalDestination,
            "Receives the original destination of intercepted IPv6 UDP packets.",
        );
    }
}

/// kernel_probe.go::memlockProbeResult
pub fn memlock_probe_result(
    limit: Result<Rlimit, ProbeError>,
    raise_err: Option<&ProbeError>,
) -> (KernelProbeStatus, String) {
    let limit = match limit {
        Err(read_err) => {
            let mut detail = format!("The process limit could not be read: {}", short_probe_error(&read_err.message));
            if let Some(e) = raise_err {
                detail.push_str("; automatic adjustment also failed: ");
                detail.push_str(&short_probe_error(&e.message));
            }
            return (Unknown, detail);
        }
        Ok(l) => l,
    };
    if limit.cur == RLIM_INFINITY {
        return (Pass, "RLIMIT_MEMLOCK is unlimited after automatic adjustment.".into());
    }
    let mut detail =
        format!("Automatic adjustment left RLIMIT_MEMLOCK at soft={}, hard={} bytes.", limit.cur, limit.max);
    if let Some(e) = raise_err {
        detail.push_str(" Adjustment failed: ");
        detail.push_str(&short_probe_error(&e.message));
        detail.push('.');
    }
    detail.push_str(
        " EPERM from subsequent BPF probes may be inconclusive on kernels that charge BPF objects against this limit.",
    );
    (Warn, detail)
}

/// kernel_probe.go::probeBPFJIT
fn probe_bpf_jit(report: &mut KernelProbeReport, p: &mut dyn KernelProber) {
    match p.bpf_jit_enable() {
        None => report.add(
            Unknown,
            "common",
            Performance,
            "BPF JIT",
            "The JIT control is not readable; some kernels enable the JIT without exposing this sysctl.",
        ),
        Some(raw) => {
            let value = raw.trim();
            if value == "0" {
                report.add(
                    Warn,
                    "common",
                    Performance,
                    "BPF JIT",
                    "The JIT is disabled; interpreting packet-path programs can substantially reduce throughput.",
                );
            } else {
                report.add(
                    Pass,
                    "common",
                    Performance,
                    "BPF JIT",
                    &format!("The kernel reports bpf_jit_enable={value}."),
                );
            }
        }
    }
}

/// kernel_probe.go::selectedProtocolDetail
fn selected_protocol_detail(enable_tcp: bool, enable_udp: bool) -> &'static str {
    match (enable_tcp, enable_udp) {
        (true, true) => "TCP and UDP",
        (true, false) => "TCP",
        _ => "UDP",
    }
}

/// kernel_probe.go::probeLocalCapabilities
fn probe_local_capabilities(
    report: &mut KernelProbeReport,
    p: &mut dyn KernelProber,
    plane: KernelProbeDataPlane,
    enable_tcp: bool,
    enable_udp: bool,
    options: &KernelProbeOptions,
) {
    let protocols = selected_protocol_detail(enable_tcp, enable_udp);
    if plane == KernelProbeDataPlane::Cgroup {
        probe_cgroup_environment(report, p, &options.cgroup_path);
        report.add(
            Pass,
            "local",
            Required,
            "cgroup local program facilities",
            &format!("{protocols} use the selected cgroup v2 socket-address hooks; cgroup path and attachment are verified during startup."),
        );
        return;
    }
    probe_local_tc_interface(report, p, &options.local_interface);
    report.add(
        Pass,
        "local",
        Required,
        "TC local program facilities",
        &format!("{protocols} use the default-interface egress classifier and internal delivery veth; TC attachment and veth creation are verified during startup."),
    );
}

/// kernel_probe.go::probeCgroupEnvironment
fn probe_cgroup_environment(report: &mut KernelProbeReport, p: &mut dyn KernelProber, configured_path: &str) {
    let root = match p.cgroup2_root() {
        Err(e) => {
            report.add(
                Fail,
                "local",
                Required,
                "cgroup v2 hierarchy",
                &format!("local cgroup mode requires a visible cgroup v2 mount: {}", short_probe_error(&e.message)),
            );
            return;
        }
        Ok(r) => r,
    };
    let path = if configured_path.is_empty() {
        match p.process_cgroup2_path() {
            Err(e) => {
                report.add(
                    Unknown,
                    "local",
                    Required,
                    "process cgroup v2 path",
                    &format!(
                        "cgroup v2 is mounted at {root}, but the current process cgroup could not be resolved: {}",
                        short_probe_error(&e.message)
                    ),
                );
                return;
            }
            Ok(path) => path,
        }
    } else {
        configured_path.to_string()
    };
    let stat_err = match p.stat_is_dir(&path) {
        Ok(true) => None,
        Ok(false) => Some("path is not a directory".to_string()),
        Err(e) => Some(e.message),
    };
    if let Some(e) = stat_err {
        report.add(Fail, "local", Required, "cgroup path", &format!("{path}: {}", short_probe_error(&e)));
        return;
    }
    report.add(
        Pass,
        "local",
        Required,
        "cgroup path",
        &format!("Using {path} on the cgroup v2 hierarchy mounted at {root}; attach permission and exclusivity are still checked during startup."),
    );
}

/// kernel_probe.go::probeLocalTCInterface
fn probe_local_tc_interface(report: &mut KernelProbeReport, p: &mut dyn KernelProber, name: &str) {
    if name.is_empty() {
        report.add(
            Warn,
            "local",
            Performance,
            "local TC interface",
            "No --local-interface was supplied; default-interface selection and internal delivery-veth setup remain startup-only checks.",
        );
        return;
    }
    let feature = format!("local TC interface {name}");
    let link = match p.link_by_name(name) {
        Err(e) => {
            report.add(
                Warn,
                "local",
                Performance,
                &feature,
                &format!("The interface is absent: {}", short_probe_error(&e.message)),
            );
            return;
        }
        Ok(l) => l,
    };
    if !link.up {
        report.add(Warn, "local", Performance, &feature, "The interface exists but is not administratively up.");
    } else {
        report.add(Pass, "local", Performance, &feature, "The interface exists and is administratively up.");
    }
    let qdisc_feature = format!("local TC clsact qdisc {name}");
    match p.qdisc_kinds(name) {
        Err(e) => report.add(
            Unknown,
            "local",
            Performance,
            &qdisc_feature,
            &format!("Could not inspect qdiscs: {}", short_probe_error(&e.message)),
        ),
        Ok(kinds) if kinds.iter().any(|k| k == "clsact") => report.add(
            Pass,
            "local",
            Performance,
            &qdisc_feature,
            "A clsact qdisc is already visible; inspection was read-only and startup still owns collision handling.",
        ),
        Ok(_) => report.add(
            Warn,
            "local",
            Performance,
            &qdisc_feature,
            "No clsact qdisc is currently visible; startup may create it.",
        ),
    }
}

/// kernel_probe.go::probeSharedCapabilities
fn probe_shared_capabilities(
    report: &mut KernelProbeReport,
    p: &mut dyn KernelProber,
    plane: KernelProbeDataPlane,
    interface_names: &[String],
) {
    if plane == KernelProbeDataPlane::PacketRewrite {
        report.add(
            Pass,
            "shared",
            Required,
            "TC shared packet-rewrite facilities",
            "Configured downstream interfaces use ingress and egress classifiers with token tuple rewriting; TC attachment is verified during startup.",
        );
    } else {
        report.add(
            Pass,
            "shared",
            Required,
            "TC shared program facilities",
            "Configured downstream interfaces use the ingress classifier and transparent socket assignment; TC attachment is verified during startup.",
        );
    }
    if interface_names.is_empty() {
        probe_shared_interface(report, p, plane, "");
        return;
    }
    for name in interface_names {
        probe_shared_interface(report, p, plane, name);
    }
}

/// link.go::TCLinkFraming
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcLinkFraming {
    Unsupported,
    Ethernet,
    RawIp,
}

impl TcLinkFraming {
    /// link.go::TCLinkFraming.String
    pub fn as_str(self) -> &'static str {
        match self {
            TcLinkFraming::Ethernet => "l2",
            TcLinkFraming::RawIp => "l3",
            TcLinkFraming::Unsupported => "unsupported",
        }
    }
}

/// link.go::ClassifyTCLinkFraming
pub fn classify_tc_link_framing(encapsulation: &str, _hardware_addr_len: usize) -> TcLinkFraming {
    match encapsulation {
        "ether" => TcLinkFraming::Ethernet,
        "none" | "rawip" | "unknown519" | "ppp" | "ipip" | "tunnel6" | "sit" | "gre" | "ip6gre" | "tun" | "slip"
        | "cslip" | "slip6" | "cslip6" | "unknown256" | "unknown257" | "unknown258" | "unknown259" | "unknown512"
        | "unknown768" | "unknown769" | "unknown776" | "unknown778" | "unknown823" => TcLinkFraming::RawIp,
        _ => TcLinkFraming::Unsupported,
    }
}

/// kernel_probe.go::validateProbeSharedFraming
pub fn validate_probe_shared_framing(plane: KernelProbeDataPlane, framing: TcLinkFraming) -> Result<(), String> {
    if framing == TcLinkFraming::Unsupported {
        return Err("unsupported TC framing".into());
    }
    if plane == KernelProbeDataPlane::PacketRewrite && framing != TcLinkFraming::Ethernet {
        return Err("shared packet_rewrite requires Ethernet framing".into());
    }
    Ok(())
}

/// kernel_probe.go::probeSharedInterface
fn probe_shared_interface(
    report: &mut KernelProbeReport,
    p: &mut dyn KernelProber,
    plane: KernelProbeDataPlane,
    name: &str,
) {
    if name.is_empty() {
        report.add(
            Warn,
            "shared",
            Performance,
            "downstream interface",
            "Pass --interface with one configured shared.interface value to validate its TC framing.",
        );
        return;
    }
    let link = match p.link_by_name(name) {
        Err(e) => {
            report.add(
                Warn,
                "shared",
                Performance,
                &format!("interface {name}"),
                &format!(
                    "The interface is absent. Android hotspot interfaces may exist only while tethering is enabled: {}",
                    short_probe_error(&e.message)
                ),
            );
            return;
        }
        Ok(l) => l,
    };
    let framing = classify_tc_link_framing(&link.encap_type, link.hardware_addr_len);
    let feature = format!("TC interface framing {name}");
    if let Err(e) = validate_probe_shared_framing(plane, framing) {
        report.add(
            Fail,
            "shared",
            Required,
            &feature,
            &format!("The interface uses {} encapsulation: {e}", link.encap_type),
        );
        return;
    }
    report.add(
        Pass,
        "shared",
        Required,
        &feature,
        &format!("The interface uses supported {} framing ({}).", framing.as_str(), link.encap_type),
    );
}

/// kernel_probe.go::probeICMPEchoReplyCapabilities
fn probe_icmp_echo_reply_capabilities(report: &mut KernelProbeReport, p: &mut dyn KernelProber) {
    use BpfHelper as H;
    const SCOPE: &str = "icmp_echo_reply";
    report.add(
        Pass,
        SCOPE,
        Required,
        "icmp_echo_reply reply facilities",
        "Answers ForceIntercept-destined ICMP Echo Requests in place on the same TC classifiers local/shared interception already attaches.",
    );
    probe_map_type(
        report,
        p,
        SCOPE,
        Required,
        BpfMapType::PerCpuArray,
        "Provides per-CPU packet scratch storage and reply counters.",
    );
    for (helper, detail) in [
        (H::SkbStoreBytes, "Writes the swapped addresses and Echo Reply type into packet data."),
        (H::L3CsumReplace, "Patches the IPv4 header checksum after swapping source and destination for a reply."),
        (H::L4CsumReplace, "Patches the ICMP/ICMPv6 checksum after the address swap and the Echo Reply type change."),
        (H::CsumDiff, "Computes the checksum delta for the IPv6 pseudo-header address swap."),
        (H::Redirect, "Bounces the synthesized reply back to the requester without a socket lookup or sk_assign."),
    ] {
        probe_program_helper(report, p, SCOPE, Required, BpfProgramType::SchedCls, helper, detail);
    }
}

/// kernel_probe_object.go::probeSelectedObjectLoads
fn probe_selected_object_loads(report: &mut KernelProbeReport, p: &mut dyn KernelProber, plan: &KernelProbePlan) {
    let mut load = |report: &mut KernelProbeReport, object: ProbeObject, scope: &str, feature: &str| {
        let (status, detail) = match p.load_object(object, plan) {
            Ok(detail) => (Pass, detail),
            Err(e) => (
                classify_kernel_probe_error(Some(&e)),
                format!("{} Load failed: {}", object.load_detail(), short_probe_error(&e.message)),
            ),
        };
        report.add(status, scope, Required, feature, &detail);
    };
    if plan.needs_socket_assignment() {
        load(report, ProbeObject::Tc, "tc", "selected TC eBPF object");
    }
    if plan.local_cgroup {
        load(report, ProbeObject::Cgroup, "local", "selected cgroup eBPF object");
    }
    if plan.need_process_tracking {
        load(report, ProbeObject::ProcessTracker, "local", "selected process-tracking eBPF objects");
    }
    if plan.shared_packet_rewrite {
        load(report, ProbeObject::SharedPacketRewrite, "shared", "selected packet-rewrite eBPF object");
    }
    if plan.icmp_echo_reply {
        load(report, ProbeObject::IcmpEchoReply, "icmp_echo_reply", "selected ForceIntercept ICMP eBPF object");
    }
}

/// kernel_probe.go::parseKernelProbeNetwork — (tcp, udp, normalised list).
pub fn parse_kernel_probe_network(configured: &[String]) -> Result<(bool, bool, Vec<String>), String> {
    let default = ["tcp".to_string(), "udp".to_string()];
    let configured = if configured.is_empty() { &default[..] } else { configured };
    let (mut tcp, mut udp) = (false, false);
    for protocol in configured {
        match protocol.trim().to_lowercase().as_str() {
            "tcp" => tcp = true,
            "udp" => udp = true,
            _ => return Err(format!("invalid eBPF probe network: {protocol}")),
        }
    }
    let mut network = Vec::with_capacity(2);
    if tcp {
        network.push("tcp".to_string());
    }
    if udp {
        network.push("udp".to_string());
    }
    Ok((tcp, udp, network))
}

/// kernel_probe_plan.go::normalizeProbeDataPlanes (mode already validated).
pub fn normalize_probe_data_planes(
    mode: KernelProbeMode,
    local: &str,
    shared: &str,
) -> Result<(Option<KernelProbeDataPlane>, Option<KernelProbeDataPlane>), String> {
    let (mut local, mut shared) = (local.to_string(), shared.to_string());
    if local.is_empty() && shared.is_empty() {
        match mode {
            KernelProbeMode::All => {
                local = "cgroup".into();
                shared = "packet_rewrite".into();
            }
            KernelProbeMode::Local => local = "cgroup".into(),
            KernelProbeMode::Shared => shared = "packet_rewrite".into(),
        }
    }
    let local = match local.as_str() {
        "" => None,
        "socket_assign" => Some(KernelProbeDataPlane::SocketAssign),
        "cgroup" => Some(KernelProbeDataPlane::Cgroup),
        other => return Err(format!("invalid eBPF local data plane: {other}")),
    };
    let shared = match shared.as_str() {
        "" => None,
        "socket_assign" => Some(KernelProbeDataPlane::SocketAssign),
        "packet_rewrite" => Some(KernelProbeDataPlane::PacketRewrite),
        other => return Err(format!("invalid eBPF shared data plane: {other}")),
    };
    if local.is_none() && shared.is_none() {
        return Err("at least one eBPF data plane must be selected".into());
    }
    Ok((local, shared))
}

/// kernel_probe_plan.go::ProbeKernel
pub fn probe_kernel(options: &KernelProbeOptions, p: &mut dyn KernelProber) -> Result<KernelProbeReport, String> {
    let mode = match options.mode.as_deref().unwrap_or("") {
        "" | "all" => KernelProbeMode::All,
        "local" => KernelProbeMode::Local,
        "shared" => KernelProbeMode::Shared,
        other => return Err(format!("invalid eBPF probe mode: {other}")),
    };
    let (enable_tcp, enable_udp, network) = parse_kernel_probe_network(&options.network)?;
    let (local, shared) = normalize_probe_data_planes(mode, &options.local_data_plane, &options.shared_data_plane)?;
    let report_mode = match (local, shared) {
        (Some(_), Some(_)) => KernelProbeMode::All,
        (Some(_), None) => KernelProbeMode::Local,
        _ => KernelProbeMode::Shared,
    };
    let memlock_err = p.raise_memlock_limit().err();
    let plan = KernelProbePlan::new(local, shared, enable_tcp, enable_udp, options);
    let mut report = KernelProbeReport {
        platform: p.platform(),
        kernel_release: p.kernel_release(),
        architecture: p.architecture(),
        mode: report_mode,
        local_data_plane: local,
        shared_data_plane: shared,
        network,
        ipv6: options.enable_ipv6,
        ..Default::default()
    };
    probe_common_capabilities(&mut report, p, memlock_err, &plan);
    if let Some(plane) = local {
        probe_local_capabilities(&mut report, p, plane, plan.enable_tcp, plan.enable_udp, options);
    }
    if let Some(plane) = shared {
        probe_shared_capabilities(&mut report, p, plane, &plan.interface_names);
    }
    if plan.icmp_echo_reply {
        probe_icmp_echo_reply_capabilities(&mut report, p);
    }
    if options.verify_object_load {
        probe_selected_object_loads(&mut report, p, &plan);
        report.exact_object_load = true;
    }
    Ok(report)
}

/// kernel_probe.go::isSingEBPFProgramName — the runtime program-name prefixes (diagnostics' program scan).
pub fn is_sing_ebpf_program_name(name: &str) -> bool {
    ["sb_tc_", "sb_ebpf_", "sb_share_", "sb_icmp_", "sb_self_", "sb_proc_"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

// ---------------------------------------------------------------------------------------------
// kernel_probe_render.go
// ---------------------------------------------------------------------------------------------

/// kernel_probe_render.go::kernelProbeJSONSummary
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct KernelProbeJsonSummary {
    pub pass: usize,
    pub warn: usize,
    pub fail: usize,
    pub unknown: usize,
    pub required_failures: usize,
    pub required_unknowns: usize,
    pub required_issues: usize,
}

/// kernel_probe_render.go::kernelProbeJSONReport (field order is the JSON order).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KernelProbeJsonReport<'a> {
    pub platform: &'a str,
    pub kernel_release: &'a str,
    pub architecture: &'a str,
    pub mode: KernelProbeMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_data_plane: Option<KernelProbeDataPlane>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shared_data_plane: Option<KernelProbeDataPlane>,
    pub network: &'a [String],
    pub ipv6: bool,
    pub findings: &'a [KernelProbeFinding],
    pub preflight: bool,
    pub exact_object_load: bool,
    pub summary: KernelProbeJsonSummary,
    pub result: &'static str,
}

/// kernel_probe_render.go::kernelProbeResult
pub fn kernel_probe_result(report: &KernelProbeReport) -> &'static str {
    if report.required_failures() > 0 {
        "unsupported"
    } else if report.required_unknowns() > 0 {
        "inconclusive"
    } else {
        "preflight_passed"
    }
}

/// kernel_probe_render.go::WriteKernelProbeReportJSON — two-space indent and a trailing newline,
/// as Go's `json.Encoder` with `SetIndent("", "  ")`.
pub fn write_kernel_probe_report_json(report: &KernelProbeReport) -> String {
    let output = KernelProbeJsonReport {
        platform: &report.platform,
        kernel_release: &report.kernel_release,
        architecture: &report.architecture,
        mode: report.mode,
        local_data_plane: report.local_data_plane,
        shared_data_plane: report.shared_data_plane,
        network: &report.network,
        ipv6: report.ipv6,
        findings: &report.findings,
        preflight: true,
        exact_object_load: report.exact_object_load,
        summary: KernelProbeJsonSummary {
            pass: report.count(Pass),
            warn: report.count(Warn),
            fail: report.count(Fail),
            unknown: report.count(Unknown),
            required_failures: report.required_failures(),
            required_unknowns: report.required_unknowns(),
            required_issues: report.required_issues(),
        },
        result: kernel_probe_result(report),
    };
    let mut s = serde_json::to_string_pretty(&output).expect("probe report serialises");
    s.push('\n');
    s
}

/// kernel_probe_render.go::kernelProbeScopeTitle
fn kernel_probe_scope_title(scope: &str) -> &str {
    match scope {
        "common" => "Common prerequisites",
        "local" => "Local TC data path",
        "shared" => "Shared TC gateway data path",
        other => other,
    }
}

/// kernel_probe_render.go:86 (sing-ebpf@57b271b) writeKernelProbeReport's "Runtime feature probe"
/// line, copied word for word as NetProxy prints it (Q-F decision, docs/open-questions.md), even
/// though this port issues the bpf(2) probes itself rather than through cilium/ebpf.
pub const RUNTIME_FEATURE_PROBE_LINE: &str =
    "Runtime feature probe: cilium/ebpf direct bpf(2) probes (no shell, bpftool, or tc dependency)";

/// kernel_probe_render.go::WriteKernelProbeReport
pub fn write_kernel_probe_report(report: &KernelProbeReport) -> String {
    let mut w = String::new();
    let _ = writeln!(w, "sing-ebpf kernel capability preflight");
    let _ = writeln!(
        w,
        "Platform: {}; kernel: {}; architecture: {}; mode: {}; local_data_plane: {}; shared_data_plane: {}; network: {}; ipv6: {}",
        report.platform,
        report.kernel_release,
        report.architecture,
        report.mode.as_str(),
        plane_str(report.local_data_plane),
        plane_str(report.shared_data_plane),
        report.network.join(","),
        report.ipv6
    );
    let _ = writeln!(w, "{RUNTIME_FEATURE_PROBE_LINE}");
    let _ = writeln!(w, "The probe does not attach programs or change qdiscs, routes, sysctls, or traffic.");
    if report.exact_object_load {
        let _ = writeln!(w, "It also loads and closes the exact selected eBPF objects without attaching them; a real startup remains required for attachment and network setup.");
    } else {
        let _ = writeln!(w, "It checks individual facilities but does not load the exact selected eBPF objects; a real startup remains required.");
    }
    let mut last_scope = "";
    for f in &report.findings {
        if f.scope != last_scope {
            let _ = write!(w, "\n{}\n", kernel_probe_scope_title(&f.scope));
            last_scope = &f.scope;
        }
        let _ = write!(
            w,
            "{:<7} [{:<14}] [{:<11}] {}\n        {}\n",
            f.status.as_str(),
            f.scope,
            f.importance.as_str(),
            f.feature,
            f.detail
        );
    }
    let _ = write!(
        w,
        "\nSummary: PASS={} WARN={} FAIL={} UNKNOWN={} REQUIRED_FAILURES={} REQUIRED_UNKNOWNS={}\n",
        report.count(Pass),
        report.count(Warn),
        report.count(Fail),
        report.count(Unknown),
        report.required_failures(),
        report.required_unknowns()
    );
    let failures = report.required_failures();
    if failures > 0 {
        let _ = writeln!(
            w,
            "Result: unsupported for at least one selected data path ({failures} required check(s) failed)."
        );
    } else if report.required_unknowns() > 0 {
        let _ = writeln!(w, "Result: required checks are inconclusive; repeat with the service privileges or run a real runtime startup test.");
    } else if report.exact_object_load {
        let _ = writeln!(w, "Preflight result: all selected checks and object loads passed; attachment and network setup still require a real startup.");
    } else {
        let _ = writeln!(w, "Preflight result: all selected individual checks passed; exact object loading and attachment still require a real startup.");
    }
    w
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::{HashMap, HashSet};

    /// A prober whose every probe passes unless listed as failing.
    #[derive(Default)]
    pub struct FakeProber {
        pub fail_maps: HashMap<BpfMapType, ProbeError>,
        pub fail_programs: HashMap<BpfProgramType, ProbeError>,
        pub fail_helpers: HashMap<(BpfProgramType, BpfHelper), ProbeError>,
        pub fail_sockets: HashMap<SocketOptionProbe, ProbeError>,
        pub lpm: Option<String>,
        pub links: HashMap<String, ProbeLink>,
        pub qdiscs: HashMap<String, Vec<String>>,
        pub dirs: HashSet<String>,
        pub jit: Option<String>,
        pub memlock: Option<Rlimit>,
        pub memlock_raise_err: Option<ProbeError>,
        pub object_errors: HashMap<ProbeObject, ProbeError>,
        pub loaded: Vec<ProbeObject>,
        pub calls: usize,
    }

    impl KernelProber for FakeProber {
        fn platform(&self) -> String {
            "Android".into()
        }
        fn kernel_release(&self) -> String {
            "5.10.198-android12".into()
        }
        fn architecture(&self) -> String {
            "arm64".into()
        }
        fn raise_memlock_limit(&mut self) -> Result<(), ProbeError> {
            self.memlock_raise_err.clone().map_or(Ok(()), Err)
        }
        fn memlock_limit(&self) -> Result<Rlimit, ProbeError> {
            Ok(self.memlock.unwrap_or(Rlimit { cur: RLIM_INFINITY, max: RLIM_INFINITY }))
        }
        fn have_map_type(&mut self, map: BpfMapType) -> Result<(), ProbeError> {
            self.calls += 1;
            self.fail_maps.get(&map).cloned().map_or(Ok(()), Err)
        }
        fn have_program_type(&mut self, program: BpfProgramType) -> Result<(), ProbeError> {
            self.calls += 1;
            self.fail_programs.get(&program).cloned().map_or(Ok(()), Err)
        }
        fn have_program_helper(&mut self, program: BpfProgramType, helper: BpfHelper) -> Result<(), ProbeError> {
            self.calls += 1;
            self.fail_helpers.get(&(program, helper)).cloned().map_or(Ok(()), Err)
        }
        fn lpm_trie_policy_compatibility(&mut self) -> Result<(), String> {
            self.lpm.clone().map_or(Ok(()), Err)
        }
        fn socket_option(&mut self, probe: SocketOptionProbe) -> Result<(), ProbeError> {
            self.fail_sockets.get(&probe).cloned().map_or(Ok(()), Err)
        }
        fn link_list(&mut self) -> Result<(), ProbeError> {
            Ok(())
        }
        fn bpf_jit_enable(&self) -> Option<String> {
            self.jit.clone()
        }
        fn cgroup2_root(&self) -> Result<String, ProbeError> {
            Ok("/sys/fs/cgroup".into())
        }
        fn process_cgroup2_path(&self) -> Result<String, ProbeError> {
            Ok("/sys/fs/cgroup/uid_0".into())
        }
        fn stat_is_dir(&self, path: &str) -> Result<bool, ProbeError> {
            if self.dirs.contains(path) {
                Ok(true)
            } else {
                Err(ProbeError::errno(2, format!("stat {path}: no such file or directory")))
            }
        }
        fn link_by_name(&self, name: &str) -> Result<ProbeLink, ProbeError> {
            self.links.get(name).cloned().ok_or_else(|| ProbeError::other("Link not found"))
        }
        fn qdisc_kinds(&self, name: &str) -> Result<Vec<String>, ProbeError> {
            Ok(self.qdiscs.get(name).cloned().unwrap_or_default())
        }
        fn load_object(&mut self, object: ProbeObject, _plan: &KernelProbePlan) -> Result<String, ProbeError> {
            self.loaded.push(object);
            match self.object_errors.get(&object) {
                Some(e) => Err(e.clone()),
                None => Ok(format!("loaded {object:?}")),
            }
        }
    }

    fn opts(mode: &str, local: &str, shared: &str) -> KernelProbeOptions {
        KernelProbeOptions {
            mode: Some(mode.into()),
            local_data_plane: local.into(),
            shared_data_plane: shared.into(),
            enable_ipv6: true,
            ..Default::default()
        }
    }

    // kernel_probe_test.go::TestClassifyKernelProbeError
    #[test]
    fn classify_kernel_probe_error_cases() {
        assert_eq!(classify_kernel_probe_error(None), Pass);
        let ns = ProbeError::new(ProbeErrorKind::NotSupported, "not supported");
        assert_eq!(classify_kernel_probe_error(Some(&ns)), Fail);
        assert_eq!(classify_kernel_probe_error(Some(&ProbeError::errno(errno::EOPNOTSUPP, "x"))), Fail);
        assert_eq!(classify_kernel_probe_error(Some(&ProbeError::errno(errno::ENOTSUPP, "x"))), Fail);
        assert_eq!(classify_kernel_probe_error(Some(&ProbeError::errno(errno::EPERM, "x"))), Unknown);
    }

    // kernel_probe_test.go::TestKernelProbeReportCounts
    #[test]
    fn kernel_probe_report_counts() {
        let mut r = KernelProbeReport::default();
        r.add(Pass, "common", Required, "one", "");
        r.add(Fail, "local", Required, "two", "");
        r.add(Fail, "local", Performance, "three", "");
        r.add(Unknown, "shared", Required, "four", "");
        assert_eq!(r.required_failures(), 1);
        assert_eq!((r.count(Pass), r.count(Fail), r.count(Unknown)), (1, 2, 1));
        assert_eq!(r.required_unknowns(), 1);
        assert_eq!(r.required_issues(), 2);
        assert!(r.required_error().unwrap().contains("two"));
    }

    // kernel_probe_test.go::TestKernelProbeFindingReason
    #[test]
    fn kernel_probe_finding_reason() {
        for (detail, want) in [
            ("verifier rejected program", "verifier_rejected"),
            ("permission denied by SELinux", "not_permitted"),
            ("another owner is attached", "attach_conflict"),
            ("interface absent", "temporarily_unavailable"),
            ("feature unsupported", "unsupported"),
        ] {
            let mut r = KernelProbeReport::default();
            r.add(Fail, "local", Required, "feature", detail);
            assert_eq!(r.findings[0].reason, want, "{detail}");
        }
    }

    // kernel_probe_test.go::TestKernelProbeSuccessfulResultIsPreflight
    #[test]
    fn kernel_probe_successful_result_is_preflight() {
        let mut r = KernelProbeReport::default();
        r.add(Pass, "common", Required, "map", "available");
        assert_eq!(kernel_probe_result(&r), "preflight_passed");
    }

    // kernel_probe_test.go::TestMemlockProbeResult
    #[test]
    fn memlock_probe_result_cases() {
        let eperm = ProbeError::errno(errno::EPERM, "operation not permitted");
        let (s, d) = memlock_probe_result(Ok(Rlimit { cur: 8 << 20, max: 8 << 20 }), Some(&eperm));
        assert_eq!(s, Warn);
        assert!(d.contains("soft=8388608, hard=8388608"));
        assert!(d.contains("operation not permitted"));
        assert!(d.contains("may be inconclusive"));
        let (s, d) = memlock_probe_result(Ok(Rlimit { cur: RLIM_INFINITY, max: RLIM_INFINITY }), None);
        assert_eq!(s, Pass);
        assert!(d.contains("after automatic adjustment"));
        let (s, d) = memlock_probe_result(Err(ProbeError::errno(errno::EIO, "input/output error")), Some(&eperm));
        assert_eq!(s, Unknown);
        assert!(d.contains("automatic adjustment also failed"));
    }

    // kernel_probe_test.go::TestWriteKernelProbeReport
    #[test]
    fn write_kernel_probe_report_text() {
        let mut r = KernelProbeReport {
            platform: "Linux".into(),
            kernel_release: "5.7.0-test".into(),
            architecture: "arm64".into(),
            mode: KernelProbeMode::Local,
            ipv6: true,
            ..Default::default()
        };
        r.add(Pass, "common", Required, "hash map", "available");
        r.add(Unknown, "local", Required, "TC hook", "permission required");
        let out = write_kernel_probe_report(&r);
        for expected in [
            "kernel: 5.7.0-test",
            "ipv6: true",
            "Runtime feature probe: cilium/ebpf direct bpf(2) probes (no shell, bpftool, or tc dependency)",
            "does not load the exact selected eBPF objects",
            "PASS",
            "UNKNOWN",
            "Summary: PASS=1 WARN=0 FAIL=0 UNKNOWN=1 REQUIRED_FAILURES=0 REQUIRED_UNKNOWNS=1",
        ] {
            assert!(out.contains(expected), "missing {expected:?}:\n{out}");
        }
        assert!(out.contains("PASS    [common        ] [required   ] hash map\n        available\n"));
        assert!(out.contains("\nLocal TC data path\n"));
    }

    // kernel_probe_test.go::TestWriteKernelProbeReportJSON
    // Q-F (docs/open-questions.md): kernel_probe_render.go:86 @57b271b, third line of the text
    // report, verbatim (kernel_probe_test.go:152 checks the same "cilium/ebpf direct bpf(2) probes").
    #[test]
    fn runtime_feature_probe_line_matches_netproxy() {
        assert_eq!(
            RUNTIME_FEATURE_PROBE_LINE,
            "Runtime feature probe: cilium/ebpf direct bpf(2) probes (no shell, bpftool, or tc dependency)"
        );
        let out = write_kernel_probe_report(&KernelProbeReport::default());
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines[0], "sing-ebpf kernel capability preflight");
        assert_eq!(lines[2], RUNTIME_FEATURE_PROBE_LINE);
        assert_eq!(lines[3], "The probe does not attach programs or change qdiscs, routes, sysctls, or traffic.");
    }

    #[test]
    fn write_kernel_probe_report_json_shape() {
        let mut r = KernelProbeReport {
            platform: "Android".into(),
            kernel_release: "6.6.30-test".into(),
            architecture: "arm64".into(),
            mode: KernelProbeMode::Shared,
            network: vec!["tcp".into(), "udp".into()],
            ..Default::default()
        };
        r.add(Pass, "common", Required, "hash map", "available");
        r.add(Fail, "shared", Required, "sched_cls", "unavailable");
        let out = write_kernel_probe_report_json(&r);
        assert!(!out.contains("\"Status\"") && out.contains("\"status\""));
        assert!(!out.contains("active_programs") && !out.contains("map_occupancy"));
        assert!(!out.contains("local_data_plane"), "empty data planes are omitted");
        assert!(out.ends_with("}\n"));
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["kernel_release"], "6.6.30-test");
        assert_eq!(v["result"], "unsupported");
        assert_eq!(v["preflight"], true);
        assert_eq!(v["exact_object_load"], false);
        assert_eq!(v["summary"]["required_failures"], 1);
        assert_eq!(v["findings"][1]["reason"], "unsupported");
        assert!(v["findings"][0].get("reason").is_none());
        // The NetProxy-side parser (concordd) accepts what the tool writes.
        let parsed = crate::diagnostic::parse_probe_report(&out.replace(
            "\"shared\",\n  \"network\"",
            "\"shared\",\n  \"shared_data_plane\": \"socket_assign\",\n  \"network\"",
        ));
        assert!(parsed.is_ok(), "{parsed:?}");
    }

    // kernel_probe_test.go::TestWriteKernelProbeReportWithExactObjectLoad
    #[test]
    fn write_kernel_probe_report_with_exact_object_load() {
        let mut r = KernelProbeReport { exact_object_load: true, ..Default::default() };
        r.add(Pass, "tc", Required, "selected TC eBPF object", "loaded");
        let out = write_kernel_probe_report(&r);
        assert!(out.contains("loads and closes the exact selected eBPF objects"));
        assert!(out.contains("all selected checks and object loads passed"));
    }

    // kernel_probe_test.go::TestParseKernelProbeNetwork
    #[test]
    fn parse_kernel_probe_network_cases() {
        let (tcp, udp, network) = parse_kernel_probe_network(&["udp".into(), "tcp".into(), "udp".into()]).unwrap();
        assert!(tcp && udp);
        assert_eq!(network.join(","), "tcp,udp");
        assert_eq!(parse_kernel_probe_network(&["icmp".into()]).unwrap_err(), "invalid eBPF probe network: icmp");
        assert_eq!(parse_kernel_probe_network(&[]).unwrap().2, vec!["tcp", "udp"]);
    }

    // kernel_probe_test.go::TestNormalizeProbeDataPlanes
    #[test]
    fn normalize_probe_data_planes_cases() {
        use KernelProbeDataPlane::*;
        use KernelProbeMode as M;
        assert_eq!(normalize_probe_data_planes(M::All, "", ""), Ok((Some(Cgroup), Some(PacketRewrite))));
        assert_eq!(normalize_probe_data_planes(M::Local, "", ""), Ok((Some(Cgroup), None)));
        assert_eq!(normalize_probe_data_planes(M::Shared, "", ""), Ok((None, Some(PacketRewrite))));
        assert_eq!(
            normalize_probe_data_planes(M::All, "cgroup", "packet_rewrite"),
            Ok((Some(Cgroup), Some(PacketRewrite)))
        );
        assert_eq!(normalize_probe_data_planes(M::All, "socket_assign", ""), Ok((Some(SocketAssign), None)));
        assert_eq!(
            normalize_probe_data_planes(M::All, "invalid", "").unwrap_err(),
            "invalid eBPF local data plane: invalid"
        );
        assert_eq!(
            normalize_probe_data_planes(M::All, "", "cgroup").unwrap_err(),
            "invalid eBPF shared data plane: cgroup"
        );
    }

    // kernel_probe_test.go::TestKernelProbePlanSeparatesTCDataPlanes
    #[test]
    fn kernel_probe_plan_separates_tc_data_planes() {
        use KernelProbeDataPlane::*;
        let o = KernelProbeOptions::default();
        let local = KernelProbePlan::new(Some(SocketAssign), None, true, true, &o);
        assert!(local.local_tc && local.needs_socket_assignment() && local.needs_tc_program());
        assert!(!local.local_cgroup && !local.shared_socket_assign && !local.shared_packet_rewrite);
        let shared = KernelProbePlan::new(None, Some(SocketAssign), true, true, &o);
        assert!(shared.shared_socket_assign && shared.needs_socket_assignment() && shared.needs_tc_program());
        assert!(!shared.local_tc && !shared.local_cgroup && !shared.shared_packet_rewrite);
        let rewrite = KernelProbePlan::new(None, Some(PacketRewrite), true, true, &o);
        assert!(rewrite.shared_packet_rewrite && !rewrite.needs_socket_assignment() && rewrite.needs_tc_program());
        assert!(!rewrite.local_tc && !rewrite.local_cgroup && !rewrite.shared_socket_assign);
    }

    // kernel_probe_test.go::TestCgroupRequiredHelpers
    #[test]
    fn cgroup_required_helpers_cases() {
        let tcp = cgroup_required_helpers(false);
        for h in [BpfHelper::MapLookupElem, BpfHelper::MapUpdateElem, BpfHelper::MapDeleteElem] {
            assert!(tcp.iter().any(|e| e.0 == h));
        }
        assert!(!tcp.iter().any(|e| e.0 == BpfHelper::KtimeGetNs));
        assert!(cgroup_required_helpers(true).iter().any(|e| e.0 == BpfHelper::KtimeGetNs));
    }

    // kernel_probe_test.go::TestProbeSharedCapabilitiesChecksEveryInterface
    #[test]
    fn probe_shared_capabilities_checks_every_interface() {
        let mut r = KernelProbeReport::default();
        let mut p = FakeProber::default();
        probe_shared_capabilities(
            &mut r,
            &mut p,
            KernelProbeDataPlane::PacketRewrite,
            &["sb-probe-a".into(), "sb-probe-b".into()],
        );
        let checked = r.findings.iter().filter(|f| f.feature.starts_with("interface sb-probe-")).count();
        assert_eq!(checked, 2);
        assert!(r.findings.iter().all(|f| f.status != Fail));
    }

    // kernel_probe_test.go::TestValidateProbeSharedFraming
    #[test]
    fn validate_probe_shared_framing_cases() {
        use KernelProbeDataPlane::*;
        assert!(validate_probe_shared_framing(PacketRewrite, TcLinkFraming::Ethernet).is_ok());
        assert!(validate_probe_shared_framing(PacketRewrite, TcLinkFraming::RawIp).is_err());
        assert!(validate_probe_shared_framing(SocketAssign, TcLinkFraming::RawIp).is_ok());
        assert!(validate_probe_shared_framing(SocketAssign, TcLinkFraming::Unsupported).is_err());
        assert_eq!(classify_tc_link_framing("rawip", 0), TcLinkFraming::RawIp);
        assert_eq!(classify_tc_link_framing("ether", 0), TcLinkFraming::Ethernet);
        assert_eq!(classify_tc_link_framing("loopback", 6), TcLinkFraming::Unsupported);
    }

    // kernel_probe_test.go::TestSingEBPFProgramNames
    #[test]
    fn sing_ebpf_program_names() {
        for name in ["sb_tc_local_eth", "sb_ebpf_c4", "sb_share_in", "sb_icmp_l_eth", "sb_self_create", "sb_proc_c4"] {
            assert!(is_sing_ebpf_program_name(name), "{name}");
        }
        assert!(!is_sing_ebpf_program_name("unrelated_bpf"));
    }

    // kernel_probe_icmp_echo_reply_test.go::TestProbeKernelICMPEchoReplyOnlyWhenRequested (fake prober)
    #[test]
    fn probe_kernel_icmp_echo_reply_only_when_requested() {
        let mut p = FakeProber::default();
        let without = probe_kernel(&opts("local", "socket_assign", ""), &mut p).unwrap();
        assert!(without.findings.iter().all(|f| f.scope != "icmp_echo_reply"));
        let mut o = opts("local", "socket_assign", "");
        o.icmp_echo_reply = true;
        let with = probe_kernel(&o, &mut p).unwrap();
        let icmp: Vec<_> = with.findings.iter().filter(|f| f.scope == "icmp_echo_reply").collect();
        assert!(!icmp.is_empty());
        assert!(icmp.iter().any(|f| f.feature == "BPF map type PerCPUArray"));
        assert!(icmp.iter().any(|f| f.feature == "bpf_skb_store_bytes for SchedCLS"));
    }

    // kite: ProbeKernel end to end with the fake prober (upstream needs a kernel for this).
    #[test]
    fn probe_kernel_local_socket_assign_order_and_mode() {
        let mut p = FakeProber { jit: Some("1\n".into()), ..Default::default() };
        let mut o = opts("all", "socket_assign", "");
        o.verify_object_load = true;
        let r = probe_kernel(&o, &mut p).unwrap();
        assert_eq!(r.mode, KernelProbeMode::Local, "report mode follows the selected planes");
        assert_eq!(r.network, vec!["tcp", "udp"]);
        assert_eq!(r.findings[0].feature, "LPM trie policy updates");
        assert_eq!(r.findings[0].importance, Performance);
        assert_eq!(r.findings[1].feature, "BPF map type Array");
        let tc_ns = r.findings.iter().find(|f| f.feature == "TC namespace isolation").unwrap();
        assert_eq!((tc_ns.status, tc_ns.importance), (Warn, Required));
        // helpers are deduplicated and scoped "common" when socket assignment is selected
        let redirects = r.findings.iter().filter(|f| f.feature == "bpf_redirect for SchedCLS").count();
        assert_eq!(redirects, 1);
        assert!(r.findings.iter().any(|f| f.feature == "bpf_get_socket_uid for SchedCLS" && f.scope == "common"));
        assert!(r.findings.iter().any(|f| f.feature == "IPv6 original destination"));
        assert!(r
            .findings
            .iter()
            .any(|f| f.feature == "BPF JIT" && f.detail == "The kernel reports bpf_jit_enable=1."));
        assert!(r.findings.iter().any(|f| f.feature == "local TC interface" && f.status == Warn));
        assert_eq!(p.loaded, vec![ProbeObject::Tc]);
        assert!(r.exact_object_load);
        assert_eq!(r.required_issues(), 0);
        assert_eq!(kernel_probe_result(&r), "preflight_passed");
        assert!(r.findings.iter().all(|f| f.scope != "shared" || f.feature == "BPF map type PerCPUArray"));
    }

    #[test]
    fn probe_kernel_failures_and_object_load_errors() {
        let mut p = FakeProber::default();
        p.fail_helpers.insert(
            (BpfProgramType::SchedCls, BpfHelper::SkAssign),
            ProbeError::new(ProbeErrorKind::NotSupported, "not supported"),
        );
        p.fail_maps.insert(BpfMapType::SockMap, ProbeError::errno(errno::EPERM, "operation not permitted"));
        p.object_errors.insert(ProbeObject::Tc, ProbeError::errno(errno::EPERM, "verifier: invalid mem access\nline2"));
        p.lpm = Some("refusing to update policy LPM trie on kernel 6.6.30".into());
        let mut o = opts("local", "socket_assign", "");
        o.need_lpm_policy = true;
        o.verify_object_load = true;
        let r = probe_kernel(&o, &mut p).unwrap();
        let lpm = &r.findings[0];
        assert_eq!((lpm.status, lpm.importance), (Fail, Required));
        let sk = r.findings.iter().find(|f| f.feature == "bpf_sk_assign for SchedCLS").unwrap();
        assert_eq!(sk.status, Fail);
        let sockmap = r.findings.iter().find(|f| f.feature == "BPF map type SockMap").unwrap();
        assert_eq!((sockmap.status, sockmap.importance), (Unknown, Performance));
        assert!(sockmap.detail.ends_with(" Probe was inconclusive: operation not permitted"));
        let tc = r.findings.iter().find(|f| f.feature == "selected TC eBPF object").unwrap();
        assert_eq!(tc.status, Unknown);
        assert_eq!(tc.reason, "verifier_rejected");
        assert!(tc.detail.ends_with("Load failed: verifier: invalid mem access line2"));
        assert_eq!(r.required_failures(), 2);
        assert_eq!(r.required_unknowns(), 1);
        assert_eq!(kernel_probe_result(&r), "unsupported");
        assert!(r.required_error().unwrap().starts_with("eBPF capability FAIL: LPM trie policy updates ("));
    }

    #[test]
    fn probe_kernel_cgroup_and_shared_interfaces() {
        let mut p = FakeProber::default();
        p.dirs.insert("/sys/fs/cgroup/uid_0".into());
        p.links.insert("wlan2".into(), ProbeLink { up: true, encap_type: "ether".into(), hardware_addr_len: 6 });
        p.links.insert("rmnet0".into(), ProbeLink { up: true, encap_type: "rawip".into(), hardware_addr_len: 0 });
        let mut o = opts("all", "cgroup", "packet_rewrite");
        o.interface_names = vec!["wlan2".into(), "rmnet0".into(), "ap0".into()];
        o.network = vec!["tcp".into()];
        o.enable_ipv6 = false;
        let r = probe_kernel(&o, &mut p).unwrap();
        assert_eq!(r.mode, KernelProbeMode::All);
        let cg = r.findings.iter().find(|f| f.feature == "cgroup path").unwrap();
        assert_eq!(cg.status, Pass);
        assert!(cg
            .detail
            .starts_with("Using /sys/fs/cgroup/uid_0 on the cgroup v2 hierarchy mounted at /sys/fs/cgroup;"));
        assert!(r
            .findings
            .iter()
            .any(|f| f.feature == "cgroup local program facilities" && f.detail.starts_with("TCP use")));
        assert!(!r.findings.iter().any(|f| f.feature.starts_with("IPv6")));
        assert!(!r.findings.iter().any(|f| f.feature == "bpf_ktime_get_coarse_ns for CGroupSockAddr"));
        // packet rewrite alone puts the SchedCLS helpers in the shared scope
        assert!(r.findings.iter().any(|f| f.feature == "bpf_csum_diff for SchedCLS" && f.scope == "shared"));
        let w = r.findings.iter().find(|f| f.feature == "TC interface framing wlan2").unwrap();
        assert_eq!((w.status, w.detail.as_str()), (Pass, "The interface uses supported l2 framing (ether)."));
        let rm = r.findings.iter().find(|f| f.feature == "TC interface framing rmnet0").unwrap();
        assert_eq!(rm.status, Fail);
        assert_eq!(
            rm.detail,
            "The interface uses rawip encapsulation: shared packet_rewrite requires Ethernet framing"
        );
        let ap = r.findings.iter().find(|f| f.feature == "interface ap0").unwrap();
        assert_eq!((ap.status, ap.reason.as_str()), (Warn, "temporarily_unavailable"));
        // configured cgroup path that is missing fails
        let mut o2 = opts("local", "cgroup", "");
        o2.cgroup_path = "/nope".into();
        let r2 = probe_kernel(&o2, &mut p).unwrap();
        let cg2 = r2.findings.iter().find(|f| f.feature == "cgroup path").unwrap();
        assert_eq!((cg2.status, cg2.detail.as_str()), (Fail, "/nope: stat /nope: no such file or directory"));
    }

    #[test]
    fn probe_kernel_rejects_invalid_options() {
        let mut p = FakeProber::default();
        assert_eq!(probe_kernel(&opts("both", "", ""), &mut p).unwrap_err(), "invalid eBPF probe mode: both");
        let mut o = opts("all", "", "");
        o.network = vec!["sctp".into()];
        assert_eq!(probe_kernel(&o, &mut p).unwrap_err(), "invalid eBPF probe network: sctp");
        assert_eq!(p.calls, 0, "nothing is probed before the options validate");
    }

    #[test]
    fn short_probe_error_truncates_on_char_boundary() {
        let long = "é".repeat(200);
        let s = short_probe_error(&long);
        assert!(s.ends_with("...") && s.len() <= 243);
        assert_eq!(short_probe_error("a\nb"), "a b");
    }
}
