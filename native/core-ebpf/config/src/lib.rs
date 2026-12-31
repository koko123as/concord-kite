//! core-ebpf-config: the `type: ebpf` listener (`kite-ebpf`) configuration of concord-kite.
//!
//! Ported from reF1nd/sing-box `reF1nd-testing-next` @ 8fcc403 (`option/ebpf.go`,
//! `protocol/ebpf/{config,inbound,fakeip,prefix,policy_types,action_policy,android_uid}.go`,
//! `route/rule/static_packet.go`) and reF1nd/sing-ebpf @ c897f17c110c (`internal/policy/model.go`,
//! `internal/core/{policy,policy_compiler,cgroup_mark}.go`), plus the sing-tun / sing helpers they call
//! (`tun_rules.go::BuildAndroidRules`, `common/ranges`, `common/json/badoption`).
//!
//! Everything here is pure data: parsing, defaults, normalisation, validation in the upstream order
//! (`NewInbound`), and compilation of the policy into the kernel-side map keys and values. Nothing loads
//! BPF, touches the network or reads the system; whatever upstream reads at runtime (the Android package
//! manager, `/data/user`, the rule-provider contents, FakeIP ranges) is passed in.
//!
//! Each ported item names its upstream `file::function` in a comment next to it; tests carry the
//! upstream test names. Contract: docs/ebpf-config.md.

pub mod action_policy;
pub mod android_uid;
pub mod bypass_rule_set;
pub mod cgroup_mount;
pub mod cgroup_network;
pub mod config;
pub mod diagnostic;
pub mod diagnostics_render;
pub mod duration;
pub mod events;
pub mod factory;
pub mod fakeip_icmp;
pub mod inbound;
pub mod kernel_probe;
pub mod maintenance;
pub mod options;
pub mod policy;
pub mod prefix;
pub mod redirect;
pub mod ruleset;
pub mod ruleset_retry;
pub mod runtime_diagnostics;
pub mod tc_cleanup;
pub mod tc_flags;
pub mod tools;
pub mod udp;
pub mod udp_recovery;
pub mod udp_release;
pub mod udp_session;
pub mod warning_limiter;

pub use prefix::Prefix;

/// Configuration error: the text is shown to the user as is (upstream `E.New` / `E.Cause` texts with
/// the field names written kebab-case, docs/ebpf-config.md §3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error(pub String);

impl Error {
    pub fn new(msg: impl Into<String>) -> Self {
        Error(msg.into())
    }
    /// sing `E.Cause(err, message...)`: "message: err".
    pub fn cause(self, msg: impl AsRef<str>) -> Self {
        Error(format!("{}: {}", msg.as_ref(), self.0))
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

/// Upstream constants (sing-ebpf `api.go` / `internal/core/{abi,tc,cgroup_abi}.go`, sing-box
/// `protocol/ebpf/inbound.go`, `constant/timeout.go`).
pub mod consts {
    /// sing-ebpf `internal/core/abi.go::ProtocolTCP`
    pub const PROTOCOL_TCP: u8 = 6;
    /// sing-ebpf `internal/core/abi.go::ProtocolUDP`
    pub const PROTOCOL_UDP: u8 = 17;
    /// sing-ebpf `internal/core/tc.go::TCPolicyPortCapacity`
    pub const TC_POLICY_PORT_CAPACITY: usize = 4096;
    /// sing-ebpf `internal/core/cgroup_abi.go::MaxBypassMarks`
    pub const MAX_BYPASS_MARKS: usize = 16;
    /// sing-box `protocol/ebpf/inbound.go::defaultTCPriority`
    pub const DEFAULT_TC_PRIORITY: u16 = 1;
    /// sing-box `constant/timeout.go::UDPTimeout` (5m), nanoseconds
    pub const UDP_TIMEOUT_NS: i64 = 5 * 60 * 1_000_000_000;
    /// sing-box `protocol/ebpf/inbound.go::NewInbound`: udp_timeout lower bound (5s), nanoseconds
    pub const MIN_UDP_TIMEOUT_NS: i64 = 5 * 1_000_000_000;
    /// sing-box `protocol/ebpf/android_uid.go::androidUserRange`
    pub const ANDROID_USER_RANGE: u32 = 100_000;
    /// sing-ebpf `internal/core/policy.go::maxUIDPolicyEntries`
    pub const MAX_UID_POLICY_ENTRIES: usize = 4096;
    /// sing-ebpf `internal/core/policy.go::maxDestinationCIDRPolicyEntries`
    pub const MAX_DESTINATION_CIDR_POLICY_ENTRIES: usize = 65536;
    /// the only listener name the core accepts (kite contract, docs/ebpf-config.md §2)
    pub const LISTENER_NAME: &str = "kite-ebpf";
    pub const LISTENER_TYPE: &str = "ebpf";
}
