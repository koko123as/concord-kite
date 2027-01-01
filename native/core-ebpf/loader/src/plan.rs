//! Capacity plans: the map overrides and program selections the Go backends hand
//! `loader.go::loadObjectMaps` / `loadObjectProgramsWithOptions`, as a [`Plan`] for
//! [`crate::rewrite`] (reF1nd/sing-ebpf `c897f17c110c` `internal/core`).
//!
//! * [`cgroup_maps`] – `cgroup_maps.go::prepareCgroupMaps` (+ `cgroupUDPMapConfiguration`,
//!   `policy_runtime.go::addDynamicForceMapOverrides`);
//! * [`cgroup_programs`] – `cgroup_program.go::loadCgroupObjectPrograms`
//!   (`cgroupProgramEnabled`, `cgroupProgramSection`, `cgroupKernelProgramName`);
//! * [`cgroup_object_variant`] – `cgroup_program.go::cgroupObjectVariants`;
//! * [`tc_map_overrides`] / [`tc_maps`] – `tc.go::prepareTC` `mapOverrides` with its metadata
//!   and `loadTCResources` (the deletions), pinned to sing-ebpf `57b271b` (tc.go:296-354, 500-508);
//! * [`private_lookup`] – `tc.go::LoadPrivateLookup` (names; `private_control_map` and
//!   `private_listeners` are replaced by `tc_control` / `tc_listener_sockets`, see
//!   [`crate::load`]).
//!
//! The cgroup map metadata is the runtime's business and is not carried here; the TC map
//! metadata comes with [`tc_map_overrides`].

use std::collections::BTreeMap;

use crate::rewrite::{
    MapOverride, Plan, ProgramSelection, BPF_F_NO_PREALLOC, BPF_MAP_TYPE_ARRAY, BPF_MAP_TYPE_HASH,
    BPF_MAP_TYPE_LPM_TRIE, BPF_MAP_TYPE_LRU_HASH, BPF_MAP_TYPE_PERCPU_ARRAY, BPF_MAP_TYPE_RINGBUF,
    BPF_MAP_TYPE_SK_STORAGE, BPF_MAP_TYPE_SOCKMAP,
};

// cgroup_abi.go
pub const TCP_REDIRECT_MAP_CAPACITY: u32 = 32768;
pub const UDP_REDIRECT_MAP_CAPACITY: u32 = 32768;
pub const UDP_PEER_MAP_CAPACITY: u32 = 16384;
pub const UDP_FLOW_MAP_CAPACITY: u32 = 16384;
pub const SOCKET_BYPASS_MAP_CAPACITY: u32 = 32768;
pub const UDP_RECOVERY_MAP_CAPACITY: u32 = 8192;
pub const COMPACT_TCP_REDIRECT_MAP_CAPACITY: u32 = 8192;
pub const COMPACT_UDP_REDIRECT_MAP_CAPACITY: u32 = 16384;
pub const COMPACT_UDP_PEER_MAP_CAPACITY: u32 = 4096;
pub const COMPACT_UDP_FLOW_MAP_CAPACITY: u32 = 16384;
pub const COMPACT_SOCKET_BYPASS_MAP_CAPACITY: u32 = 8192;
pub const MAX_CONFIGURABLE_MAP_CAPACITY: u32 = 1 << 20;
// cgroup_runtime.go
pub const CGROUP_UDP_RELEASE_RING_SIZE: u32 = 64 * 1024;
pub const CGROUP_UDP_RELEASE_STATS_COUNT: u32 = 8;
// policy.go / policy_runtime.go
pub const MAX_DESTINATION_CIDR_POLICY_ENTRIES: u32 = 65536;
pub const MAX_HOST_ADDRESS_POLICY_ENTRIES: u32 = 4096;
pub const MAX_SHARED_SOURCE_CIDR_POLICY_ENTRIES: u32 = 4096;
pub const MAX_SHARED_SOURCE_MAC_POLICY_ENTRIES: u32 = 1024;
// tc.go
pub const TC_ASSIGNMENT_CAPACITY: u32 = 32768;
pub const COMPACT_TC_ASSIGNMENT_CAPACITY: u32 = 8192;
pub const TC_POLICY_PORT_CAPACITY: u32 = 4096;
/// `tc.go` `tcStatCount` (11 counters, `tcStatSocketLookupFailure` .. `tcStatReturnFragmentExpired`).
pub const TC_STAT_COUNT: u32 = 11;
// self_bypass.go
pub const SELF_BYPASS_SOCKET_CAPACITY: u32 = 16384;
pub const COMPACT_SELF_BYPASS_SOCKET_CAPACITY: u32 = 8192;

/// `cgroup_abi.go::CgroupMapCapacity`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CgroupMapCapacity {
    pub tcp_redirect: u32,
    pub udp_redirect: u32,
    pub udp_peer: u32,
    pub udp_flow: u32,
    pub socket_bypass: u32,
}

impl CgroupMapCapacity {
    /// `DefaultCgroupMapCapacity`.
    pub const DEFAULT: Self = Self {
        tcp_redirect: TCP_REDIRECT_MAP_CAPACITY,
        udp_redirect: UDP_REDIRECT_MAP_CAPACITY,
        udp_peer: UDP_PEER_MAP_CAPACITY,
        udp_flow: UDP_FLOW_MAP_CAPACITY,
        socket_bypass: SOCKET_BYPASS_MAP_CAPACITY,
    };
    /// `CompactCgroupMapCapacity`.
    pub const COMPACT: Self = Self {
        tcp_redirect: COMPACT_TCP_REDIRECT_MAP_CAPACITY,
        udp_redirect: COMPACT_UDP_REDIRECT_MAP_CAPACITY,
        udp_peer: COMPACT_UDP_PEER_MAP_CAPACITY,
        udp_flow: COMPACT_UDP_FLOW_MAP_CAPACITY,
        socket_bypass: COMPACT_SOCKET_BYPASS_MAP_CAPACITY,
    };
}

impl Default for CgroupMapCapacity {
    fn default() -> Self {
        Self::DEFAULT
    }
}

fn ov(name: &str, map_type: u32, max_entries: u32, flags: u32) -> MapOverride {
    MapOverride { name: name.into(), map_type, max_entries, flags, key_size: 0, value_size: 0 }
}

/// `cgroup_maps.go::cgroupUDPMapLayout`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CgroupUdpLayout {
    pub cleanup_type: u32,
    pub cleanup_flags: u32,
    pub peer_type: u32,
    pub peer_flags: u32,
    pub peer_capacity: u32,
    pub flow_capacity: u32,
}

/// `cgroup_maps.go::cgroupUDPMapConfiguration`.
pub fn cgroup_udp_layout(
    enable_udp: bool,
    socket_release_supported: bool,
    capacity: CgroupMapCapacity,
) -> CgroupUdpLayout {
    let mut layout = CgroupUdpLayout {
        cleanup_type: BPF_MAP_TYPE_HASH,
        cleanup_flags: BPF_F_NO_PREALLOC,
        peer_type: BPF_MAP_TYPE_HASH,
        peer_flags: BPF_F_NO_PREALLOC,
        peer_capacity: 1,
        flow_capacity: 1,
    };
    if !enable_udp {
        return layout;
    }
    layout.peer_capacity = capacity.udp_peer;
    layout.flow_capacity = capacity.udp_flow;
    if socket_release_supported {
        return layout;
    }
    layout.cleanup_type = BPF_MAP_TYPE_LRU_HASH;
    layout.cleanup_flags = 0;
    layout.peer_type = BPF_MAP_TYPE_LRU_HASH;
    layout.peer_flags = 0;
    layout
}

/// The `cgroupRuntime` state `prepareCgroupMaps` reads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CgroupMapInputs {
    pub enable_tcp: bool,
    pub enable_udp: bool,
    pub socket_release_supported: bool,
    /// `sk_storage`: the object is a `*_storage*` variant.
    pub sk_storage: bool,
    /// `features.HaveMapType(RingBuf) == nil`.
    pub ringbuf_supported: bool,
    /// The first `loadObjectMaps` attempt failed on the ring buffer (`ringbuf_map_load_failed`):
    /// plan the retry without it.
    pub ringbuf_failed: bool,
    pub uid_entries: usize,
    pub local_port_entries: usize,
    /// Dynamic force prefixes (`dualStackCIDRPrefixes`); always 0 for concord (constant empty
    /// pre-match set), kept so the sizes follow the upstream formula.
    pub force_ipv4: usize,
    pub force_ipv6: usize,
    /// A shared self-bypass owner map replaces `cgroup_socket_bypass` (upstream always has one:
    /// a missing map is an error after the maps are created).
    pub shared_self_bypass: bool,
}

/// Whether [`cgroup_maps`] plans the release notification ring buffer
/// (`socket_release_supported && ringbufSupported`, not after a failed first attempt).
pub fn cgroup_release_observer(inputs: &CgroupMapInputs) -> bool {
    inputs.socket_release_supported && inputs.ringbuf_supported && !inputs.ringbuf_failed
}

/// Go's `uint32(n)` conversion of a length: wraps modulo 2^32 (not saturated), as on the TC
/// side ([`source_mac_map_capacity`], `tc_overrides_policy_sizes`).
fn go_uint32(n: usize) -> u32 {
    n as u32
}

/// `policy_runtime.go:148-151` `addForceMapOverrides` (sing-ebpf @57b271b) over plain map
/// overrides: `<object>_force4/6`, LPM, one entry per prefix (at least one), NO_PREALLOC. The
/// cgroup plan's form of [`add_force_map_overrides`] (verify-6 B7 / B1c: the pinned version has
/// no `addDynamicForceMapOverrides` and its 65536-entry floor).
fn add_cgroup_force_map_overrides(
    maps: &mut BTreeMap<String, MapOverride>,
    object_prefix: &str,
    kernel_prefix: &str,
    ipv4: usize,
    ipv6: usize,
) {
    for (suffix, n) in [("4", ipv4), ("6", ipv6)] {
        maps.insert(
            format!("{object_prefix}_force{suffix}"),
            ov(&format!("{kernel_prefix}{suffix}"), BPF_MAP_TYPE_LPM_TRIE, go_uint32(n).max(1), BPF_F_NO_PREALLOC),
        );
    }
}

/// `cgroup_maps.go::prepareCgroupMaps`: the map overrides, by C map name.
///
/// Divergence (aya keeps every map of the object, see [`crate::rewrite`]): when the ring buffer
/// is not planned, `cgroup_udp_release_events` is planned as a one-entry ARRAY instead of being
/// dropped, so a kernel without RINGBUF still creates every map of the object. Only
/// `cgroup/sock_release_notify` uses it, and that section is not selected then.
pub fn cgroup_maps(capacity: CgroupMapCapacity, inputs: &CgroupMapInputs) -> BTreeMap<String, MapOverride> {
    let udp = cgroup_udp_layout(inputs.enable_udp, inputs.socket_release_supported, capacity);
    let tcp_capacity = if inputs.enable_tcp { capacity.tcp_redirect } else { 1 };
    let udp_capacity = if inputs.enable_udp { capacity.udp_redirect } else { 1 };
    let recovery_capacity = udp_capacity.min(UDP_RECOVERY_MAP_CAPACITY);
    // cgroup_maps.go:67-70 (@57b271b): `uint32(uidEntries)`, 0 -> 1
    let uid_capacity = go_uint32(inputs.uid_entries).max(1);
    let np = BPF_F_NO_PREALLOC;
    let mut m: BTreeMap<String, MapOverride> = [
        ("cgroup_control", ov("sb_cg_control", BPF_MAP_TYPE_ARRAY, 1, 0)),
        ("cgroup_tcp_redirect", ov("sb_cg_tcp", BPF_MAP_TYPE_LRU_HASH, tcp_capacity, 0)),
        ("cgroup_udp_redirect", ov("sb_cg_udp", udp.cleanup_type, udp_capacity, udp.cleanup_flags)),
        ("cgroup_udp_recovery", ov("sb_cg_recover", BPF_MAP_TYPE_LRU_HASH, recovery_capacity, 0)),
        ("cgroup_udp_token", ov("sb_cg_token", udp.cleanup_type, udp_capacity, udp.cleanup_flags)),
        ("cgroup_udp_token_reverse", ov("sb_cg_token_rev", udp.cleanup_type, udp_capacity, udp.cleanup_flags)),
        ("cgroup_udp_flow", ov("sb_cg_flow", BPF_MAP_TYPE_LRU_HASH, udp.flow_capacity, 0)),
        ("cgroup_socket_bypass", ov("sb_cg_sock_byp", BPF_MAP_TYPE_LRU_HASH, capacity.socket_bypass, 0)),
        (
            "cgroup_bypass_port",
            // cgroup_maps.go:80 (@57b271b): `max(uint32(localPortEntries), 1)`
            ov("sb_cg_byp_port", BPF_MAP_TYPE_HASH, go_uint32(inputs.local_port_entries).max(1), np),
        ),
        ("cgroup_uid_policy", ov("sb_cg_uid", BPF_MAP_TYPE_LPM_TRIE, uid_capacity, np)),
        ("cgroup_bypass_ipv4", ov("sb_cg_bypass4", BPF_MAP_TYPE_LPM_TRIE, MAX_DESTINATION_CIDR_POLICY_ENTRIES, np)),
        ("cgroup_bypass_ipv6", ov("sb_cg_bypass6", BPF_MAP_TYPE_LPM_TRIE, MAX_DESTINATION_CIDR_POLICY_ENTRIES, np)),
        ("cgroup_host_ipv4", ov("sb_cg_host4", BPF_MAP_TYPE_HASH, MAX_HOST_ADDRESS_POLICY_ENTRIES, np)),
        ("cgroup_host_ipv6", ov("sb_cg_host6", BPF_MAP_TYPE_HASH, MAX_HOST_ADDRESS_POLICY_ENTRIES, np)),
        ("cgroup_udp_release_watch", ov("sb_cg_rel_watch", BPF_MAP_TYPE_HASH, 1, np)),
        (
            "cgroup_udp_release_stats",
            ov("sb_cg_rel_stat", BPF_MAP_TYPE_PERCPU_ARRAY, CGROUP_UDP_RELEASE_STATS_COUNT, 0),
        ),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v))
    .collect();
    if inputs.sk_storage {
        m.insert(
            "cgroup_socket_peer_storage".into(),
            MapOverride {
                name: "sb_cg_sk_peer".into(),
                map_type: BPF_MAP_TYPE_SK_STORAGE,
                max_entries: 0,
                flags: np,
                key_size: 4,
                value_size: 20,
            },
        );
    } else {
        m.insert("cgroup_tcp_peer".into(), ov("sb_cg_tcp_peer", BPF_MAP_TYPE_LRU_HASH, tcp_capacity, 0));
        m.insert("cgroup_udp_peer".into(), ov("sb_cg_peer", udp.peer_type, udp.peer_capacity, udp.peer_flags));
    }
    // cgroup_maps.go:109 (@57b271b)
    add_cgroup_force_map_overrides(&mut m, "cgroup", "sb_cg_force", inputs.force_ipv4, inputs.force_ipv6);
    if inputs.shared_self_bypass {
        // The temporary object map is replaced by the shared owner.
        m.insert("cgroup_socket_bypass".into(), ov("sb_cg_sock_byp", BPF_MAP_TYPE_HASH, 1, np));
    }
    if cgroup_release_observer(inputs) {
        m.insert("cgroup_udp_release_watch".into(), ov("sb_cg_rel_watch", BPF_MAP_TYPE_HASH, udp_capacity, np));
        m.insert(
            "cgroup_udp_release_events".into(),
            ov("sb_cg_rel_evt", BPF_MAP_TYPE_RINGBUF, CGROUP_UDP_RELEASE_RING_SIZE, 0),
        );
    } else {
        m.insert(
            "cgroup_udp_release_events".into(),
            MapOverride {
                name: "sb_cg_rel_evt".into(),
                map_type: BPF_MAP_TYPE_ARRAY,
                max_entries: 1,
                flags: 0,
                key_size: 4,
                value_size: 4,
            },
        );
    }
    m
}

/// `cgroup_maps.go:152` `mapMetadataFromOverrides(overrides)` of [`cgroup_maps`] (sing-ebpf
/// @57b271b cgroup_maps.go:71-136; loader.go:276-293 `configuredPolicyMap` / `criticalRuntimeMap` /
/// `runtimeCacheMap`; policy_runtime.go:148-151): what the cgroup runtime reports per C map name.
/// The keys are Go's overrides: `cgroup_udp_release_events` only when the ring buffer is planned
/// (the aya placeholder of [`cgroup_maps`] is not one of the runtime's maps).
pub fn cgroup_map_metadata(inputs: &CgroupMapInputs) -> BTreeMap<String, MapMetadata> {
    let mut m = BTreeMap::new();
    let mut set = |md: MapMetadata, names: &[&str]| {
        for n in names {
            m.insert((*n).to_owned(), md);
        }
    };
    // :72 `cgroup_control`, :89-91 `cgroup_udp_release_stats`: no metadata
    set(MapMetadata::UNKNOWN, &["cgroup_control", "cgroup_udp_release_stats"]);
    set(MapMetadata::RUNTIME_CACHE, &["cgroup_tcp_redirect", "cgroup_udp_recovery", "cgroup_udp_flow"]);
    set(
        MapMetadata::CRITICAL_RUNTIME,
        &["cgroup_udp_redirect", "cgroup_udp_token", "cgroup_udp_token_reverse", "cgroup_socket_bypass"],
    );
    set(
        MapMetadata::CONFIGURED_POLICY,
        &[
            "cgroup_bypass_port",
            "cgroup_uid_policy",
            "cgroup_bypass_ipv4",
            "cgroup_bypass_ipv6",
            "cgroup_host_ipv4",
            "cgroup_host_ipv6",
            // :109 addForceMapOverrides
            "cgroup_force4",
            "cgroup_force6",
        ],
    );
    // :136 (and :146 on the retry): always plain runtime
    set(MapMetadata::RUNTIME, &["cgroup_udp_release_watch"]);
    if inputs.sk_storage {
        // :100
        set(MapMetadata::RUNTIME, &["cgroup_socket_peer_storage"]);
    } else {
        // :106-107
        set(MapMetadata::RUNTIME_CACHE, &["cgroup_tcp_peer"]);
        set(MapMetadata::CRITICAL_RUNTIME, &["cgroup_udp_peer"]);
    }
    if inputs.shared_self_bypass {
        // :110-116
        set(MapMetadata::SELF_BYPASS, &["cgroup_socket_bypass"]);
    }
    if cgroup_release_observer(inputs) {
        // :130-133: planned without metadata
        set(MapMetadata::UNKNOWN, &["cgroup_udp_release_events"]);
    }
    m
}

/// `cgroup_program.go::cgroupObjectVariants`: the object for a feature set.
pub fn cgroup_object_variant(direct_tgid: bool, bypass_mark: bool, sk_storage: bool, coarse_time: bool) -> String {
    let mut n = String::from("cgroup");
    for (on, part) in
        [(direct_tgid, "_tgid"), (bypass_mark, "_mark"), (sk_storage, "_storage"), (coarse_time, "_coarse")]
    {
        if on {
            n.push_str(part);
        }
    }
    n
}

/// `cgroup_backend.go::cgroupProgramDefinitions` slots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CgroupSlot {
    Connect4,
    Udp4Sendmsg,
    Udp4Recvmsg,
    Connect6,
    Udp6Sendmsg,
    Udp6Recvmsg,
    SocketRelease,
    Getpeername4,
    Getpeername6,
}

impl CgroupSlot {
    pub const ALL: [CgroupSlot; 9] = [
        Self::Connect4,
        Self::Udp4Sendmsg,
        Self::Udp4Recvmsg,
        Self::Connect6,
        Self::Udp6Sendmsg,
        Self::Udp6Recvmsg,
        Self::SocketRelease,
        Self::Getpeername4,
        Self::Getpeername6,
    ];

    /// `program_name.go` `kernelProgramNameCgroup*`.
    pub fn kernel_program_name(self) -> &'static str {
        match self {
            Self::Connect4 => "sb_ebpf_conn4",
            Self::Udp4Sendmsg => "sb_ebpf_udp4",
            Self::Udp4Recvmsg => "sb_ebpf_urcv4",
            Self::Connect6 => "sb_ebpf_conn6",
            Self::Udp6Sendmsg => "sb_ebpf_udp6",
            Self::Udp6Recvmsg => "sb_ebpf_urcv6",
            Self::SocketRelease => "sb_ebpf_rel",
            Self::Getpeername4 => "sb_ebpf_peer4",
            Self::Getpeername6 => "sb_ebpf_peer6",
        }
    }
}

/// The `CgroupBackend` / `cgroupRuntime` state the program selection reads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CgroupProgramInputs {
    /// `redirectIPv4.IsValid()`.
    pub enable_ipv4: bool,
    pub enable_ipv6: bool,
    pub enable_tcp: bool,
    pub enable_udp: bool,
    pub socket_release_supported: bool,
    pub udp_release_observer: bool,
    pub getpeername4_supported: bool,
    pub getpeername6_supported: bool,
    /// `ownership.InstanceSlot` index (0 for the single instance).
    pub instance_slot: u8,
}

/// `cgroup_program.go::cgroupProgramEnabled`.
pub fn cgroup_program_enabled(slot: CgroupSlot, i: &CgroupProgramInputs) -> bool {
    let any = i.enable_ipv4 || i.enable_ipv6;
    match slot {
        CgroupSlot::Connect4 => i.enable_ipv4,
        CgroupSlot::Udp4Sendmsg | CgroupSlot::Udp4Recvmsg => i.enable_ipv4 && i.enable_udp,
        CgroupSlot::Connect6 => any,
        CgroupSlot::Udp6Sendmsg | CgroupSlot::Udp6Recvmsg => any && i.enable_udp,
        CgroupSlot::SocketRelease => i.enable_udp && i.socket_release_supported,
        CgroupSlot::Getpeername4 => i.enable_ipv4 && i.getpeername4_supported,
        CgroupSlot::Getpeername6 => any && i.getpeername6_supported,
    }
}

/// `cgroup_program.go::cgroupProgramSection`.
pub fn cgroup_program_section(slot: CgroupSlot, i: &CgroupProgramInputs) -> String {
    let proto = match (i.enable_tcp, i.enable_udp) {
        (true, false) => "_tcp",
        (false, true) => "_udp",
        _ => "",
    };
    let mapped = if i.enable_ipv6 { "" } else { "_mapped" };
    match slot {
        CgroupSlot::Connect4 => format!("cgroup/connect4_cookie{proto}"),
        CgroupSlot::Udp4Sendmsg => "cgroup/sendmsg4_cookie".into(),
        CgroupSlot::Udp4Recvmsg => "cgroup/recvmsg4".into(),
        CgroupSlot::Connect6 => format!("cgroup/connect6{mapped}_cookie{proto}"),
        CgroupSlot::Udp6Sendmsg => format!("cgroup/sendmsg6{mapped}_cookie"),
        CgroupSlot::Udp6Recvmsg => format!("cgroup/recvmsg6{mapped}"),
        CgroupSlot::SocketRelease if i.udp_release_observer => "cgroup/sock_release_notify".into(),
        CgroupSlot::SocketRelease => "cgroup/sock_release_cookie".into(),
        CgroupSlot::Getpeername4 => "cgroup/getpeername4".into(),
        CgroupSlot::Getpeername6 => format!("cgroup/getpeername6{mapped}"),
    }
}

/// `cgroup_attachment.go::cgroupKernelProgramName`.
pub fn cgroup_kernel_program_name(base: &str, slot: u8) -> String {
    if slot == 0 {
        base.to_owned()
    } else {
        format!("{base}_{slot:x}")
    }
}

/// `cgroup_program.go::loadCgroupObjectPrograms`: the enabled slots, in slot order, with their
/// selections.
pub fn cgroup_programs(i: &CgroupProgramInputs) -> Vec<(CgroupSlot, ProgramSelection)> {
    CgroupSlot::ALL
        .into_iter()
        .filter(|s| cgroup_program_enabled(*s, i))
        .map(|s| {
            (
                s,
                ProgramSelection {
                    section: cgroup_program_section(s, i),
                    kernel_name: cgroup_kernel_program_name(s.kernel_program_name(), i.instance_slot),
                },
            )
        })
        .collect()
}

/// The cgroup object's whole plan: maps sized by `capacity`, the enabled programs, and the
/// netns guard cookie (`withCgroupNetnsFilter`, 0 for none).
pub fn cgroup_plan(
    capacity: CgroupMapCapacity,
    maps: &CgroupMapInputs,
    programs: &CgroupProgramInputs,
    netns_cookie: u64,
) -> Plan {
    Plan {
        maps: cgroup_maps(capacity, maps),
        programs: cgroup_programs(programs).into_iter().map(|(_, p)| p).collect(),
        tc_netns_cookie: 0,
        cgroup_netns_cookie: netns_cookie,
    }
}

/// The compiled policy sizes and config switches `tc.go::prepareTC`'s `mapOverrides` reads
/// (sing-ebpf @57b271b tc.go:283-354).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcMapInputs {
    /// `config.AssignmentCapacity` ([`TC_ASSIGNMENT_CAPACITY`] or the compact one).
    pub assignment_capacity: u32,
    pub uid_entries: usize,
    pub include_source_ipv4: usize,
    pub include_source_ipv6: usize,
    pub exclude_source_ipv4: usize,
    pub exclude_source_ipv6: usize,
    pub include_source_mac: usize,
    pub exclude_source_mac: usize,
    pub local_bypass_ports: usize,
    pub shared_bypass_ports: usize,
    /// Force-intercept prefixes (`policy.localForce` / `sharedForce`), one map entry each.
    pub local_force_ipv4: usize,
    pub local_force_ipv6: usize,
    pub shared_force_ipv4: usize,
    pub shared_force_ipv6: usize,
    pub enable_local: bool,
    pub enable_udp: bool,
    /// `config.SelfBypassMap != nil`: `tc_self_sockets` is replaced, so it is created with 1 entry.
    pub shared_self_bypass: bool,
    /// `config.SelfBypassStorage != nil`.
    pub self_bypass_storage: bool,
}

/// `policy_runtime.go:335` `sourceMACMapCapacity` (sing-ebpf @57b271b): one entry for an empty
/// list, otherwise the entry count (Go's `uint32(entries)` conversion, kept as a wrapping cast).
pub fn source_mac_map_capacity(entries: usize) -> u32 {
    if entries == 0 {
        1
    } else {
        entries as u32
    }
}

/// `map_occupancy.go:98-107` `MapCategory`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapCategory {
    Unknown,
    Runtime,
    ConfiguredPolicy,
}

impl MapCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            MapCategory::Unknown => "unknown",
            MapCategory::Runtime => "runtime",
            MapCategory::ConfiguredPolicy => "configured_policy",
        }
    }
}

/// `map_occupancy.go:138-141` eviction modes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapEviction {
    None,
    LruSafeCache,
}

impl MapEviction {
    pub fn as_str(self) -> &'static str {
        match self {
            MapEviction::None => "none",
            MapEviction::LruSafeCache => "lru_safe_cache",
        }
    }
}

/// `map_occupancy.go:112-117` `mapMetadata`, already `normalized()` (129-137): an unset category
/// is [`MapCategory::Unknown`] and an unset eviction mode [`MapEviction::None`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MapMetadata {
    pub category: MapCategory,
    pub eviction: MapEviction,
    pub admission_critical: bool,
    /// `valueKind == mapValueSocketMetadata` (map_occupancy.go:146-149).
    pub socket_metadata: bool,
}

impl MapMetadata {
    /// The zero `mapMetadata{}` normalized: what a map nobody classified reports.
    pub const UNKNOWN: MapMetadata = MapMetadata {
        category: MapCategory::Unknown,
        eviction: MapEviction::None,
        admission_critical: false,
        socket_metadata: false,
    };
    const fn of(category: MapCategory, eviction: MapEviction, admission_critical: bool) -> Self {
        MapMetadata { category, eviction, admission_critical, socket_metadata: false }
    }
    /// `mapMetadata{category: MapCategoryConfiguredPolicy}` and `loader.go:276` `configuredPolicyMap`.
    pub const CONFIGURED_POLICY: MapMetadata = Self::of(MapCategory::ConfiguredPolicy, MapEviction::None, false);
    /// `mapMetadata{category: MapCategoryRuntime, admissionCritical: true}`.
    pub const CRITICAL_RUNTIME: MapMetadata = Self::of(MapCategory::Runtime, MapEviction::None, true);
    /// `mapMetadata{category: MapCategoryRuntime}`.
    pub const RUNTIME: MapMetadata = Self::of(MapCategory::Runtime, MapEviction::None, false);
    /// `mapMetadata{category: MapCategoryRuntime, evictionMode: mapEvictionLRUSafeCache}`.
    pub const RUNTIME_CACHE: MapMetadata = Self::of(MapCategory::Runtime, MapEviction::LruSafeCache, false);
    /// `map_occupancy.go:123` `selfBypassMapMetadata`.
    pub const SELF_BYPASS: MapMetadata = MapMetadata {
        category: MapCategory::Runtime,
        eviction: MapEviction::None,
        admission_critical: true,
        socket_metadata: true,
    };
}

/// One `mapSpecOverride` (loader.go:264-274) with its metadata. The BTF key / value types of
/// `tc_self_storage` (`int` / `__u32`, self_bypass.go:352-358) are the object's own declaration,
/// which [`crate::rewrite`] keeps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TcMapOverride {
    pub spec: MapOverride,
    pub metadata: MapMetadata,
}

/// `policy_runtime.go:148` `addForceMapOverrides`: `<object>_force4/6`, one entry per prefix
/// (at least one), configured-policy metadata.
pub fn add_force_map_overrides(
    maps: &mut BTreeMap<String, TcMapOverride>,
    object_prefix: &str,
    kernel_prefix: &str,
    ipv4: usize,
    ipv6: usize,
) {
    for (suffix, n) in [("4", ipv4), ("6", ipv6)] {
        maps.insert(
            format!("{object_prefix}_force{suffix}"),
            TcMapOverride {
                spec: ov(
                    &format!("{kernel_prefix}{suffix}"),
                    BPF_MAP_TYPE_LPM_TRIE,
                    (n as u32).max(1),
                    BPF_F_NO_PREALLOC,
                ),
                metadata: MapMetadata::CONFIGURED_POLICY,
            },
        );
    }
}

/// `loader.go:303` `setMapMetadata`: only names already present are touched.
fn set_map_metadata(maps: &mut BTreeMap<String, TcMapOverride>, metadata: MapMetadata, names: &[&str]) {
    for name in names {
        if let Some(o) = maps.get_mut(*name) {
            o.metadata = metadata;
        }
    }
}

/// `tc.go:296-354` (sing-ebpf @57b271b) `prepareTC`'s `mapOverrides`, as a pure function of the
/// compiled policy sizes and the config switches it reads: every map's kernel name, type,
/// capacity and flags, and its metadata (`mapMetadataFromOverrides`, loader.go:295, normalizes
/// what is unset). This is the base set; [`tc_maps`] applies one load attempt's deletions.
pub fn tc_map_overrides(i: &TcMapInputs) -> BTreeMap<String, TcMapOverride> {
    let np = BPF_F_NO_PREALLOC;
    let a = i.assignment_capacity;
    let one = |n: usize| (n as u32).max(1);
    let d = MAX_DESTINATION_CIDR_POLICY_ENTRIES;
    let h = MAX_HOST_ADDRESS_POLICY_ENTRIES;
    let mut m: BTreeMap<String, TcMapOverride> = [
        ("tc_control", ov("sb_tc_ctl", BPF_MAP_TYPE_ARRAY, 1, 0)),
        ("tc_bypass_marks", ov("sb_tc_byp_mark", BPF_MAP_TYPE_ARRAY, 1, 0)),
        ("tc_listener_sockets", ov("sb_tc_listen", BPF_MAP_TYPE_SOCKMAP, 4, 0)),
        ("tc_assignment", ov("sb_tc_assign", BPF_MAP_TYPE_HASH, a, np)),
        ("tc_udp_lookup", ov("sb_tc_udplook", BPF_MAP_TYPE_HASH, a, np)),
        ("tc_assignment_claim", ov("sb_tc_claim", BPF_MAP_TYPE_HASH, a, np)),
        ("tc_stats", ov("sb_tc_stats", BPF_MAP_TYPE_PERCPU_ARRAY, TC_STAT_COUNT, 0)),
        ("tc_uid_policy", ov("sb_tc_uid", BPF_MAP_TYPE_LPM_TRIE, one(i.uid_entries), np)),
        ("tc_local_bypass_ipv4", ov("sb_tc_lbypass4", BPF_MAP_TYPE_LPM_TRIE, d, np)),
        ("tc_local_bypass_ipv6", ov("sb_tc_lbypass6", BPF_MAP_TYPE_LPM_TRIE, d, np)),
        ("tc_shared_bypass_ipv4", ov("sb_tc_sbypass4", BPF_MAP_TYPE_LPM_TRIE, d, np)),
        ("tc_shared_bypass_ipv6", ov("sb_tc_sbypass6", BPF_MAP_TYPE_LPM_TRIE, d, np)),
        ("tc_include_source_ipv4", ov("sb_tc_insrc4", BPF_MAP_TYPE_LPM_TRIE, one(i.include_source_ipv4), np)),
        ("tc_include_source_ipv6", ov("sb_tc_insrc6", BPF_MAP_TYPE_LPM_TRIE, one(i.include_source_ipv6), np)),
        ("tc_exclude_source_ipv4", ov("sb_tc_exsrc4", BPF_MAP_TYPE_LPM_TRIE, one(i.exclude_source_ipv4), np)),
        ("tc_exclude_source_ipv6", ov("sb_tc_exsrc6", BPF_MAP_TYPE_LPM_TRIE, one(i.exclude_source_ipv6), np)),
        // tc.go:313-314: no BPF_F_NO_PREALLOC on the MAC hashes.
        (
            "tc_include_source_mac",
            ov("sb_tc_insmac", BPF_MAP_TYPE_HASH, source_mac_map_capacity(i.include_source_mac), 0),
        ),
        (
            "tc_exclude_source_mac",
            ov("sb_tc_exsmac", BPF_MAP_TYPE_HASH, source_mac_map_capacity(i.exclude_source_mac), 0),
        ),
        ("tc_host_ipv4", ov("sb_tc_host4", BPF_MAP_TYPE_HASH, h, np)),
        ("tc_host_ipv6", ov("sb_tc_host6", BPF_MAP_TYPE_HASH, h, np)),
        ("tc_local_bypass_port", ov("sb_tc_lport", BPF_MAP_TYPE_HASH, one(i.local_bypass_ports), np)),
        ("tc_shared_bypass_port", ov("sb_tc_sport", BPF_MAP_TYPE_HASH, one(i.shared_bypass_ports), np)),
    ]
    .into_iter()
    .map(|(k, spec)| (k.to_owned(), TcMapOverride { spec, metadata: MapMetadata::UNKNOWN }))
    .collect();
    add_force_map_overrides(&mut m, "tc_local", "sb_tc_lforce", i.local_force_ipv4, i.local_force_ipv6);
    add_force_map_overrides(&mut m, "tc_shared", "sb_tc_sforce", i.shared_force_ipv4, i.shared_force_ipv6);
    set_map_metadata(
        &mut m,
        MapMetadata::CONFIGURED_POLICY,
        &[
            "tc_bypass_marks",
            "tc_uid_policy",
            "tc_local_bypass_ipv4",
            "tc_local_bypass_ipv6",
            "tc_shared_bypass_ipv4",
            "tc_shared_bypass_ipv6",
            "tc_include_source_ipv4",
            "tc_include_source_ipv6",
            "tc_exclude_source_ipv4",
            "tc_exclude_source_ipv6",
            "tc_include_source_mac",
            "tc_exclude_source_mac",
            "tc_host_ipv4",
            "tc_host_ipv6",
            "tc_local_bypass_port",
            "tc_shared_bypass_port",
        ],
    );
    set_map_metadata(&mut m, MapMetadata::CRITICAL_RUNTIME, &["tc_assignment", "tc_assignment_claim", "tc_udp_lookup"]);
    if i.enable_local {
        let cap = if i.shared_self_bypass { 1 } else { SELF_BYPASS_SOCKET_CAPACITY };
        m.insert(
            "tc_self_sockets".into(),
            TcMapOverride {
                spec: ov("sb_self_sockets", BPF_MAP_TYPE_HASH, cap, np),
                metadata: MapMetadata::SELF_BYPASS,
            },
        );
        if i.self_bypass_storage {
            m.insert(
                "tc_self_storage".into(),
                TcMapOverride {
                    spec: MapOverride {
                        name: "sb_self_store".into(),
                        map_type: BPF_MAP_TYPE_SK_STORAGE,
                        max_entries: 0,
                        flags: np,
                        key_size: 4,
                        value_size: 4,
                    },
                    metadata: MapMetadata::RUNTIME,
                },
            );
        }
    }
    m.insert(
        "tc_return".into(),
        TcMapOverride { spec: ov("sb_tc_return", BPF_MAP_TYPE_HASH, a, 0), metadata: MapMetadata::CRITICAL_RUNTIME },
    );
    m.insert(
        "tc_return_frag".into(),
        TcMapOverride {
            spec: ov("sb_tc_rfrag", BPF_MAP_TYPE_LRU_HASH, a.min(1024), 0),
            metadata: MapMetadata::RUNTIME_CACHE,
        },
    );
    m
}

/// `loader.go:295` `mapMetadataFromOverrides` over [`tc_map_overrides`]: what the runtime reports
/// per C map name (the base set, before a load attempt's deletions, tc.go:442).
pub fn tc_map_metadata(i: &TcMapInputs) -> BTreeMap<String, MapMetadata> {
    tc_map_overrides(i).into_iter().map(|(k, o)| (k, o.metadata)).collect()
}

/// [`tc_map_overrides`] with `loadTCResources`' deletions for one attempt (tc.go:500-508):
/// `tc_listener_sockets` goes without SOCKMAP or when legacy TCP has no UDP to serve, and
/// `tc_self_storage` goes unless this attempt loads the storage object.
pub fn tc_maps(i: &TcMapInputs, legacy_tcp: bool, storage: bool, sockmap: bool) -> BTreeMap<String, MapOverride> {
    let mut m: BTreeMap<String, MapOverride> = tc_map_overrides(i).into_iter().map(|(k, o)| (k, o.spec)).collect();
    if !sockmap || (legacy_tcp && !i.enable_udp) {
        m.remove("tc_listener_sockets");
    }
    if !storage {
        m.remove("tc_self_storage");
    }
    m
}

/// `tc.go::LoadPrivateLookup` names (the object's maps and program). The two replaced maps
/// take their definitions from the replacement (`loadObjectProgramsWithOptions` copies the
/// replacement's info into the spec), which [`crate::load`] does; here they keep the
/// declared shape under their `sb_private_*` names.
pub fn private_lookup() -> Plan {
    let mut maps = BTreeMap::new();
    maps.insert(
        "private_control_map".to_owned(),
        MapOverride {
            name: "sb_private_ctl".into(),
            map_type: BPF_MAP_TYPE_ARRAY,
            max_entries: 1,
            flags: 0,
            key_size: 0,
            value_size: 0,
        },
    );
    maps.insert("private_listeners".to_owned(), ov("sb_private_sock", BPF_MAP_TYPE_SOCKMAP, 4, 0));
    maps.insert("private_entry_map".to_owned(), ov("sb_private_gate", BPF_MAP_TYPE_ARRAY, 1, 0));
    Plan {
        maps,
        programs: vec![ProgramSelection { section: "sk_lookup".into(), kernel_name: "sb_private_lkup".into() }],
        tc_netns_cookie: 0,
        cgroup_netns_cookie: 0,
    }
}

/// `tc.go::LoadPrivateLookup` `MapReplacements`: object map -> the TC backend's map.
pub const PRIVATE_LOOKUP_REPLACEMENTS: [(&str, &str); 2] =
    [("private_control_map", "tc_control"), ("private_listeners", "tc_listener_sockets")];

#[cfg(test)]
mod tests;
