//! `PrepareSharedPacketRewrite` with its object load (B6, backend load): the map overrides and
//! program selections of `prepareSharedNetworkRuntime`, the load over aya, the prepare's error
//! wrapping, and the map population that follows the first control value — the source CIDR and
//! MAC policy, `populateCompiledPolicyMaps` over the shared targets, the initial bypass counts and
//! the control publish. The control / health state machine is [`crate::shared_backend`]'s.
//!
//! sing-ebpf @57b271b `internal/core/shared_network_backend.go` (88-351),
//! `shared_network_policy_runtime.go::{initializeSourceCIDRPolicy (14-51),
//! initializeSourceMACPolicy (53-75), populateSharedNetworkMACPolicy (77-89)}`,
//! `bpf_runtime.go::eBPFBackendOperationError (54-59)`, `program_name.go:52-54`.
//!
//! Behaviour list (one test each, in `shared_backend_prod_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | BL1 | the map overrides: kernel name, type, capacity and flags of the 15 maps (proxy capacity for the two flow maps, bypass capacity for the bypass flow cache, one entry at least for the MAC and port maps), plus the force maps (`sb_sh_force4/6`, one entry per prefix, at least one) | shared_network_backend.go:258-275; policy_runtime.go:148 |
//! | BL2 | the metadata: the policy maps configured, the flow maps admission-critical runtime, the bypass flow map an LRU-safe runtime cache, the rest unclassified | shared_network_backend.go:276-283 |
//! | BL3 | the fallback bypass tries `shared_bypass_ipv4/6`: `sb_sh_bypass4/6`, LPM trie, 65536, no prealloc, configured policy | shared_network_backend.go:288-301, 336-351 |
//! | BL4 | the programs: `classifier/ingress` as `sb_share_in`, `classifier/egress` as `sb_share_out`, every planned map (the bypass tries included) handed over as a replacement | shared_network_backend.go:302-312; program_name.go:52-54 |
//! | BL5 | the runtime keeps one descriptor per map the backend reads by name; a map the load did not return is `eBPF object is missing map <n>` | shared_network_backend.go:310-324 |
//! | BL6 | a failed load: `prepare shared-network programs[: <verifier stage>]` through eBPFOperationError (a named errno class keeps only the errno text); EPERM explained by the process state, otherwise ENOMEM with a memlock error joins `remove memlock limit: <e>` | shared_network_backend.go:148-163; bpf_runtime.go:36-59 |
//! | BL7 | the object is built into the binary only when the build has `shared_network.o`; without it the prepare fails before loading | (decision, N3 of prepare_prod) |
//! | BL8 | the order after the checks: memlock, load, source CIDR (LPM gate `shared-network source CIDR` over all four lists, include then exclude through replaceDualStackCIDRPolicy, then the flags), source MAC (capacity, include then exclude, then the flags), populateCompiledPolicyMaps over the shared targets (scope `shared packet-rewrite`), the initial bypass counts, `initialize shared-network control` | shared_network_backend.go:125-235; shared_network_policy_runtime.go:14-75 |
//! | BL9 | any failure after the load closes the backend (one best-effort disable write) and returns the step's error as is | shared_network_backend.go:210-245 |
//! | BL10 | the MAC batch: key = address + 2 zero bytes, value 1, flags 0; an empty list writes nothing; the error is caused `populate shared-network include / exclude source MAC policy` | shared_network_policy_runtime.go:59-89 |
//! | BL11 | the policy targets: shared force 4/6, the shared port map and the shared bypass tries; no UID, local, source or MAC target | shared_network_backend.go:218-224 |
//! | BL13 | UpdateDestinationDecisions: the decisions compiled, the LPM gate `shared-network bypass CIDR` then the per-family capacity, usable, then the bypass tries moved from the record (IPv6 first); a failed move whose rollback failed invalidates (`bypass CIDR policy`), otherwise is returned | shared_network_policy_runtime.go:91-128, 160-168 |
//! | BL14 | after the tries moved: the record and counts take the new policy and the flags are published; a failed publish puts the record, counts and flags back and the tries back (`bypass CIDR` rollback names); a failed put-back invalidates with `(err | rollback bypass CIDR maps: <e>)` | shared_network_policy_runtime.go:129-158, 236-250 |
//! | BL15 | UpdateHostAddresses: compiled host prefixes and their capacity, usable, the host maps moved (`host`), the record and flags as in BL14 with the `host address` names | shared_network_policy_runtime.go:180-234 |
//! | BL16 | BypassCIDRCount is the recorded counts | shared_network_policy_runtime.go:170-178 |
//! | BL12 | Close drops the programs and maps after the disable write; a second Close does nothing; the program descriptors are -1 once closed | shared_network_backend.go:425-449, 505-551 |
//!
//! Decisions and divergences (推断):
//! - BL3: Go loads the two fallback tries in a second `loadObjectMaps` over the same object; aya
//!   creates every map the object declares, so here they are planned in the one maps load with
//!   the same definition. The maps are the same; only the number of object parses differs.
//! - BL6: aya reports a rejected program as an `EbpfError` whose verifier log is not split out by
//!   [`crate::aya_load::load_program_set`]; the stage is therefore empty here and the verifier
//!   text, when aya keeps it, is in the error's own message.
//!
//! ICMP echo reply (icmp-reply, 第二十九轮; one test each: SI1-SI5 and SI8 in
//! `shared_backend_prod_tests.rs`, SI6, SI7 and the ops' BO5 in `shared_backend_ops_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | SI1 | without `ICMPEchoReply` nothing more is prepared: no responder, not enabled, the shared reply program descriptor -1 | shared_network_backend.go:236; shared_network_icmp_echo_reply_test.go:58-74 |
//! | SI2 | with it, after `initialize shared-network control` (the last step), `PrepareICMPEchoReply(redirectIPv4.IsValid(), false, redirectIPv6.IsValid(), CompiledPolicy{sharedForce, sharedEchoReply})` once, and the backend keeps what it returns | shared_network_backend.go:236-240; shared_network_icmp_echo_reply_test.go:40-56 |
//! | SI3 | its error closes the backend (`_ = backend.Close()`, the close error dropped) and is returned as is | shared_network_backend.go:241-244; shared_network_icmp_echo_reply_test.go:76-96 |
//! | SI4 | Close closes the runtime first, then the responder, joining its error (`E.Errors(closeErr, b.icmpEchoReply.Close())`), and drops it; a second Close closes nothing | shared_network_backend.go:505-522 |
//! | SI5 | the ICMP counters are the responder's (`ICMPEchoReplyCount` / `PassThroughCount` / `RewriteFailureCount`), `errBackendClosed` without it | shared_network_backend.go:607-630; icmp_echo_reply_backend.go:225-228 |
//! | SI6 | RuntimeResources merges the responder's after the runtime's; closed, nothing | runtime_resources.go:111-122 (:120) |
//! | SI7 | the plane's handle (BO9) answers the same enabled flag, program descriptor and counters under the backend's lock, and its close closes the responder | shared_network_backend.go:578-595, 607-630 |
//! | SI8 | production: a build without the ICMP echo-reply object refuses `ICMPEchoReply` after the checks and before any load; with it the responder loads over its own replacement pin directory | decision (below) |
//!
//! Decisions (推断):
//! - SI8: upstream always carries the object (bpf2go); this port embeds `icmp_echo_reply.o` only
//!   when CI provides it ([`crate::prepare_prod::built_in_icmp_echo_reply_object`]). Like the TC
//!   prepare's N2 (prepare_prod, docs/next-gaps/06 N2), a build without it refuses `reply` before
//!   loading instead of after a useless shared-network load ([`SHARED_ICMP_ECHO_REPLY_UNAVAILABLE`]);
//!   NetProxy fails the whole prepare when `PrepareICMPEchoReply` fails, so the outcome (start fails)
//!   is the same. Its own pin directory mirrors the TC prepare's separate `with_replacement_pin_dir`
//!   (reason: the ICMP object is a separate load, icmp_echo_reply_backend.go:69-100).
//! - SI3: the responder is prepared through a callback so the generic prepare stays testable
//!   without the kernel; Go calls `PrepareICMPEchoReply` directly.

use std::collections::BTreeMap;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};

use core_ebpf_abi::shared_network::SharedControl;
use core_ebpf_config::policy::{CompiledPolicy, DualStackCidrPrefixes, MacAddress};
use core_ebpf_config::ruleset::{replace_dual_stack_cidr_policy, PrefixSetMap};
use core_ebpf_config::Prefix;
use core_ebpf_loader::plan::{
    add_force_map_overrides, MapMetadata, TcMapOverride, MAX_DESTINATION_CIDR_POLICY_ENTRIES,
    MAX_HOST_ADDRESS_POLICY_ENTRIES, MAX_SHARED_SOURCE_CIDR_POLICY_ENTRIES,
};
use core_ebpf_loader::rewrite::{
    BPF_F_NO_PREALLOC, BPF_MAP_TYPE_ARRAY, BPF_MAP_TYPE_HASH, BPF_MAP_TYPE_LPM_TRIE, BPF_MAP_TYPE_LRU_HASH,
    BPF_MAP_TYPE_PERCPU_ARRAY,
};
use core_ebpf_loader::{MapOverride, Plan, ProgramSelection};
use core_ebpf_maps::{update_map_batch, MapFd, Plain};

use crate::aya_load::{dup, load_error, load_program_set, ProgramSet};
use crate::error::{ebpf_operation_reason, join, KernelError};
use crate::icmp_echo_reply::{IcmpPrepareInputs, LinkFraming};
use crate::icmp_echo_reply_prod::{prepare_icmp_echo_reply, AyaIcmpLoader, IcmpPrograms};
use crate::populate::{populate_compiled_policy_maps, PolicyPopulateMaps};
use crate::populate::{TcCidrMap, TcMacMap, TcPortMap};
use crate::populate_sys::{
    batch_update_error, mac_key, FdPolicyMaps, FdPrefixSet, CIDR_TARGETS, MAC_TARGETS, PORT_TARGETS,
    SOURCE_MAC_UPDATE_BATCH_SUPPORT,
};
use crate::shared_backend::{prepare_control, SharedBackendState, SharedControlWriter, SharedPrepareConfig};
use crate::shared_dataplane_prod::SharedMapCapacity;
use crate::shared_network_policy::{
    check_source_mac_capacity, source_cidr_lpm_check, SharedPolicyState, POPULATE_EXCLUDE_MAC_CAUSE,
    POPULATE_INCLUDE_MAC_CAUSE,
};
use crate::{LpmCheck, TcError, TcErrorKind};

/// shared_network_backend.go:218 `Scope`.
pub const SHARED_POLICY_SCOPE: &str = "shared packet-rewrite";
/// BL6: shared_network_backend.go:152.
pub const PREPARE_OPERATION: &str = "prepare shared-network programs";
/// BL7: no shared-network object in this binary.
pub const SHARED_OBJECT_UNAVAILABLE: &str = "shared-network eBPF object is not built into this binary";
/// SI8: the refusal of `ICMPEchoReply` by a build without the ICMP echo-reply object.
pub const SHARED_ICMP_ECHO_REPLY_UNAVAILABLE: &str =
    "shared packet-rewrite eBPF ICMP echo reply is not available in this build";
/// shared_network_backend.go:258 `sharedNetworkStatCount` (abi `stat` count).
pub const SHARED_STAT_COUNT: u32 = core_ebpf_abi::shared_network::stat::COUNT;

/// BL4: program_name.go:52-54, in `sharedNetworkProgramIngress` / `Egress` order.
pub const SHARED_PROGRAMS: [(&str, &str); 2] =
    [("classifier/ingress", "sb_share_in"), ("classifier/egress", "sb_share_out")];
/// BL3: shared_network_backend.go:289, 296.
pub const SHARED_BYPASS_MAPS: [(&str, &str); 2] =
    [("shared_bypass_ipv4", "sb_sh_bypass4"), ("shared_bypass_ipv6", "sb_sh_bypass6")];
/// BL5: shared_network_backend.go:310-322, the maps the backend reads by name.
pub const SHARED_RUNTIME_MAPS: [&str; 13] = [
    "shared_control",
    "shared_flow_by_original",
    "shared_bypass_flow",
    "shared_flow_by_token",
    "shared_host_ipv4",
    "shared_host_ipv6",
    "shared_include_source_ipv4",
    "shared_include_source_ipv6",
    "shared_exclude_source_ipv4",
    "shared_exclude_source_ipv6",
    "shared_include_source_mac",
    "shared_exclude_source_mac",
    "shared_scratch",
];

/// What `prepareSharedNetworkRuntime` sizes its maps by (shared_network_backend.go:139-147).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SharedMapInputs {
    pub capacity: SharedMapCapacity,
    pub include_source_mac: usize,
    pub exclude_source_mac: usize,
    pub bypass_ports: usize,
    pub force_ipv4: usize,
    pub force_ipv6: usize,
}

impl SharedMapInputs {
    /// shared_network_backend.go:139-147: the counts Prepare passes from the compiled policy.
    pub fn new(capacity: SharedMapCapacity, policy: &CompiledPolicy) -> Self {
        Self {
            capacity,
            include_source_mac: policy.include_source_mac.len(),
            exclude_source_mac: policy.exclude_source_mac.len(),
            bypass_ports: policy.shared_bypass_port_entries.len(),
            force_ipv4: policy.shared_force.ipv4.len(),
            force_ipv6: policy.shared_force.ipv6.len(),
        }
    }
}

fn ov(name: &str, map_type: u32, max_entries: u32, flags: u32) -> TcMapOverride {
    TcMapOverride {
        spec: MapOverride { name: name.into(), map_type, max_entries, flags, key_size: 0, value_size: 0 },
        metadata: MapMetadata::UNKNOWN,
    }
}

/// shared_network_backend.go:327-332 `sharedSourceMACMapCapacity`.
pub fn shared_source_mac_map_capacity(entries: usize) -> u32 {
    if entries == 0 {
        1
    } else {
        entries as u32
    }
}

/// BL1/BL2: shared_network_backend.go:258-283 `overrides` with their metadata.
pub fn shared_map_overrides(i: &SharedMapInputs) -> BTreeMap<String, TcMapOverride> {
    let np = BPF_F_NO_PREALLOC;
    let c = i.capacity;
    let h = MAX_HOST_ADDRESS_POLICY_ENTRIES;
    let s = MAX_SHARED_SOURCE_CIDR_POLICY_ENTRIES;
    let mut m: BTreeMap<String, TcMapOverride> = [
        ("shared_control", ov("sb_sh_control", BPF_MAP_TYPE_ARRAY, 1, 0)),
        ("shared_stats", ov("sb_sh_stats", BPF_MAP_TYPE_PERCPU_ARRAY, SHARED_STAT_COUNT, 0)),
        ("shared_flow_by_original", ov("sb_sh_orig", BPF_MAP_TYPE_HASH, c.proxy, np)),
        ("shared_bypass_flow", ov("sb_sh_bypass", BPF_MAP_TYPE_LRU_HASH, c.bypass, 0)),
        ("shared_flow_by_token", ov("sb_sh_token", BPF_MAP_TYPE_HASH, c.proxy, np)),
        ("shared_host_ipv4", ov("sb_sh_host4", BPF_MAP_TYPE_HASH, h, np)),
        ("shared_host_ipv6", ov("sb_sh_host6", BPF_MAP_TYPE_HASH, h, np)),
        ("shared_include_source_ipv4", ov("sb_sh_inc4", BPF_MAP_TYPE_LPM_TRIE, s, np)),
        ("shared_include_source_ipv6", ov("sb_sh_inc6", BPF_MAP_TYPE_LPM_TRIE, s, np)),
        ("shared_exclude_source_ipv4", ov("sb_sh_exc4", BPF_MAP_TYPE_LPM_TRIE, s, np)),
        ("shared_exclude_source_ipv6", ov("sb_sh_exc6", BPF_MAP_TYPE_LPM_TRIE, s, np)),
        (
            "shared_include_source_mac",
            ov("sb_sh_inmac", BPF_MAP_TYPE_HASH, shared_source_mac_map_capacity(i.include_source_mac), 0),
        ),
        (
            "shared_exclude_source_mac",
            ov("sb_sh_exmac", BPF_MAP_TYPE_HASH, shared_source_mac_map_capacity(i.exclude_source_mac), 0),
        ),
        ("shared_bypass_port", ov("sb_sh_port", BPF_MAP_TYPE_HASH, (i.bypass_ports as u32).max(1), np)),
        ("shared_scratch", ov("sb_sh_scratch", BPF_MAP_TYPE_PERCPU_ARRAY, 1, 0)),
    ]
    .into_iter()
    .map(|(k, o)| (k.to_owned(), o))
    .collect();
    add_force_map_overrides(&mut m, "shared", "sb_sh_force", i.force_ipv4, i.force_ipv6);
    let set = |m: &mut BTreeMap<String, TcMapOverride>, md: MapMetadata, names: &[&str]| {
        for n in names {
            if let Some(o) = m.get_mut(*n) {
                o.metadata = md;
            }
        }
    };
    set(
        &mut m,
        MapMetadata::CONFIGURED_POLICY,
        &[
            "shared_host_ipv4",
            "shared_host_ipv6",
            "shared_include_source_ipv4",
            "shared_include_source_ipv6",
            "shared_exclude_source_ipv4",
            "shared_exclude_source_ipv6",
            "shared_include_source_mac",
            "shared_exclude_source_mac",
            "shared_bypass_port",
        ],
    );
    set(&mut m, MapMetadata::CRITICAL_RUNTIME, &["shared_flow_by_original", "shared_flow_by_token"]);
    set(&mut m, MapMetadata::RUNTIME_CACHE, &["shared_bypass_flow"]);
    m
}

/// BL3: shared_network_backend.go:336-351 `createSharedBypassMap`'s override.
pub fn shared_bypass_map_override(kernel_name: &str) -> TcMapOverride {
    TcMapOverride {
        metadata: MapMetadata::CONFIGURED_POLICY,
        ..ov(kernel_name, BPF_MAP_TYPE_LPM_TRIE, MAX_DESTINATION_CIDR_POLICY_ENTRIES, BPF_F_NO_PREALLOC)
    }
}

/// BL1–BL3: every map of the runtime (`runtimeState.maps` after both loads) with its metadata
/// (`runtimeState.mapMetadata`).
pub fn shared_runtime_overrides(i: &SharedMapInputs) -> BTreeMap<String, TcMapOverride> {
    let mut m = shared_map_overrides(i);
    for (c_name, kernel) in SHARED_BYPASS_MAPS {
        m.insert(c_name.to_owned(), shared_bypass_map_override(kernel));
    }
    m
}

/// `runtimeState.mapMetadata` (shared_network_backend.go:287, 347-350).
pub fn shared_map_metadata(i: &SharedMapInputs) -> BTreeMap<String, MapMetadata> {
    shared_runtime_overrides(i).into_iter().map(|(k, o)| (k, o.metadata)).collect()
}

/// BL1/BL3 (divergence BL3): the maps load's plan, programs cleared.
pub fn shared_maps_plan(i: &SharedMapInputs) -> Plan {
    Plan {
        maps: shared_runtime_overrides(i).into_iter().map(|(k, o)| (k, o.spec)).collect(),
        programs: Vec::new(),
        tc_netns_cookie: 0,
        cgroup_netns_cookie: 0,
    }
}

/// BL4: the programs load's plan: the same maps, the two classifiers under their kernel names.
pub fn shared_programs_plan(i: &SharedMapInputs) -> Plan {
    Plan {
        programs: SHARED_PROGRAMS
            .iter()
            .map(|(section, kernel)| ProgramSelection { section: (*section).into(), kernel_name: (*kernel).into() })
            .collect(),
        ..shared_maps_plan(i)
    }
}

/// BL6: why a load failed: the error and `verifierErrorStage(err)` (empty: none).
#[derive(Debug, Clone)]
pub struct SharedLoadFailure {
    pub error: TcError,
    pub verifier_stage: String,
}

impl From<TcError> for SharedLoadFailure {
    fn from(error: TcError) -> Self {
        Self { error, verifier_stage: String::new() }
    }
}

/// The errno classes eBPFOperationError names, in Go's switch order (bpf_runtime.go:40-48).
const NAMED_ERRNOS: [i32; 8] =
    [libc::EBUSY, libc::ENOSYS, libc::EINVAL, libc::EOPNOTSUPP, 524, libc::EPERM, libc::EACCES, libc::E2BIG];

/// BL6: bpf_runtime.go:54-59 `eBPFBackendOperationError(operation, stage, err)`: a named errno in
/// the chain is `<reason>: <operation>[: <stage>]: <errno text>` (the bare errno is the cause),
/// anything else `<operation>[: <stage>]: <err>`.
pub fn backend_operation_error(operation: &str, stage: &str, err: &TcError) -> TcError {
    let operation = if stage.is_empty() { operation.to_owned() } else { format!("{operation}: {stage}") };
    match NAMED_ERRNOS.iter().copied().find(|e| err.is_errno(*e)) {
        Some(errno) => {
            let reason = ebpf_operation_reason(errno).expect("named errno");
            TcError::kernel(format!("{reason}: {operation}: {}", KernelError::errno(errno).message))
                .with_errno(Some(errno))
        }
        None => err.clone().cause(operation),
    }
}

/// BL6: shared_network_backend.go:150-162, the prepare error of a failed load; `explain` is
/// `explainBPFPermissionError`.
pub fn prepare_load_error(
    failure: SharedLoadFailure,
    memlock_err: Option<&io::Error>,
    explain: impl FnOnce(TcError, Option<&io::Error>) -> TcError,
) -> TcError {
    let prepare = backend_operation_error(PREPARE_OPERATION, &failure.verifier_stage, &failure.error);
    if failure.error.is_errno(libc::EPERM) {
        return explain(prepare, memlock_err);
    }
    match memlock_err {
        Some(m) if failure.error.is_errno(libc::ENOMEM) => {
            let memlock = TcError::kernel(m.to_string()).with_errno(m.raw_os_error()).cause("remove memlock limit");
            join([Some(prepare), Some(memlock)]).expect("present")
        }
        _ => prepare,
    }
}

/// What the population after the load needs from a loaded runtime (`b.runtime.maps[...]`).
pub trait SharedLoadedRuntime {
    /// `updateControl`'s map (`control_map_fd`).
    fn control(&mut self) -> &mut dyn SharedControlWriter;
    /// The include (`true`) or exclude source CIDR tries, IPv4 then IPv6.
    fn source_cidr(&mut self, include: bool) -> (&mut dyn PrefixSetMap, &mut dyn PrefixSetMap);
    /// BL10: `populateSharedNetworkMACPolicy` into the include (`true`) or exclude MAC map.
    fn source_macs(&mut self, include: bool, addresses: &[MacAddress]) -> Result<(), String>;
    /// BL11: the `policyMapTargets` of shared_network_backend.go:218-224.
    fn policy_targets(&mut self) -> &mut dyn PolicyPopulateMaps;
    /// `ingress_prog_fd` (`true`) / `egress_prog_fd`.
    fn program_fd(&self, ingress: bool) -> i32;
    /// The bypass tries (`bypassIPv4Map` / `bypassIPv6Map`) or, for `host`, the host maps
    /// (`shared_host_ipv4` / `shared_host_ipv6`), IPv4 then IPv6.
    fn policy_tries(&mut self, host: bool) -> (&mut dyn PrefixSetMap, &mut dyn PrefixSetMap);
}

/// The names one policy replacement uses (shared_network_policy_runtime.go:117-157, 196-233).
struct PolicyNames {
    operation: &'static str,
    policy: &'static str,
    rollback: &'static str,
    rollback_cause: &'static str,
}

const BYPASS_NAMES: PolicyNames = PolicyNames {
    operation: "bypass CIDR policy",
    policy: "bypass CIDR",
    rollback: "bypass CIDR",
    rollback_cause: "rollback bypass CIDR maps",
};
const HOST_NAMES: PolicyNames = PolicyNames {
    operation: "host address policy",
    policy: "host",
    rollback: "host address",
    rollback_cause: "rollback host address maps",
};

/// The kernel side of `prepareSharedNetworkRuntime` (BL1–BL5).
pub trait SharedRuntimeLoader {
    type Runtime: SharedLoadedRuntime;
    fn load(&mut self, inputs: &SharedMapInputs) -> Result<Self::Runtime, SharedLoadFailure>;
}

/// api.go `SharedPacketRewriteConfig`.
#[derive(Debug, Clone, Default)]
pub struct SharedRewriteConfig {
    pub listener_port: u16,
    pub enable_tcp: bool,
    pub enable_udp: bool,
    pub redirect_ipv4: Option<Prefix>,
    pub redirect_ipv6: Option<Prefix>,
    pub policy: CompiledPolicy,
    pub map_capacity: SharedMapCapacity,
    /// Go `time.Duration`
    pub udp_timeout_ns: i64,
    pub icmp_echo_reply: bool,
}

impl SharedRewriteConfig {
    /// The checks' and first control's inputs (shared_network_backend.go:88-124, 187-201).
    pub fn prepare_config(&self) -> SharedPrepareConfig {
        let p = &self.policy;
        SharedPrepareConfig {
            redirect_ipv4: self.redirect_ipv4,
            redirect_ipv6: self.redirect_ipv6,
            listener_port: self.listener_port,
            udp_timeout_ns: self.udp_timeout_ns,
            enable_tcp: self.enable_tcp,
            enable_udp: self.enable_udp,
            proxy_capacity: self.map_capacity.proxy,
            bypass_capacity: self.map_capacity.bypass,
            shared_default_bypass: p.shared_default_bypass,
            include_source: p.include_source.ipv4.len() + p.include_source.ipv6.len(),
            exclude_source: p.exclude_source.ipv4.len() + p.exclude_source.ipv6.len(),
            include_source_mac: p.include_source_mac.len(),
            exclude_source_mac: p.exclude_source_mac.len(),
            force_ipv4: p.shared_force.ipv4.len(),
            force_ipv6: p.shared_force.ipv6.len(),
        }
    }
}

/// `SharedPacketRewriteBackend` over a loaded runtime: the control state, the recorded policy and
/// the runtime (`None` once closed).
pub struct SharedRewriteBackend<R> {
    pub state: SharedBackendState,
    pub policy: SharedPolicyState,
    /// `bypassIPv4CIDR` / `bypassIPv6CIDR`
    pub bypass: DualStackCidrPrefixes,
    pub map_capacity: SharedMapCapacity,
    /// `flowSweepScratch` / `purgeSweepScratch` / `flowSweepCandidates` (B6 BO3, the purge of
    /// [`crate::shared_backend_ops`]).
    pub sweeps: crate::shared_flow_sweep::FlowSweeps,
    /// `flows` / `flowReleaseQueue` / `flowUsageWakeLevel` (B6 BO6-BO8).
    pub book: crate::shared_flow_release::FlowBook,
    /// `flowWake` (B6 BO7).
    pub wake: std::sync::Arc<crate::shared_backend_ops::FlowWake>,
    /// `replyTokenSequence` (B6 BO10).
    pub reply_token_sequence: u64,
    pub(crate) runtime: Option<R>,
    /// SI2: `icmpEchoReply` (shared_network_backend.go:82-84), `None` unless
    /// `SharedPacketRewriteConfig.ICMPEchoReply` loaded it.
    pub(crate) icmp_echo_reply: Option<Box<dyn IcmpPrograms>>,
}

/// A closed runtime's control writes fail like `updateControl` on `runtime == nil`.
struct ClosedWriter;

impl SharedControlWriter for ClosedWriter {
    fn write_control(&mut self, _: &SharedControl) -> Result<(), KernelError> {
        Err(KernelError::errno(libc::EBADF))
    }
}

impl<R: SharedLoadedRuntime> SharedRewriteBackend<R> {
    fn new(control: SharedControl, map_capacity: SharedMapCapacity, runtime: R) -> Self {
        let wake = std::sync::Arc::new(crate::shared_backend_ops::FlowWake::default());
        Self {
            state: SharedBackendState::new(control, map_capacity.proxy),
            policy: SharedPolicyState::default(),
            bypass: DualStackCidrPrefixes::default(),
            map_capacity,
            sweeps: Default::default(),
            book: crate::shared_backend_ops::new_flow_book(map_capacity.proxy, &wake),
            wake,
            reply_token_sequence: 0,
            runtime: Some(runtime),
            icmp_echo_reply: None,
        }
    }

    /// The test constructor of a prepared backend over `runtime` (control as prepared).
    #[cfg(test)]
    pub(crate) fn for_tests(control: SharedControl, map_capacity: SharedMapCapacity, runtime: R) -> Self {
        Self::new(control, map_capacity, runtime)
    }

    /// The loaded runtime, `None` once closed.
    pub fn runtime(&mut self) -> Option<&mut R> {
        self.runtime.as_mut()
    }

    fn split(&mut self) -> (&mut SharedBackendState, &SharedPolicyState, Option<&mut R>) {
        (&mut self.state, &self.policy, self.runtime.as_mut())
    }

    fn update_policy_flags(&mut self) -> Result<(), TcError> {
        let (state, policy, runtime) = self.split();
        match runtime {
            Some(r) => state.update_policy_flags(r.control(), policy),
            None => state.update_policy_flags(&mut ClosedWriter, policy),
        }
    }

    /// shared_network_policy_runtime.go:14-51 `initializeSourceCIDRPolicy`.
    fn initialize_source_cidr(
        &mut self,
        include: &DualStackCidrPrefixes,
        exclude: &DualStackCidrPrefixes,
        lpm: LpmCheck<'_>,
    ) -> Result<(), TcError> {
        let (scope, n) = source_cidr_lpm_check((&include.ipv4, &include.ipv6), (&exclude.ipv4, &exclude.ipv6));
        lpm(scope, n).map_err(|e| TcError::new(TcErrorKind::LpmRefused, e))?;
        let runtime = self.runtime.as_mut().ok_or_else(TcError::closed)?;
        for (is_include, next, name) in
            [(true, include, "include source CIDR"), (false, exclude, "exclude source CIDR")]
        {
            let (v4, v6) = runtime.source_cidr(is_include);
            replace_dual_stack_cidr_policy(v4, v6, &DualStackCidrPrefixes::default(), next, "shared-network ", name)
                .map_err(crate::policy::policy_error)?;
        }
        self.policy.include_source_ipv4 = include.ipv4.clone();
        self.policy.include_source_ipv6 = include.ipv6.clone();
        self.policy.exclude_source_ipv4 = exclude.ipv4.clone();
        self.policy.exclude_source_ipv6 = exclude.ipv6.clone();
        self.update_policy_flags()
    }

    /// shared_network_policy_runtime.go:53-75 `initializeSourceMACPolicy`.
    fn initialize_source_mac(&mut self, include: &[MacAddress], exclude: &[MacAddress]) -> Result<(), TcError> {
        check_source_mac_capacity(include, exclude).map_err(TcError::invalid)?;
        let runtime = self.runtime.as_mut().ok_or_else(TcError::closed)?;
        for (is_include, addresses, context) in
            [(true, include, POPULATE_INCLUDE_MAC_CAUSE), (false, exclude, POPULATE_EXCLUDE_MAC_CAUSE)]
        {
            runtime.source_macs(is_include, addresses).map_err(|e| TcError::kernel(e).cause(context))?;
        }
        self.policy.include_source_mac = include.to_vec();
        self.policy.exclude_source_mac = exclude.to_vec();
        self.update_policy_flags()
    }

    /// BL13/BL14 (host: BL15): move the bypass tries or the host maps from the record to `next`,
    /// then publish the flags of the new record, putting everything back when that fails.
    fn replace_policy(&mut self, host: bool, next: DualStackCidrPrefixes) -> Result<bool, TcError> {
        self.state.require_usable()?;
        let names = if host { &HOST_NAMES } else { &BYPASS_NAMES };
        let Self { state, policy, bypass, runtime, .. } = self;
        let runtime = runtime.as_mut().ok_or_else(TcError::closed)?;
        let old = if host {
            DualStackCidrPrefixes { ipv4: policy.host_ipv4.clone(), ipv6: policy.host_ipv6.clone() }
        } else {
            bypass.clone()
        };
        let changed = {
            let (v4, v6) = runtime.policy_tries(host);
            match replace_dual_stack_cidr_policy(v4, v6, &old, &next, "shared-network ", names.policy) {
                Ok(changed) => changed,
                Err(e) if e.rollback_failed => {
                    return Err(state.invalidate(runtime.control(), names.operation, crate::policy::policy_error(e)))
                }
                Err(e) => return Err(crate::policy::policy_error(e)),
            }
        };
        let old_policy = policy.clone();
        let old_flags = state.control().flags;
        if host {
            policy.host_ipv4 = next.ipv4.clone();
            policy.host_ipv6 = next.ipv6.clone();
        } else {
            *bypass = next.clone();
            policy.bypass_ipv4_count = next.ipv4.len();
            policy.bypass_ipv6_count = next.ipv6.len();
        }
        if let Err(err) = state.update_policy_flags(runtime.control(), policy) {
            *policy = old_policy;
            if !host {
                *bypass = old.clone();
            }
            state.restore_flags(old_flags);
            let (v4, v6) = runtime.policy_tries(host);
            if let Err(rb) = replace_dual_stack_cidr_policy(v4, v6, &next, &old, "shared-network ", names.rollback) {
                let rb = crate::policy::policy_error(rb).cause(names.rollback_cause);
                let cause = join([Some(err), Some(rb)]).expect("present");
                return Err(state.invalidate(runtime.control(), names.operation, cause));
            }
            return Err(err);
        }
        Ok(changed)
    }

    /// BL13: shared_network_policy_runtime.go:160-168 `UpdateDestinationDecisions`.
    pub fn update_destination_decisions(
        &mut self,
        decisions: &[core_ebpf_config::policy::CidrDecision],
        lpm: LpmCheck<'_>,
    ) -> Result<bool, TcError> {
        let next = core_ebpf_config::policy::compile_destination_pass_decisions(decisions)
            .map_err(|e| TcError::invalid(e.0))?;
        crate::shared_network_policy::check_bypass_cidr(&next.ipv4, &next.ipv6, |s, n| lpm(s, n)).map_err(|e| {
            if e.ends_with("exceeds eBPF map capacity") {
                TcError::invalid(e)
            } else {
                TcError::new(TcErrorKind::LpmRefused, e)
            }
        })?;
        self.replace_policy(false, next)
    }

    /// BL15: shared_network_policy_runtime.go:180-234 `UpdateHostAddresses`.
    pub fn update_host_addresses(&mut self, addresses: &[std::net::IpAddr]) -> Result<(), TcError> {
        let (ipv4, ipv6) = crate::shared_network_policy::host_prefixes(addresses).map_err(TcError::invalid)?;
        self.replace_policy(true, DualStackCidrPrefixes { ipv4, ipv6 }).map(drop)
    }

    /// BL16: shared_network_policy_runtime.go:170-178 `BypassCIDRCount`.
    pub fn bypass_cidr_count(&self) -> (usize, usize) {
        (self.policy.bypass_ipv4_count, self.policy.bypass_ipv6_count)
    }

    /// shared_network_backend.go:371-387 `Enable`.
    pub fn enable(&mut self) -> Result<(), TcError> {
        let (state, _, runtime) = self.split();
        match runtime {
            Some(r) => state.enable(r.control()),
            None => state.enable(&mut ClosedWriter),
        }
    }

    /// shared_network_backend.go:407-423 `Disable`.
    pub fn disable(&mut self) -> Result<(), TcError> {
        let (state, _, runtime) = self.split();
        match runtime {
            Some(r) => state.disable(r.control()),
            None => state.disable(&mut ClosedWriter),
        }
    }

    /// BL12: shared_network_backend.go:505-551 `Close`.
    pub fn close(&mut self) -> Result<(), TcError> {
        let Some(mut runtime) = self.runtime.take() else { return Ok(()) };
        self.state.close(runtime.control());
        drop(runtime);
        // SI4: shared_network_backend.go:521-522 `closeErr = E.Errors(closeErr,
        // b.icmpEchoReply.Close()); b.icmpEchoReply = nil` (the runtime's own close reports nothing
        // here, BL12)
        let icmp_err = self.icmp_echo_reply.take().and_then(|b| b.close().err());
        self.policy = SharedPolicyState::default();
        self.bypass = DualStackCidrPrefixes::default();
        // BO8: shared_network_backend.go:536-549 (the flow records, release queue, usage mark and
        // both scans start over)
        self.book = crate::shared_backend_ops::new_flow_book(self.map_capacity.proxy, &self.wake);
        self.sweeps = Default::default();
        icmp_err.map_or(Ok(()), Err)
    }

    /// BL12: `IngressProgramFD` (shared_network_backend.go:425-435).
    pub fn ingress_program_fd(&self) -> i32 {
        self.runtime.as_ref().map_or(-1, |r| r.program_fd(true))
    }

    /// BL12: `EgressProgramFD` (shared_network_backend.go:449-459).
    pub fn egress_program_fd(&self) -> i32 {
        self.runtime.as_ref().map_or(-1, |r| r.program_fd(false))
    }

    pub fn is_closed(&self) -> bool {
        self.runtime.is_none()
    }

    pub fn requires_rebuild(&self) -> bool {
        self.state.requires_rebuild()
    }
}

/// SI1/SI2/SI5: the responder's calls, for any runtime (the plane's handle reads them too).
impl<R> SharedRewriteBackend<R> {
    /// SI1/SI2: `ICMPEchoReplyEnabled` (shared_network_backend.go:578-585).
    pub fn icmp_echo_reply_enabled(&self) -> bool {
        self.icmp_echo_reply.is_some()
    }

    /// SI1/SI2: `ICMPEchoSharedReplyProgramFD(framing)` (shared_network_backend.go:587-595): the
    /// responder's, `-1` without it (icmp_echo_reply_backend.go:187-196 on a nil receiver).
    pub fn icmp_echo_shared_reply_program_fd(&self, framing: LinkFraming) -> i32 {
        self.icmp_echo_reply.as_ref().map_or(-1, |b| b.shared_reply_program_fd(framing))
    }

    /// SI5: shared_network_backend.go:615-630 (`ICMPEchoReplyCount` = `STAT_REPLY`, ...): the
    /// responder's counter, `errBackendClosed` without it (icmp_echo_reply_backend.go:225-228).
    pub fn icmp_echo_stat(&self, index: u32) -> Result<u64, TcError> {
        self.icmp_echo_reply.as_ref().ok_or_else(TcError::closed)?.stat(index)
    }
}

/// BL8/BL9: shared_network_backend.go:88-246 `PrepareSharedPacketRewrite` over `loader`.
/// `memlock` is `raiseMemlockLimit` (its error kept for BL6), `explain` `explainBPFPermissionError`,
/// `icmp` `PrepareICMPEchoReply` (called only for `ICMPEchoReply`, SI2).
pub fn prepare_shared_packet_rewrite<L: SharedRuntimeLoader>(
    config: &SharedRewriteConfig,
    loader: &mut L,
    lpm: LpmCheck<'_>,
    memlock: impl FnOnce() -> Option<io::Error>,
    explain: impl FnOnce(TcError, Option<&io::Error>) -> TcError,
    icmp: impl FnOnce(&IcmpPrepareInputs) -> Result<Box<dyn IcmpPrograms>, TcError>,
) -> Result<SharedRewriteBackend<L::Runtime>, TcError> {
    let control = prepare_control(&config.prepare_config())?;
    let memlock_err = memlock();
    let policy = &config.policy;
    let inputs = SharedMapInputs::new(config.map_capacity, policy);
    let runtime = loader.load(&inputs).map_err(|f| prepare_load_error(f, memlock_err.as_ref(), explain))?;
    let mut backend = SharedRewriteBackend::new(control, config.map_capacity, runtime);
    match populate(&mut backend, config, lpm, icmp) {
        Ok(()) => Ok(backend),
        Err(e) => {
            // BL9: `_ = backend.Close()`
            let _ = backend.close();
            Err(e)
        }
    }
}

/// BL8: shared_network_backend.go:210-245, the steps after the first control (SI2: 236-245).
fn populate<R: SharedLoadedRuntime>(
    backend: &mut SharedRewriteBackend<R>,
    config: &SharedRewriteConfig,
    lpm: LpmCheck<'_>,
    icmp: impl FnOnce(&IcmpPrepareInputs) -> Result<Box<dyn IcmpPrograms>, TcError>,
) -> Result<(), TcError> {
    let policy = &config.policy;
    backend.initialize_source_cidr(&policy.include_source, &policy.exclude_source, lpm)?;
    backend.initialize_source_mac(&policy.include_source_mac, &policy.exclude_source_mac)?;
    {
        let runtime = backend.runtime.as_mut().ok_or_else(TcError::closed)?;
        populate_compiled_policy_maps(runtime.policy_targets(), SHARED_POLICY_SCOPE, policy, lpm)?;
    }
    backend.bypass = policy.shared_initial_bypass.clone();
    backend.policy.bypass_ipv4_count = backend.bypass.ipv4.len();
    backend.policy.bypass_ipv6_count = backend.bypass.ipv6.len();
    {
        let (state, policy_state, runtime) = backend.split();
        let runtime = runtime.ok_or_else(TcError::closed)?;
        state.initialize_policy(runtime.control(), policy_state)?;
    }
    // SI2/SI3: shared_network_backend.go:236-245 (an error closes the backend in the caller, BL9)
    if config.icmp_echo_reply {
        let inputs =
            IcmpPrepareInputs::for_shared(config.redirect_ipv4.is_some(), config.redirect_ipv6.is_some(), policy);
        backend.icmp_echo_reply = Some(icmp(&inputs)?);
    }
    Ok(())
}

// ---- production: the runtime over aya ----

/// `struct shared_control` as a map value: 40 bytes, no padding (size asserted in core-ebpf-abi).
#[repr(transparent)]
#[derive(Clone, Copy, Default)]
pub struct SharedControlRaw(pub SharedControl);
// SAFETY: #[repr(C)] of u32/u16/u8 and byte arrays laid out without implicit padding (40 bytes,
// asserted in core-ebpf-abi); every bit pattern is valid.
unsafe impl Plain for SharedControlRaw {}

/// `updateMap(control_map_fd, 0, &control)`: the bare errno (map.go:98-104).
pub struct FdSharedControl(pub MapFd);

impl SharedControlWriter for FdSharedControl {
    fn write_control(&mut self, control: &SharedControl) -> Result<(), KernelError> {
        self.0.update(&0u32, &SharedControlRaw(*control), 0).map_err(|e| KernelError::errno(e.0))
    }
}

/// BL5: `runtimeState` over aya: one descriptor per planned map and the loaded classifiers.
pub struct AyaSharedRuntime {
    maps: BTreeMap<String, OwnedFd>,
    programs: Option<ProgramSet>,
    control: FdSharedControl,
    include_source: [FdPrefixSet; 2],
    exclude_source: [FdPrefixSet; 2],
    macs: FdPolicyMaps,
    targets: FdPolicyMaps,
    bypass: [FdPrefixSet; 2],
    host: [FdPrefixSet; 2],
    /// BO1: `shared_flow_by_token` / `shared_flow_by_original` by fd.
    flows: crate::shared_backend_ops::FdSharedFlowMaps,
    /// SH4: `runtimeState.mapMetadata` (shared_network_backend.go:287, 355).
    metadata: BTreeMap<String, MapMetadata>,
}

fn need(maps: &BTreeMap<String, OwnedFd>, name: &str) -> Result<MapFd, TcError> {
    let fd = maps.get(name).ok_or_else(|| TcError::invalid(format!("eBPF object is missing map {name}")))?;
    Ok(MapFd::from_owned(dup(fd.as_fd(), name)?))
}

fn optional(maps: &BTreeMap<String, OwnedFd>, name: &str) -> Result<Option<MapFd>, TcError> {
    maps.get(name).map(|fd| dup(fd.as_fd(), name).map(MapFd::from_owned)).transpose()
}

/// BL11: shared_network_backend.go:218-224 as [`FdPolicyMaps`]: only the shared force, port and
/// bypass slots are set; `max_entries` is the planned capacity (`MaxEntries()` of what was created).
pub fn shared_policy_targets(
    maps: &BTreeMap<String, OwnedFd>,
    planned: &BTreeMap<String, MapOverride>,
) -> Result<FdPolicyMaps, TcError> {
    let mut targets = FdPolicyMaps { uid: None, ports: [None, None], cidrs: Default::default(), macs: [None, None] };
    let port = PORT_TARGETS.iter().position(|(m, _)| *m == TcPortMap::Shared).expect("shared port target");
    targets.ports[port] = optional(maps, "shared_bypass_port")?;
    for (map, name) in [
        (TcCidrMap::SharedForce4, "shared_force4"),
        (TcCidrMap::SharedForce6, "shared_force6"),
        (TcCidrMap::SharedBypass4, SHARED_BYPASS_MAPS[0].0),
        (TcCidrMap::SharedBypass6, SHARED_BYPASS_MAPS[1].0),
    ] {
        let i = CIDR_TARGETS.iter().position(|(m, _)| *m == map).expect("cidr target");
        if let Some(fd) = optional(maps, name)? {
            let max_entries = planned.get(name).map_or(0, |o| o.max_entries);
            targets.cidrs[i] = Some(FdPrefixSet { fd, max_entries });
        }
    }
    Ok(targets)
}

impl AyaSharedRuntime {
    /// BL5: the backend's maps from the loaded ones (shared_network_backend.go:310-324).
    pub(crate) fn from_maps(
        maps: BTreeMap<String, OwnedFd>,
        planned: &BTreeMap<String, MapOverride>,
        programs: Option<ProgramSet>,
    ) -> Result<Self, TcError> {
        for name in SHARED_RUNTIME_MAPS {
            if !maps.contains_key(name) {
                return Err(TcError::invalid(format!("eBPF object is missing map {name}")));
            }
        }
        let s = MAX_SHARED_SOURCE_CIDR_POLICY_ENTRIES;
        let trie =
            |n: &str| -> Result<FdPrefixSet, TcError> { Ok(FdPrefixSet { fd: need(&maps, n)?, max_entries: s }) };
        let include_source = [trie("shared_include_source_ipv4")?, trie("shared_include_source_ipv6")?];
        let exclude_source = [trie("shared_exclude_source_ipv4")?, trie("shared_exclude_source_ipv6")?];
        let mut macs = FdPolicyMaps { uid: None, ports: [None, None], cidrs: Default::default(), macs: [None, None] };
        for (which, name) in
            [(TcMacMap::Include, "shared_include_source_mac"), (TcMacMap::Exclude, "shared_exclude_source_mac")]
        {
            let i = MAC_TARGETS.iter().position(|(m, _)| *m == which).expect("mac target");
            macs.macs[i] = Some(need(&maps, name)?);
        }
        let targets = shared_policy_targets(&maps, planned)?;
        let control = FdSharedControl(need(&maps, "shared_control")?);
        let d = MAX_DESTINATION_CIDR_POLICY_ENTRIES;
        let set = |n: &str, max_entries: u32| -> Result<FdPrefixSet, TcError> {
            Ok(FdPrefixSet { fd: need(&maps, n)?, max_entries })
        };
        let bypass = [set(SHARED_BYPASS_MAPS[0].0, d)?, set(SHARED_BYPASS_MAPS[1].0, d)?];
        let h = MAX_HOST_ADDRESS_POLICY_ENTRIES;
        let host = [set("shared_host_ipv4", h)?, set("shared_host_ipv6", h)?];
        let flows = crate::shared_backend_ops::FdSharedFlowMaps {
            token: need(&maps, "shared_flow_by_token")?,
            original: need(&maps, "shared_flow_by_original")?,
        };
        Ok(Self {
            maps,
            programs,
            control,
            include_source,
            exclude_source,
            macs,
            targets,
            bypass,
            host,
            flows,
            metadata: BTreeMap::new(),
        })
    }

    /// SH4: `runtimeState.mapMetadata = mapMetadataFromOverrides(overrides)` plus the fallback
    /// bypass tries' (shared_network_backend.go:287, 355).
    pub(crate) fn with_map_metadata(mut self, metadata: BTreeMap<String, MapMetadata>) -> Self {
        self.metadata = metadata;
        self
    }

    /// A new descriptor of the map `name` (`runtimeState.maps[name]`).
    pub fn map_fd(&self, name: &str) -> Option<Result<MapFd, TcError>> {
        self.maps.get(name).map(|fd| dup(fd.as_fd(), name).map(MapFd::from_owned))
    }

    /// The C names of the runtime's maps.
    pub fn map_names(&self) -> impl Iterator<Item = &str> {
        self.maps.keys().map(String::as_str)
    }
}

/// BL10: `populateSharedNetworkMACPolicy` over a MAC map descriptor.
pub fn populate_shared_mac_policy(fd: &MapFd, addresses: &[MacAddress]) -> Result<(), String> {
    if addresses.is_empty() {
        return Ok(());
    }
    let keys: Vec<[u8; 8]> = addresses.iter().map(mac_key).collect();
    let values = vec![1u8; keys.len()];
    let support = &SOURCE_MAC_UPDATE_BATCH_SUPPORT;
    update_map_batch(Some(fd), &keys, &values, 0, support).1.map_err(|e| batch_update_error(e, support))
}

impl crate::shared_backend_ops::SharedFlowRuntime for AyaSharedRuntime {
    type Maps = crate::shared_backend_ops::FdSharedFlowMaps;
    fn flow_maps(&mut self) -> &mut Self::Maps {
        &mut self.flows
    }
    /// JB4: shared_network_flow.go:544-566 over `shared_stats`.
    fn shared_stat(&mut self, index: u32) -> Result<u64, TcError> {
        let fd = match self.map_fd("shared_stats") {
            None => return Err(TcError::closed().with_errno(Some(libc::EBADF))),
            Some(fd) => fd?,
        };
        read_shared_stat(fd.raw(), index)
    }
}

/// JB4: one per-CPU element of `shared_stats` summed over the possible CPUs (Go uint64 wraps).
fn read_shared_stat(fd: std::os::fd::RawFd, index: u32) -> Result<u64, TcError> {
    // SAFETY: the fd stays open for the borrow (the duplicate the caller holds).
    let owned = unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) }
        .try_clone_to_owned()
        .map_err(|e| TcError::kernel(e.to_string()))?;
    let data = aya::maps::MapData::from_fd(owned).map_err(|e| TcError::kernel(e.to_string()))?;
    let array = aya::maps::PerCpuArray::<_, u64>::try_from(aya::maps::Map::PerCpuArray(data))
        .map_err(|e| TcError::kernel(e.to_string()))?;
    let values = array.get(&index, 0).map_err(|e| TcError::kernel(e.to_string()))?;
    Ok(crate::shared_flow_sweep::stat_total(&values))
}

impl SharedLoadedRuntime for AyaSharedRuntime {
    fn control(&mut self) -> &mut dyn SharedControlWriter {
        &mut self.control
    }
    fn source_cidr(&mut self, include: bool) -> (&mut dyn PrefixSetMap, &mut dyn PrefixSetMap) {
        let [v4, v6] = if include { &mut self.include_source } else { &mut self.exclude_source };
        (v4, v6)
    }
    fn source_macs(&mut self, include: bool, addresses: &[MacAddress]) -> Result<(), String> {
        let which = if include { TcMacMap::Include } else { TcMacMap::Exclude };
        let i = MAC_TARGETS.iter().position(|(m, _)| *m == which).expect("mac target");
        let fd = self.macs.macs[i].as_ref().expect("set by from_maps");
        populate_shared_mac_policy(fd, addresses)
    }
    fn policy_targets(&mut self) -> &mut dyn PolicyPopulateMaps {
        &mut self.targets
    }
    fn policy_tries(&mut self, host: bool) -> (&mut dyn PrefixSetMap, &mut dyn PrefixSetMap) {
        let [v4, v6] = if host { &mut self.host } else { &mut self.bypass };
        (v4, v6)
    }
    fn program_fd(&self, ingress: bool) -> i32 {
        use std::os::fd::AsRawFd;
        let kernel = SHARED_PROGRAMS[if ingress { 0 } else { 1 }].1;
        self.programs
            .as_ref()
            .and_then(|p| p.ebpf.program(kernel))
            .and_then(|p| p.fd().ok())
            .map_or(-1, |fd| fd.as_fd().as_raw_fd())
    }
}

/// BL1–BL5 over aya: one maps load (the fallback bypass tries included, divergence BL3), then the
/// classifiers with every map as replacement through pins in `pin_dir` (on bpffs).
pub struct AyaSharedLoader<'a> {
    pub object: &'a [u8],
    pub pin_dir: PathBuf,
}

/// BL1–BL5: one `prepareSharedNetworkRuntime` over `object`.
pub fn load_shared_runtime(
    object: &[u8],
    inputs: &SharedMapInputs,
    pin_dir: &Path,
) -> Result<AyaSharedRuntime, TcError> {
    let plan = shared_maps_plan(inputs);
    let ebpf = core_ebpf_loader::load(object, &plan, &[], pin_dir).map_err(|e| load_error(&e, "create eBPF maps"))?;
    let mut maps = BTreeMap::new();
    for (c_name, o) in &plan.maps {
        let m = ebpf.map(&o.name).ok_or_else(|| TcError::invalid(format!("eBPF object is missing map {c_name}")))?;
        maps.insert(c_name.clone(), dup(crate::aya_load::map_data(m).fd().as_fd(), c_name)?);
    }
    drop(ebpf);
    let programs = load_program_set(object, &shared_programs_plan(inputs), &maps, pin_dir, &SHARED_PROGRAMS)?;
    // SH4: the metadata of what loaded (divergence BL3: the fallback bypass tries always load)
    Ok(AyaSharedRuntime::from_maps(maps, &plan.maps, Some(programs))?.with_map_metadata(shared_map_metadata(inputs)))
}

/// SH1/SH4: runtime_resources.go:118 `add(b.runtime.programs, b.runtime.maps,
/// b.runtime.mapMetadata)`: the two loaded classifiers' infos and every map's by C name.
impl crate::owner_resources::RuntimeInfos for AyaSharedRuntime {
    fn runtime_infos(&self) -> crate::owner_resources::OwnerInfos {
        use crate::runtime_resources_prod::{map_info_by_fd, program_info_by_fd};
        let mut infos = crate::owner_resources::OwnerInfos::default();
        if let Some(set) = &self.programs {
            for (_, kernel) in SHARED_PROGRAMS {
                if let Some(fd) = set.ebpf.program(kernel).and_then(|p| p.fd().ok()) {
                    infos.programs.push(program_info_by_fd(fd.as_fd()));
                }
            }
        }
        infos.maps = self.maps.iter().map(|(n, fd)| (n.clone(), map_info_by_fd(fd.as_fd()))).collect();
        infos
    }
    fn map_metadata(&self) -> BTreeMap<String, MapMetadata> {
        self.metadata.clone()
    }
}

impl SharedRuntimeLoader for AyaSharedLoader<'_> {
    type Runtime = AyaSharedRuntime;
    fn load(&mut self, inputs: &SharedMapInputs) -> Result<AyaSharedRuntime, SharedLoadFailure> {
        load_shared_runtime(self.object, inputs, &self.pin_dir).map_err(SharedLoadFailure::from)
    }
}

mod embedded {
    include!(concat!(env!("OUT_DIR"), "/shared_network_object.rs"));
}

/// BL7: the shared-network object built into this binary, `None` without it.
pub fn built_in_shared_network_object() -> Option<&'static [u8]> {
    embedded::shared_network()
}

/// Test support (no upstream counterpart; sing-ebpf's privileged tests load the object `go
/// generate` built): the shared-network object a privileged (`KITE_EBPF_PRIV=1`) test loads, so it
/// runs instead of skipping in a build without `CORE_EBPF_TC_OBJ_DIR` (the core-ebpf-privileged-tc
/// job). The built-in object when there is one, else the loader fixture of the same object (kept
/// with tools/bpf-golden.sha256), 8-byte aligned as the embedded one.
#[cfg(test)]
pub(crate) fn privileged_shared_network_object() -> &'static [u8] {
    #[repr(C, align(8))]
    struct Aligned<B: ?Sized>(B);
    static FIXTURE: &Aligned<[u8]> = &Aligned(*include_bytes!("../../loader/tests/fixtures/shared_network.o"));
    built_in_shared_network_object().unwrap_or(&FIXTURE.0)
}

/// Test support (no upstream counterpart): where [`privileged_shared_network_object`] comes from,
/// for the CI log of the privileged jobs — the object CI built (embedded from
/// `CORE_EBPF_TC_OBJ_DIR`, in core-ebpf-privileged-tc the downloaded bpf-objects artifact) or the
/// loader fixture (a build without that directory, e.g. the privileged-tc job run on its own).
#[cfg(test)]
pub(crate) fn privileged_shared_network_object_source() -> &'static str {
    if built_in_shared_network_object().is_some() {
        "built object (CORE_EBPF_TC_OBJ_DIR)"
    } else {
        "loader fixture (loader/tests/fixtures/shared_network.o)"
    }
}

/// BL7/BL8 in production: the built-in object (refused without it), a replacement pin directory
/// for this load only, the memlock raise and the permission explanation of the TC prepare; for
/// `ICMPEchoReply` the built-in ICMP echo-reply object (SI8).
pub fn prepare_shared_packet_rewrite_prod(
    config: &SharedRewriteConfig,
    object: Option<&[u8]>,
    lpm: LpmCheck<'_>,
    pin_dir: &dyn Fn() -> Result<crate::pin_dir::ReplacementPinDir, TcError>,
) -> Result<SharedRewriteBackend<AyaSharedRuntime>, TcError> {
    prepare_shared_packet_rewrite_with_objects(
        config,
        object,
        crate::prepare_prod::built_in_icmp_echo_reply_object(),
        lpm,
        pin_dir,
    )
}

/// [`prepare_shared_packet_rewrite_prod`] over the given objects (SI8).
pub(crate) fn prepare_shared_packet_rewrite_with_objects(
    config: &SharedRewriteConfig,
    object: Option<&[u8]>,
    icmp_object: Option<&[u8]>,
    lpm: LpmCheck<'_>,
    pin_dir: &dyn Fn() -> Result<crate::pin_dir::ReplacementPinDir, TcError>,
) -> Result<SharedRewriteBackend<AyaSharedRuntime>, TcError> {
    // the checks come first, as in Go, so a bad config is reported before a missing object
    prepare_control(&config.prepare_config())?;
    let Some(object) = object else { return Err(TcError::invalid(SHARED_OBJECT_UNAVAILABLE)) };
    // SI8 (decision): refused before any load
    if config.icmp_echo_reply && icmp_object.is_none() {
        return Err(TcError::invalid(SHARED_ICMP_ECHO_REPLY_UNAVAILABLE));
    }
    let dir = pin_dir()?;
    let mut loader = AyaSharedLoader { object, pin_dir: dir.path().to_path_buf() };
    let icmp = |inputs: &IcmpPrepareInputs| -> Result<Box<dyn IcmpPrograms>, TcError> {
        let object = icmp_object.ok_or_else(|| TcError::invalid(SHARED_ICMP_ECHO_REPLY_UNAVAILABLE))?;
        crate::prepare_prod::with_replacement_pin_dir(pin_dir, |path| {
            let mut loader = AyaIcmpLoader { object, pin_dir: path.to_path_buf() };
            prepare_icmp_echo_reply(inputs, &mut loader, lpm).map(|b| Box::new(b) as Box<dyn IcmpPrograms>)
        })
    };
    let result = prepare_shared_packet_rewrite(
        config,
        &mut loader,
        lpm,
        || core_ebpf_selfbypass::bpf_permission::raise_memlock_limit().err(),
        crate::bpf_permission::explain_tc_bpf_permission_error,
        icmp,
    );
    drop(dir);
    result
}

#[cfg(test)]
#[path = "shared_backend_prod_tests.rs"]
mod tests;
