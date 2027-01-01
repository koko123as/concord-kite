//! `commonEBPF.PrepareTC` in production (B2d wiring, docs/next-gaps/06 W1, W2, N2, N3): sing-ebpf
//! @57b271b `internal/core/access.go::PrepareTCWithSelfBypass` (59-78) around
//! `internal/core/tc.go::prepareTC` (246-479): the config checks ([`crate::config::prepare_tc`]),
//! the object load ([`crate::load::load_tc_resources`] over [`crate::aya_load::AyaTcLoader`]) with a
//! private bpffs directory held for that load only ([`crate::pin_dir::ReplacementPinDir`],
//! loader.go:423-447 replaces by fd and never pins), then [`crate::backend::TcBackend::assemble`]
//! with the compiled-policy populate.
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | W1 | with a self-bypass: its prepared map (an error is returned as is), the storage selection only for the local path; after a successful prepare, `ActivateStorage` when the backend uses the storage, else `setStorageFallback(reason)` | access.go:59-78 |
//! | W2 | every load holds its own replacement pin directory, handed to the loader as `pin_dir` and removed when the load returns, success or not; a directory that cannot be made fails the load with its error | loader.go:423-447; pin_dir.rs P1–P5 |
//! | N2 | `fakeip_icmp: reply` loads the ICMP echo-reply responder after the backend is assembled (`PrepareICMPEchoReply` over its own replacement pin directory, family flags `EnableIPv4` / `EnableLocalIPv6` / `EnableSharedIPv6`, the TC policy) and the backend keeps it; its error closes the backend and is joined with Close's; a build without `icmp_echo_reply.o` refuses `reply` before any load | tc.go:480-487; icmp_echo_reply_backend.go:102-142 (the missing-object refusal: decision, docs/next-gaps/06 N2) |
//! | N3 | without TC objects in the binary the prepare fails | (decision, docs/next-gaps/06 N3) |
//! | W3 | the memlock limit is raised before the load (tc.go:298) and its error explains an EPERM of the load's final error (`explainBPFPermissionError(err, memlockErr)`, [`crate::bpf_permission`] E1–E5) | tc.go:298, 365-371 |
//! | W4 | the load's selections, its rejections included (`rejectBackend`, the optional `sk_lookup` one of tc.go:595), are the backend's `selections` ([`crate::load`] L10) | tc.go:356-371, 415, 595 |

use std::os::fd::BorrowedFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use core_ebpf_loader::plan::TcMapInputs;

use crate::aya_later::AyaLaterLoads;
use crate::aya_load::AyaTcLoader;
use crate::backend::TcBackend;
use crate::config::prepare_tc;
use crate::error::join;
use crate::icmp_echo_reply::IcmpPrepareInputs;
use crate::icmp_echo_reply_prod::{prepare_icmp_echo_reply, AyaIcmpLoader};
use crate::load::{load_tc_resources, TcLoadInputs, TcLoadOutcome};
use crate::pin_dir::ReplacementPinDir;
use crate::populate::{populate_compiled_policy_maps, TC_POLICY_SCOPE};
use crate::prepare::{current_netns_cookie, prepare_tc_netns_filter, TcProgramInputs};
use crate::tc_start::TcStartConfig;
use crate::TcError;

/// N2: the refusal of `fakeip_icmp: reply` by a build without the ICMP echo-reply object.
pub const ICMP_ECHO_REPLY_UNAVAILABLE: &str = "TC eBPF ICMP echo reply is not available in this build";
/// N3: no TC objects in this binary.
pub const TC_OBJECTS_UNAVAILABLE: &str = "TC eBPF objects are not built into this binary";

/// The TC objects the loader rewrites (`BPFGen.LoadTC` / `LoadTCStorage`).
#[derive(Clone, Copy, Debug)]
pub struct TcObjectBytes<'a> {
    pub tc: &'a [u8],
    pub tc_storage: Option<&'a [u8]>,
    /// `BPFGen.LoadPrivateLookup` (tc.go:1385): the loader's later loads read it
    /// (`AyaTcLoader::later_loads` = `Some(AyaLaterLoads::new(private_lookup))`, B7K K2).
    pub private_lookup: Option<&'a [u8]>,
    /// N2: `BPFGen.LoadICMPEchoReply` (icmp_echo_reply_backend.go:82, 92), loaded only for
    /// `fakeip_icmp: reply` (tc.go:480-487); `None` for a build without it.
    pub icmp_echo_reply: Option<&'a [u8]>,
}

mod embedded {
    use super::TcObjectBytes;
    include!(concat!(env!("OUT_DIR"), "/tc_objects.rs"));
}

mod embedded_icmp {
    include!(concat!(env!("OUT_DIR"), "/icmp_echo_reply_object.rs"));
}

/// N2: the ICMP echo-reply object built into this binary (ebpf-progs `icmp_echo_reply`, embedded
/// by build.rs when `CORE_EBPF_TC_OBJ_DIR` holds `icmp_echo_reply.o`); the TC and the shared
/// packet-rewrite backends load it for `fakeip_icmp: reply`.
pub fn built_in_icmp_echo_reply_object() -> Option<&'static [u8]> {
    embedded_icmp::icmp_echo_reply()
}

mod embedded_cgroup {
    include!(concat!(env!("OUT_DIR"), "/cgroup_objects.rs"));
}

/// A3 CO: the cgroup object variant built into this binary (`cgroup`, `cgroup_tgid`, …, from
/// ebpf-progs, embedded by build.rs from `CORE_EBPF_TC_OBJ_DIR` when it holds all eight). This is
/// the production [`crate::cgroup_aya::CgroupObjects`]; `None` for a variant not embedded.
pub fn built_in_cgroup_object(variant: &str) -> Option<&'static [u8]> {
    embedded_cgroup::built_in(variant)
}

/// N3: the TC objects built into this binary (`tc`, `tc_storage`, `private_lookup` from
/// ebpf-progs, embedded by build.rs from `CORE_EBPF_TC_OBJ_DIR`). `None` for a build without them,
/// whose production TC start fails at PrepareTC with [`TC_OBJECTS_UNAVAILABLE`].
pub fn built_in_tc_objects() -> Option<TcObjectBytes<'static>> {
    embedded::built_in().map(|o| TcObjectBytes { icmp_echo_reply: built_in_icmp_echo_reply_object(), ..o })
}

/// B7K K1/K2: the production later loads, over the built-in private lookup object (tc.go:1385
/// `BPFGen.LoadPrivateLookup`) and pin directories under the bpffs root (K6).
pub fn later_loads(objects: &TcObjectBytes<'_>) -> AyaLaterLoads {
    AyaLaterLoads::new(objects.private_lookup.map(Arc::from))
}

/// The `*SelfBypass` calls `PrepareTCWithSelfBypass` makes.
pub trait SelfBypassTc {
    /// `PreparedMap()`
    fn prepared_map_fd(&self) -> std::io::Result<i32>;
    /// `beginStorageSelection()`
    fn begin_storage_selection(&self) -> Option<i32>;
    /// `ActivateStorage()`
    fn activate_storage(&self);
    /// `setStorageFallback(reason)` (an empty reason is ignored by the self-bypass)
    fn set_storage_fallback(&self, reason: &'static str);
}

impl SelfBypassTc for core_ebpf_selfbypass::SelfBypass {
    fn prepared_map_fd(&self) -> std::io::Result<i32> {
        core_ebpf_selfbypass::SelfBypass::prepared_map_fd(self)
    }
    fn begin_storage_selection(&self) -> Option<i32> {
        core_ebpf_selfbypass::SelfBypass::begin_storage_selection(self)
    }
    fn activate_storage(&self) {
        core_ebpf_selfbypass::SelfBypass::activate_storage(self)
    }
    fn set_storage_fallback(&self, reason: &'static str) {
        core_ebpf_selfbypass::SelfBypass::set_storage_fallback(self, reason)
    }
}

/// What a prepare reports about the self-bypass storage (`UsesSelfBypassStorage`,
/// `SelfBypassStorageFallbackReason`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StorageUse {
    pub uses_storage: bool,
    pub fallback: Option<&'static str>,
}

/// W1: access.go:59-78. `prepare(config, self_map_fd, self_storage_fd)` is `PrepareTC`.
pub fn prepare_tc_with_self_bypass<B>(
    config: &TcStartConfig,
    bypass: Option<&dyn SelfBypassTc>,
    prepare: impl FnOnce(&TcStartConfig, Option<i32>, Option<i32>) -> Result<(B, StorageUse), TcError>,
) -> Result<B, TcError> {
    let Some(bypass) = bypass else {
        return prepare(config, None, None).map(|(b, _)| b);
    };
    let sockets = bypass.prepared_map_fd().map_err(|e| TcError::kernel(e.to_string()))?;
    let storage = if config.tc.enable_local { bypass.begin_storage_selection() } else { None };
    let (backend, used) = prepare(config, Some(sockets), storage)?;
    if used.uses_storage {
        bypass.activate_storage();
    } else {
        bypass.set_storage_fallback(used.fallback.unwrap_or(""));
    }
    Ok(backend)
}

/// W2 (and W2a for `LoadPrivateLookup`, B7): run one object load with its own replacement pin
/// directory; the directory goes when `load` returns.
pub fn with_replacement_pin_dir<T>(
    create: impl FnOnce() -> Result<ReplacementPinDir, TcError>,
    load: impl FnOnce(&Path) -> Result<T, TcError>,
) -> Result<T, TcError> {
    let dir = create()?;
    let result = load(dir.path());
    drop(dir);
    result
}

/// The production probes and checks the prepare uses.
pub struct PrepareEnv<'a> {
    /// `probeTCNetnsCookie` (tc_netns.go:13-15)
    pub probe_netns_cookie: &'a dyn Fn() -> Result<(), String>,
    /// `probeRedirectPeer` (tc_redirect.go:16-18)
    pub probe_redirect_peer: &'a dyn Fn() -> bool,
    /// `checkLPMTriePolicyCompatibility`
    pub lpm: crate::LpmCheck<'a>,
    /// The replacement pin directory of one load.
    pub pin_dir: &'a dyn Fn() -> Result<ReplacementPinDir, TcError>,
}

fn helper(helper: core_ebpf_config::kernel_probe::BpfHelper) -> Result<(), String> {
    core_ebpf_probe::bpf::have_program_helper(core_ebpf_config::kernel_probe::BpfProgramType::SchedCls, helper)
        .map_err(|e| e.message)
}

/// The production [`PrepareEnv`] probes.
pub fn probe_netns_cookie() -> Result<(), String> {
    helper(core_ebpf_config::kernel_probe::BpfHelper::GetNetnsCookie)
}

/// tc_redirect.go:16-18
pub fn probe_redirect_peer() -> bool {
    helper(core_ebpf_config::kernel_probe::BpfHelper::RedirectPeer).is_ok()
}

fn map_inputs(config: &TcStartConfig, capacity: u32, self_map: bool, self_storage: bool) -> TcMapInputs {
    let p = &config.tc.policy;
    TcMapInputs {
        assignment_capacity: capacity,
        uid_entries: p.uid_entries.len(),
        include_source_ipv4: p.include_source.ipv4.len(),
        include_source_ipv6: p.include_source.ipv6.len(),
        exclude_source_ipv4: p.exclude_source.ipv4.len(),
        exclude_source_ipv6: p.exclude_source.ipv6.len(),
        include_source_mac: p.include_source_mac.len(),
        exclude_source_mac: p.exclude_source_mac.len(),
        local_bypass_ports: p.local_bypass_port_entries.len(),
        shared_bypass_ports: p.shared_bypass_port_entries.len(),
        local_force_ipv4: p.local_force.ipv4.len(),
        local_force_ipv6: p.local_force.ipv6.len(),
        shared_force_ipv4: p.shared_force.ipv4.len(),
        shared_force_ipv6: p.shared_force.ipv6.len(),
        enable_local: config.tc.enable_local,
        enable_udp: config.tc.path.enable_udp,
        shared_self_bypass: config.tc.enable_local && self_map,
        self_bypass_storage: self_storage,
    }
}

/// tc.go:246-479 `prepareTC` over aya, with the self-bypass fds `PrepareTCWithSelfBypass` passes.
pub fn prepare_tc_backend(
    config: &TcStartConfig,
    objects: Option<TcObjectBytes<'_>>,
    self_map: Option<i32>,
    self_storage: Option<i32>,
    env: &PrepareEnv<'_>,
) -> Result<(Arc<TcBackend>, StorageUse), TcError> {
    let netns = |enabled: bool, cookie: u64| {
        prepare_tc_netns_filter(enabled, cookie, env.probe_netns_cookie, current_netns_cookie)
    };
    let prepared = prepare_tc(&config.tc, &netns, env.lpm)?;
    let Some(objects) = objects else { return Err(TcError::invalid(TC_OBJECTS_UNAVAILABLE)) };
    // N2 (decision): upstream always has the object (bpf2go); a build without it refuses `reply`
    // before any load instead of failing after the TC load
    let icmp_object = match (config.icmp_echo_reply, objects.icmp_echo_reply) {
        (false, _) => None,
        (true, Some(object)) => Some(object),
        (true, None) => return Err(TcError::invalid(ICMP_ECHO_REPLY_UNAVAILABLE)),
    };
    // W3: tc.go:298 raiseMemlockLimit; its error only explains a later EPERM (tc.go:370)
    let memlock_err = core_ebpf_selfbypass::bpf_permission::raise_memlock_limit().err();
    let inputs = TcLoadInputs {
        programs: TcProgramInputs {
            enable_local: config.tc.enable_local,
            enable_shared: config.tc.enable_shared,
            track_process: config.track_process,
            enable_tcp: config.tc.path.enable_tcp,
            enable_udp: config.tc.path.enable_udp,
        },
        force_legacy_tcp: false,
        self_bypass_map: self_map.is_some(),
        self_bypass_storage: self_storage.is_some(),
    };
    let outcome = with_replacement_pin_dir(env.pin_dir, |pin_dir| {
        let mut loader = AyaTcLoader {
            object: objects.tc,
            storage_object: objects.tc_storage,
            map_inputs: map_inputs(config, prepared.assignment_capacity, self_map.is_some(), self_storage.is_some()),
            netns_cookie: prepared.netns_cookie,
            // SAFETY: the self-bypass keeps both maps open for the whole prepare; the loader dups
            // what it keeps.
            self_bypass_map: self_map.map(|fd| unsafe { BorrowedFd::borrow_raw(fd) }),
            self_bypass_storage: self_storage.map(|fd| unsafe { BorrowedFd::borrow_raw(fd) }),
            pin_dir: PathBuf::from(pin_dir),
            probe_redirect_peer: Box::new(|| (env.probe_redirect_peer)()),
            later_loads: Some(later_loads(&objects)),
        };
        load_tc_resources(&inputs, &mut loader, |_, _| {})
    })
    // W3: tc.go:369-371
    .map_err(|e| crate::bpf_permission::explain_tc_bpf_permission_error(e, memlock_err.as_ref()))?;
    let used = StorageUse { uses_storage: outcome.self_storage_external, fallback: outcome.self_storage_fallback };
    let mut targets = outcome.maps.policy_maps()?;
    let TcLoadOutcome {
        maps,
        attempt,
        shared_redirect,
        tcp_listener_map,
        udp_listener_map,
        self_storage_external,
        self_storage_fallback,
        selections,
    } = outcome;
    let parts = maps.split()?;
    let loaded = TcLoadOutcome {
        maps: parts,
        attempt,
        shared_redirect,
        tcp_listener_map,
        udp_listener_map,
        self_storage_external,
        self_storage_fallback,
        selections: Default::default(),
    }
    .into_loaded(&inputs, |p| p);
    let policy = &config.tc.policy;
    let backend = TcBackend::assemble(&prepared, loaded, || {
        populate_compiled_policy_maps(&mut targets, TC_POLICY_SCOPE, policy, env.lpm)
    })?;
    // W4: tc.go:415 (load.rs L10): the load's selections, rejections included (tc.go:595)
    backend.set_load_selections(selections);
    // N2: tc.go:480-487
    if let Some(object) = icmp_object {
        let path = &config.tc.path;
        let inputs =
            IcmpPrepareInputs::for_tc(path.enable_ipv4, path.enable_local_ipv6, path.enable_shared_ipv6, policy);
        let icmp = with_replacement_pin_dir(env.pin_dir, |pin_dir| {
            let mut loader = AyaIcmpLoader { object, pin_dir: PathBuf::from(pin_dir) };
            prepare_icmp_echo_reply(&inputs, &mut loader, env.lpm)
        });
        match icmp {
            Ok(icmp) => backend.set_icmp_echo_reply(Box::new(icmp)),
            // `return nil, E.Errors(err, backend.Close())`
            Err(e) => return Err(join([Some(e), backend.close().err()]).expect("the ICMP error")),
        }
    }
    Ok((Arc::new(backend), used))
}

#[cfg(test)]
#[path = "prepare_prod_tests.rs"]
mod tests;
