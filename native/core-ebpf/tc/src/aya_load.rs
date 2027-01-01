//! The [`TcObjectLoader`] over aya and the object rewriter (b.2): `loadTCResources`' kernel side.
//!
//! sing-ebpf @57b271b: `internal/core/tc.go` `loadTCResources` (491-598), `loader.go`
//! `loadObjectMaps` (323-378), `loadObjectProgramsWithOptions` (388-490), `closeMaps` (503-513)
//! and `tc_netns.go::withTCNetnsFilter` (43-90).
//!
//! Go loads one attempt's maps from a fresh spec with the programs cleared, then each program set
//! from another fresh spec with the attempt's maps as `MapReplacements`. Here the same two steps:
//! [`load_maps`](TcObjectLoader::load_maps) rewrites the object with the attempt's map plan and no
//! program selection, lets aya create the maps and keeps one fd per C map name (the `Ebpf` itself
//! is dropped, its programs never loaded); each
//! [`load_programs`](TcObjectLoader::load_programs) rewrites the object again with the selected
//! programs under their kernel names and hands every kept map to [`core_ebpf_loader::load`] as a
//! replacement (aya 0.16 has no fd replacement: `core_ebpf_loader::load` reuses them through
//! temporary pins in `pin_dir`, which must be on bpffs). The netns guard is part of both plans
//! (`loadSpec = withTCNetnsFilter(loadSpec, cookie)` wraps every parse of the attempt).
//!
//! Behaviour list (one test each, in `aya_load_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | A1 | the object is the storage object for a storage attempt, the plain one otherwise | tc.go:502-507 |
//! | A2 | an attempt's map plan is `tc_maps(attempt)` with the netns cookie and no programs; the programs' plan the same maps with the selected sections under their kernel names | tc.go:496-508; loader.go:331-333, 397-418; tc_netns.go:43-49 |
//! | A3 | a section the object lacks: `eBPF object is missing program section <section>` before anything is loaded | loader.go:414-418 |
//! | A4 | the external self-bypass map replaces `tc_self_sockets` (local only), the external storage `tc_self_storage` (storage attempt only); the created ones are closed | tc.go:513-524 |
//! | A5 | the replacements of a program load are every map of the attempt, the external ones included | tc.go:566; loader.go:423-447 |
//! | A6 | closing the attempt's maps leaves the external map / storage open (their owner's) | tc.go:567-576 |
//! | A7 | errors: a malformed object is `parse eBPF object: <e>`; a plan that does not fit is its own text; map creation `eBPFOperationError("create eBPF maps")`; program load `eBPFOperationError("load eBPF programs")`; nothing of a failed program load is kept | loader.go:327-329, 336-349, 365-367, 464-466 |
//! | A8 | the attempt's maps split into the backend's control / assignment / return maps by C name | tc.go:414-430 |
//!
//! Divergences (aya, not cilium/ebpf):
//!
//! - D1 `loadObjectMaps` drops the maps its overrides do not name; aya creates every map the
//!   object declares (`core_ebpf_loader::rewrite`'s module docs). For `tc_listener_sockets`, the
//!   one map an attempt drops on purpose (a kernel that cannot create SOCKMAP, tc.go:496-501),
//!   the plan keeps a 1-entry `ARRAY` of the same key / value in its place so the SOCKMAP-less
//!   attempt does not create a SOCKMAP; no program of that attempt reads it. The placeholder
//!   never enters the attempt's maps ([`AyaTcMaps`] is Go's `map[string]*Map`): it is not kept
//!   by `load_maps`, not handed to a program load as a replacement and not reachable by
//!   [`AyaTcMaps::map_fd`], so every `maps["tc_listener_sockets"]` reader (tc.go:812, 861-866,
//!   1396; runtime_resources.go:74) sees the map absent exactly as Go does (decision 1). It lives
//!   only inside the `Ebpf` that created it and goes with it. Residual (inferred, not reached
//!   by a test): the attempt `legacy = false, sockmap = false` with TCP selects
//!   `classifier/isolated_delivery`, which reads the listener map; cilium fails it while linking
//!   (`load eBPF programs: program <fn>: map tc_listener_sockets: missing map ...`, no errno),
//!   here the verifier rejects the program on the placeholder (`EACCES`, worded `not permitted`).
//!   Both fail the attempt and `selectTCResources` goes on to the legacy attempt
//!   (selection.go:31-33) the same way; only the rejected error's text differs.
//! - D2 `closeMaps` joins each `Map.Close` error; closing an fd here reports none. Same outcome
//!   (inferred): cilium's `Map.Close` is `close(2)` of the map fd, which for a BPF map can only
//!   fail with `EBADF` (impossible for an fd this struct owns) or `EINTR` (Linux releases the fd
//!   anyway and Go's `unix.Close` does not retry), so the joined error is nil on every path the
//!   Go loader reaches; `close_maps` / `TcObjects::close` therefore return `Ok`.
//! - D3 the replacements go through bpffs pins (`core_ebpf_loader::load`), removed again on every
//!   path.

use std::collections::BTreeMap;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::PathBuf;

use aya::maps::{Map, MapData};
use aya::programs::Program;
use core_ebpf_loader::plan::{tc_map_metadata, tc_maps, MapMetadata, TcMapInputs};
use core_ebpf_loader::rewrite::BPF_MAP_TYPE_ARRAY;
use core_ebpf_loader::{LoadError, MapOverride, Plan, ProgramSelection, Replacement};
use core_ebpf_maps::MapFd;

use crate::assignment_store::{AssignMap, ClaimMap, ReturnMap};
use crate::backend::TcObjects;
use crate::error::{ebpf_operation_error, KernelError};
use crate::load::{TcObjectLoader, TcObjectParts};
use crate::prepare::{TcAttempt, TcProgramSelection};
use crate::sys::{MapControlWriter, TypedMap};
use crate::TcError;

/// `tc_listener_sockets`, the map an attempt may drop (D1).
pub const LISTENER_SOCKETS: &str = "tc_listener_sockets";
/// tc.go:513 `maps["tc_self_sockets"]`
pub const SELF_SOCKETS: &str = "tc_self_sockets";
/// tc.go:519 `maps["tc_self_storage"]`
pub const SELF_STORAGE: &str = "tc_self_storage";

/// A1: the object one attempt parses (`loadTC` / `loadTCStorage`).
pub fn attempt_object<'a>(plain: &'a [u8], storage: Option<&'a [u8]>, attempt: TcAttempt) -> Option<&'a [u8]> {
    if attempt.storage {
        storage
    } else {
        Some(plain)
    }
}

/// A2 (and D1): the map overrides of one attempt.
pub fn attempt_map_plan(inputs: &TcMapInputs, attempt: TcAttempt) -> BTreeMap<String, MapOverride> {
    let mut maps = tc_maps(inputs, attempt.legacy_tcp, attempt.storage, attempt.sockmap);
    if !maps.contains_key(LISTENER_SOCKETS) {
        // D1: same key / value as the declaration (u32 => u32), kept out of the SOCKMAP type
        maps.insert(
            LISTENER_SOCKETS.into(),
            MapOverride {
                name: "sb_tc_listen".into(),
                map_type: BPF_MAP_TYPE_ARRAY,
                max_entries: 1,
                flags: 0,
                key_size: 0,
                value_size: 0,
            },
        );
    }
    maps
}

/// D1: the C names of the attempt's maps as Go's `loadObjectMaps` returns them (`tc_maps`,
/// tc.go:491-508), the placeholder of [`attempt_map_plan`] not among them.
pub fn attempt_map_names(inputs: &TcMapInputs, attempt: TcAttempt) -> Vec<String> {
    tc_maps(inputs, attempt.legacy_tcp, attempt.storage, attempt.sockmap).into_keys().collect()
}

/// A2: `loadObjectMaps`' plan (programs cleared) for one attempt.
pub fn maps_plan(inputs: &TcMapInputs, attempt: TcAttempt, netns_cookie: u64) -> Plan {
    Plan {
        maps: attempt_map_plan(inputs, attempt),
        programs: Vec::new(),
        tc_netns_cookie: netns_cookie,
        cgroup_netns_cookie: 0,
    }
}

/// A2: `loadObjectPrograms`' plan: the same maps, the selected sections under their kernel names.
pub fn programs_plan(
    inputs: &TcMapInputs,
    attempt: TcAttempt,
    netns_cookie: u64,
    selected: &[TcProgramSelection],
) -> Plan {
    Plan {
        programs: selected
            .iter()
            .map(|s| ProgramSelection { section: s.section.clone(), kernel_name: s.kernel_name.into() })
            .collect(),
        ..maps_plan(inputs, attempt, netns_cookie)
    }
}

/// A4: which external map takes the place of a created one in this attempt.
pub fn external_replacements(
    enable_local: bool,
    self_map: bool,
    self_storage: bool,
    attempt: TcAttempt,
) -> Vec<&'static str> {
    let mut v = Vec::new();
    if enable_local && self_map {
        v.push(SELF_SOCKETS);
    }
    // tc.go:518 `externalSelfStorage := storage && config.SelfBypassStorage != nil`
    if attempt.storage && self_storage {
        v.push(SELF_STORAGE);
    }
    v
}

/// The `errno` of an aya / io error chain, for `eBPFOperationError` (bpf_runtime.go:37-52).
///
/// N-E2 decision (NetProxy = sing-ebpf 57b271b loader.go:367-369 / 466-468 over cilium/ebpf): for
/// an errno class eBPFOperationError names, Go's cause is the bare `syscall.Errno`
/// (`E.Cause(errno, reason, operation)`), so the message is Go's errno text alone (cilium's
/// wrapping and the verifier log are not in the Go text either). For any other errno the Go text
/// is cilium's error chain ending in the errno text; aya words the chain differently, so the
/// message keeps aya's outermost text and ends in Go's errno text instead of the C library's
/// "... (os error N)". Without an errno the aya text is kept as is.
pub(crate) fn kernel_error(e: &(dyn std::error::Error + 'static)) -> KernelError {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(e);
    let mut outermost = true;
    while let Some(c) = cur {
        if let Some(io) = c.downcast_ref::<std::io::Error>() {
            if let Some(errno) = io.raw_os_error() {
                let go = KernelError::errno(errno);
                if outermost || crate::error::ebpf_operation_reason(errno).is_some() {
                    return go;
                }
                return KernelError { errno: Some(errno), message: format!("{e}: {}", go.message) };
            }
        }
        outermost = false;
        cur = c.source();
    }
    KernelError::other(e.to_string())
}

/// A7: a [`LoadError`] of `core_ebpf_loader::load` as the Go loader words it; `operation` is
/// `create eBPF maps` or `load eBPF programs`.
pub fn load_error(e: &LoadError, operation: &str) -> TcError {
    match e {
        LoadError::Rewrite(core_ebpf_loader::Error::Plan(m)) => TcError::invalid(m.clone()),
        LoadError::Rewrite(other) => TcError::invalid(other.to_string()).cause("parse eBPF object"),
        LoadError::MissingMap(_) => TcError::invalid(e.to_string()),
        LoadError::Replacement { .. } => TcError::kernel(e.to_string()),
        LoadError::Load(inner) => ebpf_operation_error(operation, &kernel_error(inner)),
    }
}

/// The map data behind any [`Map`] variant.
pub(crate) fn map_data(m: &Map) -> &MapData {
    match m {
        Map::Array(d)
        | Map::ArrayOfMaps(d)
        | Map::BloomFilter(d)
        | Map::CgroupArray(d)
        | Map::CgroupStorage(d)
        | Map::CgrpStorage(d)
        | Map::CpuMap(d)
        | Map::DevMap(d)
        | Map::DevMapHash(d)
        | Map::HashMap(d)
        | Map::HashOfMaps(d)
        | Map::InodeStorage(d)
        | Map::LpmTrie(d)
        | Map::LruHashMap(d)
        | Map::PerCpuArray(d)
        | Map::PerCpuCgroupStorage(d)
        | Map::PerCpuHashMap(d)
        | Map::PerCpuLruHashMap(d)
        | Map::PerfEventArray(d)
        | Map::ProgramArray(d)
        | Map::Queue(d)
        | Map::ReusePortSockArray(d)
        | Map::RingBuf(d)
        | Map::SockHash(d)
        | Map::SockMap(d)
        | Map::SkStorage(d)
        | Map::Stack(d)
        | Map::StackTraceMap(d)
        | Map::Unsupported(d)
        | Map::XskMap(d) => d,
    }
}

/// A policy map's kernel `max_entries` (`MaxEntries()`).
fn policy_map_max_entries(fd: &MapFd) -> Result<u32, TcError> {
    // SAFETY: `fd` is open for the duration of the borrow.
    let owned = dup(unsafe { BorrowedFd::borrow_raw(fd.raw()) }, "policy")?;
    let info = MapData::from_fd(owned)
        .and_then(|d| d.info())
        .map_err(|e| TcError::kernel(format!("inspect eBPF policy map: {e}")))?;
    Ok(info.max_entries())
}

pub(crate) fn dup(fd: BorrowedFd<'_>, name: &str) -> Result<OwnedFd, TcError> {
    fd.try_clone_to_owned().map_err(|e| TcError::kernel(format!("duplicate eBPF map {name}: {e}")))
}

/// One loaded program set (`[]*Program` of one `loadObjectPrograms`): the `Ebpf` that holds them.
/// `names` are the programs of the set still in use (B7K K5 takes one out when it is replaced).
pub(crate) struct ProgramSet {
    pub(crate) ebpf: aya::Ebpf,
    pub(crate) names: Vec<&'static str>,
}

/// A2/A5/A7: one `loadObjectPrograms` over `object` with `plan` (its programs the selections, in
/// order) and every map of `maps` as replacement through pins in `pin_dir`; nothing of a failed
/// load is kept. Shared by the attempt's program loads and the later loads of B7K.
pub(crate) fn load_program_set(
    object: &[u8],
    plan: &Plan,
    maps: &BTreeMap<String, OwnedFd>,
    pin_dir: &std::path::Path,
    sections: &[(&str, &'static str)],
) -> Result<ProgramSet, TcError> {
    let mut held = Vec::with_capacity(maps.len());
    for (name, fd) in maps {
        let data = MapData::from_fd(dup(fd.as_fd(), name)?)
            .map_err(|e| TcError::kernel(format!("inspect replacement eBPF map {name}: {e}")))?;
        let map = Map::from_map_data(data)
            .map_err(|e| TcError::kernel(format!("inspect replacement eBPF map {name}: {e}")))?;
        held.push((name.clone(), map));
    }
    let replacements: Vec<Replacement<'_>> =
        held.iter().map(|(n, m)| Replacement { object_map: n.as_str(), map: m }).collect();
    let mut ebpf = core_ebpf_loader::load(object, plan, &replacements, pin_dir)
        .map_err(|e| load_error(&e, "load eBPF programs"))?;
    let mut names = Vec::with_capacity(sections.len());
    for (section, kernel_name) in sections {
        let loaded = match ebpf.program_mut(kernel_name) {
            Some(Program::SchedClassifier(c)) => c.load(),
            Some(Program::SkLookup(s)) => s.load(),
            Some(_) => {
                return Err(TcError::invalid(format!("eBPF program section has unknown type: {section}")));
            }
            None => return Err(TcError::invalid(format!("loaded eBPF collection is missing program {kernel_name}"))),
        };
        // A7: on failure `ebpf` (with what it already loaded) is dropped, nothing is kept
        loaded.map_err(|e| ebpf_operation_error("load eBPF programs", &kernel_error(&e)))?;
        names.push(*kernel_name);
    }
    Ok(ProgramSet { ebpf, names })
}

/// One attempt's maps by C name (`map[string]*CiliumEBPF.Map`) and, once loaded, its programs.
pub struct AyaTcMaps {
    /// Every map of the attempt, the external ones included (A4).
    maps: BTreeMap<String, OwnedFd>,
    /// The C names whose fd is the caller's map (A6).
    external: Vec<&'static str>,
    programs: Vec<ProgramSet>,
    /// B7K: what a later load over these maps needs (`None`: the loader had no
    /// [`crate::aya_later::AyaLaterLoads`], the later loads keep the NL4 / LP2 defaults).
    later: Option<std::sync::Arc<crate::aya_later::LaterContext>>,
    /// RT2: `mapMetadataFromOverrides(mapOverrides)` of the attempt's inputs (tc.go:417).
    metadata: BTreeMap<String, MapMetadata>,
}

impl AyaTcMaps {
    /// The C names of the attempt's maps.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.maps.keys().map(String::as_str)
    }

    /// The kernel names of the loaded programs, in load order.
    pub fn program_names(&self) -> Vec<&'static str> {
        self.programs.iter().flat_map(|p| p.names.iter().copied()).collect()
    }

    /// A new fd of the map `name` (`maps[name]`), `None` when the attempt has no such map.
    pub fn map_fd(&self, name: &str) -> Option<Result<MapFd, TcError>> {
        self.maps.get(name).map(|fd| dup(fd.as_fd(), name).map(MapFd::from_owned))
    }

    /// B2b: the `policyMapTargets` of tc.go:460-479 by fd, for `populateCompiledPolicyMaps`; a
    /// CIDR map's capacity is its kernel `max_entries` (`MaxEntries()`).
    pub fn policy_maps(&self) -> Result<crate::populate_sys::FdPolicyMaps, TcError> {
        crate::populate_sys::FdPolicyMaps::from_maps(|n| self.map_fd(n), policy_map_max_entries)
    }

    /// W11: tc.go:1121-1133, the scope's bypass tries by C name (`tc_local_bypass_ipv4/6`,
    /// `tc_shared_bypass_ipv4/6`) as [`crate::populate_sys::FdPrefixSet`]s over new descriptors,
    /// capacity the kernel `max_entries`; a map the attempt lacks is `None` (W10).
    pub fn destination_tries(
        &self,
        which: crate::policy::DestinationScope,
    ) -> Result<crate::destination_backend::DestinationTrieMaps, TcError> {
        let trie = |name: &str| -> Result<Option<Box<dyn core_ebpf_config::ruleset::PrefixSetMap + Send>>, TcError> {
            let Some(fd) = self.map_fd(name).transpose()? else { return Ok(None) };
            let max_entries = policy_map_max_entries(&fd)?;
            Ok(Some(Box::new(crate::populate_sys::FdPrefixSet { fd, max_entries })))
        };
        let (n4, n6) = which.map_names();
        Ok(crate::destination_backend::DestinationTrieMaps { ipv4: trie(n4)?, ipv6: trie(n6)? })
    }

    /// A loaded program by kernel name (the attach step's); a program replaced by a later load
    /// (B7K K5) is no longer its set's.
    pub fn program(&self, kernel_name: &str) -> Option<&Program> {
        self.programs.iter().rev().filter(|p| p.names.contains(&kernel_name)).find_map(|p| p.ebpf.program(kernel_name))
    }

    /// RT2: runtime_resources.go:75 `add(b.runtime.programs, b.runtime.maps, …)`'s infos: the
    /// programs still in use of every loaded set, and every map of the attempt by C name (the
    /// external self-bypass ones included, as `b.runtime.maps` holds them, tc.go:513-524).
    pub fn runtime_infos(&self) -> crate::owner_resources::OwnerInfos {
        use crate::runtime_resources_prod::{map_info_by_fd, program_info_by_fd};
        let mut infos = crate::owner_resources::OwnerInfos::default();
        for set in &self.programs {
            for name in &set.names {
                // RT5: a program the set does not hold (or not loaded) is Go's nil slot
                if let Some(fd) = set.ebpf.program(name).and_then(|p| p.fd().ok()) {
                    infos.programs.push(program_info_by_fd(fd.as_fd()));
                }
            }
        }
        for (name, fd) in &self.maps {
            infos.maps.push((name.clone(), map_info_by_fd(fd.as_fd())));
        }
        infos
    }

    /// RT2: `b.runtime.mapMetadata`.
    pub fn map_metadata(&self) -> &BTreeMap<String, MapMetadata> {
        &self.metadata
    }

    pub(crate) fn maps_by_name(&self) -> &BTreeMap<String, OwnedFd> {
        &self.maps
    }

    pub(crate) fn program_sets_mut(&mut self) -> &mut Vec<ProgramSet> {
        &mut self.programs
    }

    pub(crate) fn later(&self) -> Option<&std::sync::Arc<crate::aya_later::LaterContext>> {
        self.later.as_ref()
    }

    /// A6: close the attempt's own maps and programs; the external ones are left to their owner
    /// (only this fd of them is closed).
    fn close(self) {
        drop(self);
    }

    /// A8: the backend's maps by C name (tc.go:414-430: `controlMapFD`, `bypassPolicyMap`,
    /// `tcAssignmentStore`'s fds, the return-route maps), the rest kept as the object.
    pub fn split(self) -> Result<TcObjectParts, TcError> {
        let need = |n: &str| -> Result<MapFd, TcError> {
            self.map_fd(n).unwrap_or_else(|| Err(TcError::invalid(format!("eBPF object is missing map {n}"))))
        };
        let control = need("tc_control")?;
        let bypass_marks = need("tc_bypass_marks")?;
        let assignment: AssignMap = Box::new(TypedMap::new(need("tc_assignment")?));
        let udp_lookup: AssignMap = Box::new(TypedMap::new(need("tc_udp_lookup")?));
        let claim: Option<ClaimMap> = match self.map_fd("tc_assignment_claim") {
            Some(fd) => Some(Box::new(TypedMap::new(fd?))),
            None => None,
        };
        let returns: Option<ReturnMap> = match self.map_fd("tc_return") {
            Some(fd) => Some(Box::new(TypedMap::new(fd?))),
            None => None,
        };
        let return_fragments: Option<ReturnMap> = match self.map_fd("tc_return_frag") {
            Some(fd) => Some(Box::new(TypedMap::new(fd?))),
            None => None,
        };
        let host_addresses =
            Box::new(crate::sys::FdHostAddressMaps { ipv4: need("tc_host_ipv4")?, ipv6: need("tc_host_ipv6")? });
        let listener_sockets: Option<Box<dyn crate::listener::ListenerMap + Send>> = match self.map_fd(LISTENER_SOCKETS)
        {
            Some(fd) => Some(Box::new(crate::listener_prod::FdListenerMap(fd?))),
            None => None,
        };
        Ok(TcObjectParts {
            host_addresses,
            listener_sockets,
            objects: Box::new(AyaTcObjects(Some(self))),
            control_maps: Box::new(MapControlWriter { control, bypass_marks }),
            assignment,
            udp_lookup,
            claim,
            returns,
            return_fragments,
        })
    }
}

/// `tcRuntime` over [`AyaTcMaps`] (tc.go:183-200): `close` drops the programs and the attempt's
/// maps; the external map / storage stay their owner's whatever the flags say, since the backend
/// only ever held another fd of them.
pub struct AyaTcObjects(pub(crate) Option<AyaTcMaps>);

impl TcObjects for AyaTcObjects {
    fn close(&mut self, _external_self_map: bool, _external_self_storage: bool) -> Result<(), TcError> {
        if let Some(m) = self.0.take() {
            m.close();
        }
        Ok(())
    }
    /// RT2/RT3: a closed runtime holds nothing.
    fn runtime_infos(&self) -> crate::owner_resources::OwnerInfos {
        self.0.as_ref().map(AyaTcMaps::runtime_infos).unwrap_or_default()
    }
    fn map_metadata(&self) -> BTreeMap<String, MapMetadata> {
        self.0.as_ref().map(|m| m.map_metadata().clone()).unwrap_or_default()
    }
    fn program_fd(&self, kernel_name: &str) -> Option<i32> {
        use std::os::fd::AsRawFd;
        let p = self.0.as_ref()?.program(kernel_name)?;
        p.fd().ok().map(|fd| fd.as_fd().as_raw_fd())
    }
    /// B7K K5: tc.go:954-980.
    fn use_direct_tcp_listeners(&mut self) -> crate::listener::DirectReload {
        let maps = self.0.as_mut().ok_or_else(TcError::closed)?;
        crate::aya_later::use_direct_tcp_listeners(maps)
    }
    /// B7K K2/K3: tc.go:1385-1401.
    fn load_private_lookup(&self) -> Result<Box<dyn crate::native_load::PrivateLookupCollection>, TcError> {
        let maps = self.0.as_ref().ok_or_else(TcError::closed)?;
        crate::aya_later::load_private_lookup(maps)
    }
    /// B7K K4: tc.go:1343-1348.
    fn load_native_programs(
        &self,
        storage: bool,
        selections: &[crate::native_load::NativeProgramSelection],
    ) -> Result<Vec<crate::delivery_hooks::Owned>, TcError> {
        let maps = self.0.as_ref().ok_or_else(TcError::closed)?;
        crate::aya_later::load_native_programs(maps, storage, selections)
    }
    /// W11: tc.go:1121-1133.
    fn destination_tries(
        &self,
        which: crate::policy::DestinationScope,
    ) -> Result<crate::destination_backend::DestinationTrieMaps, TcError> {
        self.0.as_ref().ok_or_else(TcError::closed)?.destination_tries(which)
    }
    /// TS3: tc.go:1057-1072 over the attempt's `tc_stats`.
    fn tc_stat(&self, index: u32) -> Result<u64, TcError> {
        let maps = self.0.as_ref().ok_or_else(TcError::closed)?;
        let fd = maps.map_fd("tc_stats").ok_or_else(TcError::closed)??;
        crate::tc_stats::read_tc_stat_fd(fd.raw(), index)
    }
}

/// The kernel side of `loadTCResources` over aya.
pub struct AyaTcLoader<'a> {
    /// `loadTC`'s object (the TC programs without SB_TC_SELF_BYPASS_STORAGE).
    pub object: &'a [u8],
    /// `loadTCStorage`'s object; `None` makes every storage attempt fail to parse.
    pub storage_object: Option<&'a [u8]>,
    pub map_inputs: TcMapInputs,
    /// `prepareTCNetnsFilter`'s cookie (0: no guard).
    pub netns_cookie: u64,
    /// `config.SelfBypassMap` / `config.SelfBypassStorage`: the shared owner's maps.
    pub self_bypass_map: Option<BorrowedFd<'a>>,
    pub self_bypass_storage: Option<BorrowedFd<'a>>,
    /// A bpffs directory for the replacement pins (D3); in production a
    /// [`crate::pin_dir::ReplacementPinDir`] held for this load only (B2d D10).
    pub pin_dir: PathBuf,
    /// `bpf_redirect_peer` for classifiers (`loadTCIngressPrograms`' probe).
    pub probe_redirect_peer: Box<dyn FnMut() -> bool + 'a>,
    /// B7K: the later loads over the runtime maps (private lookup, netkit programs, the
    /// direct-listener reload); `None` keeps their NL4 / LP2 defaults.
    pub later_loads: Option<crate::aya_later::AyaLaterLoads>,
}

impl AyaTcLoader<'_> {
    fn object(&self, attempt: TcAttempt) -> Result<&[u8], TcError> {
        attempt_object(self.object, self.storage_object, attempt)
            .ok_or_else(|| TcError::invalid("no TC storage object").cause("parse eBPF object"))
    }
}

impl TcObjectLoader for AyaTcLoader<'_> {
    type Maps = AyaTcMaps;

    fn load_maps(&mut self, attempt: TcAttempt) -> Result<AyaTcMaps, TcError> {
        let object = self.object(attempt)?;
        let plan = maps_plan(&self.map_inputs, attempt, self.netns_cookie);
        let ebpf = core_ebpf_loader::load(object, &plan, &[], &self.pin_dir)
            .map_err(|e| load_error(&e, "create eBPF maps"))?;
        let mut maps = BTreeMap::new();
        // D1: the placeholder of a dropped tc_listener_sockets is not one of the attempt's maps
        for c_name in attempt_map_names(&self.map_inputs, attempt) {
            let o = &plan.maps[&c_name];
            let m =
                ebpf.map(&o.name).ok_or_else(|| TcError::invalid(format!("eBPF object is missing map {c_name}")))?;
            maps.insert(c_name.clone(), dup(map_data(m).fd().as_fd(), &c_name)?);
        }
        drop(ebpf);
        let external = external_replacements(
            self.map_inputs.enable_local,
            self.self_bypass_map.is_some(),
            self.self_bypass_storage.is_some(),
            attempt,
        );
        for name in &external {
            let fd = if *name == SELF_SOCKETS { self.self_bypass_map } else { self.self_bypass_storage };
            let fd = dup(fd.expect("named only when given"), name)?;
            // tc.go:515-516, 521-522: the created map is closed, the caller's takes its place
            maps.insert((*name).to_owned(), fd);
        }
        let later = self.later_loads.as_ref().map(|loads| {
            std::sync::Arc::new(crate::aya_later::LaterContext {
                plain: self.object.into(),
                storage: self.storage_object.map(Into::into),
                map_inputs: self.map_inputs,
                attempt,
                netns_cookie: self.netns_cookie,
                loads: loads.clone(),
            })
        });
        let metadata = tc_map_metadata(&self.map_inputs);
        Ok(AyaTcMaps { maps, external, programs: Vec::new(), later, metadata })
    }

    fn load_programs(
        &mut self,
        maps: &mut AyaTcMaps,
        attempt: TcAttempt,
        programs: &[TcProgramSelection],
    ) -> Result<(), TcError> {
        let object = self.object(attempt)?;
        let plan = programs_plan(&self.map_inputs, attempt, self.netns_cookie, programs);
        let sections: Vec<(&str, &'static str)> =
            programs.iter().map(|p| (p.section.as_str(), p.kernel_name)).collect();
        let set = load_program_set(object, &plan, &maps.maps, &self.pin_dir, &sections)?;
        maps.programs.push(set);
        Ok(())
    }

    fn probe_redirect_peer(&mut self) -> bool {
        (self.probe_redirect_peer)()
    }

    fn close_maps(&mut self, maps: AyaTcMaps) -> Result<(), TcError> {
        maps.close();
        Ok(())
    }
}

impl AyaTcMaps {
    /// B7K tests: maps by C name with a later-load context and no programs.
    #[cfg(test)]
    pub(crate) fn for_tests(
        maps: BTreeMap<String, OwnedFd>,
        later: Option<std::sync::Arc<crate::aya_later::LaterContext>>,
    ) -> Self {
        Self { maps, external: Vec::new(), programs: Vec::new(), later, metadata: BTreeMap::new() }
    }
}

/// The external names [`AyaTcMaps`] holds (A6's check).
impl AyaTcMaps {
    pub fn external_names(&self) -> &[&'static str] {
        &self.external
    }
}

#[cfg(test)]
#[path = "aya_load_tests.rs"]
mod tests;
