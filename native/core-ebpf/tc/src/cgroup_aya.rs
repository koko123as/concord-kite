//! A3 AY: the cgroup backend's kernel side over aya — [`CgroupMapOps`] (`loadObjectMaps` of the
//! cgroup object, the self-bypass clone, `Map.Info`, `ringbuf.NewReader`) and
//! [`CgroupProgramOps`] (`cgroup_control` write, `loadObjectPrograms(withCgroupNetnsFilter(variant),
//! maps, selections)`, the release reader close, the direct cgroup self-bypass switch).
//!
//! sing-ebpf 57b271b: `internal/core/cgroup_maps.go:137-199`, `cgroup_program.go:36-40, :53-74,
//! :183-194, :101-115`, `loader.go:323-378, :388-490`, `cgroup_netns.go::withCgroupNetnsFilter`.
//! Same two steps as the TC loader ([`crate::aya_load`]): the maps are created from the map
//! object with no programs and kept by C name; each program load rewrites the variant with the
//! selected programs under their kernel names and hands every kept map to
//! [`core_ebpf_loader::load`] as a replacement.
//!
//! Behaviour list (one test each, in `cgroup_aya_tests.rs`):
//! - AY1 the map plan is `cgroup_maps(capacity, inputs)` with no netns guard and only the connect4
//!   program named so aya parses the object (never loaded; divergence, see [`cgroup_map_plan`]); the
//!   program plan the same maps with the selections and the netns cookie (cgroup_maps.go:138,
//!   cgroup_program.go:55-74, loader.go:331-333, 397-418).
//! - AY2 the maps kept are the plan's C names, except a `cgroup_udp_release_events` not planned
//!   as RINGBUF (the aya placeholder, plan.rs `cgroup_maps` divergence) (cgroup_maps.go:130-133).
//! - AY3 a variant this build does not embed: `parse eBPF object: missing eBPF object <variant>`
//!   (maps) / a load failure with that text (programs) (loader.go:327-329).
//! - AY4 the control value is written at key 0 of `cgroup_control` (cgroup_program.go:288,
//!   `updateMap(control_map_fd, 0, control)`); a missing map is `eBPF object is missing map
//!   cgroup_control`.
//! - AY5 a program load failure keeps the errno and the verifier log (`*VerifierError`,
//!   cgroup_program.go:41-45, loader.go:464-466); `ErrNotSupported` has no aya counterpart and is
//!   never set (推断: aya reports the kernel errno, which P8 classifies the same way).
//! - AY6 the program set is closed by dropping its descriptors (`closePrograms`).
//! - AY7 `close_release_reader` drops the reader once; without one it is Ok (cgroup_program.go:186-190).
//! - AY8 the self-bypass calls go to [`CgroupSelfBypass`]; without one `fallback_direct_cgroup`
//!   is Ok and verify does nothing (cgroup_program.go:104, :48-50).

use std::collections::BTreeMap;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::path::PathBuf;

use aya::maps::{Map, MapData, RingBuf};
use aya::programs::Program;
use core_ebpf_abi::abi::CgroupControl;
use core_ebpf_loader::plan::CgroupSlot;
use core_ebpf_loader::rewrite::BPF_MAP_TYPE_RINGBUF;
use core_ebpf_loader::{LoadError, MapOverride, Plan, ProgramSelection, Replacement};
use core_ebpf_maps::{MapFd, Plain};

use crate::aya_load::{dup, kernel_error, load_error};
use crate::cgroup_maps::{CgroupMapOps, RELEASE_EVENTS, SOCKET_BYPASS};
use crate::cgroup_program::{CgroupProgramOps, LoadFailure};
use crate::error::KernelError;
use crate::TcError;

/// The cgroup objects this build has, by `cgroupObjectVariants` name (`cgroup`,
/// `cgroup_storage_coarse`, …).
pub type CgroupObjects<'a> = &'a dyn Fn(&str) -> Option<&'static [u8]>;

/// The one program the map creation names (never loaded, see [`cgroup_map_plan`]).
pub const MAP_PLAN_PROGRAM: (&str, &str) = ("cgroup/connect4_cookie", "sb_ebpf_conn4");

/// AY1: the plan of the map creation. Divergence (aya): `loadObjectMaps` clears the spec's
/// programs; aya refuses to parse the object's `cgroup/*_cookie` sections unless the rewrite
/// gives them the names it knows, which it does for selected programs only. So the plan selects
/// the connect4 program, present in every variant, and hides the rest; it is parsed, never
/// loaded (only `program.load()` loads, and the map creation drops the `Ebpf` with its maps kept).
pub fn cgroup_map_plan(overrides: &BTreeMap<String, MapOverride>) -> Plan {
    Plan {
        maps: overrides.clone(),
        programs: vec![ProgramSelection {
            section: MAP_PLAN_PROGRAM.0.to_owned(),
            kernel_name: MAP_PLAN_PROGRAM.1.to_owned(),
        }],
        tc_netns_cookie: 0,
        cgroup_netns_cookie: 0,
    }
}

/// AY1: the plan of a program load over the maps created with `overrides`.
pub fn cgroup_program_plan(
    overrides: &BTreeMap<String, MapOverride>,
    selections: &[(CgroupSlot, ProgramSelection)],
    netns_cookie: u64,
) -> Plan {
    Plan {
        maps: overrides.clone(),
        programs: selections.iter().map(|(_, p)| p.clone()).collect(),
        tc_netns_cookie: 0,
        cgroup_netns_cookie: netns_cookie,
    }
}

/// AY2: the C names a map creation keeps.
pub fn kept_map_names(overrides: &BTreeMap<String, MapOverride>) -> Vec<String> {
    overrides
        .iter()
        .filter(|(k, v)| k.as_str() != RELEASE_EVENTS || v.map_type == BPF_MAP_TYPE_RINGBUF)
        .map(|(k, _)| k.clone())
        .collect()
}

/// AY3
pub fn missing_object(variant: &str) -> String {
    format!("missing eBPF object {variant}")
}

/// `runtimeState.maps` over aya, with the release reader and the plan inputs they were made with.
pub struct AyaCgroupMaps {
    maps: BTreeMap<String, OwnedFd>,
    reader: Option<RingBuf<MapData>>,
    /// The overrides the maps were created with (the program loads plan the same maps).
    overrides: BTreeMap<String, MapOverride>,
    /// CG1: `runtimeState.mapMetadata` (cgroup_maps.go:152).
    metadata: BTreeMap<String, core_ebpf_loader::plan::MapMetadata>,
}

impl AyaCgroupMaps {
    /// The C names of the maps.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.maps.keys().map(String::as_str)
    }
    /// A new fd of `maps[name]`.
    pub fn map_fd(&self, name: &str) -> Option<Result<MapFd, TcError>> {
        self.maps.get(name).map(|fd| dup(fd.as_fd(), name).map(MapFd::from_owned))
    }
    /// The release notification reader (`runtimeState.udp_release_reader`), for the release reader
    /// loop; `None` without the observer or once taken.
    pub fn take_release_reader(&mut self) -> Option<RingBuf<MapData>> {
        self.reader.take()
    }
    pub fn has_release_reader(&self) -> bool {
        self.reader.is_some()
    }
    /// The overrides the maps were created with.
    pub fn overrides(&self) -> &BTreeMap<String, MapOverride> {
        &self.overrides
    }
    /// CG1: every map by C name with its info (`Map.Info()`), the self-bypass clone included.
    pub fn map_infos(&self) -> Vec<(String, crate::owner_resources::MapInfo)> {
        self.maps.iter().map(|(n, fd)| (n.clone(), crate::runtime_resources_prod::map_info_by_fd(fd.as_fd()))).collect()
    }
    /// CG1: `runtimeState.mapMetadata`.
    pub fn map_metadata(&self) -> &BTreeMap<String, core_ebpf_loader::plan::MapMetadata> {
        &self.metadata
    }
}

/// [`CgroupMapOps`] over aya.
pub struct AyaCgroupMapOps<'a> {
    pub objects: CgroupObjects<'a>,
    /// `config.SelfBypassMap`
    pub self_bypass_map: Option<BorrowedFd<'a>>,
    /// a bpffs directory (unused for the map creation, which has no replacement)
    pub pin_dir: PathBuf,
    pub ringbuf_supported: Box<dyn FnMut() -> bool + 'a>,
}

impl CgroupMapOps for AyaCgroupMapOps<'_> {
    type Maps = AyaCgroupMaps;

    fn ringbuf_supported(&mut self) -> bool {
        (self.ringbuf_supported)()
    }

    fn load_object_maps(
        &mut self,
        object: &str,
        overrides: &BTreeMap<String, MapOverride>,
    ) -> Result<AyaCgroupMaps, TcError> {
        let bytes = (self.objects)(object)
            .ok_or_else(|| TcError::invalid(missing_object(object)).cause("parse eBPF object"))?;
        let plan = cgroup_map_plan(overrides);
        let ebpf =
            core_ebpf_loader::load(bytes, &plan, &[], &self.pin_dir).map_err(|e| load_error(&e, "create eBPF maps"))?;
        let mut maps = BTreeMap::new();
        for c_name in kept_map_names(overrides) {
            let o = &plan.maps[&c_name];
            let m =
                ebpf.map(&o.name).ok_or_else(|| TcError::invalid(format!("eBPF object is missing map {c_name}")))?;
            maps.insert(c_name.clone(), dup(map_data(m).fd().as_fd(), &c_name)?);
        }
        Ok(AyaCgroupMaps { maps, reader: None, overrides: overrides.clone(), metadata: BTreeMap::new() })
    }

    fn record_map_metadata(
        &mut self,
        maps: &mut AyaCgroupMaps,
        metadata: BTreeMap<String, core_ebpf_loader::plan::MapMetadata>,
    ) {
        maps.metadata = metadata;
    }

    fn has(&self, maps: &AyaCgroupMaps, name: &str) -> bool {
        maps.maps.contains_key(name)
    }

    fn replace_socket_bypass(&mut self, maps: &mut AyaCgroupMaps) -> Option<Result<(), String>> {
        let fd = self.self_bypass_map?;
        Some(match fd.try_clone_to_owned() {
            Ok(clone) => {
                // cgroup_maps.go:160-164: the created map is closed, the clone takes its place
                maps.maps.insert(SOCKET_BYPASS.to_owned(), clone);
                Ok(())
            }
            Err(e) => Err(e.to_string()),
        })
    }

    fn map_type(&self, maps: &AyaCgroupMaps, name: &str) -> Result<u32, String> {
        let fd = maps.maps.get(name).ok_or_else(|| "bad file descriptor".to_owned())?;
        let owned = fd.try_clone().map_err(|e| e.to_string())?;
        let info = MapData::from_fd(owned).and_then(|d| d.info()).map_err(|e| e.to_string())?;
        info.map_type().map(|t| t as u32).map_err(|e| e.to_string())
    }

    fn open_release_reader(&mut self, maps: &mut AyaCgroupMaps) -> Result<(), String> {
        let fd = maps.maps.get(RELEASE_EVENTS).ok_or_else(|| "bad file descriptor".to_owned())?;
        let owned = fd.try_clone().map_err(|e| e.to_string())?;
        let data = MapData::from_fd(owned).map_err(|e| e.to_string())?;
        let reader = RingBuf::try_from(Map::RingBuf(data)).map_err(|e| e.to_string())?;
        maps.reader = Some(reader);
        Ok(())
    }

    fn remove(&mut self, maps: &mut AyaCgroupMaps, name: &str) {
        maps.maps.remove(name);
    }

    fn close_maps(&mut self, maps: AyaCgroupMaps) {
        drop(maps);
    }
}

fn map_data(m: &Map) -> &MapData {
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

/// The `*SelfBypass` calls of the cgroup load.
pub trait CgroupSelfBypass {
    /// `fallbackDirectCgroup()`
    fn fallback_direct_cgroup(&self) -> Result<(), String>;
    /// `verifyDirectCgroup()`
    fn verify_direct_cgroup(&self);
}

impl CgroupSelfBypass for core_ebpf_selfbypass::SelfBypass {
    fn fallback_direct_cgroup(&self) -> Result<(), String> {
        core_ebpf_selfbypass::SelfBypass::fallback_direct_cgroup(self).map_err(|e| e.to_string())
    }
    fn verify_direct_cgroup(&self) {
        core_ebpf_selfbypass::SelfBypass::verify_direct_cgroup(self)
    }
}

/// One loaded cgroup program (`*CiliumEBPF.Program`): its own descriptor, the program staying
/// loaded while it is open.
#[derive(Debug)]
pub struct CgroupProgramFd(pub OwnedFd);

impl CgroupProgramFd {
    pub fn raw(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

#[repr(transparent)]
#[derive(Clone, Copy, Default)]
struct ControlRaw(CgroupControl);
// SAFETY: `CgroupControl` is `repr(C)` plain old data without padding (168 bytes, asserted in abi).
unsafe impl Plain for ControlRaw {}

/// AY4: `updateMap(control_map_fd, 0, control)` (cgroup_program.go:288).
pub fn write_cgroup_control(maps: &AyaCgroupMaps, control: &CgroupControl) -> Result<(), KernelError> {
    let fd = match maps.map_fd("cgroup_control") {
        Some(Ok(fd)) => fd,
        Some(Err(e)) => return Err(KernelError::other(e.message)),
        None => return Err(KernelError::other("eBPF object is missing map cgroup_control")),
    };
    fd.update(&0u32, &ControlRaw(*control), 0).map_err(|e| KernelError::cilium_map_update(e.0))
}

/// AY5: a failed `core_ebpf_loader::load` of the program object as [`LoadFailure`]: the kernel
/// errno of an aya load, otherwise the loader's text without an errno.
pub fn load_failure(e: &LoadError) -> LoadFailure {
    match e {
        LoadError::Load(inner) => {
            let k = kernel_error(inner);
            LoadFailure {
                error: KernelError { errno: k.errno, message: k.message },
                not_supported: false,
                verifier: None,
            }
        }
        other => LoadFailure::other(load_error(other, "load eBPF programs").message),
    }
}

fn verifier_log(e: &aya::programs::ProgramError) -> Option<String> {
    match e {
        aya::programs::ProgramError::LoadError { verifier_log, .. } => {
            let s = verifier_log.to_string();
            (!s.is_empty()).then_some(s)
        }
        _ => None,
    }
}

/// [`CgroupProgramOps`] over aya and the maps of [`AyaCgroupMapOps`].
pub struct AyaCgroupProgramOps<'a> {
    pub objects: CgroupObjects<'a>,
    pub maps: &'a mut AyaCgroupMaps,
    /// `b.netnsCookie` (`withCgroupNetnsFilter`, 0: no guard).
    pub netns_cookie: u64,
    pub pin_dir: PathBuf,
    pub self_bypass: Option<&'a dyn CgroupSelfBypass>,
}

impl CgroupProgramOps for AyaCgroupProgramOps<'_> {
    type Program = CgroupProgramFd;

    fn update_control(&mut self, control: &CgroupControl) -> Result<(), KernelError> {
        write_cgroup_control(self.maps, control)
    }

    fn load(
        &mut self,
        variant: &str,
        selections: &[(CgroupSlot, ProgramSelection)],
    ) -> Result<Vec<CgroupProgramFd>, LoadFailure> {
        let bytes = (self.objects)(variant)
            .ok_or_else(|| LoadFailure::other(format!("parse eBPF object: {}", missing_object(variant))))?;
        let plan = cgroup_program_plan(&self.maps.overrides, selections, self.netns_cookie);
        let mut held = Vec::with_capacity(self.maps.maps.len());
        for (name, fd) in &self.maps.maps {
            let fail = |e: String| LoadFailure::other(format!("inspect replacement eBPF map {name}: {e}"));
            let owned = fd.try_clone().map_err(|e| fail(e.to_string()))?;
            let data = MapData::from_fd(owned).map_err(|e| fail(e.to_string()))?;
            let map = Map::from_map_data(data).map_err(|e| fail(e.to_string()))?;
            held.push((name.clone(), map));
        }
        let replacements: Vec<Replacement<'_>> =
            held.iter().map(|(n, m)| Replacement { object_map: n.as_str(), map: m }).collect();
        let mut ebpf =
            core_ebpf_loader::load(bytes, &plan, &replacements, &self.pin_dir).map_err(|e| load_failure(&e))?;
        let mut out = Vec::with_capacity(selections.len());
        for (_, sel) in selections {
            let name = sel.kernel_name.as_str();
            let loaded = match ebpf.program_mut(name) {
                Some(Program::CgroupSockAddr(p)) => p.load(),
                Some(Program::CgroupSock(p)) => p.load(),
                Some(_) => {
                    return Err(LoadFailure::other(format!("eBPF program section has unknown type: {}", sel.section)))
                }
                None => return Err(LoadFailure::other(format!("loaded eBPF collection is missing program {name}"))),
            };
            if let Err(e) = loaded {
                let k = kernel_error(&e);
                let mut f = LoadFailure { error: k, not_supported: false, verifier: verifier_log(&e) };
                f.error.message = format!("load program {name}: {}", f.error.message);
                return Err(f);
            }
            let fd = ebpf
                .program(name)
                .and_then(|p| p.fd().ok())
                .and_then(|fd| fd.as_fd().try_clone_to_owned().ok())
                .ok_or_else(|| LoadFailure::other(format!("duplicate eBPF program {name}")))?;
            out.push(CgroupProgramFd(fd));
        }
        // the programs stay loaded through their own descriptors
        drop(ebpf);
        Ok(out)
    }

    fn close_release_reader(&mut self) -> Result<(), String> {
        drop(self.maps.reader.take());
        Ok(())
    }

    fn fallback_direct_cgroup(&mut self) -> Result<(), String> {
        match self.self_bypass {
            Some(b) => b.fallback_direct_cgroup(),
            None => Ok(()),
        }
    }

    fn verify_direct_cgroup(&mut self) {
        if let Some(b) = self.self_bypass {
            b.verify_direct_cgroup();
        }
    }

    fn close_programs(&mut self, programs: Vec<CgroupProgramFd>) {
        drop(programs);
    }
}

#[cfg(test)]
#[path = "cgroup_aya_tests.rs"]
mod tests;
