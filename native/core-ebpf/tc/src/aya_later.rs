//! The later loads over a TC runtime's maps (b.2 B7 kernel side, "B7K"): `LoadPrivateLookup`,
//! `LoadNetkitDeliveryPrograms` and `useDirectTCPListenersLocked` over aya, for
//! [`crate::aya_load::AyaTcObjects`].
//!
//! sing-ebpf @57b271b `internal/core/tc.go::{useDirectTCPListenersLocked (954-980),
//! LoadNetkitDeliveryPrograms (1322-1349), LoadPrivateLookup (1374-1411)}`, `loader.go::
//! {loadObjectPrograms (380-386), loadObjectProgramsWithOptions (388-481)}`, cilium/ebpf @862b60f
//! `map.go::{Freeze (1604-1616), Put (1032-1034)}`. The decisions taken under the backend's lock
//! (requireUsable, the stale-entry check, which programs, gate written then frozen, a failed gate
//! closing the collection, the listener mode after a reload) stay in [`crate::backend`],
//! [`crate::native_load`] and [`crate::listener`]; this is the object load behind them.
//!
//! Behaviour list (one test each, in `aya_later_tests.rs`; `#[ignore]`d ones are privileged and
//! run by the core-ebpf-privileged-tc job with `KITE_EBPF_PRIV=1`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | K1 | a loader given [`AyaLaterLoads`] hands each attempt's maps a [`LaterContext`]: the plain and storage objects, the attempt, its map inputs and netns cookie; a later load reuses the attempt's map plan (every runtime map is a replacement, as `b.runtime.maps` is in Go); without it the later loads keep the NL4 / LP2 errors | tc.go:967, 1343, 1395-1396; loader.go:423-447 |
//! | K2 | `LoadPrivateLookup`'s object: no private lookup object configured is `native netkit delivery is not available in this port` (the B6 fallback); `plan::private_lookup` (`sb_private_ctl` / `sb_private_sock` / `sb_private_gate`, program `sb_private_lkup` from section `sk_lookup`), `private_control_map` / `private_listeners` replaced by the runtime's `tc_control` / `tc_listener_sockets` (a runtime without one is `eBPF object is missing map <name>`), the gate the object's own | tc.go:1385-1401 |
//! | K3 | the gate: key 0 = `[ifindex, generation]` (two native-endian u32, `BPF_ANY`), a failed put is cilium's `update: <e>` text; then `BPF_MAP_FREEZE`, a failed freeze `can't freeze map: <errno>`; once frozen userspace writes are refused (EPERM) while the program keeps reading it; the returned resource's fd is `sb_private_lkup`'s | tc.go:1402-1411; map.go:1032-1034, 1604-1616 |
//! | K4 | `LoadNetkitDeliveryPrograms`' load: the storage object exactly when asked (`selfStorageActive`; none configured is `parse eBPF object: no TC storage object`), the selections' sections under their kernel names in order over the runtime maps, one caller-owned resource per program (its own fd, closed independently of the runtime) | tc.go:1331-1348; loader.go:380-481 |
//! | K5 | `useDirectTCPListenersLocked`'s swap: only when the runtime loaded `sb_tc_deliver`, load `classifier/isolated_delivery_legacy` as `sb_tc_deliver` from the plain object (`loadTC`, also for a storage attempt) over the runtime maps; on success the old program is closed (its close error is the reload's) and the delivery program's fd is the new one's; a failed load keeps the old program and is the error; nothing loaded is `Ok` with nothing replaced | tc.go:954-980 |
//! | K6 | every later load with replacements takes its own [`ReplacementPinDir`] under the context's bpffs root, removed again on every path (B2d D10 P1-P4); a root that is not bpffs is `replacement eBPF map pins need bpffs at <root>: <e>` before anything is parsed | pin_dir.rs P1-P4; loader.go:423-447 |
//!
//! Divergences (aya, not cilium/ebpf; 推断 unless a test says otherwise):
//!
//! - V1 aya 0.16's `SchedClassifier::load` sets no expected attach type, where Go loads the
//!   netkit programs with `AttachNetkitPrimary` / `AttachNetkitPeer` / `AttachTCXIngress`. The
//!   kernel's `bpf_prog_load_check_attach` does not check it for `BPF_PROG_TYPE_SCHED_CLS` and
//!   `bpf_prog_attach_check_attach_type` accepts any SCHED_CLS program for TCX / netkit links, so
//!   the attach is the same; the privileged `k4_netkit_programs_load_over_the_runtime_maps` loads
//!   them, the netkit attach itself is the delivery hooks' (B6) privileged step.
//! - V2 the private lookup's load errors are Go's text only for an errno class (the bare errno
//!   text); cilium words the rest of `NewCollectionWithOptions`' chain differently from aya.
//! - V3 cilium's `Freeze` reports a missing-feature error in place of the errno on a kernel
//!   without map mutability modifiers (< 5.2); here the errno text is kept (Android's 5.4+
//!   kernels always have BPF_MAP_FREEZE).
//! - V4 `useDirectTCPListenersLocked` with no delivery program loaded still parses the object in
//!   Go (a load with no selections); here nothing is parsed. Both replace nothing and return nil
//!   for a well-formed object.

use std::collections::BTreeMap;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::path::PathBuf;
use std::sync::Arc;

use aya::maps::{Map, MapData};
use aya::programs::Program;
use core_ebpf_loader::plan::{private_lookup, TcMapInputs, PRIVATE_LOOKUP_REPLACEMENTS};
use core_ebpf_loader::{LoadError, Plan, ProgramSelection, Replacement};
use core_ebpf_maps::MapFd;

use crate::aya_load::{dup, kernel_error, load_error, load_program_set, maps_plan, AyaTcMaps, ProgramSet};
use crate::delivery_backend_prod::NATIVE_NETKIT_UNAVAILABLE;
use crate::delivery_hooks::{HookLinkInfo, HookResource, Owned};
use crate::error::KernelError;
use crate::listener::DirectReload;
use crate::listener_prod::DIRECT_RELOAD_UNAVAILABLE;
use crate::native_load::{NativeProgramSelection, PrivateLookupCollection};
use crate::pin_dir::{fs_type, process_alive, ReplacementPinDir, BPFFS_ROOT};
use crate::prepare::{kernel_name, TcAttempt};
use crate::TcError;

/// K5: tc.go:966 `add(tcProgramDeliveryIngress, "classifier/isolated_delivery_legacy", ...)`.
pub const DIRECT_DELIVERY_SECTION: &str = "classifier/isolated_delivery_legacy";
/// K2: tc.go:1392 `spec.Programs["sing_ebpf_private_lookup"].Name = "sb_private_lkup"`.
pub const PRIVATE_LOOKUP_PROGRAM: &str = "sb_private_lkup";
/// K2: tc.go:1391 `spec.Maps["private_entry_map"].Name = "sb_private_gate"`.
pub const PRIVATE_GATE_MAP: &str = "sb_private_gate";
/// linux/bpf.h `BPF_MAP_FREEZE`
pub const BPF_MAP_FREEZE: i64 = 22;

/// K1: what the later loads need beyond the attempt (given to the loader by its owner).
#[derive(Clone, Debug)]
pub struct AyaLaterLoads {
    /// `BPFGen.LoadPrivateLookup`'s object (`private_lookup.bpf.c`); `None` keeps NL4 for it.
    pub private_lookup_object: Option<Arc<[u8]>>,
    /// The bpffs root each later load makes its [`ReplacementPinDir`] under (K6).
    pub pin_root: PathBuf,
}

impl AyaLaterLoads {
    /// Production: the pin directories under [`BPFFS_ROOT`].
    pub fn new(private_lookup_object: Option<Arc<[u8]>>) -> Self {
        Self { private_lookup_object, pin_root: PathBuf::from(BPFFS_ROOT) }
    }
}

/// K1: one attempt's later-load context (`loadTC` / `loadTCStorage`, the attempt's map plan).
#[derive(Debug)]
pub struct LaterContext {
    pub plain: Arc<[u8]>,
    pub storage: Option<Arc<[u8]>>,
    pub map_inputs: TcMapInputs,
    pub attempt: TcAttempt,
    pub netns_cookie: u64,
    pub loads: AyaLaterLoads,
}

impl LaterContext {
    /// K6: a fresh pin directory for one later load.
    pub fn pin_dir(&self) -> Result<ReplacementPinDir, TcError> {
        ReplacementPinDir::create_in(&self.loads.pin_root, fs_type, process_alive)
    }

    /// K4 (and K5 with `storage = false`): the object of a later program load.
    pub fn object(&self, storage: bool) -> Result<&[u8], TcError> {
        if storage {
            self.storage.as_deref().ok_or_else(|| TcError::invalid("no TC storage object").cause("parse eBPF object"))
        } else {
            Ok(&self.plain)
        }
    }

    /// K1/K4/K5: the attempt's maps with `sections` under their kernel names.
    pub fn programs_plan(&self, sections: &[(&str, &'static str)]) -> Plan {
        Plan {
            programs: sections
                .iter()
                .map(|(s, k)| ProgramSelection { section: (*s).to_owned(), kernel_name: (*k).to_owned() })
                .collect(),
            ..maps_plan(&self.map_inputs, self.attempt, self.netns_cookie)
        }
    }
}

/// K4: the netkit selections as `(section, kernel name)`.
pub fn native_sections(selections: &[NativeProgramSelection]) -> Vec<(&'static str, &'static str)> {
    selections.iter().map(|s| (s.section, s.kernel_name)).collect()
}

/// K5: which delivery program a direct-listener reload replaces (tc.go:961-966: only a loaded
/// `tcProgramDeliveryIngress`).
pub fn direct_reload_sections(delivery_loaded: bool) -> Vec<(&'static str, &'static str)> {
    if delivery_loaded {
        vec![(DIRECT_DELIVERY_SECTION, kernel_name::TC_DELIVERY)]
    } else {
        Vec::new()
    }
}

/// K2: the runtime maps that replace the private lookup object's, as `(object map, runtime fd)`.
pub fn private_lookup_replacements(
    maps: &BTreeMap<String, OwnedFd>,
) -> Result<Vec<(&'static str, BorrowedFd<'_>)>, TcError> {
    PRIVATE_LOOKUP_REPLACEMENTS
        .iter()
        .map(|(object_map, runtime)| {
            maps.get(*runtime)
                .map(|fd| (*object_map, fd.as_fd()))
                .ok_or_else(|| TcError::invalid(format!("eBPF object is missing map {runtime}")))
        })
        .collect()
}

/// K3: the gate value `[2]uint32{ifindex, generation}` as the kernel reads it.
pub fn gate_value(ifindex: u32, generation: u32) -> [u8; 8] {
    let mut v = [0u8; 8];
    v[..4].copy_from_slice(&ifindex.to_ne_bytes());
    v[4..].copy_from_slice(&generation.to_ne_bytes());
    v
}

/// One caller-owned program (K4): its own descriptor, closed on `close` or drop.
#[derive(Debug)]
pub struct AyaProgram {
    fd: Option<OwnedFd>,
}

impl HookResource for AyaProgram {
    fn close(&mut self) -> Result<(), KernelError> {
        self.fd = None;
        Ok(())
    }
    fn fd(&self) -> i32 {
        self.fd.as_ref().map_or(-1, |f| f.as_raw_fd())
    }
    fn info(&mut self) -> Result<Option<HookLinkInfo>, KernelError> {
        Ok(None)
    }
    /// RD1: runtime_resources.go:87 — the program's `Info()`; a closed one is Go's nil.
    fn runtime_infos(&self) -> crate::owner_resources::OwnerInfos {
        let mut infos = crate::owner_resources::OwnerInfos::default();
        if let Some(fd) = &self.fd {
            infos.programs.push(crate::runtime_resources_prod::program_info_by_fd(fd.as_fd()));
        }
        infos
    }
}

fn program_fd(ebpf: &aya::Ebpf, name: &str) -> Result<OwnedFd, TcError> {
    let p = ebpf
        .program(name)
        .ok_or_else(|| TcError::invalid(format!("loaded eBPF collection is missing program {name}")))?;
    let fd = p.fd().map_err(|e| TcError::kernel(format!("eBPF program {name}: {e}")))?;
    fd.as_fd().try_clone_to_owned().map_err(|e| TcError::kernel(format!("duplicate eBPF program {name}: {e}")))
}

/// K4: tc.go:1331-1348 over the runtime maps.
pub fn load_native_programs(
    maps: &AyaTcMaps,
    storage: bool,
    selections: &[NativeProgramSelection],
) -> Result<Vec<Owned>, TcError> {
    let Some(ctx) = maps.later() else {
        return Err(TcError::kernel(NATIVE_NETKIT_UNAVAILABLE));
    };
    let pins = ctx.pin_dir()?;
    let object = ctx.object(storage)?;
    let sections = native_sections(selections);
    let plan = ctx.programs_plan(&sections);
    let set = load_program_set(object, &plan, maps.maps_by_name(), pins.path(), &sections)?;
    let mut out: Vec<Owned> = Vec::with_capacity(sections.len());
    for (_, name) in &sections {
        out.push(Box::new(AyaProgram { fd: Some(program_fd(&set.ebpf, name)?) }));
    }
    // the set's own descriptors go; each caller-owned one keeps its program loaded
    drop(set);
    Ok(out)
}

/// K5: tc.go:954-980 (`programsExposed` / `Enabled` are the caller's check, listener.rs L4).
pub fn use_direct_tcp_listeners(maps: &mut AyaTcMaps) -> DirectReload {
    let Some(ctx) = maps.later().cloned() else {
        return Err(TcError::kernel(DIRECT_RELOAD_UNAVAILABLE));
    };
    let delivery = kernel_name::TC_DELIVERY;
    let old = maps.program_sets_mut().iter().rposition(|p| p.names.contains(&delivery));
    let sections = direct_reload_sections(old.is_some());
    let Some(old) = old else {
        return Ok(None);
    };
    let pins = ctx.pin_dir()?;
    // tc.go:967 `loadObjectPrograms(loadTC, ...)`: the plain object whatever the attempt
    let object = ctx.object(false)?;
    let plan = ctx.programs_plan(&sections);
    let set = load_program_set(object, &plan, maps.maps_by_name(), pins.path(), &sections)?;
    drop(pins);
    let sets = maps.program_sets_mut();
    let close = close_program(&mut sets[old], delivery);
    sets.push(set);
    Ok(close)
}

/// K5: tc.go:973 `b.runtime.programs[index].Close()`.
fn close_program(set: &mut ProgramSet, name: &'static str) -> Option<TcError> {
    set.names.retain(|n| *n != name);
    let r = match set.ebpf.program_mut(name) {
        Some(Program::SchedClassifier(c)) => c.unload(),
        Some(Program::SkLookup(s)) => s.unload(),
        _ => Ok(()),
    };
    r.err().map(|e| TcError::kernel(format!("close eBPF program {name}: {e}")))
}

/// K2/K3: the loaded private lookup collection.
pub struct AyaPrivateLookup {
    ebpf: Option<aya::Ebpf>,
}

impl AyaPrivateLookup {
    fn gate(&self) -> Result<MapFd, TcError> {
        let ebpf = self.ebpf.as_ref().ok_or_else(TcError::closed)?;
        let m = ebpf
            .map(PRIVATE_GATE_MAP)
            .ok_or_else(|| TcError::invalid(format!("eBPF object is missing map {PRIVATE_GATE_MAP}")))?;
        let data = match m {
            Map::Array(d) => d,
            _ => return Err(TcError::invalid(format!("eBPF map {PRIVATE_GATE_MAP} is not an array"))),
        };
        Ok(MapFd::from_owned(dup(data.fd().as_fd(), PRIVATE_GATE_MAP)?))
    }
}

impl PrivateLookupCollection for AyaPrivateLookup {
    fn put_gate(&mut self, ifindex: u32, generation: u32) -> Result<(), TcError> {
        let gate = self.gate()?;
        gate.update(&0u32, &gate_value(ifindex, generation), 0)
            .map_err(|e| TcError::kernel(core_ebpf_probe::bpf::map_update_error_text(e.0)))
    }
    fn freeze_gate(&mut self) -> Result<(), TcError> {
        let gate = self.gate()?;
        freeze_map(gate.raw())
    }
    fn close(&mut self) {
        self.ebpf = None;
    }
    fn into_owned(mut self: Box<Self>) -> Owned {
        let ebpf = self.ebpf.take();
        let fd = ebpf.as_ref().and_then(|e| program_fd(e, PRIVATE_LOOKUP_PROGRAM).ok());
        Box::new(PrivateLookupResource { _ebpf: ebpf, fd })
    }
}

/// K3: the collection as the delivery hooks hold it; its descriptor is `sb_private_lkup`'s.
pub struct PrivateLookupResource {
    _ebpf: Option<aya::Ebpf>,
    fd: Option<OwnedFd>,
}

impl std::fmt::Debug for PrivateLookupResource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrivateLookupResource").field("fd", &self.fd).finish()
    }
}

impl HookResource for PrivateLookupResource {
    fn close(&mut self) -> Result<(), KernelError> {
        self.fd = None;
        self._ebpf = None;
        Ok(())
    }
    fn fd(&self) -> i32 {
        self.fd.as_ref().map_or(-1, |f| f.as_raw_fd())
    }
    fn info(&mut self) -> Result<Option<HookLinkInfo>, KernelError> {
        Ok(None)
    }
    /// RD2: runtime_resources.go:89-92 — `lookup.Programs` (the loaded ones) and `lookup.Maps`
    /// by their C names (the plan's kernel names mapped back, `plan::private_lookup`).
    fn runtime_infos(&self) -> crate::owner_resources::OwnerInfos {
        use crate::runtime_resources_prod::{map_info_by_fd, program_info_by_fd};
        let mut infos = crate::owner_resources::OwnerInfos::default();
        let Some(ebpf) = &self._ebpf else { return infos };
        for (_, program) in ebpf.programs() {
            if let Ok(fd) = program.fd() {
                infos.programs.push(program_info_by_fd(fd.as_fd()));
            }
        }
        let names = private_lookup_c_names();
        for (kernel_name, map) in ebpf.maps() {
            let c_name = names.get(kernel_name).cloned().unwrap_or_else(|| kernel_name.to_owned());
            infos.maps.push((c_name, map_info_by_fd(crate::aya_load::map_data(map).fd().as_fd())));
        }
        infos
    }
}

/// RD2: the private lookup object's kernel map names back to their C names.
fn private_lookup_c_names() -> std::collections::BTreeMap<String, String> {
    core_ebpf_loader::plan::private_lookup().maps.into_iter().map(|(c, o)| (o.name, c)).collect()
}

/// K3: cilium `Map.Freeze` (map.go:1604-1616): `BPF_MAP_FREEZE`, `can't freeze map: <errno>`.
pub fn freeze_map(fd: i32) -> Result<(), TcError> {
    let mut attr = [0u8; 64];
    attr[..4].copy_from_slice(&(fd as u32).to_ne_bytes());
    // SAFETY: a zero-padded bpf_attr holding only the map fd.
    let r = unsafe { libc::syscall(libc::SYS_bpf, BPF_MAP_FREEZE, attr.as_mut_ptr(), attr.len() as u32) };
    if r < 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
        return Err(TcError::kernel(format!("can't freeze map: {}", KernelError::errno(errno).message)));
    }
    Ok(())
}

/// K2: a private lookup load error (V2): the errno text alone for an errno, else aya's text.
fn private_load_error(e: &LoadError) -> TcError {
    match e {
        LoadError::Load(inner) => TcError::kernel(kernel_error(inner).message),
        other => load_error(other, "load eBPF programs"),
    }
}

/// K2: tc.go:1385-1401 over the runtime maps.
pub fn load_private_lookup(maps: &AyaTcMaps) -> Result<Box<dyn PrivateLookupCollection>, TcError> {
    Ok(Box::new(load_private_lookup_collection(maps)?))
}

/// K2 before the collection is boxed (the privileged test looks at its maps).
pub fn load_private_lookup_collection(maps: &AyaTcMaps) -> Result<AyaPrivateLookup, TcError> {
    let Some(ctx) = maps.later() else {
        return Err(TcError::kernel(NATIVE_NETKIT_UNAVAILABLE));
    };
    let Some(object) = ctx.loads.private_lookup_object.as_deref() else {
        return Err(TcError::kernel(NATIVE_NETKIT_UNAVAILABLE));
    };
    let runtime = private_lookup_replacements(maps.maps_by_name())?;
    // K6 / W2a: the load holds its own replacement pin directory (refused before any map is
    // inspected when it is not on bpffs), gone when the load returns
    let mut ebpf = crate::prepare_prod::with_replacement_pin_dir(
        || ctx.pin_dir(),
        |dir| {
            let mut held = Vec::with_capacity(runtime.len());
            for (object_map, fd) in runtime {
                let data = MapData::from_fd(dup(fd, object_map)?)
                    .map_err(|e| TcError::kernel(format!("inspect replacement eBPF map {object_map}: {e}")))?;
                let map = Map::from_map_data(data)
                    .map_err(|e| TcError::kernel(format!("inspect replacement eBPF map {object_map}: {e}")))?;
                held.push((object_map, map));
            }
            let replacements: Vec<Replacement<'_>> =
                held.iter().map(|(n, m)| Replacement { object_map: n, map: m }).collect();
            core_ebpf_loader::load(object, &private_lookup(), &replacements, dir).map_err(|e| private_load_error(&e))
        },
    )?;
    match ebpf.program_mut(PRIVATE_LOOKUP_PROGRAM) {
        Some(Program::SkLookup(p)) => p.load().map_err(|e| TcError::kernel(kernel_error(&e).message))?,
        Some(_) => return Err(TcError::invalid("eBPF program section has unknown type: sk_lookup")),
        None => {
            return Err(TcError::invalid(format!("loaded eBPF collection is missing program {PRIVATE_LOOKUP_PROGRAM}")))
        }
    }
    Ok(AyaPrivateLookup { ebpf: Some(ebpf) })
}

#[cfg(test)]
#[path = "aya_later_tests.rs"]
mod tests;
