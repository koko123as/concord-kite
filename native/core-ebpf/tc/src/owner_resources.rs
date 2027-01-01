//! The TC owner's `RuntimeResources` (R28 c1): what the TC data plane holds, handed to the
//! kernel-runtime inspection ([`crate::runtime_resources`]).
//!
//! sing-ebpf @57b271b `internal/core/runtime_resources.go::{add (32-60), TCBackend.RuntimeResources
//! (68-79), TCBackend.DeliveryResources (81-98)}`, `runtime/api.go::tcDataPlane.RuntimeResources
//! (55-72)`; sing-box e04d310 `protocol/ebpf/diagnostics_api.go:81-93` (the owner is
//! `i.tcDataPlaneInstance()`), `kernel_runtime_adapter.go:14-25`.
//!
//! Behaviour list (one test each, in `owner_resources_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | RT1 | a plane without a backend (never started / closed) reports nothing, no error | runtime/api.go:57-62 |
//! | RT2 | a backend with a runtime reports its programs and maps, each map with the runtime's metadata for its C name (`mapMetadataFromOverrides`; a name the overrides do not classify is the zero metadata normalized) | runtime_resources.go:74-76, 56-57; tc.go:417; loader.go:295-301 |
//! | RT3 | a closed backend (no runtime) reports nothing, no error | runtime_resources.go:74 |
//! | RT4 | a program or map info that fails is joined into `Error` and skipped, the rest still read; programs before maps | runtime_resources.go:37-41, 51-55 |
//! | RT5 | an object without a kernel id (`ID()` not ok) is skipped without an error; a missing object (nil) likewise | runtime_resources.go:34-36, 42, 48-50, 56 |
//! | RT6 | the ICMP echo-reply backend's resources are merged in; this port never loads it (prepare refuses `ICMPEchoReply`), so it adds nothing | runtime_resources.go:77, 123-133 |
//! | RD1 | delivery: each caller-owned netkit program is added as a program, no map | runtime_resources.go:87 |
//! | RD2 | delivery with a private lookup collection and a live runtime: each of its programs, and its maps with `private_control_map` = the runtime's `tc_control` metadata, `private_listeners` = the runtime's `tc_listener_sockets` metadata, `private_entry_map` = configured policy, any other name the zero metadata | runtime_resources.go:88-96 |
//! | RD3 | a private lookup while the backend is closed adds only the netkit programs | runtime_resources.go:88 |
//! | DP1 | the plane: the backend's resources, then (with a current delivery link) the delivery's programs, maps and error appended | runtime/api.go:63-69 |
//! | CG1 | the cgroup backend with a runtime reports its programs (a slot without a program is Go's nil) and maps, each map with the runtime's metadata for its C name (`cgroup_map_metadata`, recorded when the maps are created) | runtime_resources.go:104-108; cgroup_maps.go:152 |
//! | CG2 | a closed cgroup backend (no runtime) reports nothing, no error | runtime_resources.go:106 |
//! | CG3 | the cgroup backend is a kernel-runtime owner (`cgroupBackendInstance()`) | diagnostics_api.go:83; kernel_runtime_adapter.go:14-16 |
//! | SH1 | the shared packet-rewrite backend with a runtime reports its programs and maps, each map with the runtime's metadata for its C name (`shared_map_metadata`: the overrides' plus the fallback bypass tries as configured policy), under the backend's lock; the ICMP echo-reply part adds nothing (never loaded, as RT6) | runtime_resources.go:111-122; shared_network_backend.go:276-287, 344-356 |
//! | SH2 | a closed shared backend (no runtime) reports nothing, no error | runtime_resources.go:117 |
//! | SH3 | the shared data plane: its backend's resources (`sharedBackendInstance()`), nothing without a backend | diagnostics_api.go:90-92; runtime_resources.go:112-114 |
//! | SH4 | the aya shared runtime keeps `runtimeState.mapMetadata` as loaded (`shared_map_metadata` of its inputs) and reports only loaded programs | shared_network_backend.go:287, 355; runtime_resources.go:118 |
//!
//! Decisions (参考 + 理由):
//! - The Go runtime keeps `programs` as an index-addressed slice with nils; here the runtime's
//!   programs are its loaded sets' programs still in use (a reloaded one, B7K K5, only once).
//!   The inspection sorts and de-duplicates by id (runtime_resources.go:178-189), so only the
//!   order of joined info errors between programs can differ (推断: unobservable in practice,
//!   `BPF_OBJ_GET_INFO_BY_FD` on an owned fd fails only on `EFAULT` / `ENOMEM`).
//! - Go snapshots the owner under `lifecycleAccess` and calls `RuntimeResources` after it,
//!   under the plane's own `access`. Here the plane lives under the listener's interface lock
//!   (its only lock), so the ext layer reads the resources under that lock and inspects them
//!   after releasing it (diagnostics_api.go:78-94: "enumerate only those IDs outside the
//!   lifecycle lock" — the map scans stay outside).

use std::collections::BTreeMap;

use core_ebpf_loader::plan::MapMetadata;

use crate::backend::TcBackend;
use crate::delivery_hooks::{IsolatedHooks, Owned};
use crate::runtime_resources::{RuntimeMapInfo, RuntimeProgram, RuntimeResources};

/// `Program.Info()` + `ID()`: `Ok(None)` is a program without an id.
pub type ProgramInfo = Result<Option<RuntimeProgram>, String>;
/// `Map.Info()` + `ID()`: `Ok(None)` is a map without an id.
pub type MapInfo = Result<Option<(u32, RuntimeMapInfo)>, String>;

/// The infos of what one kernel object holder owns: its programs, and its maps by C name.
#[derive(Debug, Default, Clone)]
pub struct OwnerInfos {
    pub programs: Vec<ProgramInfo>,
    pub maps: Vec<(String, MapInfo)>,
}

/// A backend's runtime (`b.runtime`) as `RuntimeResources` reads it: its programs and maps, and
/// the metadata its loader selected (`b.runtime.mapMetadata`).
pub trait RuntimeInfos {
    fn runtime_infos(&self) -> OwnerInfos;
    fn map_metadata(&self) -> BTreeMap<String, MapMetadata>;
}

/// CG1/CG2: runtime_resources.go:100-110 past `b.access`: a runtime's programs and maps with its
/// metadata; no runtime (closed) nothing.
pub fn runtime_owner_resources<R: RuntimeInfos>(runtime: Option<&R>) -> RuntimeResources {
    let mut r = RuntimeResources::default();
    if let Some(runtime) = runtime {
        add_owner_infos(&mut r, runtime.runtime_infos(), &runtime.map_metadata());
    }
    r
}

/// SH1/SH2: runtime_resources.go:111-122 past `b.access`: the runtime's programs and maps with
/// its metadata, then `merge(b.icmpEchoReply.RuntimeResources())`, which is always empty here
/// (RT6: this port never loads the ICMP echo-reply backend).
pub fn shared_owner_resources<R: RuntimeInfos>(runtime: Option<&R>) -> RuntimeResources {
    let mut r = runtime_owner_resources(runtime);
    r.merge(RuntimeResources::default());
    r
}

/// RT2/RT4/RT5: runtime_resources.go:32-60 `add(programs, maps, metadata)`; `metadata[name]`
/// absent is the zero metadata normalized ([`MapMetadata::UNKNOWN`]).
pub fn add_owner_infos(r: &mut RuntimeResources, infos: OwnerInfos, metadata: &BTreeMap<String, MapMetadata>) {
    for program in infos.programs {
        r.add_program(program);
    }
    for (name, map) in infos.maps {
        r.add_map(map, metadata.get(&name).copied().unwrap_or(MapMetadata::UNKNOWN));
    }
}

/// RD2: runtime_resources.go:92-96, the private lookup collection's metadata by C map name.
pub fn private_lookup_metadata(runtime: &BTreeMap<String, MapMetadata>) -> BTreeMap<String, MapMetadata> {
    let of = |name: &str| runtime.get(name).copied().unwrap_or(MapMetadata::UNKNOWN);
    BTreeMap::from([
        ("private_control_map".to_owned(), of("tc_control")),
        ("private_listeners".to_owned(), of("tc_listener_sockets")),
        ("private_entry_map".to_owned(), MapMetadata::CONFIGURED_POLICY),
    ])
}

/// RD1–RD3: runtime_resources.go:84-98 `DeliveryResources(programs, lookup)` past the lock:
/// `runtime_metadata` is `b.runtime.mapMetadata`, `None` when the backend is closed.
pub fn delivery_resources(
    netkit_programs: &[Owned],
    lookup: Option<&Owned>,
    runtime_metadata: Option<&BTreeMap<String, MapMetadata>>,
) -> RuntimeResources {
    let mut r = RuntimeResources::default();
    for program in netkit_programs {
        // RD1: `r.add(programs, nil, nil)`
        for info in program.runtime_infos().programs {
            r.add_program(info);
        }
    }
    if let (Some(lookup), Some(runtime)) = (lookup, runtime_metadata) {
        add_owner_infos(&mut r, lookup.runtime_infos(), &private_lookup_metadata(runtime));
    }
    r
}

/// RT1/DP1: runtime/api.go:57-72 `tcDataPlane.RuntimeResources` past the plane's lock: no
/// backend is nothing; otherwise the backend's resources, then the current delivery link's
/// programs, maps and error appended (`resources.Error = E.Errors(resources.Error, extra.Error)`).
pub fn plane_resources(backend: Option<&TcBackend>, delivery: Option<&IsolatedHooks>) -> RuntimeResources {
    let Some(backend) = backend else { return RuntimeResources::default() };
    let mut resources = backend.runtime_resources();
    if let Some(hooks) = delivery {
        resources.merge(backend.delivery_resources(&hooks.netkit_programs, hooks.private_lookup.as_ref()));
    }
    resources
}

#[cfg(test)]
#[path = "owner_resources_tests.rs"]
mod tests;
