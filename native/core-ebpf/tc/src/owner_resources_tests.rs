//! RT1–RT6, RD1–RD3, DP1 of [`crate::owner_resources`] (sing-ebpf @57b271b
//! `internal/core/runtime_resources.go`, `runtime/api.go`), one test each.

use std::collections::BTreeMap;

use super::*;
use crate::backend::{LoadedTc, TcObjects};
use crate::control::ControlWriter;
use crate::delivery_hooks::{HookLinkInfo, HookResource};
use crate::error::KernelError;
use crate::TcError;
use core_ebpf_abi::tc::{TcBypassPolicy, TcControl};

// ---- fakes ----

fn prog(id: u32) -> RuntimeProgram {
    RuntimeProgram { id, name: format!("sb_p{id}"), program_type: 3, map_ids: vec![] }
}

fn map(id: u32) -> MapInfo {
    Ok(Some((
        id,
        RuntimeMapInfo { name: format!("sb_m{id}"), map_type: 1, key_size: 4, value_size: 4, max_entries: 8, flags: 0 },
    )))
}

/// `b.runtime`: fixed infos and metadata.
#[derive(Clone, Default)]
struct Objects {
    infos: OwnerInfos,
    metadata: BTreeMap<String, MapMetadata>,
}

impl TcObjects for Objects {
    fn close(&mut self, _: bool, _: bool) -> Result<(), TcError> {
        Ok(())
    }
    fn runtime_infos(&self) -> OwnerInfos {
        self.infos.clone()
    }
    fn map_metadata(&self) -> BTreeMap<String, MapMetadata> {
        self.metadata.clone()
    }
}

struct Writer;

impl ControlWriter for Writer {
    fn write_bypass_policy(&mut self, _: &TcBypassPolicy) -> Result<(), KernelError> {
        Ok(())
    }
    fn write_control(&mut self, _: &TcControl) -> Result<(), KernelError> {
        Ok(())
    }
}

fn backend(o: Objects) -> TcBackend {
    let loaded = LoadedTc {
        objects: Box::new(o),
        control_maps: Box::new(Writer),
        assignment: Box::new(crate::assignment_store::tests::FakeMap::new()),
        udp_lookup: Box::new(crate::assignment_store::tests::FakeMap::new()),
        claim: None,
        returns: None,
        return_fragments: None,
        peer_redirect_available: false,
        shared_redirect: Default::default(),
        tcp_listener_map: true,
        udp_listener_map: true,
        self_map_external: false,
        self_storage_external: false,
        host_addresses: Box::new(crate::host_policy::tests::FakeHost::default()),
        listener_sockets: None,
    };
    let prepared = crate::delivery_backend_prod::tests::prepared(true, false);
    TcBackend::assemble(&prepared, loaded, || Ok(())).unwrap()
}

/// A delivery-owned object (netkit program or private lookup collection) with fixed infos.
#[derive(Debug)]
struct Resource(OwnerInfos);

impl HookResource for Resource {
    fn close(&mut self) -> Result<(), KernelError> {
        Ok(())
    }
    fn fd(&self) -> i32 {
        3
    }
    fn info(&mut self) -> Result<Option<HookLinkInfo>, KernelError> {
        Ok(None)
    }
    fn runtime_infos(&self) -> OwnerInfos {
        self.0.clone()
    }
}

fn owned(programs: Vec<ProgramInfo>, maps: Vec<(&str, MapInfo)>) -> Owned {
    Box::new(Resource(OwnerInfos { programs, maps: maps.into_iter().map(|(n, m)| (n.to_owned(), m)).collect() }))
}

fn ids(r: &RuntimeResources) -> (Vec<u32>, Vec<u32>) {
    (r.programs.iter().map(|p| p.id).collect(), r.maps.iter().map(|m| m.id).collect())
}

fn metadata(r: &RuntimeResources) -> Vec<MapMetadata> {
    r.maps.iter().map(|m| m.metadata()).collect()
}

fn runtime_objects() -> Objects {
    Objects {
        infos: OwnerInfos {
            programs: vec![Ok(Some(prog(1))), Ok(Some(prog(2)))],
            maps: vec![
                ("tc_assignment".into(), map(10)),
                ("tc_control".into(), map(11)),
                ("tc_unclassified".into(), map(12)),
            ],
        },
        metadata: BTreeMap::from([
            ("tc_assignment".to_owned(), MapMetadata::CRITICAL_RUNTIME),
            ("tc_control".to_owned(), MapMetadata::RUNTIME),
            ("tc_listener_sockets".to_owned(), MapMetadata::RUNTIME_CACHE),
        ]),
    }
}

// ---- RT ----

/// RT1 — runtime/api.go:57-62: `d.backend == nil` returns the zero resources.
#[test]
fn rt1_plane_without_backend_reports_nothing() {
    let hooks = IsolatedHooks { netkit_programs: vec![owned(vec![Ok(Some(prog(5)))], vec![])], ..Default::default() };
    assert_eq!(plane_resources(None, Some(&hooks)), RuntimeResources::default());
    assert_eq!(plane_resources(None, None), RuntimeResources::default());
}

/// RT2 — runtime_resources.go:74-76, 56-57; tc.go:417; loader.go:295-301: the runtime's programs
/// and maps, each map with `mapMetadata[name]`, an unclassified name the zero metadata normalized.
#[test]
fn rt2_runtime_programs_and_maps_with_their_metadata() {
    let b = backend(runtime_objects());
    let r = b.runtime_resources();
    assert_eq!(ids(&r), (vec![1, 2], vec![10, 11, 12]));
    assert_eq!(metadata(&r), vec![MapMetadata::CRITICAL_RUNTIME, MapMetadata::RUNTIME, MapMetadata::UNKNOWN]);
    assert!(r.errors.is_empty());
}

/// RT3 — runtime_resources.go:74: a closed backend (`b.runtime == nil`) adds nothing and no error,
/// both over a test object and over the production object once closed.
#[test]
fn rt3_closed_backend_reports_nothing() {
    let b = backend(runtime_objects());
    b.close().unwrap();
    assert_eq!(b.runtime_resources(), RuntimeResources::default());
    let closed = crate::aya_load::AyaTcObjects(None);
    assert!(closed.runtime_infos().programs.is_empty() && closed.runtime_infos().maps.is_empty());
    assert!(closed.map_metadata().is_empty());
}

/// RT4 — runtime_resources.go:37-41, 51-55: a failed `Info()` is joined and skipped, the rest
/// read; program errors before map errors.
#[test]
fn rt4_info_errors_are_joined_and_skipped() {
    let b = backend(Objects {
        infos: OwnerInfos {
            programs: vec![Err("get program info: bad file descriptor".into()), Ok(Some(prog(2)))],
            maps: vec![("tc_a".into(), Err("get map info: bad file descriptor".into())), ("tc_b".into(), map(7))],
        },
        metadata: BTreeMap::new(),
    });
    let r = b.runtime_resources();
    assert_eq!(ids(&r), (vec![2], vec![7]));
    assert_eq!(r.errors, vec!["get program info: bad file descriptor", "get map info: bad file descriptor"]);
}

/// RT5 — runtime_resources.go:34-36, 42, 48-50, 56: no id (`ID()` not ok) is skipped without an
/// error.
#[test]
fn rt5_objects_without_an_id_are_skipped() {
    let b = backend(Objects {
        infos: OwnerInfos { programs: vec![Ok(None)], maps: vec![("tc_a".into(), Ok(None))] },
        metadata: BTreeMap::new(),
    });
    assert_eq!(b.runtime_resources(), RuntimeResources::default());
}

/// RT6 — runtime_resources.go:77, 123-133: the ICMP echo-reply backend's share is merged; this
/// port never loads one (prepare refuses `ICMPEchoReply`), so the result is the runtime's alone.
#[test]
fn rt6_icmp_echo_reply_adds_nothing() {
    let objects = runtime_objects();
    let mut expected = RuntimeResources::default();
    add_owner_infos(&mut expected, objects.infos.clone(), &objects.metadata);
    assert_eq!(backend(objects).runtime_resources(), expected);
}

// ---- RD ----

/// RD1 — runtime_resources.go:87 `r.add(programs, nil, nil)`: netkit programs as programs only.
#[test]
fn rd1_netkit_programs_are_programs_only() {
    let b = backend(runtime_objects());
    let netkit =
        vec![owned(vec![Ok(Some(prog(5)))], vec![("ignored", map(50))]), owned(vec![Ok(Some(prog(6)))], vec![])];
    let r = b.delivery_resources(&netkit, None);
    assert_eq!(ids(&r), (vec![5, 6], vec![]));
}

/// RD2 — runtime_resources.go:88-96: the lookup's programs, and its maps with the runtime's
/// `tc_control` / `tc_listener_sockets` metadata, configured policy for the entry gate, the zero
/// metadata for any other name.
#[test]
fn rd2_private_lookup_maps_take_the_runtime_metadata() {
    let b = backend(runtime_objects());
    let lookup = owned(
        vec![Ok(Some(prog(30)))],
        vec![
            ("private_control_map", map(11)),
            ("private_listeners", map(21)),
            ("private_entry_map", map(22)),
            ("private_other", map(23)),
        ],
    );
    let r = b.delivery_resources(&[owned(vec![Ok(Some(prog(5)))], vec![])], Some(&lookup));
    assert_eq!(ids(&r), (vec![5, 30], vec![11, 21, 22, 23]));
    assert_eq!(
        metadata(&r),
        vec![MapMetadata::RUNTIME, MapMetadata::RUNTIME_CACHE, MapMetadata::CONFIGURED_POLICY, MapMetadata::UNKNOWN]
    );
}

/// RD3 — runtime_resources.go:88 `lookup != nil && b.runtime != nil`: a closed backend adds only
/// the netkit programs.
#[test]
fn rd3_closed_backend_skips_the_private_lookup() {
    let b = backend(runtime_objects());
    b.close().unwrap();
    let lookup = owned(vec![Ok(Some(prog(30)))], vec![("private_entry_map", map(22))]);
    let r = b.delivery_resources(&[owned(vec![Ok(Some(prog(5)))], vec![])], Some(&lookup));
    assert_eq!(ids(&r), (vec![5], vec![]));
}

// ---- DP ----

/// DP1 — runtime/api.go:63-69: the backend's resources, then the delivery's programs, maps and
/// error appended.
#[test]
fn dp1_plane_appends_the_delivery_to_the_backend() {
    let mut objects = runtime_objects();
    objects.infos.programs.push(Err("backend program".into()));
    let b = backend(objects);
    let hooks = IsolatedHooks {
        netkit_programs: vec![owned(vec![Ok(Some(prog(5))), Err("netkit program".into())], vec![])],
        private_lookup: Some(owned(vec![Ok(Some(prog(30)))], vec![("private_entry_map", map(22))])),
        ..Default::default()
    };
    let r = plane_resources(Some(&b), Some(&hooks));
    assert_eq!(ids(&r), (vec![1, 2, 5, 30], vec![10, 11, 12, 22]));
    assert_eq!(r.errors, vec!["backend program", "netkit program"]);
    // without a current delivery link only the backend's
    assert_eq!(plane_resources(Some(&b), None), b.runtime_resources());
}

// ---- CG ----

/// `cgroupRuntime`: fixed infos and metadata; the close steps succeed.
struct CgroupRuntime(Objects);

impl crate::cgroup_lifecycle::CgroupRuntimeClose for CgroupRuntime {
    fn close_release_reader(&mut self) -> Option<Result<(), String>> {
        None
    }
    fn detach_programs(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn close_objects(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn close_file(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn close_slot(&mut self) -> Result<(), String> {
        Ok(())
    }
}

impl core_ebpf_config::cgroup_network::CgroupNetworkRuntime for CgroupRuntime {
    fn host_maps(
        &mut self,
    ) -> (&mut dyn core_ebpf_config::ruleset::PrefixSetMap, &mut dyn core_ebpf_config::ruleset::PrefixSetMap) {
        unreachable!("no host address update here")
    }
    fn update_control(&mut self, _: core_ebpf_config::cgroup_network::CgroupControlUpdate) -> Result<(), String> {
        Ok(())
    }
}

impl RuntimeInfos for CgroupRuntime {
    fn runtime_infos(&self) -> OwnerInfos {
        self.0.infos.clone()
    }
    fn map_metadata(&self) -> BTreeMap<String, MapMetadata> {
        self.0.metadata.clone()
    }
}

fn cgroup_backend(o: Objects) -> crate::cgroup_lifecycle::CgroupBackend<CgroupRuntime> {
    let state = core_ebpf_config::cgroup_network::CgroupNetworkState::new(CgroupRuntime(o), 0);
    crate::cgroup_lifecycle::CgroupBackend::new(state, Box::new(|| {}))
}

/// CG1 — runtime_resources.go:104-108; cgroup_maps.go:152: the runtime's programs and maps with
/// its metadata, an unclassified name the zero metadata; info errors joined (runtime_resources.go
/// :37-41, 51-55).
#[test]
fn cg1_cgroup_runtime_programs_and_maps_with_their_metadata() {
    let mut o = runtime_objects();
    o.infos.maps.push(("cgroup_broken".into(), Err("get map info: bad file descriptor".into())));
    let r = cgroup_backend(o).runtime_resources();
    assert_eq!(ids(&r), (vec![1, 2], vec![10, 11, 12]));
    assert_eq!(metadata(&r), vec![MapMetadata::CRITICAL_RUNTIME, MapMetadata::RUNTIME, MapMetadata::UNKNOWN]);
    assert_eq!(r.errors, vec!["get map info: bad file descriptor"]);
}

/// CG2 — runtime_resources.go:106: a closed cgroup backend reports nothing.
#[test]
fn cg2_closed_cgroup_backend_reports_nothing() {
    let b = cgroup_backend(runtime_objects());
    b.close_backend().unwrap();
    assert_eq!(b.runtime_resources(), RuntimeResources::default());
}

/// CG3 — diagnostics_api.go:83, kernel_runtime_adapter.go:14-16: the backend is a
/// `kernelRuntimeOwner` answering its own resources.
#[test]
fn cg3_cgroup_backend_is_a_kernel_runtime_owner() {
    use crate::runtime_resources::KernelRuntimeOwner;
    let b: std::sync::Arc<dyn KernelRuntimeOwner> = std::sync::Arc::new(cgroup_backend(runtime_objects()));
    assert_eq!(ids(&b.runtime_resources()), (vec![1, 2], vec![10, 11, 12]));
}
