//! A3 MP: the cgroup backend's map preparation (sing-ebpf 57b271b
//! `internal/core/cgroup_maps.go::prepareCgroupMaps` / `validateCgroupUDPCleanupMaps`) and
//! `PrepareCgroup`'s retry without sk_storage (`cgroup_backend.go:292-313`).
//!
//! Which maps each attempt plans (names, types, sizes) is `core-ebpf-loader::plan::cgroup_maps`;
//! the kernel side (creating the object's maps, the self-bypass clone, inspecting a map's type,
//! the ring buffer reader) is behind [`CgroupMapOps`], over aya in [`crate::cgroup_aya`]. This
//! module keeps the order, the selection records and the texts.
//!
//! Behaviour list (each has a test in `cgroup_maps_tests.rs`):
//! - MP1 the fallback reason is cleared first; only the attempt that loads reports one
//!   (cgroup_maps.go:50-52).
//! - MP2 the map object is `cgroup` without sk_storage, `cgroup_storage` with it and
//!   `cgroup_storage_coarse` with sk_storage and coarse time (:93-105).
//! - MP3 `udp_release` is probed as `socket_release_supported && ringbuf`; socket release without
//!   a ring buffer records the fallback reason `ringbuf_unsupported` (:117-125).
//! - MP4 a failed first creation with the ring buffer planned rejects `udp_release` (ringbuf,
//!   map_create, ringbuf_map_load_failed), records that reason and creates the maps once more
//!   without the ring buffer (:139-148); without it planned the error is returned as is (:149-151).
//! - MP5 no self-bypass map: `missing eBPF self-bypass map` after the maps exist (:153-155); a
//!   failed clone: `clone eBPF self-bypass map: …` (:156-159); otherwise the clone replaces
//!   `cgroup_socket_bypass` (:160-164).
//! - MP6 with UDP each cleanup map (`cgroup_udp_redirect`, `cgroup_udp_token`,
//!   `cgroup_udp_token_reverse`) must exist (`missing UDP cleanup map <n>`), be inspectable
//!   (`inspect UDP cleanup map <n>: …`) and be HASH with socket release, LRU_HASH without
//!   (`invalid UDP cleanup map type for <n>: <t>, expected <t>`); without UDP nothing is checked
//!   (:238-260).
//! - MP7 with the ring buffer created, an opened reader turns the observer on; a failed one rejects
//!   `udp_release` (ringbuf, reader_create, ringbuf_reader_unavailable), records that reason and
//!   drops the events map (:168-179).
//! - MP8 every failing path closes what was created (the caller's `closeMaps`, :304-306).
//! - MP9 a failure with sk_storage rejects `udp_storage` (sk_storage, map_create,
//!   storage_map_load_failed), turns sk_storage off and prepares once more (cgroup_backend.go:292-303).
//! - MP10 the last error: EPERM is explained (`explainBPFPermissionError`), ENOMEM with a memlock
//!   error is joined to `remove memlock limit: …` (cgroup_backend.go:304-312).

use std::collections::BTreeMap;

/// The map capacities a [`CgroupMapRequest`] takes (re-exported for the listener).
pub use core_ebpf_loader::plan::CgroupMapCapacity;
use core_ebpf_loader::plan::{cgroup_maps, cgroup_object_variant, CgroupMapInputs};
use core_ebpf_loader::rewrite::{BPF_MAP_TYPE_HASH, BPF_MAP_TYPE_LRU_HASH};
use core_ebpf_loader::MapOverride;

use crate::cgroup_program::{CgroupLoadState, CgroupRejection};
use crate::error::join;
use crate::TcError;

/// `cgroup_udp_release_events`
pub const RELEASE_EVENTS: &str = "cgroup_udp_release_events";
/// `cgroup_socket_bypass`
pub const SOCKET_BYPASS: &str = "cgroup_socket_bypass";
/// cgroup_maps.go:246 the UDP cleanup maps, in check order.
pub const UDP_CLEANUP_MAPS: [&str; 3] = ["cgroup_udp_redirect", "cgroup_udp_token", "cgroup_udp_token_reverse"];

/// cilium/ebpf `MapType.String()` for the two types MP6 names.
pub fn map_type_name(t: u32) -> String {
    match t {
        BPF_MAP_TYPE_HASH => "Hash".to_owned(),
        BPF_MAP_TYPE_LRU_HASH => "LRUHash".to_owned(),
        core_ebpf_loader::rewrite::BPF_MAP_TYPE_ARRAY => "Array".to_owned(),
        other => format!("MapType({other})"),
    }
}

/// The kernel side of `prepareCgroupMaps`.
pub trait CgroupMapOps {
    /// `runtimeState.maps` (`map[string]*CiliumEBPF.Map`).
    type Maps;
    /// `features.HaveMapType(CiliumEBPF.RingBuf) == nil`
    fn ringbuf_supported(&mut self) -> bool;
    /// `loadObjectMaps(loadSpec, overrides)`: the object variant's maps created as planned. A
    /// `cgroup_udp_release_events` not planned as a ring buffer is not one of the returned maps.
    fn load_object_maps(
        &mut self,
        object: &str,
        overrides: &BTreeMap<String, MapOverride>,
    ) -> Result<Self::Maps, TcError>;
    /// Whether `maps[name] != nil`.
    fn has(&self, maps: &Self::Maps, name: &str) -> bool;
    /// `selfBypassMap.Clone()` replacing `maps["cgroup_socket_bypass"]`; `None` without a
    /// self-bypass map, `Some(Err(text))` when the clone failed (nothing replaced).
    fn replace_socket_bypass(&mut self, maps: &mut Self::Maps) -> Option<Result<(), String>>;
    /// `maps[name].Info().Type`.
    fn map_type(&self, maps: &Self::Maps, name: &str) -> Result<u32, String>;
    /// `ringbuf.NewReader(maps["cgroup_udp_release_events"])`, kept with the maps.
    fn open_release_reader(&mut self, maps: &mut Self::Maps) -> Result<(), String>;
    /// `events.Close(); delete(maps, name)`.
    fn remove(&mut self, maps: &mut Self::Maps, name: &str);
    /// `closeMaps(maps)` (the reader with them).
    fn close_maps(&mut self, maps: Self::Maps);
    /// cgroup_maps.go:152 `runtimeState.mapMetadata = mapMetadataFromOverrides(overrides)` for the
    /// overrides the maps were created from (CG1, [`crate::owner_resources`]).
    fn record_map_metadata(
        &mut self,
        _maps: &mut Self::Maps,
        _metadata: BTreeMap<String, core_ebpf_loader::plan::MapMetadata>,
    ) {
    }
}

/// What `prepareCgroupMaps` reads besides the load state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CgroupMapRequest {
    pub capacity: CgroupMapCapacity,
    pub uid_entries: usize,
    pub local_port_entries: usize,
    pub force_ipv4: usize,
    pub force_ipv6: usize,
    /// `selfBypassMap != nil`
    pub self_bypass: bool,
}

impl CgroupLoadState {
    /// `rejectSelection(name, candidate, stage, reason, err)` at any stage.
    pub fn reject_at(
        &mut self,
        name: &'static str,
        candidate: &'static str,
        stage: &'static str,
        reason: &'static str,
        error: &str,
    ) {
        self.rejections.push(CgroupRejection { name, candidate, stage, reason, error: error.to_owned() });
    }
}

/// MP2: the object `prepareCgroupMaps` creates the maps from.
pub fn cgroup_map_object(sk_storage: bool, coarse_time: bool) -> String {
    cgroup_object_variant(false, false, sk_storage, sk_storage && coarse_time)
}

fn map_inputs(state: &CgroupLoadState, req: &CgroupMapRequest, ringbuf: bool, ringbuf_failed: bool) -> CgroupMapInputs {
    CgroupMapInputs {
        enable_tcp: state.enable_tcp,
        enable_udp: state.enable_udp,
        socket_release_supported: state.socket_release_supported,
        sk_storage: state.sk_storage,
        ringbuf_supported: ringbuf,
        ringbuf_failed,
        uid_entries: req.uid_entries,
        local_port_entries: req.local_port_entries,
        force_ipv4: req.force_ipv4,
        force_ipv6: req.force_ipv6,
        shared_self_bypass: req.self_bypass,
    }
}

/// cgroup_maps.go:238-260 `validateCgroupUDPCleanupMaps` (MP6).
pub fn validate_cgroup_udp_cleanup_maps<O: CgroupMapOps>(
    state: &CgroupLoadState,
    ops: &O,
    maps: &O::Maps,
) -> Result<(), String> {
    if !state.enable_udp {
        return Ok(());
    }
    let expected = if state.socket_release_supported { BPF_MAP_TYPE_HASH } else { BPF_MAP_TYPE_LRU_HASH };
    for name in UDP_CLEANUP_MAPS {
        if !ops.has(maps, name) {
            return Err(format!("missing UDP cleanup map {name}"));
        }
        let t = ops.map_type(maps, name).map_err(|e| format!("inspect UDP cleanup map {name}: {e}"))?;
        if t != expected {
            return Err(format!(
                "invalid UDP cleanup map type for {name}: {}, expected {}",
                map_type_name(t),
                map_type_name(expected)
            ));
        }
    }
    Ok(())
}

/// cgroup_maps.go:49-199 `prepareCgroupMaps` (MP1–MP8). On error nothing stays open.
pub fn prepare_cgroup_maps<O: CgroupMapOps>(
    state: &mut CgroupLoadState,
    ops: &mut O,
    req: &CgroupMapRequest,
) -> Result<O::Maps, TcError> {
    // MP1
    state.udp_release_fallback_reason.clear();
    let object = cgroup_map_object(state.sk_storage, state.coarse_time_supported);
    // MP3
    let ringbuf = ops.ringbuf_supported();
    state.udp_release_probed = Some(state.socket_release_supported && ringbuf);
    if state.socket_release_supported && !ringbuf {
        state.udp_release_fallback_reason = "ringbuf_unsupported".to_owned();
    }
    let inputs = map_inputs(state, req, ringbuf, false);
    let overrides = cgroup_maps(req.capacity, &inputs);
    let (mut maps, loaded) = match ops.load_object_maps(&object, &overrides) {
        Ok(m) => (m, inputs),
        // MP4
        Err(e) if core_ebpf_loader::plan::cgroup_release_observer(&inputs) => {
            state.reject_at("udp_release", "ringbuf", "map_create", "ringbuf_map_load_failed", &e.message);
            state.udp_release_fallback_reason = "ringbuf_map_load_failed".to_owned();
            let retry_inputs = map_inputs(state, req, ringbuf, true);
            let retry = cgroup_maps(req.capacity, &retry_inputs);
            (ops.load_object_maps(&object, &retry)?, retry_inputs)
        }
        Err(e) => return Err(e),
    };
    // CG1: cgroup_maps.go:152, the metadata of the overrides that loaded
    ops.record_map_metadata(&mut maps, core_ebpf_loader::plan::cgroup_map_metadata(&loaded));
    // MP5
    match ops.replace_socket_bypass(&mut maps) {
        None => {
            ops.close_maps(maps);
            return Err(TcError::invalid("missing eBPF self-bypass map"));
        }
        Some(Err(e)) => {
            ops.close_maps(maps);
            return Err(TcError::kernel(format!("clone eBPF self-bypass map: {e}")));
        }
        Some(Ok(())) => {}
    }
    // MP6
    if let Err(e) = validate_cgroup_udp_cleanup_maps(state, ops, &maps) {
        ops.close_maps(maps);
        return Err(TcError::invalid(e));
    }
    // MP7
    if ops.has(&maps, RELEASE_EVENTS) {
        match ops.open_release_reader(&mut maps) {
            Ok(()) => state.udp_release_observer = true,
            Err(e) => {
                state.reject_at("udp_release", "ringbuf", "reader_create", "ringbuf_reader_unavailable", &e);
                state.udp_release_fallback_reason = "ringbuf_reader_unavailable".to_owned();
                ops.remove(&mut maps, RELEASE_EVENTS);
            }
        }
    }
    Ok(maps)
}

/// cgroup_backend.go:292-312 (MP9, MP10). `explain` is `explainBPFPermissionError(err, memlockErr)`.
pub fn prepare_cgroup_maps_with_fallback<O: CgroupMapOps>(
    state: &mut CgroupLoadState,
    ops: &mut O,
    req: &CgroupMapRequest,
    memlock_err: Option<&std::io::Error>,
    explain: impl FnOnce(TcError, Option<&std::io::Error>) -> TcError,
) -> Result<O::Maps, TcError> {
    let mut result = prepare_cgroup_maps(state, ops, req);
    if let Err(e) = &result {
        if state.sk_storage {
            state.reject_at("udp_storage", "sk_storage", "map_create", "storage_map_load_failed", &e.message);
            state.sk_storage = false;
            result = prepare_cgroup_maps(state, ops, req);
        }
    }
    result.map_err(|err| {
        if err.is_errno(libc::EPERM) {
            explain(err, memlock_err)
        } else if let (Some(m), true) = (memlock_err, err.is_errno(libc::ENOMEM)) {
            let memlock = TcError::kernel(m.to_string()).with_errno(m.raw_os_error()).cause("remove memlock limit");
            join([Some(err), Some(memlock)]).expect("the error is present")
        } else {
            err
        }
    })
}

#[cfg(test)]
#[path = "cgroup_maps_tests.rs"]
mod tests;
