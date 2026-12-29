//! Handing a rewritten object to aya, with map replacements
//! (`loader.go::loadObjectProgramsWithOptions` + cilium/ebpf `CollectionOptions.MapReplacements`).
//!
//! Go replaces a map of the spec with an existing map: `tc.go::LoadPrivateLookup` hands
//! `private_lookup.bpf.c` the TC backend's `tc_control` / `tc_listener_sockets`,
//! `cgroup_maps.go` the shared self-bypass owner as `cgroup_socket_bypass`, `tc.go` the
//! self-bypass map / storage as `tc_self_sockets` / `tc_self_storage`. Before loading,
//! `loadObjectProgramsWithOptions` copies the replacement's type, key / value size, capacity and
//! flags into the spec.
//!
//! aya 0.16 has no fd replacement; it reuses a map pinned at the path given by
//! `EbpfLoader::map_pin_path` when the pinned map matches the object's definition. So each
//! replacement is pinned under a private name in a bpffs directory, its kernel info is copied
//! into the plan's override (as Go does), the object is rewritten and loaded with
//! `map_pin_path` pointing at the pin, and every pin is removed again whatever the outcome; the
//! loaded object then holds its own fd of the same kernel map.

use std::{
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use aya::{
    maps::{Map, MapData},
    Ebpf, EbpfLoader,
};

use crate::{rewrite, MapOverride, Plan};

/// A map of the object (C name) replaced by an existing kernel map.
pub struct Replacement<'a> {
    pub object_map: &'a str,
    pub map: &'a Map,
}

#[derive(Debug)]
pub enum LoadError {
    /// The plan does not fit the object, or the object is malformed.
    Rewrite(crate::Error),
    /// A replacement names a map the plan does not plan (`eBPF object is missing map`).
    MissingMap(String),
    /// Pinning or inspecting a replacement map failed.
    Replacement { map: String, detail: String },
    /// aya / the kernel rejected the object.
    Load(aya::EbpfError),
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LoadError::Rewrite(e) => write!(f, "{e}"),
            LoadError::MissingMap(m) => write!(f, "eBPF object is missing map {m}"),
            LoadError::Replacement { map, detail } => write!(f, "inspect replacement eBPF map {map}: {detail}"),
            LoadError::Load(e) => write!(f, "load eBPF programs: {e}"),
        }
    }
}

impl std::error::Error for LoadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            LoadError::Rewrite(e) => Some(e),
            LoadError::Load(e) => Some(e),
            _ => None,
        }
    }
}

/// Removes the temporary pins on every path out of [`load`].
struct Pins(Vec<PathBuf>);

impl Drop for Pins {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = std::fs::remove_file(p);
        }
    }
}

static PIN_SEQ: AtomicU64 = AtomicU64::new(0);

/// The replacement's kernel definition as the override of `base` (`loadObjectProgramsWithOptions`:
/// `Type`, `KeySize`, `ValueSize`, `MaxEntries`, `Flags` from `Map.Info()`; the name stays).
pub fn override_from_replacement(base: &MapOverride, map_type: u32, key_size: u32, value_size: u32, max_entries: u32, flags: u32) -> MapOverride {
    MapOverride { name: base.name.clone(), map_type, max_entries, flags, key_size, value_size }
}

/// Rewrites `object` with `plan` (after taking each replacement's definition) and loads it.
/// `pin_dir` must be on a bpffs mount when `replacements` is not empty (`/sys/fs/bpf` on
/// Android); nothing is left in it.
pub fn load(object: &[u8], plan: &Plan, replacements: &[Replacement<'_>], pin_dir: &Path) -> Result<Ebpf, LoadError> {
    let mut plan = plan.clone();
    let mut pins = Pins(Vec::with_capacity(replacements.len()));
    let mut pin_by_kernel_name: Vec<(String, PathBuf)> = Vec::with_capacity(replacements.len());
    for r in replacements {
        let base = plan.maps.get(r.object_map).ok_or_else(|| LoadError::MissingMap(r.object_map.to_owned()))?;
        let rerr = |detail: String| LoadError::Replacement { map: r.object_map.to_owned(), detail };
        let path = pin_dir.join(format!(
            "kite_repl_{}_{}",
            std::process::id(),
            PIN_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_file(&path);
        r.map.pin(&path).map_err(|e| rerr(e.to_string()))?;
        pins.0.push(path.clone());
        let info = MapData::from_pin(&path).and_then(|d| d.info()).map_err(|e| rerr(e.to_string()))?;
        let map_type = info.map_type().map_err(|e| rerr(e.to_string()))? as u32;
        let o = override_from_replacement(
            base,
            map_type,
            info.key_size(),
            info.value_size(),
            info.max_entries(),
            info.map_flags(),
        );
        pin_by_kernel_name.push((o.name.clone(), path));
        plan.maps.insert(r.object_map.to_owned(), o);
    }
    let image = rewrite(object, &plan).map_err(LoadError::Rewrite)?;
    let mut loader = EbpfLoader::new();
    for (name, path) in &pin_by_kernel_name {
        loader.map_pin_path(name.as_str(), path.as_path());
    }
    let loaded = loader.load(&image).map_err(LoadError::Load);
    drop(pins);
    loaded
}
