//! [`PolicyPopulateMaps`] over the fds of a loaded TC object (b.2 B2b): the kernel writes of
//! `populateCompiledPolicyMaps` for the maps `newTCBackend` hands it by C name.
//!
//! sing-ebpf @57b271b: `internal/core/tc.go:460-479` (the targets), `policy_runtime.go`
//! `populatePortPolicyMap` (22-32), `populateUIDPolicyMap` (41-51), `updateCIDRMapEntries` /
//! `deleteCIDRMapEntries` / `updateCIDRMapEntry` / `deleteCIDRMapEntry` (243-314),
//! `populateSourceMACPolicy` (321-333), `map.go` `updateMapBatch` / `updateMapBatchChunk`
//! (270-340), `policy.go:27-35` (the LPM keys), `abi.go:17-20` (`tcMACKey`); cilium/ebpf
//! `Map.Update` / `Map.BatchUpdate` wording (`map.go:1073`, `:1434`, `syscalls.go:172-194`).
//!
//! Behaviour list (one test each, in `populate_sys_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | S1 | the 17 targets by C name; a map the object lacks is a nil target (`None`) | tc.go:460-479 |
//! | S2 | UID: `uidLPMKey` keys, value 1, flags 0, through `updateMapBatch` with its own batch support | policy_runtime.go:41-51 |
//! | S3 | ports: `Update(&key, &action, UpdateAny)` per entry, the first error stops; error `update: <err>` | policy_runtime.go:22-32; cilium map.go:1073 |
//! | S4 | MAC: `tcMACKey{Address, Reserved: 0}` (8 bytes), value 1, `updateMapBatch` with its own batch support | policy_runtime.go:321-333; abi.go:17-20 |
//! | S5 | CIDR: `{PrefixLength u32, Address}` (4 or 16 bytes by `Addr().Is4()`), value 1, `BPF_NOEXIST` / `BPF_ANY`; EEXIST / ENOENT are the key-exists / key-not-exist classes; capacity is the map's `max_entries` | policy_runtime.go:283-314; policy.go:27-35 |
//! | S6 | a batch command's error reads `batch update: <err>`; once the batch command is unsupported the per-entry error is the bare errno | map.go:309-339; cilium map.go:1434 |
//! | S7 | cilium's error classes: ENOENT `key does not exist`, EEXIST `key already exists`, ENOTSUPP `not supported`, E2BIG `key too big for map: <errno>`, other errnos as Go words them | cilium syscalls.go:172-194 |
//!
//! | S8 | CIDR batch (c3 r28): [`FdPrefixSet`]'s `insert_batch` / `delete_batch` are `updateCIDRMapEntries` / `deleteCIDRMapEntries`: the keys of the first prefix's family, value 1, through `updateMapBatch` / `deleteMapBatch` with the process-wide `bypassCIDRUpdateBatchSupport` / `bypassCIDRDeleteBatchSupport` (what the `policy_cidr_*_batch` selections read); EEXIST / ENOENT keep their classes; another error reads `batch update: <err>` / `batch delete: <err>` (the bare errno once per-entry) | policy_runtime.go:36-37, :246-284; map.go:270-400; cilium map.go:1434, :1482 |
//!
//! Decision (c3 r28, replaces the earlier per-entry divergence): the CIDR writes of
//! `replace_cidr_policy_map` go through the batch command as upstream does (reference: NetProxy
//! sing-ebpf 57b271b policy_runtime.go:192-244, :246-284, selection.go:129-130); reason: upstream's
//! `policy_cidr_update_batch` / `policy_cidr_delete_batch` selections report what that command
//! answered, which a per-entry port can never report (they stayed `unknown`).

use core_ebpf_config::policy::{CompiledPortDecision, MacAddress, UidLpmKey};
use core_ebpf_config::prefix::Prefix;
use core_ebpf_config::ruleset::{PrefixMapError, PrefixSetMap};
use core_ebpf_maps::{delete_map_batch, update_map_batch, CommandSupport, Errno, MapFd, SupportMode};

use crate::assignment_store::errno_text;
use crate::policy_update::{TcCidrMap, TcMacMap, TcPortMap};
use crate::populate::PolicyPopulateMaps;
use crate::TcError;

const BPF_ANY: u64 = 0;
const BPF_NOEXIST: u64 = 1;
/// `sys.ENOTSUPP`
const ENOTSUPP: i32 = 524;

/// policy_runtime.go:35 `uidPolicyUpdateBatchSupport`
pub static UID_POLICY_UPDATE_BATCH_SUPPORT: CommandSupport = CommandSupport::new();
/// policy_runtime.go:38 `sourceMACUpdateBatchSupport`
pub static SOURCE_MAC_UPDATE_BATCH_SUPPORT: CommandSupport = CommandSupport::new();
/// policy_runtime.go:36 `bypassCIDRUpdateBatchSupport`
pub static BYPASS_CIDR_UPDATE_BATCH_SUPPORT: CommandSupport = CommandSupport::new();
/// policy_runtime.go:37 `bypassCIDRDeleteBatchSupport`
pub static BYPASS_CIDR_DELETE_BATCH_SUPPORT: CommandSupport = CommandSupport::new();

/// S1: tc.go:462-478, the CIDR targets.
pub const CIDR_TARGETS: [(TcCidrMap, &str); 12] = [
    (TcCidrMap::LocalForce4, "tc_local_force4"),
    (TcCidrMap::LocalForce6, "tc_local_force6"),
    (TcCidrMap::SharedForce4, "tc_shared_force4"),
    (TcCidrMap::SharedForce6, "tc_shared_force6"),
    (TcCidrMap::LocalBypass4, "tc_local_bypass_ipv4"),
    (TcCidrMap::LocalBypass6, "tc_local_bypass_ipv6"),
    (TcCidrMap::SharedBypass4, "tc_shared_bypass_ipv4"),
    (TcCidrMap::SharedBypass6, "tc_shared_bypass_ipv6"),
    (TcCidrMap::IncludeSource4, "tc_include_source_ipv4"),
    (TcCidrMap::IncludeSource6, "tc_include_source_ipv6"),
    (TcCidrMap::ExcludeSource4, "tc_exclude_source_ipv4"),
    (TcCidrMap::ExcludeSource6, "tc_exclude_source_ipv6"),
];
/// S1: tc.go:465
pub const UID_TARGET: &str = "tc_uid_policy";
/// S1: tc.go:466-467
pub const PORT_TARGETS: [(TcPortMap, &str); 2] =
    [(TcPortMap::Local, "tc_local_bypass_port"), (TcPortMap::Shared, "tc_shared_bypass_port")];
/// S1: tc.go:476-477
pub const MAC_TARGETS: [(TcMacMap, &str); 2] =
    [(TcMacMap::Include, "tc_include_source_mac"), (TcMacMap::Exclude, "tc_exclude_source_mac")];

/// S7: cilium `wrapMapError` as text.
pub fn cilium_map_error(e: Errno) -> String {
    match e.0 {
        libc::ENOENT => "key does not exist".into(),
        libc::EEXIST => "key already exists".into(),
        ENOTSUPP => "not supported".into(),
        libc::E2BIG => format!("key too big for map: {}", errno_text(e)),
        _ => errno_text(e),
    }
}

/// S6: the error of `updateMapBatch`: the batch command's is wrapped, the per-entry fallback's
/// (taken once the command is known unsupported) is the bare errno.
pub fn batch_update_error(e: Errno, support: &CommandSupport) -> String {
    if support.mode() == SupportMode::Unsupported {
        errno_text(e)
    } else {
        format!("batch update: {}", cilium_map_error(e))
    }
}

/// S8: the error of `deleteMapBatch`: the batch command's reads `batch delete: <err>` (cilium
/// map.go:1482), the per-entry fallback's is the bare errno.
pub fn batch_delete_error(e: Errno, support: &CommandSupport) -> String {
    if support.mode() == SupportMode::Unsupported {
        errno_text(e)
    } else {
        format!("batch delete: {}", cilium_map_error(e))
    }
}

/// S8: a batch write's errno as a [`PrefixMapError`]: EEXIST / ENOENT keep their class
/// (`errors.Is` sees through cilium's wrapping), anything else the batch text.
fn batch_prefix_error(e: Errno, text: impl FnOnce(Errno) -> String) -> PrefixMapError {
    match e.0 {
        libc::EEXIST => PrefixMapError::Exist,
        libc::ENOENT => PrefixMapError::NotExist,
        _ => PrefixMapError::Other(text(e)),
    }
}

/// S8: the keys of `prefixes` in the first one's family (`prefixes[0].Addr().Is4()`, policy_runtime.go
/// :254, :272); a prefix of the other family is left out (upstream never mixes them in one map).
fn cidr_keys(prefixes: &[Prefix]) -> CidrKeys {
    let v4 = prefixes.first().is_some_and(|p| p.addr().is_ipv4());
    let mut keys = if v4 { CidrKeys::V4(Vec::new()) } else { CidrKeys::V6(Vec::new()) };
    for p in prefixes {
        match (&mut keys, cidr_key(p)) {
            (CidrKeys::V4(ks), CidrKey::V4(k)) => ks.push(k),
            (CidrKeys::V6(ks), CidrKey::V6(k)) => ks.push(k),
            _ => {}
        }
    }
    keys
}

enum CidrKeys {
    V4(Vec<[u8; 8]>),
    V6(Vec<[u8; 20]>),
}

/// S4: `tcMACKey`
pub fn mac_key(address: &MacAddress) -> [u8; 8] {
    let mut k = [0u8; 8];
    k[..6].copy_from_slice(address);
    k
}

/// S5: `ipv4CIDRLPMKey` (8 bytes) / `ipv6CIDRLPMKey` (20 bytes).
pub enum CidrKey {
    V4([u8; 8]),
    V6([u8; 20]),
}

/// S5: the key by the prefix's address family.
pub fn cidr_key(prefix: &Prefix) -> CidrKey {
    let len = (prefix.bits() as u32).to_ne_bytes();
    match prefix.addr() {
        std::net::IpAddr::V4(a) => {
            let mut k = [0u8; 8];
            k[..4].copy_from_slice(&len);
            k[4..].copy_from_slice(&a.octets());
            CidrKey::V4(k)
        }
        std::net::IpAddr::V6(a) => {
            let mut k = [0u8; 20];
            k[..4].copy_from_slice(&len);
            k[4..].copy_from_slice(&a.octets());
            CidrKey::V6(k)
        }
    }
}

/// S5: the errno classes [`PrefixSetMap`] callers tell apart.
pub fn prefix_map_error(e: Errno) -> PrefixMapError {
    match e.0 {
        libc::EEXIST => PrefixMapError::Exist,
        libc::ENOENT => PrefixMapError::NotExist,
        _ => PrefixMapError::Other(errno_text(e)),
    }
}

/// One CIDR LPM map by fd (S5).
pub struct FdPrefixSet {
    pub fd: MapFd,
    /// `MaxEntries()`
    pub max_entries: u32,
}

impl PrefixSetMap for FdPrefixSet {
    fn capacity(&self) -> u32 {
        self.max_entries
    }

    fn insert(&mut self, prefix: &Prefix, no_exist: bool) -> Result<(), PrefixMapError> {
        let flags = if no_exist { BPF_NOEXIST } else { BPF_ANY };
        match cidr_key(prefix) {
            CidrKey::V4(k) => self.fd.update(&k, &1u8, flags),
            CidrKey::V6(k) => self.fd.update(&k, &1u8, flags),
        }
        .map_err(prefix_map_error)
    }

    fn delete(&mut self, prefix: &Prefix) -> Result<(), PrefixMapError> {
        match cidr_key(prefix) {
            CidrKey::V4(k) => self.fd.delete(&k),
            CidrKey::V6(k) => self.fd.delete(&k),
        }
        .map_err(prefix_map_error)
    }

    /// S8: policy_runtime.go:246-266 `updateCIDRMapEntries`.
    fn insert_batch(&mut self, prefixes: &[Prefix], no_exist: bool) -> Option<(u32, Result<(), PrefixMapError>)> {
        let flags = if no_exist { BPF_NOEXIST } else { BPF_ANY };
        let support = &BYPASS_CIDR_UPDATE_BATCH_SUPPORT;
        let (processed, result) = match cidr_keys(prefixes) {
            CidrKeys::V4(keys) => update_map_batch(Some(&self.fd), &keys, &vec![1u8; keys.len()], flags, support),
            CidrKeys::V6(keys) => update_map_batch(Some(&self.fd), &keys, &vec![1u8; keys.len()], flags, support),
        };
        Some((processed, result.map_err(|e| batch_prefix_error(e, |e| batch_update_error(e, support)))))
    }

    /// S8: policy_runtime.go:268-284 `deleteCIDRMapEntries`.
    fn delete_batch(&mut self, prefixes: &[Prefix]) -> Option<(u32, Result<(), PrefixMapError>)> {
        let support = &BYPASS_CIDR_DELETE_BATCH_SUPPORT;
        let (processed, result) = match cidr_keys(prefixes) {
            CidrKeys::V4(keys) => delete_map_batch(Some(&self.fd), &keys, support),
            CidrKeys::V6(keys) => delete_map_batch(Some(&self.fd), &keys, support),
        };
        Some((processed, result.map_err(|e| batch_prefix_error(e, |e| batch_delete_error(e, support)))))
    }
}

/// `policyMapTargets` of a TC object by fd; `None` is a nil target.
pub struct FdPolicyMaps {
    pub uid: Option<MapFd>,
    pub ports: [Option<MapFd>; 2],
    pub cidrs: [Option<FdPrefixSet>; 12],
    pub macs: [Option<MapFd>; 2],
}

fn port_index(map: TcPortMap) -> usize {
    PORT_TARGETS.iter().position(|(m, _)| *m == map).expect("every port map has a target")
}

fn mac_index(map: TcMacMap) -> usize {
    MAC_TARGETS.iter().position(|(m, _)| *m == map).expect("every MAC map has a target")
}

fn cidr_index(map: TcCidrMap) -> usize {
    CIDR_TARGETS.iter().position(|(m, _)| *m == map).expect("every CIDR map has a target")
}

impl FdPolicyMaps {
    /// S1: the targets from the object's maps by C name (`maps[name]`, nil when absent);
    /// `max_entries` reads a CIDR map's capacity.
    pub fn from_maps(
        mut map_fd: impl FnMut(&str) -> Option<Result<MapFd, TcError>>,
        mut max_entries: impl FnMut(&MapFd) -> Result<u32, TcError>,
    ) -> Result<Self, TcError> {
        let mut get = |n: &str| map_fd(n).transpose();
        let uid = get(UID_TARGET)?;
        let ports = [get(PORT_TARGETS[0].1)?, get(PORT_TARGETS[1].1)?];
        let macs = [get(MAC_TARGETS[0].1)?, get(MAC_TARGETS[1].1)?];
        let mut cidrs: [Option<FdPrefixSet>; 12] = Default::default();
        for (i, (_, name)) in CIDR_TARGETS.iter().enumerate() {
            if let Some(fd) = get(name)? {
                let max_entries = max_entries(&fd)?;
                cidrs[i] = Some(FdPrefixSet { fd, max_entries });
            }
        }
        Ok(Self { uid, ports, cidrs, macs })
    }
}

impl PolicyPopulateMaps for FdPolicyMaps {
    fn uid(&mut self, entries: &[UidLpmKey]) -> Option<Result<(), String>> {
        let fd = self.uid.as_ref()?;
        if entries.is_empty() {
            return Some(Ok(()));
        }
        let keys: Vec<[u8; 8]> = entries.iter().map(UidLpmKey::to_ne_bytes).collect();
        let values = vec![1u8; keys.len()];
        let support = &UID_POLICY_UPDATE_BATCH_SUPPORT;
        Some(update_map_batch(Some(fd), &keys, &values, 0, support).1.map_err(|e| batch_update_error(e, support)))
    }

    fn ports(&mut self, map: TcPortMap, entries: &[CompiledPortDecision]) -> Option<Result<(), String>> {
        let fd = self.ports[port_index(map)].as_ref()?;
        for entry in entries {
            if let Err(e) = fd.update(&entry.key.to_ne_bytes(), &entry.action, BPF_ANY) {
                return Some(Err(format!("update: {}", cilium_map_error(e))));
            }
        }
        Some(Ok(()))
    }

    fn cidr(&mut self, map: TcCidrMap) -> Option<&mut dyn PrefixSetMap> {
        self.cidrs[cidr_index(map)].as_mut().map(|m| m as &mut dyn PrefixSetMap)
    }

    fn macs(&mut self, map: TcMacMap, addresses: &[MacAddress]) -> Option<Result<(), String>> {
        let fd = self.macs[mac_index(map)].as_ref()?;
        if addresses.is_empty() {
            return Some(Ok(()));
        }
        let keys: Vec<[u8; 8]> = addresses.iter().map(mac_key).collect();
        let values = vec![1u8; keys.len()];
        let support = &SOURCE_MAC_UPDATE_BATCH_SUPPORT;
        Some(update_map_batch(Some(fd), &keys, &values, 0, support).1.map_err(|e| batch_update_error(e, support)))
    }
}

#[cfg(test)]
#[path = "populate_sys_tests.rs"]
mod tests;
