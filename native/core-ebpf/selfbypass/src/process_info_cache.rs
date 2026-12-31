//! The process owner of an eBPF-tracked socket for routing (FlowMeta plan F2–F5,
//! docs/flowmeta-owner-plan.md): sing-box e04d310 `protocol/ebpf/process_info_cache.go`
//! (`processInfoCache`), `tc_connection.go:144-169` (`lookupProcessInfo`) and
//! `common/process/searcher_linux.go:133-155` (`filterProcessPaths`, `FindProcessInfoByPID`).
//!
//! The cache is generic over the owner record (`adapter.ConnectionOwner` upstream), so the ext crate
//! can store concord's `ProcessInfo` once the core patch carries it (plan step 1).
//!
//! Behaviour list (each has a test below):
//! | # | behaviour | upstream |
//! |---|---|---|
//! | P1 | an entry lives 1s; a load at or after its expiry misses and drops it | process_info_cache.go:17-21, :62-72 |
//! | P2 | a failed resolve is cached with its partial owner and error for 200ms | :104-108 |
//! | P3 | at most 256 entries: a new key into a full cache evicts one entry | :96-103 |
//! | P4 | the expiry scan runs only once the earliest known expiry passed; a replaced entry never makes its successor expire at the old deadline | :84-95, :109-113 |
//! | P5 | concurrent misses for one key resolve once; joiners wait and read the stored result; only the resolving caller gets `resolved = true` (a cached hit: false) | :116-153 |
//! | P6 | cookie 0 → no owner, the tracker is not asked | tc_connection.go:145-147 |
//! | P7 | no tracker → no owner | tc_connection.go:148-151 |
//! | P8 | a tracker error → no owner, traced "lookup eBPF socket process owner: " | tc_connection.go:152-156 |
//! | P9 | the owner (pid, uid) is resolved through the cache; a path error is traced once (by the resolving caller) and the partial owner is still returned | tc_connection.go:157-168 |
//! | P10 | by pid: `/proc/<pid>/exe` read as a link, " (deleted)" trimmed; on Android an `/system/bin/app_process*` path is dropped; a readlink error keeps pid and uid and is returned with it | searcher_linux.go:133-155 |
//!
//! | P11 | `completeProcessInfo`: a known uid (≠ -1) without a user name gets the OS user's name (none when unknown); with a package manager and a known uid the package names are the shared user of app id `uid % 100000` first, then its packages, duplicates dropped in order; without one nothing more | searcher.go:46-65 |
//! | P12 | `FindProcessInfoByPID` completes the owner after the path read, also when the read failed | searcher_linux.go:144-155 |
//!
//! Decision (FlowMeta plan design 2/4, 推断): the user name and package names are filled on the
//! owner record but concord's `ProcessInfo` has no field for them (no package rule, no user rule),
//! so the ext crate does not read a package list for them yet; registered as a gap with no
//! consumer, like the source MAC.

use std::collections::HashMap;
use std::io;
use std::path::Path;
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::process_tracker::ProcessSocketOwner;

/// process_info_cache.go:18 `processInfoCacheCapacity`
pub const PROCESS_INFO_CACHE_CAPACITY: usize = 256;
/// :19 `processInfoCacheLifetime`
pub const PROCESS_INFO_CACHE_LIFETIME: Duration = Duration::from_secs(1);
/// :20 `processInfoNegativeCacheLifetime`
pub const PROCESS_INFO_NEGATIVE_CACHE_LIFETIME: Duration = Duration::from_millis(200);

/// `processInfoCacheKey`
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub struct ProcessInfoKey {
    pub process_id: u32,
    pub user_id: u32,
}

/// A resolve's answer: the (possibly partial) owner and its error, as Go's `(info, err)`.
pub type Resolved<I> = (Option<I>, Option<String>);

#[derive(Debug)]
struct Entry<I> {
    info: Option<I>,
    err: Option<String>,
    expires_at: Instant,
}

#[derive(Debug)]
struct State<I> {
    next_expiry: Option<Instant>,
    entries: HashMap<ProcessInfoKey, Entry<I>>,
    /// key → joined waiters (`processInfoLookup.waiters`)
    in_flight: HashMap<ProcessInfoKey, usize>,
}

/// `processInfoCache`
#[derive(Debug)]
pub struct ProcessInfoCache<I> {
    access: Mutex<State<I>>,
    done: Condvar,
}

impl<I: Clone> Default for ProcessInfoCache<I> {
    fn default() -> Self {
        Self::new()
    }
}

impl<I: Clone> ProcessInfoCache<I> {
    pub fn new() -> Self {
        ProcessInfoCache {
            access: Mutex::new(State { next_expiry: None, entries: HashMap::new(), in_flight: HashMap::new() }),
            done: Condvar::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State<I>> {
        self.access.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// :53 `load`: `None` on a miss.
    pub fn load(&self, key: ProcessInfoKey, now: Instant) -> Option<Resolved<I>> {
        Self::load_locked(&mut self.lock(), key, now)
    }

    /// :62 `loadLocked`
    fn load_locked(s: &mut State<I>, key: ProcessInfoKey, now: Instant) -> Option<Resolved<I>> {
        let entry = s.entries.get(&key)?;
        if now >= entry.expires_at {
            s.entries.remove(&key);
            return None;
        }
        Some((entry.info.clone(), entry.err.clone()))
    }

    /// :74 `store`
    pub fn store(&self, key: ProcessInfoKey, info: Option<I>, err: Option<String>, now: Instant) {
        Self::store_locked(&mut self.lock(), key, info, err, now)
    }

    /// :83 `storeLocked`
    fn store_locked(s: &mut State<I>, key: ProcessInfoKey, info: Option<I>, err: Option<String>, now: Instant) {
        if s.next_expiry.is_some_and(|next| now >= next) {
            s.next_expiry = None;
            let mut next = None;
            s.entries.retain(|_, e| {
                if now >= e.expires_at {
                    return false;
                }
                if next.is_none_or(|n| e.expires_at < n) {
                    next = Some(e.expires_at);
                }
                true
            });
            s.next_expiry = next;
        }
        if !s.entries.contains_key(&key) && s.entries.len() >= PROCESS_INFO_CACHE_CAPACITY {
            // an arbitrary entry, as Go's first map key
            if let Some(evicted) = s.entries.keys().next().copied() {
                s.entries.remove(&evicted);
            }
        }
        let lifetime = if err.is_some() { PROCESS_INFO_NEGATIVE_CACHE_LIFETIME } else { PROCESS_INFO_CACHE_LIFETIME };
        let expires = now + lifetime;
        if s.next_expiry.is_none_or(|n| expires < n) {
            s.next_expiry = Some(expires);
        }
        s.entries.insert(key, Entry { info, err, expires_at: expires });
    }

    /// :116 `loadOrResolve`: the answer and whether this caller ran `resolve`.
    pub fn load_or_resolve(&self, key: ProcessInfoKey, resolve: impl FnOnce() -> Resolved<I>) -> (Resolved<I>, bool) {
        let mut s = self.lock();
        loop {
            if let Some(hit) = Self::load_locked(&mut s, key, Instant::now()) {
                return (hit, false);
            }
            if let Some(waiters) = s.in_flight.get_mut(&key) {
                *waiters += 1;
                while s.in_flight.contains_key(&key) {
                    s = self.done.wait(s).unwrap_or_else(|e| e.into_inner());
                }
                continue;
            }
            s.in_flight.insert(key, 0);
            drop(s);
            let (info, err) = resolve();
            let mut s = self.lock();
            Self::store_locked(&mut s, key, info.clone(), err.clone(), Instant::now());
            s.in_flight.remove(&key);
            drop(s);
            self.done.notify_all();
            return ((info, err), true);
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.lock().entries.len()
    }

    #[cfg(test)]
    fn waiters(&self, key: ProcessInfoKey) -> Option<usize> {
        self.lock().in_flight.get(&key).copied()
    }
}

/// tc_connection.go:144 `lookupProcessInfo`: the owner of the socket `cookie` from the tracker's
/// `lookup_owner` (None: no tracker), resolved through `cache` by `resolve`; `trace` gets the
/// messages upstream logs at trace level.
pub fn lookup_process_info<I: Clone>(
    cookie: u64,
    lookup_owner: Option<&dyn Fn(u64) -> io::Result<ProcessSocketOwner>>,
    cache: &ProcessInfoCache<I>,
    resolve: impl FnOnce(ProcessSocketOwner) -> Resolved<I>,
    trace: &mut dyn FnMut(String),
) -> Option<I> {
    if cookie == 0 {
        return None;
    }
    let lookup_owner = lookup_owner?;
    let owner = match lookup_owner(cookie) {
        Ok(owner) => owner,
        Err(e) => {
            trace(format!("lookup eBPF socket process owner: {e}"));
            return None;
        }
    };
    let key = ProcessInfoKey { process_id: owner.process_id, user_id: owner.user_id };
    let ((info, path_err), resolved) = cache.load_or_resolve(key, || resolve(owner));
    if let (true, Some(e)) = (resolved, path_err) {
        trace(format!("resolve eBPF socket process path: {e}"));
    }
    info
}

/// `adapter.ConnectionOwner`'s fields `FindProcessInfoByPID` fills.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProcessOwnerInfo {
    pub process_id: u32,
    pub user_id: i32,
    pub process_paths: Vec<String>,
    /// `UserName` (`completeProcessInfo`)
    pub user_name: String,
    /// `PackageNames` (`completeProcessInfo`)
    pub package_names: Vec<String>,
}

/// The two lookups of sing-tun's `PackageManager` `completeProcessInfo` uses.
pub trait PackageNames {
    fn shared_package_by_id(&self, id: u32) -> Option<String>;
    fn packages_by_id(&self, id: u32) -> Option<Vec<String>>;
}

/// P11: searcher.go:46-65 `completeProcessInfo`. `lookup_user` is `user.LookupId`
/// ([`lookup_user_name`] over `/etc/passwd` in production).
pub fn complete_process_info(
    info: &mut ProcessOwnerInfo,
    lookup_user: impl FnOnce(u32) -> Option<String>,
    packages: Option<&dyn PackageNames>,
) {
    if info.user_id != -1 && info.user_name.is_empty() {
        if let Some(name) = lookup_user(info.user_id as u32) {
            info.user_name = name;
        }
    }
    let Some(packages) = packages else { return };
    if info.user_id == -1 {
        return;
    }
    let app_id = info.user_id as u32 % 100000;
    let mut names = Vec::new();
    if let Some(shared) = packages.shared_package_by_id(app_id) {
        names.push(shared);
    }
    if let Some(list) = packages.packages_by_id(app_id) {
        names.extend(list);
    }
    // common.Uniq: first occurrence kept, order preserved
    let mut seen = std::collections::HashSet::new();
    names.retain(|n| seen.insert(n.clone()));
    info.package_names = names;
}

/// `user.LookupId` as the pure-Go resolver does it: the name of the first `/etc/passwd` line
/// whose third field is `uid` (`name:x:uid:...`); none when the file or the line is missing.
pub fn lookup_user_name(passwd: &Path, uid: u32) -> Option<String> {
    let text = std::fs::read_to_string(passwd).ok()?;
    text.lines().filter(|l| !l.starts_with('#')).find_map(|line| {
        let mut fields = line.split(':');
        let name = fields.next()?;
        let _password = fields.next()?;
        (fields.next()?.trim().parse::<u32>().ok()? == uid && !name.is_empty()).then(|| name.to_string())
    })
}

/// P12: searcher_linux.go:144-155 `FindProcessInfoByPID` with `completeProcessInfo` after the
/// path read ([`find_process_info_by_pid`] is the read alone).
pub fn find_complete_process_info_by_pid(
    proc_root: &Path,
    process_id: u32,
    user_id: u32,
    android: bool,
    lookup_user: impl FnOnce(u32) -> Option<String>,
    packages: Option<&dyn PackageNames>,
) -> Resolved<ProcessOwnerInfo> {
    let (mut info, err) = find_process_info_by_pid(proc_root, process_id, user_id, android);
    if let Some(info) = info.as_mut() {
        complete_process_info(info, lookup_user, packages);
    }
    (info, err)
}

/// searcher_linux.go:133 `filterProcessPaths`
pub fn filter_process_paths(paths: Vec<String>, android: bool) -> Vec<String> {
    if !android {
        return paths;
    }
    paths.into_iter().filter(|p| !p.starts_with("/system/bin/app_process")).collect()
}

/// searcher_linux.go:144 `FindProcessInfoByPID` under `proc_root` (`/proc`), without the package
/// manager part (see the module's "not ported").
pub fn find_process_info_by_pid(
    proc_root: &Path,
    process_id: u32,
    user_id: u32,
    android: bool,
) -> Resolved<ProcessOwnerInfo> {
    let mut info = ProcessOwnerInfo { process_id, user_id: user_id as i32, ..Default::default() };
    let err = match std::fs::read_link(proc_root.join(process_id.to_string()).join("exe")) {
        Ok(path) => {
            let path = path.to_string_lossy();
            let path = path.strip_suffix(" (deleted)").unwrap_or(&path).to_string();
            info.process_paths = filter_process_paths(vec![path], android);
            None
        }
        Err(e) => Some(e.to_string()),
    };
    (Some(info), err)
}

#[cfg(test)]
#[path = "process_info_cache_tests.rs"]
mod tests;
