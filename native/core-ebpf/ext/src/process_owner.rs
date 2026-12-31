//! FlowMeta F1–F5 (TCP): the process that opened a TC connection, by its socket cookie, handed to
//! the core as `InboundInfo::owner` (core patch 0006; the core then skips its own tuple lookup).
//! sing-box e04d310 protocol/ebpf/tc_connection.go:59 (`ProcessInfo = lookupProcessInfo(...)`)
//! and :144-169 (`lookupProcessInfo`), over `core_ebpf_selfbypass::process_info_cache` (P1–P10).
//!
//! Decisions (docs/flowmeta-owner-plan.md design 3–4, review/round7 §168):
//! - the tracker is read per connection from the shared slot (`inbound.processTracker`), so a
//!   tracker started or closed later is seen; no tracker → no owner (F3).
//! - owner → concord `ProcessInfo`: `uid` = the owner's user id, `path` = the first filtered
//!   `/proc/<pid>/exe` path (empty when filtered or unreadable), `name` = its basename (concord
//!   crates/platform/src/owner/linux.rs:147-150). The package-manager part of
//!   `FindProcessInfoByPID` is not ported (concord has none either).
//! - `android` is a run-time flag here (Go: compile-time `C.IsAndroid`); the executor passes
//!   `core_ebpf_probe::default_iface::is_android()`.
//! - [`FlowOwners::lookup`] blocks (cache lock, readlink): it is called from the connection's
//!   `spawn_blocking` thread (`TcConnDeps::route_blocking`).

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use concord_common::ProcessInfo;
use core_ebpf_selfbypass::process_info_cache::{
    find_process_info_by_pid, lookup_process_info, ProcessInfoCache, ProcessOwnerInfo,
};
use core_ebpf_selfbypass::process_tracker::ProcessSocketOwner;

use crate::tc_dataplane::SharedTracker;

/// The inbound's `processInfoCache` and its tracker slot.
pub struct FlowOwners {
    tracker: SharedTracker,
    cache: ProcessInfoCache<ProcessOwnerInfo>,
    proc_root: PathBuf,
    android: bool,
}

type LookupOwner<'a> = &'a dyn Fn(u64) -> io::Result<ProcessSocketOwner>;

impl FlowOwners {
    pub fn new(tracker: SharedTracker, android: bool) -> Self {
        Self::with_proc_root(tracker, PathBuf::from("/proc"), android)
    }

    pub fn with_proc_root(tracker: SharedTracker, proc_root: PathBuf, android: bool) -> Self {
        FlowOwners { tracker, cache: ProcessInfoCache::new(), proc_root, android }
    }

    /// tc_connection.go:59 + :144-169 for the connection's `process_socket_cookie` (`None` = 0).
    pub fn lookup(&self, cookie: Option<u64>) -> Option<Arc<ProcessInfo>> {
        let tracker = self.tracker.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let lookup = tracker.map(|t| move |c: u64| t.lookup_owner(c));
        self.lookup_with(cookie.unwrap_or(0), lookup.as_ref().map(|f| f as LookupOwner<'_>))
    }

    fn lookup_with(&self, cookie: u64, lookup_owner: Option<LookupOwner<'_>>) -> Option<Arc<ProcessInfo>> {
        let (root, android) = (self.proc_root.as_path(), self.android);
        lookup_process_info(
            cookie,
            lookup_owner,
            &self.cache,
            |owner| find_process_info_by_pid(root, owner.process_id, owner.user_id, android),
            &mut |line| tracing::trace!("{line}"),
        )
        .map(|info| Arc::new(owner_process_info(&info)))
    }
}

/// The owner as concord's `ProcessInfo` (decision above).
pub fn owner_process_info(info: &ProcessOwnerInfo) -> ProcessInfo {
    let path = info.process_paths.first().cloned().unwrap_or_default();
    let name = Path::new(&path).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    ProcessInfo { uid: Some(info.user_id as u32), name, path }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::sync::Mutex;

    use super::*;

    fn proc_root(tag: &str, exe: Option<&str>) -> PathBuf {
        let root = std::env::temp_dir().join(format!("ck-flow-owner-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("4242")).unwrap();
        if let Some(target) = exe {
            std::os::unix::fs::symlink(target, root.join("4242").join("exe")).unwrap();
        }
        root
    }

    fn owners(root: PathBuf, android: bool) -> FlowOwners {
        FlowOwners::with_proc_root(Arc::new(Mutex::new(None)), root, android)
    }

    fn owner(_: u64) -> io::Result<ProcessSocketOwner> {
        Ok(ProcessSocketOwner { process_id: 4242, user_id: 10123 })
    }

    /// F1 + F5: tc_connection.go:59, :157-168 — the cookie's owner, its exe path resolved
    /// (searcher_linux.go:144-155), name = basename (concord owner/linux.rs:147-150).
    #[test]
    fn f1_f5_owner_by_cookie_resolves_path_and_name() {
        let root = proc_root("f1", Some("/system/bin/curl"));
        let got = owners(root, true).lookup_with(7, Some(&owner as LookupOwner<'_>)).expect("owner");
        assert_eq!(got.uid, Some(10123));
        assert_eq!(got.path, "/system/bin/curl");
        assert_eq!(got.name, "curl");
    }

    /// F2: tc_connection.go:145-147 — cookie 0 (`None`): no owner, the tracker is not asked.
    #[test]
    fn f2_cookie_zero_has_no_owner_and_skips_the_tracker() {
        let asked = Cell::new(false);
        let lookup = |c: u64| {
            asked.set(true);
            owner(c)
        };
        let o = owners(proc_root("f2", None), false);
        assert!(o.lookup_with(0, Some(&lookup as LookupOwner<'_>)).is_none());
        assert!(o.lookup(None).is_none());
        assert!(!asked.get());
    }

    /// F3: tc_connection.go:148-151 — no tracker running (empty slot): no owner.
    #[test]
    fn f3_no_tracker_no_owner() {
        let o = owners(proc_root("f3", Some("/bin/sh")), false);
        assert!(o.lookup(Some(7)).is_none());
    }

    /// F4: tc_connection.go:152-156 — a tracker error gives no owner (trace only).
    #[test]
    fn f4_tracker_error_no_owner() {
        let fail = |_: u64| -> io::Result<ProcessSocketOwner> { Err(io::Error::other("gone")) };
        let o = owners(proc_root("f4", Some("/bin/sh")), false);
        assert!(o.lookup_with(7, Some(&fail as LookupOwner<'_>)).is_none());
    }

    /// F5: tc_connection.go:162-167 — a path error still returns the partial owner (uid only).
    #[test]
    fn f5_path_error_keeps_the_partial_owner() {
        let got = owners(proc_root("f5", None), false)
            .lookup_with(7, Some(&owner as LookupOwner<'_>))
            .expect("partial owner");
        assert_eq!(got.uid, Some(10123));
        assert_eq!(got.path, "");
        assert_eq!(got.name, "");
    }

    /// F5 on Android: searcher_linux.go:133-140 drops `/system/bin/app_process*`, so an app
    /// flow has uid only (the package name is the unported package-manager part).
    #[test]
    fn f5_android_app_process_is_filtered() {
        let root = proc_root("f5a", Some("/system/bin/app_process64"));
        let got = owners(root.clone(), true).lookup_with(7, Some(&owner as LookupOwner<'_>)).expect("owner");
        assert_eq!((got.uid, got.path.as_str(), got.name.as_str()), (Some(10123), "", ""));
        let off = owners(root, false).lookup_with(7, Some(&owner as LookupOwner<'_>)).expect("owner");
        assert_eq!(off.name, "app_process64");
    }
}
