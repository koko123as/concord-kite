//! The bpffs directory for aya's replacement pins (B2d D10, `pin_dir`).
//!
//! Decision (D10): nothing is pinned for longer than one object load. sing-ebpf @57b271b never
//! pins a TC map or program: `loader.go::loadObjectProgramsWithOptions` (423-447) hands the
//! attempt's maps to cilium/ebpf as `CollectionOptions.MapReplacements` by fd, and the only bpffs
//! paths it touches are Android netd's own (`cgroup_netd.go:48-55`, read only); NetProxy @dfa0788
//! likewise only opens pins other daemons own (`host/google_firewall_coloros_android.go:29-34`)
//! and has no pin directory setting. aya 0.16 has no fd replacement, so
//! [`core_ebpf_loader::load`] reuses each replacement through a pin it removes again whatever the
//! outcome. To keep the Go behaviour (nothing of ours left on bpffs, nothing another process can
//! open by path) those pins go into a directory made for one load:
//!
//! | # | behaviour | reason |
//! |---|---|---|
//! | P1 | the directory is `<root>/kite-repl-<pid>-<seq>` under the bpffs root (`/sys/fs/bpf`, always mounted on Android), mode 0700, created fresh (an existing path is an error, never reused) | private to this process and this load; Go has no path at all |
//! | P2 | the root must be bpffs (statfs `BPF_FS_MAGIC`): a missing root or another file system is `replacement eBPF map pins need bpffs at <root>: <e>`; nothing is mounted | `map_pin_path` only works on bpffs; mounting bpffs is a host change Go never makes, so the load fails with a clear reason instead (a port limit, see MIGRATION.md) |
//! | P3 | it is needed only where a load has replacements: the map load of an attempt has none and never asks for it | loader.go:331-333 loads the maps without replacements |
//! | P4 | dropping the guard removes every entry left in it and then the directory, on success and failure alike | the load removes its pins already; this catches a pin an aborted load left |
//! | P5 | before creating one, `kite-repl-<pid>-*` directories of processes that are gone are removed with their entries; live ones (this process included) and other names are left alone | a killed process leaves its pins holding kernel maps; like `reclaimTCSlotFilters` (tc_netlink.go:140-167) a dead holder's leftovers are reclaimed by the next runtime |

use std::{
    io,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use crate::TcError;

/// Where bpffs is mounted on Android and on most Linux hosts.
pub const BPFFS_ROOT: &str = "/sys/fs/bpf";
/// statfs `f_type` of bpffs (linux/magic.h).
pub const BPF_FS_MAGIC: i64 = 0xcafe_4a11;
/// P1: the name prefix of a replacement pin directory.
pub const PIN_DIR_PREFIX: &str = "kite-repl-";

static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

/// statfs `f_type` of `p`.
pub fn fs_type(p: &Path) -> io::Result<i64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(p.as_os_str().as_bytes()).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: zeroed statfs is a valid out buffer; `c` is a valid C string.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c.as_ptr(), &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    #[allow(clippy::unnecessary_cast)]
    Ok(st.f_type as i64)
}

/// Whether process `pid` still exists.
pub fn process_alive(pid: u32) -> bool {
    Path::new("/proc").join(pid.to_string()).exists()
}

/// P1: the pid a directory name belongs to.
pub fn pin_dir_owner(name: &str) -> Option<u32> {
    let rest = name.strip_prefix(PIN_DIR_PREFIX)?;
    let (pid, seq) = rest.split_once('-')?;
    if pid.is_empty() || seq.is_empty() || !pid.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if !seq.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    pid.parse().ok()
}

fn remove_dir_entries(dir: &Path) -> io::Result<()> {
    for e in std::fs::read_dir(dir)? {
        let p = e?.path();
        // a pin is a file on bpffs; nothing of ours makes subdirectories
        let _ = std::fs::remove_file(&p).or_else(|_| std::fs::remove_dir(&p));
    }
    std::fs::remove_dir(dir)
}

/// P5: removes the replacement pin directories under `root` whose owner `alive` says is gone;
/// returns how many were removed.
pub fn sweep_stale_pin_dirs(root: &Path, alive: impl Fn(u32) -> bool) -> usize {
    let Ok(entries) = std::fs::read_dir(root) else { return 0 };
    let mut removed = 0;
    for e in entries.flatten() {
        let name = e.file_name();
        let Some(pid) = name.to_str().and_then(pin_dir_owner) else { continue };
        if pid == std::process::id() || alive(pid) {
            continue;
        }
        if e.file_type().map(|t| t.is_dir()).unwrap_or(false) && remove_dir_entries(&e.path()).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// A private bpffs directory for one load's replacement pins, removed on drop (P4).
#[derive(Debug)]
pub struct ReplacementPinDir {
    path: PathBuf,
}

impl ReplacementPinDir {
    /// P1, P2, P5 over the real file system at [`BPFFS_ROOT`].
    pub fn create() -> Result<Self, TcError> {
        Self::create_in(Path::new(BPFFS_ROOT), fs_type, process_alive)
    }

    /// P1, P2, P5 under `root`, with the statfs and liveness checks given.
    pub fn create_in(
        root: &Path,
        fs_type: impl Fn(&Path) -> io::Result<i64>,
        alive: impl Fn(u32) -> bool,
    ) -> Result<Self, TcError> {
        let need =
            |e: String| TcError::kernel(format!("replacement eBPF map pins need bpffs at {}: {e}", root.display()));
        match fs_type(root) {
            Ok(BPF_FS_MAGIC) => {}
            Ok(t) => return Err(need(format!("file system type {t:#x} is not bpffs"))),
            Err(e) => return Err(need(e.to_string())),
        }
        sweep_stale_pin_dirs(root, alive);
        let path =
            root.join(format!("{PIN_DIR_PREFIX}{}-{}", std::process::id(), DIR_SEQ.fetch_add(1, Ordering::Relaxed)));
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .map_err(|e| TcError::kernel(format!("create replacement pin directory {}: {e}", path.display())))?;
        }
        Ok(Self { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ReplacementPinDir {
    fn drop(&mut self) {
        let _ = remove_dir_entries(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!("ck-pindir-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn bpffs(_: &Path) -> io::Result<i64> {
        Ok(BPF_FS_MAGIC)
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> =
            std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        v.sort();
        v
    }

    /// P1: a fresh private directory per load, named for this process.
    #[test]
    fn p1_fresh_private_directory() {
        use std::os::unix::fs::PermissionsExt;
        let s = Scratch::new("p1");
        let a = ReplacementPinDir::create_in(&s.0, bpffs, |_| true).unwrap();
        let b = ReplacementPinDir::create_in(&s.0, bpffs, |_| true).unwrap();
        assert_ne!(a.path(), b.path());
        let name = a.path().file_name().unwrap().to_str().unwrap();
        assert_eq!(pin_dir_owner(name), Some(std::process::id()));
        assert_eq!(std::fs::metadata(a.path()).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(a.path().parent(), Some(s.0.as_path()));
    }

    /// P2: no bpffs is an error naming the root; nothing is created or mounted.
    #[test]
    fn p2_requires_bpffs() {
        let s = Scratch::new("p2");
        let e = ReplacementPinDir::create_in(&s.0, |_| Ok(0xef53), |_| true).unwrap_err();
        assert_eq!(
            e.message,
            format!("replacement eBPF map pins need bpffs at {}: file system type 0xef53 is not bpffs", s.0.display())
        );
        let missing = s.0.join("nope");
        let e = ReplacementPinDir::create_in(&missing, fs_type, |_| true).unwrap_err();
        assert!(e.message.starts_with(&format!("replacement eBPF map pins need bpffs at {}: ", missing.display())));
        assert!(e.message.contains("No such file or directory"), "{}", e.message);
        assert!(names(&s.0).is_empty());
        // the real statfs: a tmpfs / overlay scratch directory is not bpffs
        if fs_type(&s.0).unwrap() != BPF_FS_MAGIC {
            assert!(ReplacementPinDir::create_in(&s.0, fs_type, |_| true).is_err());
        }
    }

    /// P4: dropping removes leftovers and the directory.
    #[test]
    fn p4_drop_removes_leftovers() {
        let s = Scratch::new("p4");
        let d = ReplacementPinDir::create_in(&s.0, bpffs, |_| true).unwrap();
        std::fs::write(d.path().join("kite_repl_1_0"), b"").unwrap();
        std::fs::write(d.path().join("kite_repl_1_1"), b"").unwrap();
        let p = d.path().to_path_buf();
        drop(d);
        assert!(!p.exists());
        assert!(names(&s.0).is_empty());
        // and an empty one (the load removed its pins) as well
        let d = ReplacementPinDir::create_in(&s.0, bpffs, |_| true).unwrap();
        drop(d);
        assert!(names(&s.0).is_empty());
    }

    /// P5: a dead owner's directories are swept with their entries; live ones, ours and other
    /// names stay.
    #[test]
    fn p5_sweeps_dead_owners_only() {
        let s = Scratch::new("p5");
        for n in ["kite-repl-111-0", "kite-repl-111-3", "kite-repl-222-0"] {
            std::fs::create_dir(s.0.join(n)).unwrap();
            std::fs::write(s.0.join(n).join("kite_repl_111_0"), b"").unwrap();
        }
        let mine = format!("kite-repl-{}-999999", std::process::id());
        std::fs::create_dir(s.0.join(&mine)).unwrap();
        for n in ["netd_shared", "kite-repl-x-1", "kite-repl-333", "kite-repl-444-"] {
            std::fs::create_dir(s.0.join(n)).unwrap();
        }
        std::fs::write(s.0.join("kite-repl-555-0"), b"").unwrap(); // not a directory
        let alive = |pid: u32| pid == 222;
        assert_eq!(sweep_stale_pin_dirs(&s.0, alive), 2);
        let mut want = vec![
            "kite-repl-222-0".to_owned(),
            "kite-repl-333".into(),
            "kite-repl-444-".into(),
            "kite-repl-555-0".into(),
            "kite-repl-x-1".into(),
            mine.clone(),
            "netd_shared".into(),
        ];
        want.sort();
        assert_eq!(names(&s.0), want);
        // create sweeps first
        std::fs::create_dir(s.0.join("kite-repl-666-0")).unwrap();
        let d = ReplacementPinDir::create_in(&s.0, bpffs, alive).unwrap();
        assert!(!s.0.join("kite-repl-666-0").exists());
        drop(d);
        assert_eq!(sweep_stale_pin_dirs(Path::new("/nonexistent-ck-pindir"), |_| false), 0);
    }

    /// P1: owner parsing.
    #[test]
    fn p1_owner_parsing() {
        assert_eq!(pin_dir_owner("kite-repl-42-0"), Some(42));
        assert_eq!(pin_dir_owner("kite-repl-42-17"), Some(42));
        for n in [
            "kite-repl-42",
            "kite-repl--1",
            "kite-repl-42-",
            "kite-repl-4x-1",
            "kite-repl-42-a",
            "repl-42-0",
            "kite-repl-+4-0",
        ] {
            assert_eq!(pin_dir_owner(n), None, "{n}");
        }
    }

    /// P2–P4 on a real bpffs mount: the statfs check passes, the loader's pins live in the
    /// directory and dropping it leaves the mount empty.
    #[test]
    #[ignore]
    fn p2_p4_real_bpffs() {
        if std::env::var("KITE_EBPF_PRIV").as_deref() != Ok("1") {
            eprintln!("skipped: set KITE_EBPF_PRIV=1 (needs CAP_SYS_ADMIN)");
            return;
        }
        let s = Scratch::new("bpffs");
        let c = std::ffi::CString::new(s.0.to_str().unwrap()).unwrap();
        let t = std::ffi::CString::new("bpf").unwrap();
        // SAFETY: valid C strings, no data argument.
        let rc = unsafe { libc::mount(t.as_ptr(), c.as_ptr(), t.as_ptr(), 0, std::ptr::null()) };
        assert_eq!(rc, 0, "mount bpffs: {}", io::Error::last_os_error());
        assert_eq!(fs_type(&s.0).unwrap(), BPF_FS_MAGIC);
        let d = ReplacementPinDir::create_in(&s.0, fs_type, process_alive).unwrap();
        assert!(d.path().is_dir());
        drop(d);
        assert!(names(&s.0).is_empty());
        // SAFETY: mounted above.
        unsafe { libc::umount2(c.as_ptr(), libc::MNT_DETACH) };
    }
}
