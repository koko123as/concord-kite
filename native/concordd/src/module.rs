//! The module manager's entry points (were the bodies of customize.sh, service.sh and
//! uninstall.sh; the scripts are now one or two lines that call these):
//!
//!   concordd install MODPATH [BOOTMODE]   the installer step: binaries, scripts and panel copied to
//!                                         the data directory, a panel-upgraded core kept when it is
//!                                         newer, the upgrade clean-up of old versions, user files kept
//!                                         (new defaults saved as *.new), token, permissions,
//!                                         settings.ini / profile migration, the panel backend
//!                                         restarted on a running system. Every message is one line on
//!                                         stdout: customize.sh hands each to the installer's ui_print.
//!   concordd boot                         late_start service: waits for sys.boot_completed (+10 s),
//!                                         then `web start` (WEB_AUTO_START) and `service start`
//!                                         (AUTO_START), logged with caller "service.sh boot"
//!   concordd uninstall                    `service stop`, `web stop`, the data directory removed
//!
//! The installer's messages, the files and modes it leaves, the boot wait and the commands each
//! entry starts are those of the old scripts (`tests/entries.sh`, golden recorded from them).
//! settings.ini is read by concordd's reader (first assignment of a key wins, like everywhere
//! else in concordd), no longer sourced by the shell (where the last one won).
use std::fs;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::settings::Ini;
use crate::util::{alive, now_secs, self_exe, Paths};

const USAGE: &str = "usage: concordd install MODPATH [BOOTMODE] | boot | uninstall";
/// the SELinux context the installer's set_perm gives (system_file)
const CONTEXT: &str = "u:object_r:system_file:s0";
/// scripts whose work moved into concordd: removed from the device on install (no forwarders)
const MIGRATED: &[&str] = &[
    "upgrade.sh",
    "fetchicon.sh",
    "profiles.sh",
    "settings.sh",
    "geo.sh",
    "web.sh",
    "concord.sh",
    "ebpf.sh",
    "ebpf-sup.sh",
    "ebpf-diag.sh",
    "apps.sh",
    "lib.sh",
    "ebpf-rules.sh",
];

/// `$(cat FILE 2>/dev/null)`: the content without trailing newlines, "" when unreadable
fn sub(p: &Path) -> String {
    let mut s = fs::read(p).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
    while s.ends_with('\n') {
        s.pop();
    }
    s
}

fn say(l: &str) {
    let mut o = std::io::stdout().lock();
    let _ = writeln!(o, "{l}");
    let _ = o.flush();
}

/// `rm -rf P`
fn rm_rf(p: &Path) {
    match fs::symlink_metadata(p) {
        Ok(m) if m.is_dir() => {
            let _ = fs::remove_dir_all(p);
        }
        Ok(_) => {
            let _ = fs::remove_file(p);
        }
        Err(_) => {}
    }
}

/// `cp -f SRC DST` for one file: overwrite, and when the target cannot be opened (a running
/// binary: ETXTBSY) remove it and copy again, like cp -f.
fn cp_f(src: &Path, dst: &Path, quiet: bool) {
    if fs::copy(src, dst).is_ok() {
        return;
    }
    let _ = fs::remove_file(dst);
    if let Err(e) = fs::copy(src, dst) {
        if !quiet {
            eprintln!("cp: {}: {e}", dst.display());
        }
    }
}

/// `cp -f SRC/* DST/`: the entries the glob matches (no dot files); directories are left out
/// (cp says so), `quiet` drops what cp says (`2>/dev/null`).
fn cp_glob(src: &Path, dst: &Path, quiet: bool) {
    let mut names: Vec<PathBuf> = fs::read_dir(src)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| !e.file_name().as_bytes().starts_with(b"."))
        .map(|e| e.path())
        .collect();
    names.sort();
    for s in names {
        let d = dst.join(s.file_name().unwrap_or_default());
        if s.is_dir() {
            if !quiet {
                eprintln!("cp: omitting directory '{}'", s.display());
            }
            continue;
        }
        cp_f(&s, &d, quiet);
    }
}

/// `cp -R SRC DST` (DST does not exist): directories, files and symlinks as symlinks
fn cp_r(src: &Path, dst: &Path) {
    let Ok(m) = fs::symlink_metadata(src) else { return };
    if m.file_type().is_symlink() {
        if let Ok(t) = fs::read_link(src) {
            let _ = std::os::unix::fs::symlink(t, dst);
        }
    } else if m.is_dir() {
        if fs::create_dir(dst).is_err() {
            return;
        }
        for e in fs::read_dir(src).into_iter().flatten().flatten() {
            cp_r(&e.path(), &dst.join(e.file_name()));
        }
    } else {
        let _ = fs::copy(src, dst);
    }
}

// ---------------------------------------------------------------- permissions (installer set_perm)
fn cstr(p: &Path) -> std::ffi::CString {
    std::ffi::CString::new(p.as_os_str().as_bytes()).unwrap_or_default()
}

/// set_perm PATH UID GID MODE: owner, mode, SELinux context system_file (each follows a symlink,
/// like chown / chmod / chcon); failures ignored like the installer's (no root, no SELinux here)
fn set_perm(p: &Path, uid: u32, gid: u32, mode: u32) {
    let c = cstr(p);
    let ctx = format!("{CONTEXT}\0");
    unsafe {
        libc::chown(c.as_ptr(), uid, gid);
    }
    let _ = fs::set_permissions(p, fs::Permissions::from_mode(mode));
    unsafe {
        libc::setxattr(c.as_ptr(), c"security.selinux".as_ptr(), ctx.as_ptr() as *const libc::c_void, ctx.len(), 0);
    }
}

/// set_perm_recursive DIR UID GID DIRMODE FILEMODE: every directory (DIR included), then every
/// file and symlink below it (`find` does not follow symlinks; set_perm on one does)
fn set_perm_recursive(dir: &Path, uid: u32, gid: u32, dmode: u32, fmode: u32) {
    fn walk(p: &Path, dirs: &mut Vec<PathBuf>, files: &mut Vec<PathBuf>) {
        let Ok(m) = fs::symlink_metadata(p) else { return };
        if m.is_dir() {
            dirs.push(p.to_path_buf());
            for e in fs::read_dir(p).into_iter().flatten().flatten() {
                walk(&e.path(), dirs, files);
            }
        } else if m.is_file() || m.file_type().is_symlink() {
            files.push(p.to_path_buf());
        }
    }
    let (mut dirs, mut files) = (Vec::new(), Vec::new());
    walk(dir, &mut dirs, &mut files);
    for d in dirs {
        set_perm(&d, uid, gid, dmode);
    }
    for f in files {
        set_perm(&f, uid, gid, fmode);
    }
}

/// a version tag newer than another: the digit runs compared as numbers, a missing one is 0
/// (customize.sh's awk); a build of main (v0.1.1+3-main.7305c41) is newer than the release it
/// follows, and of two builds of different commits after the same release the new one wins
/// (corebin::tag_cmp)
fn tag_newer(old: &str, new: &str) -> bool {
    matches!(crate::corebin::tag_cmp(old, new), Some(std::cmp::Ordering::Less) | None)
}

// ---------------------------------------------------------------- install
pub fn install(p: &Paths, modpath: &Path, bootmode: &str) -> i32 {
    let data = &p.dir;
    let files = modpath.join("files");
    let bin = data.join("bin");
    let run = &p.run;
    let mbin = files.join("bin");
    say(&format!("- Installing Concord TProxy to {}", data.display()));
    for d in ["run", "bin", "scripts", "profiles", "override"] {
        let _ = fs::create_dir_all(data.join(d));
    }

    // always refresh binaries, scripts, panel; a core upgraded from the panel (bin/concord.user)
    // is kept unless this module bundles a newer one
    if bin.join("concord.user").is_file() && bin.join("concord").is_file() {
        let old = sub(&bin.join("concord.tag"));
        let new = sub(&mbin.join("concord.tag"));
        // the module's core is static with the eBPF data plane; a core upgraded from the panel
        // before that (upstream's dynamic release) is replaced whatever its version
        let usable =
            || crate::corebin::inspect(&bin.join("concord")).is_ok_and(|i| crate::corebin::refuse(&i).is_none());
        if tag_newer(&old, &new) {
            let _ = fs::remove_file(bin.join("concord.user"));
        } else if !usable() {
            say(&format!("- Replacing the core upgraded from the panel ({old}): not a static core with eBPF"));
            let _ = fs::remove_file(bin.join("concord.user"));
        } else {
            say(&format!("- Keeping the core upgraded from the panel ({old})"));
            let _ = fs::rename(mbin.join("concord"), mbin.join("concord.keep"));
            let _ = fs::rename(mbin.join("concord.tag"), mbin.join("concord.tag.keep"));
        }
    }
    cp_glob(&mbin, &bin, true);
    let _ = fs::remove_file(bin.join("concord.keep"));
    let _ = fs::remove_file(bin.join("concord.tag.keep"));
    // the core is a static ELF built from source: the musl loader and libraries upstream's dynamic
    // release needed (lib/) are no longer shipped, an older install's copy goes
    rm_rf(&data.join("lib"));
    // the eBPF data plane runs inside the core: an older install's kited goes (one still running
    // across an in-place upgrade is stopped by the next `concordd service rules down`, by pid)
    let _ = fs::remove_file(bin.join("kited"));

    let scripts = data.join("scripts");
    // r8-fix29: the iptables data plane (tproxy.sh, dataplane.sh) and v6fake.sh are gone; their
    // leftovers are removed once by the next "concordd service rules down" (every start / stop)
    if scripts.join("tproxy.sh").is_file() || scripts.join("v6fake.sh").is_file() {
        let _ = fs::write(run.join("legacy_iptables.pending"), format!("{}\n", now_secs()));
        say("- iptables data plane removed (eBPF only); old rules are cleaned up on the next start");
    }
    for s in ["tproxy.sh", "dataplane.sh", "v6fake.sh"] {
        let _ = fs::remove_file(scripts.join(s));
    }
    // r8-fix30: concordd replaces busybox httpd + the shell CGI, watchdog.sh and updater.sh; on a
    // running system the old processes are stopped (the old watchdog with SIGKILL: no trap of its
    // runs and its core keeps running; concordd adopts that core when it starts)
    for name in ["httpd", "updater", "watchdog"] {
        let pf = run.join(format!("{name}.pid"));
        if let Some(pid) = alive(&pf, name) {
            unsafe { libc::kill(pid as i32, libc::SIGKILL) };
        }
        let _ = fs::remove_file(&pf);
    }
    for s in ["watchdog.sh", "updater.sh", "tune_health.awk"] {
        let _ = fs::remove_file(scripts.join(s));
    }
    let _ = fs::remove_file(run.join("stopping"));
    rm_rf(&data.join("www"));
    // scripts whose work moved into concordd (deleted, not forwarders)
    for s in MIGRATED {
        let _ = fs::remove_file(scripts.join(s));
    }
    cp_glob(&files.join("scripts"), &scripts, false);
    rm_rf(&run.join("ui"));
    cp_r(&files.join("run/ui"), &run.join("ui"));

    // keep user files across updates; an untouched template profile (still has __SUB_URL__) is
    // always replaced with the new default
    let prof = data.join("profile.yaml");
    if fs::read(&prof).is_ok_and(|b| b.windows(11).any(|w| w == b"__SUB_URL__")) {
        let _ = fs::remove_file(&prof);
    }
    for f in ["settings.ini", "profile.yaml"] {
        let t = data.join(f);
        if t.is_file() {
            cp_f(&files.join(f), &data.join(format!("{f}.new")), false);
            say(&format!("- Kept your {f} (new default saved as {f}.new)"));
        } else {
            cp_f(&files.join(f), &t, false);
        }
    }
    for f in ["GeoSite.dat", "Country.mmdb"] {
        if !run.join(f).is_file() {
            cp_f(&files.join("run").join(f), &run.join(f), false);
        }
    }

    // r8: panel password (also the Clash API secret). Random, 0600, never printed here.
    if fs::metadata(&p.token).map(|m| m.len() == 0).unwrap_or(true) {
        let ok = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&p.token)
            .and_then(|mut f| f.write_all(crate::web::new_token().as_bytes()))
            .is_ok();
        if ok {
            say(&format!("- Generated the panel password ({})", p.token.display()));
        }
    }
    if !p.options().is_file() {
        let _ = fs::write(p.options(), "LOG_LEVEL=\nIPV6=0\nSNIFFER=1\n");
    }

    rm_rf(&files);

    set_perm_recursive(data, 0, 0, 0o755, 0o644);
    for b in ["concord", "gidrun", "curl", "qjs"] {
        set_perm(&bin.join(b), 0, 0, 0o755);
    }
    if bin.join("concordd").is_file() {
        set_perm(&bin.join("concordd"), 0, 0, 0o755);
    }
    set_perm_recursive(&scripts, 0, 0, 0o755, 0o755);
    for f in ["settings.ini", "profile.yaml", "token"] {
        set_perm(&data.join(f), 0, 0, 0o600);
    }
    set_perm_recursive(&p.prof, 0, 0, 0o700, 0o600);
    // chmod 600 run/*.yaml run/providers/*
    let glob = |d: &Path, keep: &dyn Fn(&str) -> bool| -> Vec<PathBuf> {
        fs::read_dir(d)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.file_name().to_str().is_some_and(|n| !n.starts_with('.') && keep(n)))
            .map(|e| e.path())
            .collect()
    };
    for f in glob(run, &|n| n.ends_with(".yaml")).into_iter().chain(glob(&run.join("providers"), &|_| true)) {
        let _ = fs::set_permissions(&f, fs::Permissions::from_mode(0o600));
    }

    // settings.ini to the current schema of scripts/settings.def (old renames, DATAPLANE removal,
    // keys added later with their defaults); values the user set are kept
    let ini = p.settings_ini();
    if ini.is_file() {
        match crate::settings::migrate_file(&ini.to_string_lossy()) {
            Ok(log) => {
                for l in log {
                    say(&format!("- settings.ini: {l}"));
                }
            }
            Err(e) => eprintln!("{e}"),
        }
    }
    // r8: settings.ini SUB_URL -> "默认订阅" profile (nodes mode) when there are no profiles yet
    if let Ok(d) = crate::profile::run(p, &["migrate"], &[]) {
        if !String::from_utf8_lossy(&d.out).trim_end_matches('\n').is_empty() {
            say("- Moved SUB_URL to the profile \"默认订阅\" (nodes mode)");
        }
    }

    // start / restart the panel backend now when installing on a running system
    if bootmode == "true" && setting(&Ini::load(&ini), "WEB_AUTO_START", "1") == "1" {
        let ok = Command::new(p.bin("concordd"))
            .args(["web", "restart"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if ok {
            say("- Panel backend started");
        }
    }

    let cd = p.bin("concordd");
    say("- Panel: http://127.0.0.1:9091/");
    say(&format!("  open it signed in: su -c '{} service panel'", cd.display()));
    say(&format!("  password only:     su -c '{} service token'", cd.display()));
    say("- Turn OFF Private DNS in system settings");
    0
}

/// `${K:-default}` of the settings (the environment when settings.ini does not set it, as the
/// sourced file left it)
fn setting(ini: &Ini, k: &str, d: &str) -> String {
    let v = ini.raw(k).map(str::to_string).or_else(|| std::env::var(k).ok()).unwrap_or_default();
    if v.is_empty() {
        d.to_string()
    } else {
        v
    }
}

fn ms(var: &str, d: u64) -> Duration {
    Duration::from_millis(std::env::var(var).ok().and_then(|v| v.parse().ok()).unwrap_or(d))
}

/// a `concordd ARGS...` child (this binary, as the shell entries ran bin/concordd), its stdio
/// inherited; true when it exits 0
fn child(p: &Paths, args: &[&str], caller: Option<&str>) -> bool {
    let mut c = Command::new(self_exe(p));
    c.args(args);
    if let Some(v) = caller {
        c.env("CONCORD_CALLER", v);
    }
    c.status().is_ok_and(|s| s.success())
}

// ---------------------------------------------------------------- boot
pub fn boot(p: &Paths) -> i32 {
    let ini_path = p.settings_ini();
    if fs::File::open(&ini_path).is_err() {
        // (the old service.sh could not source it and stopped there)
        eprintln!("concordd boot: {} missing", ini_path.display());
        return 1;
    }
    let ini = Ini::load(&ini_path);
    if p.module_dir().join("disable").is_file() {
        return 0;
    }
    loop {
        let out = Command::new("getprop")
            .arg("sys.boot_completed")
            .stdin(Stdio::inherit())
            .stderr(Stdio::inherit())
            .output()
            .map(|o| o.stdout)
            .unwrap_or_default();
        if String::from_utf8_lossy(&out).trim_end_matches('\n') == "1" {
            break;
        }
        std::thread::sleep(ms("CONCORDD_BOOT_POLL_MS", 2000));
    }
    std::thread::sleep(ms("CONCORDD_BOOT_DELAY_MS", 10_000));
    let caller = Some("service.sh boot");
    // panel backend first, independent of the core
    if setting(&ini, "WEB_AUTO_START", "1") == "1" {
        child(p, &["web", "start"], caller);
    }
    if setting(&ini, "AUTO_START", "") == "1" {
        child(p, &["service", "start"], caller);
    }
    0
}

// ---------------------------------------------------------------- uninstall
pub fn uninstall(p: &Paths) -> i32 {
    // a broken CONCORD_DIR (empty, relative, "/") is refused before anything is stopped or removed
    let d = &p.dir;
    if !d.is_absolute() || d.parent().is_none() {
        eprintln!("concordd uninstall: refusing to remove {:?}", d.display().to_string());
        return 1;
    }
    child(p, &["service", "stop"], None);
    child(p, &["web", "stop"], None);
    rm_rf(d);
    if fs::symlink_metadata(d).is_ok() {
        1
    } else {
        0
    }
}

pub fn main(p: &Paths, args: &[String]) -> i32 {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["install", modpath] => install(p, Path::new(modpath), ""),
        ["install", modpath, bootmode] => install(p, Path::new(modpath), bootmode),
        ["boot"] => boot(p),
        ["uninstall"] => uninstall(p),
        _ => {
            eprintln!("{USAGE}");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags_like_the_awk() {
        assert!(tag_newer("v1.19.2", "v1.19.20"));
        assert!(!tag_newer("v1.19.10", "v1.19.3"));
        assert!(!tag_newer("v1.19.3", "v1.19.3"));
        assert!(tag_newer("v1.19", "v1.19.0.1"));
        assert!(tag_newer("", "v1"));
        assert!(!tag_newer("alpha-2", "alpha"));
        assert!(tag_newer("v1.19.17+3", "v1.19.17+4"));
        assert!(tag_newer("v0.1.1+3", "v0.1.1+3-main.7305c41"));
        assert!(!tag_newer("v0.1.1+3-main.7305c41", "v0.1.1+3"));
        assert!(tag_newer("v0.1.1+3-main.1234abc", "v0.1.1+3-main.7305c41"));
        assert!(!tag_newer("v0.1.1+3-main.7305c41", "v0.1.1+3-main.7305c41"));
    }

    #[test]
    fn set_perm_tree() {
        let t = std::env::temp_dir().join(format!("concordd-perm-{}", std::process::id()));
        let _ = fs::remove_dir_all(&t);
        fs::create_dir_all(t.join("a/b")).unwrap();
        fs::write(t.join("a/f"), "x").unwrap();
        fs::write(t.join("a/b/g"), "y").unwrap();
        set_perm_recursive(&t, 0, 0, 0o700, 0o600);
        let mode = |p: &str| fs::metadata(t.join(p)).unwrap().permissions().mode() & 0o7777;
        assert_eq!((mode(""), mode("a"), mode("a/b"), mode("a/f"), mode("a/b/g")), (0o700, 0o700, 0o700, 0o600, 0o600));
        set_perm(&t.join("a/f"), 0, 0, 0o755);
        assert_eq!(mode("a/f"), 0o755);
        let _ = fs::remove_dir_all(&t);
    }
}
