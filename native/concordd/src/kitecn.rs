//! kite-cn: the CN networks the kite-ebpf listener's `bypass-rule-set` names (docs/ebpf-config.md
//! §12, EBPF_LOCAL_BYPASS_CN / EBPF_SHARED_BYPASS_CN). Same source as NetProxy's `geoip/cn`
//! (.github/resources.json: MetaCubeX/meta-rules-dat `geo/geoip/cn`, branch `sing`, a .srs rule set
//! for sing-box); concord reads text, so the `meta` branch's `geo/geoip/cn.list` (one CIDR per
//! line, IPv4 and IPv6) is downloaded with the bundled curl (fetch.rs, bin/curl) into
//! run/providers/kite-cn.txt, the file rule-provider gen.rs writes. It is refreshed once a day
//! (sing-box remote rule sets: update_interval 1d) by the updater; a download that fails or does not
//! look like a CIDR list keeps the file in place. (Was mmdb.rs: the lists cut from Country.mmdb.)
//! `concordd kitecn update` and the panel's `?a=kitecn_update` refresh it at once (they replaced
//! `concordd geo update` / `?a=geo_update`: NetProxy refreshes rule sets, not the Geo databases).
//! A changed list is written without the state lock (BUG-8); the core's reload of it needs the
//! lock, so it is remembered until done (run/kite-cn-reload.pending, as NetProxy's persisted
//! `runtime_sync_pending`: src/netproxyd/internal/worker/update.go:46-87 applyRuntimeSync,
//! subscription/runtime_sync.go:22-46): whoever holds the lock next (the panel's retry, the
//! updater, the terminal's update) reloads it (问题 2). One download at a time across the
//! daemon's threads and the terminal (run/kite-cn.lock, flock), each in a scratch directory of its
//! own (问题 4).
//! Test hook (env): KITE_CN_URL.
use std::fs;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use crate::fetch::{self, Opts};
use crate::paths::Layout;
use crate::util::{self, cat, digits, log};

pub const URL: &str = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/cn.list";
/// largest list accepted (the list is about 100 KB)
const MAX: u64 = 4 << 20;
/// at least this many networks, else the download is not taken (an error page, a cut file)
const MIN_LINES: usize = 1000;
/// seconds between two refreshes (sing-box remote rule set default update_interval: 1d)
pub const EVERY: u64 = 86400;

fn url() -> String {
    std::env::var("KITE_CN_URL").ok().filter(|u| !u.is_empty()).unwrap_or_else(|| URL.to_string())
}

/// run/providers/kite-cn.txt
pub fn file(lay: &Layout) -> std::path::PathBuf {
    lay.run.join("providers").join("kite-cn.txt")
}

fn stamp(lay: &Layout) -> std::path::PathBuf {
    lay.run.join("kite-cn.stamp")
}

/// The answer while another download of the list runs (panel: 409; updater: again in a minute).
pub const BUSY: &str = "正在更新 kite-cn 网段，请稍后再试";

/// run/kite-cn.lock: held (flock) for a whole download, by the panel's request, the updater and
/// the terminal's update alike; the kernel drops it with its holder, so nothing goes stale
fn dl_lock(lay: &Layout) -> PathBuf {
    lay.run.join("kite-cn.lock")
}

/// run/kite-cn-reload.pending: a written list the core has not reloaded yet; its content is a
/// token that changes with every list written (NetProxy meta.json runtime_sync_pending)
pub fn pending_file(lay: &Layout) -> PathBuf {
    lay.run.join("kite-cn-reload.pending")
}

/// run/kite-cn-reload.lock: serializes the marker's writes with its compare-and-remove (held for
/// a file write at most)
fn pending_lock(lay: &Layout) -> PathBuf {
    lay.run.join("kite-cn-reload.lock")
}

static SEQ: AtomicU64 = AtomicU64::new(0);

/// a value no other call of this or another process makes (pid, clock, sequence)
fn nonce() -> String {
    let ns = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    format!("{}.{ns}.{}", std::process::id(), SEQ.fetch_add(1, Ordering::SeqCst))
}

/// An exclusive flock on a file (released when dropped or when the process ends).
struct Flock(#[allow(dead_code)] fs::File);

impl Flock {
    /// wait: block until free; else None at once when it is held
    fn take(path: &Path, wait: bool) -> Option<Flock> {
        let f = fs::OpenOptions::new().create(true).truncate(false).write(true).open(path).ok()?;
        let op = if wait { libc::LOCK_EX } else { libc::LOCK_EX | libc::LOCK_NB };
        loop {
            if unsafe { libc::flock(f.as_raw_fd(), op) } == 0 {
                return Some(Flock(f));
            }
            if std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                return None;
            }
        }
    }
}

/// a reload of the list is still owed to the core
pub fn reload_pending(lay: &Layout) -> bool {
    pending_file(lay).is_file()
}

/// remember (again) that the core owes a reload, with a fresh token
fn mark_pending(lay: &Layout) {
    let _l = Flock::take(&pending_lock(lay), true);
    if let Err(e) = util::write_atomic(&pending_file(lay), format!("{}\n", nonce()).as_bytes(), 0o600) {
        log(lay, "kite-cn", &format!("reload marker not written: {e}"));
    }
}

/// the marker's token now ("" without one)
fn pending_token(lay: &Layout) -> String {
    let _l = Flock::take(&pending_lock(lay), true);
    cat(&pending_file(lay))
}

/// After a reload that started with `tok`: the marker goes only when no list was written since
/// (its token is still `tok`); true when it went.
fn clear_pending(lay: &Layout, tok: &str) -> bool {
    let _l = Flock::take(&pending_lock(lay), true);
    if cat(&pending_file(lay)) != tok {
        return false;
    }
    fs::remove_file(pending_file(lay)).is_ok()
}

/// What apply_pending did.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Reload {
    /// nothing was owed (another holder of the lock reloaded it already)
    Nothing,
    /// reloaded (or the core is not running: its next start reads the file)
    Done,
    /// the reload failed: still owed, the updater tries again
    Failed,
}

/// The owed reload, when one is (the caller holds the state lock): `service reload`, then the
/// marker is cleared unless a newer list was written meanwhile (NetProxy RecordRuntimeSyncSuccess
/// clears runtime_sync_pending only after the runtime applied it; a failure keeps it,
/// RecordRuntimeSyncFailure).
pub fn apply_pending(lay: &Layout) -> Reload {
    if !reload_pending(lay) {
        return Reload::Nothing;
    }
    let tok = pending_token(lay);
    let o = util::run_service(lay, &["reload"], true, crate::util::Limit::Apply);
    if o.code != 0 {
        log(lay, "kite-cn", "reload failed, tried again later");
        return Reload::Failed;
    }
    clear_pending(lay, &tok);
    Reload::Done
}

/// When the next refresh is due (unix seconds; 0 = now): at once while the file is missing or
/// empty (gen writes it empty until the first download), else a day after the last one.
pub fn next_due(lay: &Layout) -> u64 {
    if !crate::util::nonempty(&file(lay)) {
        return 0;
    }
    digits(&cat(&stamp(lay))).parse::<u64>().map(|l| l + EVERY).unwrap_or(0)
}

/// One CIDR (IPv4 or IPv6 address / prefix length within range).
fn cidr_ok(l: &str) -> bool {
    let Some((a, n)) = l.split_once('/') else { return false };
    let Ok(n) = n.parse::<u8>() else { return false };
    match a.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(_)) => n <= 32,
        Ok(std::net::IpAddr::V6(_)) => n <= 128,
        Err(_) => false,
    }
}

/// The list's networks (blank and `#` lines dropped, repeats once), or why it is refused.
pub fn parse(text: &str) -> Result<Vec<&str>, String> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for l in text.lines().map(str::trim) {
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if !cidr_ok(l) {
            return Err(format!("不是网段列表（{}）", l.chars().take(40).collect::<String>()));
        }
        if seen.insert(l) {
            out.push(l);
        }
    }
    if out.len() < MIN_LINES {
        return Err(format!("只有 {} 个网段，少于 {MIN_LINES}", out.len()));
    }
    Ok(out)
}

/// Download the list and replace run/providers/kite-cn.txt when it changed. Ok(true) when the file
/// changed (the running core has to reload it).
/// Ok(true) also leaves the reload owed (reload_pending) until apply_pending ran under the state
/// lock. Err(BUSY) while another download runs.
pub fn update(lay: &Layout, deadline: Instant) -> Result<bool, String> {
    let _ = fs::create_dir_all(&lay.run);
    // 问题 4: one download at a time in the whole system (the panel, the updater, the terminal)
    let Some(_dl) = Flock::take(&dl_lock(lay), false) else {
        return Err(BUSY.into());
    };
    // and a scratch directory of this call's own (run/kitecn.<n>.<pid>)
    let w = lay.scratch(&format!("kitecn.{}", SEQ.fetch_add(1, Ordering::SeqCst)));
    let _ = fs::remove_dir_all(&w);
    fs::create_dir_all(&w).map_err(|e| format!("kite-cn：{e}"))?;
    let dl = w.join("cn.list");
    let mut o = Opts::download();
    o.deadline = Some(deadline);
    o.max_bytes = Some(MAX);
    let u = url();
    let got = fetch::get(lay, &u, &dl, &o).map_err(|e| e.why).and_then(|_| {
        let t = util::read_text(&dl).unwrap_or_default();
        parse(&t).map(|v| v.join("\n") + "\n")
    });
    let _ = fs::remove_dir_all(&w);
    let body = got.map_err(|e| {
        log(lay, "kite-cn", &format!("update failed: {e}"));
        format!("kite-cn 网段更新失败：{e}")
    })?;
    let f = file(lay);
    let _ = fs::create_dir_all(f.parent().unwrap_or(&lay.run));
    let changed = util::read_text(&f).as_deref() != Some(body.as_str());
    if changed {
        // 问题 2: owed before the file moves (a crash in between still reloads) and again after it
        // with a new token (a reload that began before the move keeps the marker: clear_pending)
        mark_pending(lay);
        util::write_atomic(&f, body.as_bytes(), 0o644).map_err(|e| format!("kite-cn 网段未写出：{e}"))?;
        mark_pending(lay);
        log(lay, "kite-cn", &format!("updated: {} networks from {}", body.lines().count(), fetch::host(&u)));
    }
    let _ = fs::write(stamp(lay), format!("{}\n", util::now_secs()));
    Ok(changed)
}

/// Refresh now and, when the list changed or an earlier one is still owed to the core, reload the
/// running profile (the core re-reads its file rule-provider). The caller holds the state lock.
/// Ok: the message for the user.
pub fn update_now(lay: &Layout, deadline: Instant) -> Result<String, String> {
    let changed = update(lay, deadline)?;
    Ok(if changed || reload_pending(lay) { updated(lay, apply_pending(lay)) } else { unchanged() })
}

/// the answer when the list did not change (and no reload was owed)
pub fn unchanged() -> String {
    "kite-cn 网段已是最新".into()
}

/// the answer after a changed (or owed) list went through apply_pending
pub fn updated(lay: &Layout, r: Reload) -> String {
    let n = util::read_text(&file(lay)).unwrap_or_default().lines().count();
    match r {
        Reload::Failed => format!("kite-cn 网段已更新（{n} 条），但核心重新加载失败，稍后自动重试"),
        Reload::Done | Reload::Nothing => format!("kite-cn 网段已更新（{n} 条）"),
    }
}

/// `concordd kitecn update`
pub fn main(lay: &Layout, args: &[String]) -> i32 {
    if args.first().map(String::as_str) != Some("update") {
        eprintln!("usage: concordd kitecn update");
        return 2;
    }
    let Ok(_g) = util::cli_lock(lay, true) else {
        println!("ERROR 正在执行其他操作，请稍后再试");
        return 1;
    };
    util::set_caller(&std::env::var("CONCORD_CALLER").unwrap_or_else(|_| "concordd kitecn".into()));
    match update_now(lay, Instant::now() + crate::util::Limit::Download.dur()) {
        Ok(m) => {
            println!("OK {m}");
            0
        }
        Err(e) => {
            println!("ERROR {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kite_cn_list() {
        assert!(cidr_ok("1.0.1.0/24") && cidr_ok("240e::/20") && cidr_ok("0.0.0.0/0"));
        assert!(!cidr_ok("1.0.1.0/33") && !cidr_ok("240e::/129") && !cidr_ok("1.0.1.0") && !cidr_ok("<html>"));
        let mut t = String::from("# cn\n\n");
        for i in 0..1000 {
            t.push_str(&format!("10.{}.{}.0/24\n", i / 256, i % 256));
        }
        t.push_str("10.0.0.0/24\n240e::/20\n");
        let v = parse(&t).unwrap();
        assert_eq!(v.len(), 1001);
        assert_eq!(v.last(), Some(&"240e::/20"));
        assert!(parse("1.0.1.0/24\n").unwrap_err().contains("少于"));
        assert!(parse(&format!("{t}<!doctype html>\n")).is_err());
    }

    fn lay(name: &str) -> Layout {
        let d = std::env::temp_dir().join(format!("concordd-kitecn-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("run")).unwrap();
        Layout::at(d, |_, v| PathBuf::from(v))
    }

    /// 问题 2: the owed reload survives a reload that began before a newer list was written, and
    /// goes with the one that saw the newest
    #[test]
    fn reload_marker_compare_and_clear() {
        let l = lay("marker");
        assert!(!reload_pending(&l));
        assert_eq!(apply_pending(&l), Reload::Nothing);
        mark_pending(&l);
        assert!(reload_pending(&l));
        let t1 = pending_token(&l);
        assert!(!t1.is_empty());
        // a newer list written while a reload (started with t1) ran: still owed
        mark_pending(&l);
        let t2 = pending_token(&l);
        assert_ne!(t1, t2);
        assert!(!clear_pending(&l, &t1));
        assert!(reload_pending(&l));
        // the reload that started with the newest token clears it
        assert!(clear_pending(&l, &t2));
        assert!(!reload_pending(&l));
        assert!(updated(&l, Reload::Failed).contains("稍后自动重试"));
        let _ = fs::remove_dir_all(&l.dir);
    }

    /// 问题 4: a second download while one runs (another thread here; another process alike, it is
    /// a flock) is refused at once with BUSY and touches nothing; scratch names differ per call
    #[test]
    fn one_download_at_a_time() {
        let l = lay("dl");
        let held = Flock::take(&dl_lock(&l), false).expect("free at first");
        let other = std::thread::scope(|s| s.spawn(|| Flock::take(&dl_lock(&l), false).is_none()).join().unwrap());
        assert!(other, "a second holder is refused while the first holds it");
        assert_eq!(update(&l, Instant::now() + std::time::Duration::from_secs(5)), Err(BUSY.to_string()));
        assert!(!file(&l).exists() && !reload_pending(&l), "a refused update writes nothing");
        drop(held);
        assert!(Flock::take(&dl_lock(&l), false).is_some(), "free again once dropped");
        let a = l.scratch(&format!("kitecn.{}", SEQ.fetch_add(1, Ordering::SeqCst)));
        let b = l.scratch(&format!("kitecn.{}", SEQ.fetch_add(1, Ordering::SeqCst)));
        assert_ne!(a, b);
        let _ = fs::remove_dir_all(&l.dir);
    }
}
