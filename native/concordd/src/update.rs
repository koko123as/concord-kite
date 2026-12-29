//! update: the module's own update (was scripts/upgrade.sh).
//!   check   -> {"module":{installed, latest, available} | {error, detail}}
//!   module  -> download the newer module zip, check its sha256, install (reboot to apply)
//! The check follows NetProxy src/netproxyd/internal/httpapi/updates.go::latestRelease: only the
//! release metadata (update.json: version, versionCode) is read, at most 16 KiB, version 1-64
//! characters and versionCode >= 1, within 12 seconds. The core has no update of its own (NetProxy
//! has none): it comes with the module.
//! Downloads go through fetch (bin/curl), directly (UPDATE_VIA_CORE is retired).
//! Test hooks (env): UPDATE_JSON, CHECK_CT / CHECK_MT (check limits).
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;

use crate::fetch::{self, Opts};
use crate::json::{self, Map, Value};
use crate::paths::Layout;
use crate::util::{self, kv_get, log, read_text, Limit};

/// latestRelease reads at most 16384 bytes of update.json
const MAX_UPDATE_JSON: u64 = 16384;
const DEFAULT_UPDATE_JSON: &str = "https://raw.githubusercontent.com/koko123as/concord-kite/main/update.json";

fn prop(lay: &Layout, k: &str) -> String {
    read_text(&lay.module_prop)
        .and_then(|t| kv_get(&t, k))
        .map(|v| v.trim_end_matches('\r').to_string())
        .unwrap_or_default()
}

/// the module's own updateJson (module.prop), so a branch move only needs a new module.prop
fn update_json_url(lay: &Layout) -> String {
    if let Ok(u) = std::env::var("UPDATE_JSON") {
        if !u.is_empty() {
            return u;
        }
    }
    let u = prop(lay, "updateJson");
    if u.is_empty() {
        DEFAULT_UPDATE_JSON.into()
    } else {
        u
    }
}

/// A private work directory, removed when dropped.
struct Work(PathBuf);
impl Work {
    fn new(lay: &Layout, what: &str) -> Work {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let d = lay.scratch(&format!("upgrade{}-{}", N.fetch_add(1, Ordering::SeqCst), what));
        let _ = fs::remove_dir_all(&d);
        let _ = fs::create_dir_all(&d);
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&d, fs::Permissions::from_mode(0o700));
        Work(d)
    }
    fn f(&self, n: &str) -> PathBuf {
        self.0.join(n)
    }
}
impl Drop for Work {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn opts(check: bool) -> Opts {
    let mut o = if check {
        let n = |k: &str, d: u64| std::env::var(k).ok().and_then(|v| v.trim().parse().ok()).unwrap_or(d);
        Opts {
            // latestRelease: 12 s for the whole request, a body of at most 16 KiB
            ct: n("CHECK_CT", 8),
            mt: n("CHECK_MT", 12),
            retry: 0,
            headers: Vec::new(),
            via_core: false,
            deadline: None,
            max_bytes: Some(MAX_UPDATE_JSON),
            as_root: false,
        }
    } else {
        // an upgrade's downloads share one deadline (CONCORDD_LIMIT_DOWNLOAD, 180 s)
        let mut o = Opts::download();
        o.deadline = Some(std::time::Instant::now() + Limit::Download.dur());
        o
    };
    // always direct (UPDATE_VIA_CORE retired, docs/settings-schema-6.md §2.4)
    o.via_core = false;
    o
}

fn get_json(lay: &Layout, url: &str, w: &Work, name: &str, o: &Opts) -> Result<Value, String> {
    let f = w.f(name);
    fetch::get(lay, url, &f, o).map_err(|e| e.why)?;
    let t = read_text(&f).unwrap_or_default();
    json::parse(t.trim_start_matches('\u{feff}'))
        .map_err(|e| format!("{}：返回的不是有效的 JSON（{e}）", fetch::host(url)))
}

// ------------------------------------------------------------------ module

struct ModuleInfo {
    installed: String,
    latest: String,
    zip: String,
    available: bool,
}

fn digits_of(v: Option<&Value>) -> String {
    match v {
        Some(Value::Num(n)) => json::num_str(*n),
        Some(Value::Str(s)) => util::digits(s),
        _ => String::new(),
    }
}

fn module_info(lay: &Layout, w: &Work, o: &Opts) -> Result<ModuleInfo, String> {
    let url = update_json_url(lay);
    let j = get_json(lay, &url, w, "update.json", o)?;
    let s = |k: &str| j.get(k).map(Value::js_string).unwrap_or_default();
    let m_code = digits_of(j.get("versionCode"));
    let version = s("version");
    // latestRelease: version 1-64 characters, versionCode >= 1, else "暂时无法获取更新信息"
    if !release_ok(&version, &m_code) {
        return Err(format!("{}：update.json 缺少有效的 version / versionCode", fetch::host(&url)));
    }
    let i_code = util::digits(&prop(lay, "versionCode"));
    let available = m_code.parse::<u64>().unwrap_or(0) > i_code.parse::<u64>().unwrap_or(0);
    Ok(ModuleInfo { installed: prop(lay, "version"), latest: version, zip: s("zipUrl"), available })
}

/// updates.go::latestRelease's checks on the metadata: `len(Version) == 0 || len(Version) > 64 ||
/// Build < 1` is refused
fn release_ok(version: &str, code: &str) -> bool {
    !version.is_empty() && version.len() <= 64 && code.parse::<u64>().is_ok_and(|c| c >= 1)
}

// ------------------------------------------------------------------ check

fn part_ok(installed: &str, latest: &str, available: bool) -> Map {
    let mut m = Map::new();
    m.insert("installed", Value::str(installed));
    m.insert("latest", Value::str(latest));
    m.insert("available", Value::Bool(available));
    m
}

fn part_err(error: &str, detail: &str) -> Map {
    let mut m = Map::new();
    m.insert("error", Value::str(error));
    m.insert("detail", Value::str(detail));
    m
}

/// Run `f` in a thread, at most `secs`; None when it did not finish in time (its downloads end
/// by their own limits).
fn within<T: Send + 'static>(secs: u64, f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(Duration::from_secs(secs)).ok()
}

/// The panel's check: short limits (8 s to connect, 12 s in all, no retry, at most 16 KiB), the
/// module's update.json only, its result or {error, detail}. Failures go to service.log too.
pub fn check(lay: &Layout) -> String {
    let o = opts(true);
    // at most CHECK_MT + 2 s (and never past the panel's limit, CONCORDD_LIMIT_CHECK)
    let lim = (o.mt + 2).min(Limit::Check.secs());
    let mut o = o;
    o.deadline = Some(std::time::Instant::now() + Duration::from_secs(lim));
    let l1 = lay.clone();
    let m = within(lim, move || {
        let w = Work::new(&l1, "m");
        match module_info(&l1, &w, &o) {
            Ok(m) => part_ok(&m.installed, &m.latest, m.available),
            Err(e) => part_err("无法读取 update.json", &e),
        }
    })
    .unwrap_or_else(|| {
        part_err(
            "无法读取 update.json",
            &format!("{}：{lim} 秒内没有完成（直连 GitHub，网络慢或被拦截）", fetch::host(&update_json_url(lay))),
        )
    });
    let mj = json::compact(&Value::Obj(m.clone()));
    if m.contains("error") {
        log(lay, "upgrade", &format!("check failed: module {{{}}}", &mj[1..mj.len() - 1]));
    }
    let mut all = Map::new();
    all.insert("module", Value::Obj(m));
    json::compact(&Value::Obj(all))
}

// ------------------------------------------------------------------ upgrades

/// a command on PATH, else the given fallback paths
fn find_cmd(name: &str, extra: &[&str]) -> Option<PathBuf> {
    let path = std::env::var("PATH").unwrap_or_default();
    path.split(':')
        .filter(|d| !d.is_empty())
        .map(|d| Path::new(d).join(name))
        .chain(extra.iter().map(PathBuf::from))
        .find(|p| fs::metadata(p).map(|m| m.is_file()).unwrap_or(false))
}

fn sha_ok(want: &str, file: &Path) -> bool {
    want.len() == 64 && fetch_hex(file).as_deref() == Some(want)
}

fn fetch_hex(f: &Path) -> Option<String> {
    crate::sha256::file_hex(f).ok()
}

/// Whether a zip file's central directory names `name` (the module zip must carry module.prop; the
/// root manager's installer reads the rest). Only the end-of-central-directory record and the
/// central directory headers are read (was apk.rs's zip reader).
fn zip_has(path: &Path, name: &str) -> bool {
    let Ok(d) = fs::read(path) else { return false };
    let u16le = |o: usize| d.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize);
    let u32le = |o: usize| d.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize);
    // EOCD: PK\5\6, at most 22 + 65535 bytes from the end
    let lo = d.len().saturating_sub(22 + 0xffff);
    let Some(e) = (lo..d.len().saturating_sub(21)).rev().find(|&i| d[i..].starts_with(b"PK\x05\x06")) else {
        return false;
    };
    let (Some(n), Some(mut o)) = (u16le(e + 10), u32le(e + 16)) else { return false };
    for _ in 0..n {
        if !d.get(o..).is_some_and(|r| r.starts_with(b"PK\x01\x02")) {
            return false;
        }
        let (Some(nl), Some(xl), Some(cl)) = (u16le(o + 28), u16le(o + 30), u16le(o + 32)) else { return false };
        if d.get(o + 46..o + 46 + nl) == Some(name.as_bytes()) {
            return true;
        }
        o += 46 + nl + xl + cl;
    }
    false
}

/// Download the newer module, check it, install it with the root manager's own installer.
pub fn module(lay: &Layout) -> Result<String, String> {
    let o = opts(false);
    let w = Work::new(lay, "module");
    let m = module_info(lay, &w, &o).map_err(|e| format!("读取 update.json 失败：{e}"))?;
    if !m.available {
        return Ok(format!("模块已是最新（{}）", m.installed));
    }
    if !m.zip.starts_with("https://") {
        return Err("update.json 里的下载地址无效".into());
    }
    let zip = w.f("m.zip");
    fetch::get(lay, &m.zip, &zip, &o).map_err(|e| format!("下载模块失败：{}", e.why))?;
    let sf = w.f("m.sha256");
    fetch::get(lay, &format!("{}.sha256", m.zip), &sf, &o).map_err(|e| format!("下载校验文件失败：{}", e.why))?;
    let want: String = util::cat(&sf)
        .split(' ')
        .next()
        .unwrap_or("")
        .chars()
        .filter(|c| c.is_ascii_digit() || ('a'..='f').contains(c))
        .collect();
    if !sha_ok(&want, &zip) {
        return Err("sha256 不匹配，已放弃安装".into());
    }
    if !zip_has(&zip, "module.prop") {
        return Err("下载到的不是模块 zip".into());
    }
    let mut c = if let Some(k) = find_cmd("ksud", &["/data/adb/ksud"]) {
        let mut c = std::process::Command::new(k);
        c.args(["module", "install"]);
        c
    } else if let Some(k) = find_cmd("apd", &["/data/adb/apd"]) {
        let mut c = std::process::Command::new(k);
        c.args(["module", "install"]);
        c
    } else if let Some(k) = find_cmd("magisk", &[]) {
        let mut c = std::process::Command::new(k);
        c.arg("--install-module");
        c
    } else {
        return Err("找不到 ksud / apd / magisk".into());
    };
    c.arg(&zip);
    let r = util::run_limited(c, None, Duration::from_secs(120));
    if r.code != 0 {
        let all = format!("{}{}", r.stdout, r.stderr);
        let last = util::redact(all.trim_end().lines().last().unwrap_or(""), &util::token(lay));
        return Err(format!("安装失败：{last}"));
    }
    log(lay, "upgrade", &format!("module {} -> {} installed, reboot to apply", m.installed, m.latest));
    Ok(format!("已安装 {}，重启手机后生效", m.latest))
}

/// `concordd update check|module` (run from the terminal; upgrade.sh is gone): check prints the
/// JSON answer, the upgrade one line "OK message" / "ERROR message".
pub fn main(lay: &Layout, args: &[String]) -> i32 {
    let res = match args {
        [c] if c == "check" => {
            println!("{}", check(lay));
            return 0;
        }
        [m] if m == "module" => module(lay),
        _ => {
            eprintln!("usage: concordd update check|module");
            return 2;
        }
    };
    match res {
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
    fn module_zip_needs_module_prop() {
        // a stored zip with one entry `name` (no data): local header, central directory, EOCD
        let zip = |name: &str| {
            let n = name.as_bytes();
            let mut z = Vec::new();
            z.extend_from_slice(b"PK\x03\x04");
            z.extend_from_slice(&[0u8; 22]);
            z.extend_from_slice(&(n.len() as u16).to_le_bytes());
            z.extend_from_slice(&0u16.to_le_bytes());
            z.extend_from_slice(n);
            let cd = z.len() as u32;
            z.extend_from_slice(b"PK\x01\x02");
            z.extend_from_slice(&[0u8; 24]);
            z.extend_from_slice(&(n.len() as u16).to_le_bytes());
            z.extend_from_slice(&[0u8; 16]);
            z.extend_from_slice(n);
            let cl = z.len() as u32 - cd;
            z.extend_from_slice(b"PK\x05\x06");
            z.extend_from_slice(&[0u8; 4]);
            z.extend_from_slice(&1u16.to_le_bytes());
            z.extend_from_slice(&1u16.to_le_bytes());
            z.extend_from_slice(&cl.to_le_bytes());
            z.extend_from_slice(&cd.to_le_bytes());
            z.extend_from_slice(&0u16.to_le_bytes());
            z
        };
        let t = std::env::temp_dir().join(format!("concordd-zip-{}", std::process::id()));
        fs::write(&t, zip("module.prop")).unwrap();
        assert!(zip_has(&t, "module.prop"));
        fs::write(&t, zip("other.txt")).unwrap();
        assert!(!zip_has(&t, "module.prop"));
        fs::write(&t, b"not a zip").unwrap();
        assert!(!zip_has(&t, "module.prop"));
        let _ = fs::remove_file(&t);
    }

    #[test]
    fn release_metadata_like_latest_release() {
        // updates.go::latestRelease: version 1-64 characters, versionCode >= 1
        assert!(release_ok("v1.0", "1"));
        assert!(release_ok(&"x".repeat(64), "42"));
        assert!(!release_ok("", "1"));
        assert!(!release_ok(&"x".repeat(65), "1"));
        assert!(!release_ok("v1", "0"));
        assert!(!release_ok("v1", ""));
    }
}
