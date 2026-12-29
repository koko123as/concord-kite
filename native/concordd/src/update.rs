//! update: the module's and the core's own updates (was scripts/upgrade.sh).
//!   check [CHANNEL]  -> {"module":{installed, latest, available} | {error, detail}, "core":{...}}
//!   module           -> download the newer module zip, check its sha256, install (reboot to apply)
//!   core [CHANNEL]   -> CHANNEL auto|release|alpha; swap in the newer core, roll back if it does
//!                       not start
//! Downloads go through fetch (bin/curl). With UPDATE_VIA_CORE=1 and the core running they go
//! through the core's loopback listener (PROBE_PORT) instead of directly.
//! Test hooks (env): UPDATE_JSON, CORE_REPO, CORE_ASSET_RE (a suffix, "...$"), CONCORD_GITHUB_API,
//! CHECK_CT / CHECK_MT (check limits).
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;

use crate::corebin;
use crate::fetch::{self, Opts};
use crate::json::{self, Map, Value};
use crate::paths::Layout;
use crate::settings::Ini;
use crate::util::{self, kv_get, log, read_text, run_service, Limit};

const DEFAULT_UPDATE_JSON: &str = "https://raw.githubusercontent.com/koko123as/concord-kite/main/update.json";

fn env_or(k: &str, d: &str) -> String {
    std::env::var(k).ok().filter(|v| !v.is_empty()).unwrap_or_else(|| d.to_string())
}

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

/// true when version a < b: the release parts as numbers (v0.1.1+3 -> 0 1 1 3), a build of main
/// (v0.1.1+3-main.7305c41) after the release it follows; never for two builds of different commits
/// (corebin::tag_cmp)
pub fn vlt(a: &str, b: &str) -> bool {
    corebin::tag_cmp(a, b) == Some(std::cmp::Ordering::Less)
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

fn via_core(lay: &Layout) -> bool {
    Ini::load(&lay.settings_ini()).raw("UPDATE_VIA_CORE") == Some("1") && fetch::core_running(lay)
}

fn opts(lay: &Layout, check: bool) -> Opts {
    let mut o = if check {
        let n = |k: &str, d: u64| std::env::var(k).ok().and_then(|v| v.trim().parse().ok()).unwrap_or(d);
        Opts {
            ct: n("CHECK_CT", 8),
            mt: n("CHECK_MT", 20),
            retry: 0,
            headers: Vec::new(),
            via_core: false,
            deadline: None,
            max_bytes: None,
            as_root: false,
        }
    } else {
        // an upgrade's downloads share one deadline (CONCORDD_LIMIT_DOWNLOAD, 180 s)
        let mut o = Opts::download();
        o.deadline = Some(std::time::Instant::now() + Limit::Download.dur());
        o
    };
    o.via_core = via_core(lay);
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
    let i_code = util::digits(&prop(lay, "versionCode"));
    let available = !m_code.is_empty() && m_code.parse::<u64>().unwrap_or(0) > i_code.parse::<u64>().unwrap_or(0);
    Ok(ModuleInfo { installed: prop(lay, "version"), latest: s("version"), zip: s("zipUrl"), available })
}

// ------------------------------------------------------------------ core

struct CoreInfo {
    installed: String,
    tag: String,
    url: String,
    sums: String,
    available: bool,
}

fn asset_matches(u: &str, re: &str) -> bool {
    match re.strip_suffix('$') {
        Some(suf) => u.ends_with(suf),
        None => u.contains(re),
    }
}

/// the installed core's version: bin/concord.tag, else `concord --version`
fn core_version(lay: &Layout) -> String {
    let tag = util::cat(&lay.bin("concord.tag"));
    let tag = tag.lines().next().unwrap_or("").trim_end_matches('\r').to_string();
    if !tag.is_empty() {
        return tag;
    }
    let v = run_core_version(&lay.bin("concord"));
    format!("v{}", v.trim_start_matches(|c: char| !c.is_ascii_digit()))
}

/// `CORE --version`, run directly: the module's core is a static ELF (corebin)
fn run_core_version(bin: &Path) -> String {
    let mut c = std::process::Command::new(bin);
    c.arg("--version");
    let o = util::run_limited(c, None, Duration::from_secs(10));
    o.stdout.lines().next().unwrap_or("").to_string()
}

/// GitHub releases, newest first: release = newest non-prerelease with an aarch64 musl core,
/// alpha = newest of all
fn core_info(lay: &Layout, ch: &str, w: &Work, o: &Opts) -> Result<CoreInfo, String> {
    let repo = env_or("CORE_REPO", "concord-net/concord");
    let re = env_or("CORE_ASSET_RE", "aarch64-unknown-linux-musl$");
    let api = env_or("CONCORD_GITHUB_API", "https://api.github.com");
    let mut o = o.clone();
    o.headers.push("Accept: application/vnd.github+json".into());
    let j = get_json(lay, &format!("{api}/repos/{repo}/releases?per_page=10"), w, "rel.json", &o)?;
    let alpha = ch == "alpha";
    let (mut tag, mut url, mut sums) = (String::new(), String::new(), String::new());
    for r in j.as_arr().map(Vec::as_slice).unwrap_or(&[]) {
        if !alpha && r.get("prerelease") == Some(&Value::Bool(true)) {
            continue;
        }
        let assets: Vec<String> = r
            .get("assets")
            .and_then(Value::as_arr)
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.get("browser_download_url").and_then(Value::as_str).map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        if let Some(u) = assets.iter().find(|u| asset_matches(u, &re)) {
            tag = r.get("tag_name").map(Value::js_string).unwrap_or_default();
            url = u.clone();
            sums = assets.iter().find(|u| u.ends_with("SHA256SUMS")).cloned().unwrap_or_default();
            break;
        }
    }
    let installed = core_version(lay);
    let available = !tag.is_empty() && vlt(&installed, &tag);
    Ok(CoreInfo { installed, tag, url, sums, available })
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

/// The panel's check: short limits (8 s to connect, 20 s per part, no retry), module and core read
/// in parallel, each part its result or {error, detail}. Failures go to service.log too.
pub fn check(lay: &Layout, ch: &str) -> String {
    let o = opts(lay, true);
    // each part at most CHECK_MT + 2 s (and never past the panel's limit, CONCORDD_LIMIT_CHECK)
    let lim = (o.mt + 2).min(Limit::Check.secs());
    let mut o = o;
    o.deadline = Some(std::time::Instant::now() + Duration::from_secs(lim));
    let route = if o.via_core { "经核心" } else { "直连 GitHub" };
    let (l1, o1) = (lay.clone(), o.clone());
    let module = std::thread::spawn(move || {
        within(lim, move || {
            let w = Work::new(&l1, "m");
            match module_info(&l1, &w, &o1) {
                Ok(m) => part_ok(&m.installed, &m.latest, m.available),
                Err(e) => part_err("无法读取 update.json", &e),
            }
        })
    });
    let (l2, o2, ch2) = (lay.clone(), o.clone(), ch.to_string());
    let core = std::thread::spawn(move || {
        within(lim, move || {
            let w = Work::new(&l2, "c");
            match core_info(&l2, &ch2, &w, &o2) {
                Ok(c) => part_ok(&c.installed, &c.tag, c.available),
                Err(e) => part_err("无法读取核心 Release", &e),
            }
        })
    });
    let m = module.join().ok().flatten().unwrap_or_else(|| {
        part_err(
            "无法读取 update.json",
            &format!("{}：{lim} 秒内没有完成（{route}，网络慢或被拦截）", fetch::host(&update_json_url(lay))),
        )
    });
    let c = core.join().ok().flatten().unwrap_or_else(|| {
        part_err("无法读取核心 Release", &format!("api.github.com：{lim} 秒内没有完成（{route}，网络慢或被拦截）"))
    });
    let (mj, cj) = (json::compact(&Value::Obj(m.clone())), json::compact(&Value::Obj(c.clone())));
    if m.contains("error") || c.contains("error") {
        let strip = |s: &str| s[1..s.len() - 1].to_string();
        log(lay, "upgrade", &format!("check failed: module {{{}}} core {{{}}}", strip(&mj), strip(&cj)));
    }
    let mut all = Map::new();
    all.insert("module", Value::Obj(m));
    all.insert("core", Value::Obj(c));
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

/// Download the newer module, check it, install it with the root manager's own installer.
pub fn module(lay: &Layout) -> Result<String, String> {
    let o = opts(lay, false);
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
    if !crate::apk::Zip::open(&zip).is_some_and(|z| z.has("module.prop")) {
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

fn core_status_running(lay: &Layout) -> bool {
    let o = run_service(lay, &["status"], true, Limit::Quick);
    o.stdout.lines().any(|l| l.starts_with("running"))
}

/// Swap in the newer core; a core that does not start is rolled back. `locked`: the caller holds
/// the state lock (the panel API), so `service restart` does not wait for it.
pub fn core(lay: &Layout, ch: &str, locked: bool) -> Result<String, String> {
    let o = opts(lay, false);
    let w = Work::new(lay, "core");
    let ci = core_info(lay, ch, &w, &o).map_err(|e| format!("读取核心 Release 失败：{e}"))?;
    if ci.url.is_empty() {
        return Err("Release 里没有 aarch64 musl 核心".into());
    }
    if !ci.available {
        return Ok(format!("核心已是最新（{}）", ci.installed));
    }
    let dl = w.f("core.dl");
    fetch::get(lay, &ci.url, &dl, &o).map_err(|e| format!("下载核心失败：{}", e.why))?;
    if !ci.sums.is_empty() {
        let sf = w.f("sums");
        fetch::get(lay, &ci.sums, &sf, &o).map_err(|e| format!("下载 SHA256SUMS 失败：{}", e.why))?;
        let name = ci.url.rsplit('/').next().unwrap_or("");
        let want = util::cat(&sf)
            .lines()
            .find_map(|l| {
                let (h, f) = l.split_once(' ')?;
                let f = f.trim_start_matches(' ').trim_start_matches('*');
                (f == name).then(|| h.to_string())
            })
            .unwrap_or_default();
        if !sha_ok(&want, &dl) {
            return Err("核心 sha256 不匹配，已放弃".into());
        }
    }
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dl, fs::Permissions::from_mode(0o755));
    }
    // upstream's release assets are dynamically linked and have no eBPF data plane: the module's
    // core is a static build with it (cargo xtask build-core), updated with the module
    let info = corebin::inspect(&dl).map_err(|e| format!("下载到的核心无法识别（{e}），已放弃"))?;
    if let Some(why) = corebin::refuse(&info) {
        log(lay, "upgrade", &format!("core {} refused: {why}", ci.tag));
        return Err(format!("{} 的核心{why}，不能替换模块内置的静态核心；核心随模块更新，已放弃", ci.tag));
    }
    let v = run_core_version(&dl);
    let first = v.split('.').next().unwrap_or("");
    if !(v.contains('.') && !first.is_empty() && first.bytes().all(|b| b.is_ascii_digit())) {
        return Err("新核心无法运行（缺少库或架构不对），已放弃".into());
    }
    let was = core_status_running(lay);
    let (bin, tagf) = (lay.bin("concord"), lay.bin("concord.tag"));
    let (bak, tagbak) = (lay.bin("concord.bak"), lay.bin("concord.tag.bak"));
    let _ = fs::copy(&bin, &bak);
    let _ = fs::copy(&tagf, &tagbak);
    let next = lay.bin("concord.new");
    if fs::copy(&dl, &next).is_err() || fs::rename(&next, &bin).is_err() {
        return Err("无法替换核心文件".into());
    }
    let _ = fs::write(&tagf, format!("{}\n", ci.tag));
    let _ = fs::write(lay.bin("concord.user"), "");
    if was {
        let r = run_service(lay, &["restart"], locked, Limit::Start);
        if r.code != 0 || !core_status_running(lay) {
            let _ = fs::rename(&bak, &bin);
            let _ = fs::rename(&tagbak, &tagf);
            let _ = fs::remove_file(lay.bin("concord.user"));
            let _ = run_service(lay, &["restart"], locked, Limit::Start);
            log(lay, "upgrade", &format!("core {} did not start, rolled back to {}", ci.tag, ci.installed));
            return Err(format!("新核心 {} 启动失败，已回退到 {}", ci.tag, ci.installed));
        }
    }
    log(lay, "upgrade", &format!("core {} -> {}", ci.installed, ci.tag));
    Ok(format!("核心已升级到 {}{}", ci.tag, if was { "，已重启" } else { "" }))
}

/// `concordd update check|module|core [auto|release|alpha]` (run from the terminal; upgrade.sh is gone): check prints
/// the JSON answer, the upgrades one line "OK message" / "ERROR message".
pub fn main(lay: &Layout, args: &[String]) -> i32 {
    let ch = args.get(1).map(String::as_str).unwrap_or("");
    if !matches!(ch, "" | "auto" | "release" | "alpha") {
        eprintln!("bad channel {ch}");
        return 2;
    }
    let res = match args.first().map(String::as_str) {
        Some("check") => {
            println!("{}", check(lay, if ch.is_empty() { "release" } else { ch }));
            return 0;
        }
        Some("module") => module(lay),
        Some("core") => core(lay, if ch.is_empty() { "auto" } else { ch }, false),
        _ => {
            eprintln!("usage: concordd update check|module|core [auto|release|alpha]");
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
    fn versions() {
        assert!(vlt("v0.1.1", "v0.1.2"));
        assert!(vlt("v0.1.1+3", "v0.1.1+4"));
        assert!(!vlt("v0.1.10", "v0.1.9"));
        assert!(!vlt("v1.0", "v1.0.0"));
        assert!(vlt("", "v1"));
        assert!(vlt("v0.1.1+3", "v0.1.1+3-main.7305c41"));
        assert!(!vlt("v0.1.1+3-main.7305c41", "v0.1.1+3"));
        assert!(vlt("v0.1.1+3-main.7305c41", "v0.1.1+4"));
        assert!(!vlt("v0.1.1+3-main.7305c41", "v0.1.1+3-main.1234abc"));
        assert!(asset_matches("x/concord-aarch64-unknown-linux-musl", "aarch64-unknown-linux-musl$"));
        assert!(!asset_matches("x/concord-aarch64-unknown-linux-musl.gz", "aarch64-unknown-linux-musl$"));
    }
}
