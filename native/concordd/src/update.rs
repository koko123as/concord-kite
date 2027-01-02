//! update: the module's own update (was scripts/upgrade.sh).
//!   check   -> {"module":{installed, latest, available} | {error, detail}}
//!   module  -> download the newer module zip, check its sha256, install it with the root
//!              manager's installer. On a running system that install takes effect at once:
//!              customize.sh stops the installed version itself (`service stop`, under the state
//!              lock the upgrade holds from the check of the zip to the installer's end and hands
//!              down with CONCORD_LOCKED, 问题 3), `concordd install` copies the programs and the panel and
//!              restarts the panel backend, the core is started again when it ran before; only
//!              the module list's version changes with the next reboot (the manager's
//!              modules_update). The panel runs it as a background job (`update module-job`,
//!              a process of its own so the backend's restart does not end it) and reads its
//!              progress from run/upgrade.json (N-1; as NetProxy customize.sh schedule_hot_update
//!              / apply_hot_update: the switch runs detached from the caller, no state lock held
//!              by the caller, its result written to a file the panel reads afterwards). The job
//!              itself holds the state lock from the verified zip to the installer's end (问题 3).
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

/// The installed module's module.prop: the one a panel upgrade left in the manager's
/// modules_update (the version installed, applied to the module list at the next reboot) when it is
/// there, else the module's own.
fn prop(lay: &Layout, k: &str) -> String {
    let p = pending_prop(lay).filter(|p| p.is_file()).unwrap_or_else(|| lay.module_prop.clone());
    read_text(&p).and_then(|t| kv_get(&t, k)).map(|v| v.trim_end_matches('\r').to_string()).unwrap_or_default()
}

/// /data/adb/modules/<id>/module.prop -> /data/adb/modules_update/<id>/module.prop
fn pending_prop(lay: &Layout) -> Option<PathBuf> {
    let md = lay.module_prop.parent()?;
    let id = md.file_name()?;
    let adb = md.parent()?.parent()?;
    Some(adb.join("modules_update").join(id).join("module.prop"))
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

/// The installer's time limit: customize.sh's `service stop` (up to CONCORDD_LIMIT_STOP) and the
/// restore's `service start` waiting for the core to come up, so the 120 s of before was too short
/// for a busy system (CONCORDD_LIMIT_INSTALL, seconds; default 300). The state lock is taken
/// before it, with a wait of its own (util::cli_lock, up to 120 s).
pub fn install_limit() -> Duration {
    Duration::from_secs(std::env::var("CONCORDD_LIMIT_INSTALL").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(300))
}

/// Download the newer module, check it, install it with the root manager's own installer.
pub fn module(lay: &Layout) -> Result<String, String> {
    module_steps(lay, &mut |_| {})
}

/// `module`, telling each step as it starts ("download", "verify", "install")
fn module_steps(lay: &Layout, step: &mut dyn FnMut(&str)) -> Result<String, String> {
    step("check");
    let o = opts(false);
    let w = Work::new(lay, "module");
    let m = module_info(lay, &w, &o).map_err(|e| format!("读取 update.json 失败：{e}"))?;
    if !m.available {
        return Ok(format!("模块已是最新（{}）", m.installed));
    }
    if !m.zip.starts_with("https://") {
        return Err("update.json 里的下载地址无效".into());
    }
    step("download");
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
    step("verify");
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
    // 问题 3: from here to the installer's end the state lock is held, so no other command (the
    // panel, the updater, the terminal) starts between customize.sh's `service stop` and its
    // restore's `service start` / `concordd install`. It is held by this process (the panel's
    // job, a process of its own; or the terminal's `update module`) and handed down with
    // CONCORD_LOCKED, so customize.sh's `service stop` / `service start` run under it instead of
    // waiting for it. The N-1 self-lock does not come back: it was the panel backend holding the
    // lock while the installer's `service stop` waited for it (CONCORD_LOCKED not handed down) and
    // `concordd install`'s `web restart` stopping that holder; now the holder is not the backend
    // (the job survives its restart, setsid) and names itself to its children. Under a holder
    // already (CONCORD_LOCKED of a live holder, the terminal under the panel) nothing is taken
    // and the inherited CONCORD_LOCKED stays. (NetProxy customize.sh dfa0788 apply_hot_update
    // :264-279: the switch runs with netproxyd itself stopped (stop_proxy_if_running :99-111,
    // :274) and holds daemon.pid.flock (:241-242) and service.lock.flock (:181-183) until the new
    // files are in place (commit_hot_update :238-256), so nothing starts in between; concord's
    // backend keeps running through the install, so its state lock, api.lock, is held instead.)
    step("lock");
    let Ok(held) = util::cli_lock(lay, true) else {
        return Err("正在执行其他操作，已放弃安装，请稍后再试".into());
    };
    // who holds the state lock for the installer and the recovery below: this process, or the
    // live holder named by the inherited CONCORD_LOCKED (the terminal under the panel)
    let holder = if held.is_some() {
        std::process::id().to_string()
    } else {
        std::env::var("CONCORD_LOCKED").unwrap_or_default()
    };
    if held.is_some() {
        c.env("CONCORD_LOCKED", &holder);
    }
    // B1: whether the core ran before the install, read under the lock (customize.sh reads the
    // same with `pidof`; NetProxy customize.sh stop_proxy_if_running :105-106 PROXY_WAS_RUNNING)
    let was_running = fetch::core_running(lay);
    // r14 A3-1: the panel backend before the install, to tell whether it was restarted
    let backend_before = crate::web::running(lay);
    step("install");
    let lim = install_limit();
    let r = util::run_limited(c, None, lim);
    if r.code != 0 {
        let all = format!("{}{}", r.stdout, r.stderr);
        let last = util::redact(all.trim_end().lines().last().unwrap_or(""), &util::token(lay));
        let what = if r.timed_out {
            format!("安装超时（{} 秒）：{last}", lim.as_secs())
        } else {
            format!("安装失败：{last}")
        };
        // B1: a killed installer (the time limit kills its whole process group, customize.sh
        // with it, so its `restore` never runs) or one that failed past its `service stop` can
        // leave the core stopped. Still under the lock, start it again when it ran before, as
        // NetProxy's failed update always runs restore_live_service (customize.sh :115-128,
        // :278, :321) and reports service.restore_failed when it did not come back.
        if was_running {
            step("restore");
        }
        let core = recover_core(was_running, &|| fetch::core_running(lay), &mut || start_core(lay, &holder));
        drop(held);
        log(lay, "upgrade", &format!("module install did not finish; {core}"));
        return Err(format!("{what}；{core}"));
    }
    // r14 A3-2: customize.sh's restore swallows a failed `service start`; whether the core is
    // back is read here, and a core that ran before and is not running is started once more
    // under the lock, as after a failed install (NetProxy customize.sh restore_live_service
    // :115-128 counts the service as restored only once it is ready, else :278
    // service.restore_failed)
    if was_running && !fetch::core_running(lay) {
        step("restore");
    }
    let core = recover_core(was_running, &|| fetch::core_running(lay), &mut || start_core(lay, &holder));
    drop(held);
    // r14 A3-1: whether the backend now serving the panel is the new program
    let backend = backend_after(backend_before, crate::web::running(lay));
    log(
        lay,
        "upgrade",
        &format!(
            "module {} -> {} installed (module list updates at reboot); {core}; {backend:?}",
            m.installed, m.latest
        ),
    );
    applied_message(&m.latest, was_running, &core, backend)
}

/// The panel backend after the install, as `applied_message` tells it
#[derive(Debug, Clone, Copy, PartialEq)]
enum Backend {
    /// a new process (the install's `web restart`)
    Restarted,
    /// the process from before the install still runs: the old program serves the new panel
    Old,
    /// no backend runs (it did not run before and WEB_AUTO_START=0, or its start failed)
    Stopped,
}

fn backend_after(before: Option<u32>, after: Option<u32>) -> Backend {
    match after {
        None => Backend::Stopped,
        Some(a) if before == Some(a) => Backend::Old,
        Some(_) => Backend::Restarted,
    }
}

/// After a failed or timed-out install: start the core again when it ran before the install and
/// does not run now (`running` reads it, `start` runs `service start`), and say how the core is
/// left, for the job's message the panel shows. (NetProxy customize.sh dfa0788
/// restore_live_service :115-128: the service is started again only when it was stopped and the
/// proxy ran before (PROXY_WAS_RUNNING, mode=resume), and counts as restored only once the daemon
/// says it is ready; :278 / :321 log service.restore_failed otherwise.)
fn recover_core(
    was_running: bool,
    running: &dyn Fn() -> bool,
    start: &mut dyn FnMut() -> Result<(), String>,
) -> String {
    if !was_running {
        return "核心升级前未运行，保持停止".into();
    }
    if running() {
        return "核心仍在运行".into();
    }
    match start() {
        Ok(()) if running() => "核心已恢复运行".into(),
        Ok(()) => "核心未能恢复：已执行启动但核心没有运行，请在面板手动启动核心".into(),
        Err(e) => format!("核心未能恢复（{e}），请在面板手动启动核心"),
    }
}

/// `service start` under the state lock held by `holder` (this job or its parent), within the
/// start limit. Tests put a stub in its place with CONCORDD_SERVICE_CMD, as util::run_service.
fn start_core(lay: &Layout, holder: &str) -> Result<(), String> {
    let mut c = match std::env::var_os("CONCORDD_SERVICE_CMD") {
        Some(stub) => std::process::Command::new(stub),
        None => {
            let mut c = std::process::Command::new(util::self_exe(lay));
            c.arg("service");
            c
        }
    };
    c.arg("start")
        .env("CONCORD_DIR", &lay.dir)
        .env("DIR", &lay.dir)
        .env("CONCORD_CALLER", "concordd update module: restore");
    if holder.is_empty() {
        c.env_remove("CONCORD_LOCKED");
    } else {
        c.env("CONCORD_LOCKED", holder);
    }
    let o = util::run_limited(c, None, Limit::Start.dur());
    if o.timed_out {
        return Err(format!("启动超时（{} 秒）", Limit::Start.secs()));
    }
    if o.code != 0 {
        let all = format!("{}{}", o.stdout, o.stderr);
        let last = util::redact(all.trim_end().lines().last().unwrap_or(""), &util::token(lay));
        return Err(format!("启动失败：{last}"));
    }
    Ok(())
}

/// What a finished install means on a running system (customize.sh + `concordd install`), as it
/// was read afterwards (r14 A3-1 / A3-2: before, a fixed text said the backend had restarted and
/// the core was restored whatever happened). Ok when both are as they should be; Err, still
/// saying the new version is installed, when the core that ran before is not running again or
/// the old backend still serves the panel. The module list shows the new version after the next
/// reboot.
fn applied_message(latest: &str, was_running: bool, core: &str, backend: Backend) -> Result<String, String> {
    let core_ok = !was_running || core == "核心已恢复运行" || core == "核心仍在运行";
    let core_text = if !was_running {
        "核心升级前未运行，保持停止".to_string()
    } else if core_ok {
        "核心已恢复运行".to_string()
    } else {
        core.to_string()
    };
    let head = format!("已安装 {latest}");
    let tail = "（模块列表里的版本号重启手机后更新）";
    match backend {
        Backend::Old => Err(format!(
            "{head}，但面板后台仍是旧版（没有重启），请重启手机或在终端执行 concordd web restart；{core_text}{tail}"
        )),
        _ if !core_ok => Err(format!("{head}，但{core_text}{tail}")),
        Backend::Stopped => Ok(format!("{head} 并已生效：面板后台没有运行，{core_text}{tail}")),
        Backend::Restarted => {
            Ok(format!("{head} 并已生效：面板后台已重启，{core_text}；页面将自动刷新以加载新面板{tail}"))
        }
    }
}

// ------------------------------------------------------------------ the panel's background job

/// run/upgrade.json: the panel's upgrade job, its step and its result, kept after the job (and
/// the panel backend's restart) so the panel reads how it ended
pub fn job_file(lay: &Layout) -> PathBuf {
    lay.run.join("upgrade.json")
}

fn job_record(state: &str, step: &str, message: &str, pid: u32, started: u64, finished: u64) -> String {
    let mut m = Map::new();
    m.insert("state", Value::str(state));
    m.insert("step", Value::str(step));
    m.insert("message", Value::str(message));
    m.insert("pid", Value::Num(pid as f64));
    m.insert("started", Value::Num(started as f64));
    m.insert("finished", Value::Num(finished as f64));
    json::compact(&Value::Obj(m))
}

fn job_write(lay: &Layout, rec: &str) {
    let _ = fs::create_dir_all(&lay.run);
    let _ = util::write_atomic(&job_file(lay), format!("{rec}\n").as_bytes(), 0o600);
}

/// a job process still running: the pid is alive and is `concordd update module-job`
fn job_alive(pid: u32) -> bool {
    pid != 0
        && util::pid_alive(pid)
        && fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|c| c.split(|b| *b == 0).any(|a| a == b"module-job"))
}

/// The job's state for the panel (a=update&op=progress): {"state":"idle"} before any, else the
/// record; a record still "running" whose process is gone (killed, the phone rebooted) is an error.
pub fn job_status(lay: &Layout) -> String {
    let Some(v) = read_text(&job_file(lay)).and_then(|t| json::parse(t.trim()).ok()) else {
        return "{\"state\":\"idle\"}".into();
    };
    let Value::Obj(mut m) = v else { return "{\"state\":\"idle\"}".into() };
    let num = |m: &Map, k: &str| match m.get(k) {
        Some(Value::Num(n)) => *n as u64,
        _ => 0,
    };
    if m.get("state").and_then(Value::as_str) == Some("running") {
        let pid = num(&m, "pid") as u32;
        // pid 0: the backend is starting it (a few seconds at most)
        let starting = pid == 0 && util::now_secs().saturating_sub(num(&m, "started")) < 15;
        if !starting && !job_alive(pid) {
            m.insert("state", Value::str("error"));
            m.insert("message", Value::str("升级进程意外结束，请查看服务日志后重试"));
        }
    }
    json::compact(&Value::Obj(m))
}

/// Start the panel's upgrade job: Err(message) when one is running. The job is `concordd update
/// module-job` in a session of its own: `concordd install`'s `web restart` stops this backend, not
/// the job, whose result the restarted backend reads from run/upgrade.json.
pub fn job_start(lay: &Layout) -> Result<(), String> {
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    static START: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _g = START.lock().unwrap_or_else(|e| e.into_inner());
    if job_status(lay).contains("\"state\":\"running\"") {
        return Err("模块升级正在进行".into());
    }
    let t0 = util::now_secs();
    job_write(lay, &job_record("running", "start", "", 0, t0, 0));
    let mut c = Command::new(util::self_exe(lay));
    c.args(["update", "module-job"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .env_remove("CONCORD_LOCKED")
        .env("CONCORD_CALLER", "panel:update module");
    unsafe {
        c.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    match c.spawn() {
        Ok(mut ch) => {
            // reaped by a thread while this backend lives (init reaps it after a restart)
            std::thread::spawn(move || {
                let _ = ch.wait();
            });
            Ok(())
        }
        Err(e) => {
            let msg = format!("无法启动升级：{e}");
            job_write(lay, &job_record("error", "start", &msg, 0, t0, util::now_secs()));
            Err(msg)
        }
    }
}

/// `concordd update module-job`: the upgrade with each step and its result in run/upgrade.json
fn job_run(lay: &Layout) -> i32 {
    let pid = std::process::id();
    let t0 = util::now_secs();
    let r = module_steps(lay, &mut |s| job_write(lay, &job_record("running", s, "", pid, t0, 0)));
    let (st, msg, rc) = match r {
        Ok(m) => ("ok", m, 0),
        Err(e) => {
            log(lay, "upgrade", &format!("module upgrade failed: {}", util::redact(&e, &util::token(lay))));
            ("error", e, 1)
        }
    };
    job_write(lay, &job_record(st, "done", &msg, pid, t0, util::now_secs()));
    rc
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
        // the panel's background job (api.rs a=update&op=module); not for the terminal
        [m] if m == "module-job" => return job_run(lay),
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
    fn failed_install_restores_a_core_that_ran_before() {
        use std::cell::Cell;
        // B1 / NetProxy customize.sh restore_live_service :115-128: started again only when it
        // ran before and is not running now; restored only when it runs afterwards
        let starts = Cell::new(0);
        let up = Cell::new(false);
        let mut start_ok = || -> Result<(), String> {
            starts.set(starts.get() + 1);
            up.set(true);
            Ok(())
        };
        // it did not run before: left stopped, no start
        assert_eq!(recover_core(false, &|| up.get(), &mut start_ok), "核心升级前未运行，保持停止");
        assert_eq!(starts.get(), 0);
        // it still runs (the installer was killed before `service stop`): nothing to do
        up.set(true);
        assert_eq!(recover_core(true, &|| up.get(), &mut start_ok), "核心仍在运行");
        assert_eq!(starts.get(), 0);
        // it ran and was stopped: started once, and it runs again
        up.set(false);
        assert_eq!(recover_core(true, &|| up.get(), &mut start_ok), "核心已恢复运行");
        assert_eq!(starts.get(), 1);
        // the start succeeded but the core is not running: not reported as restored
        let msg = recover_core(true, &|| false, &mut || -> Result<(), String> { Ok(()) });
        assert!(msg.starts_with("核心未能恢复") && !msg.contains("已恢复运行"), "{msg}");
        // the start failed (timed out): its reason is in the message
        let msg =
            recover_core(true, &|| false, &mut || -> Result<(), String> { Err("启动超时（120 秒）".into()) });
        assert!(msg.contains("核心未能恢复") && msg.contains("启动超时（120 秒）"), "{msg}");
    }

    #[test]
    fn applied_message_says_how_core_and_backend_are_left() {
        // r14 A3-1: the backend's pid after the install tells whether it was restarted
        assert_eq!(backend_after(Some(10), Some(11)), Backend::Restarted);
        assert_eq!(backend_after(None, Some(11)), Backend::Restarted);
        assert_eq!(backend_after(Some(10), Some(10)), Backend::Old);
        assert_eq!(backend_after(Some(10), None), Backend::Stopped);
        // both as they should be
        let m = applied_message("v2", true, "核心仍在运行", Backend::Restarted).unwrap();
        assert!(
            m.contains("已安装 v2 并已生效") && m.contains("面板后台已重启") && m.contains("核心已恢复运行"),
            "{m}"
        );
        let m = applied_message("v2", false, "核心升级前未运行，保持停止", Backend::Restarted).unwrap();
        assert!(m.contains("保持停止") && !m.contains("已恢复"), "{m}");
        // r14 A3-2: the core that ran before did not come back: an error, not "restored"
        let m = applied_message("v2", true, "核心未能恢复（启动失败：x），请在面板手动启动核心", Backend::Restarted)
            .unwrap_err();
        assert!(m.starts_with("已安装 v2，但核心未能恢复") && !m.contains("已恢复运行"), "{m}");
        // r14 A3-1: the old backend still serves: said, not "restarted"
        let m = applied_message("v2", false, "核心升级前未运行，保持停止", Backend::Old).unwrap_err();
        assert!(m.contains("面板后台仍是旧版") && !m.contains("已重启"), "{m}");
        let m = applied_message("v2", false, "核心升级前未运行，保持停止", Backend::Stopped).unwrap();
        assert!(m.contains("面板后台没有运行") && !m.contains("已重启"), "{m}");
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
