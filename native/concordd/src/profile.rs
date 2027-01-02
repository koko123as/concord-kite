//! profile: the subscription / profile store the panel lists (was scripts/profiles.sh).
//!
//!   profiles/<id>/meta         name=, type=url|file, mode=full|nodes, updated=, userinfo=, interval=
//!   profiles/<id>/url          subscription address (0600, never logged)
//!   profiles/<id>/config.yaml  downloaded or pasted profile (0600)
//!   profiles/<id>/rules        custom rules for this profile, one per line, inserted first
//!   profiles/<id>/script.js    override script (script_url: its remote address)
//!   profiles/current           id of the profile the core runs; profiles/order the list order
//!
//! `concordd profile list | add-url NAME MODE (url on stdin) | add-yaml NAME MODE (yaml on stdin)
//!  | update ID | update-all | delete ID | select ID | set ID KEY VALUE | set-url ID (stdin)
//!  | get-url ID | get-yaml ID | put-yaml ID (stdin) | get-script ID | get-script-url ID
//!  | put-script ID URL (code on stdin) | rules ID | put-rules ID (stdin) | groups ID | migrate`
//! The panel API calls `run` in-process (under its state lock); errors never carry the address.
//!
//! Downloads of subscriptions and override scripts are untrusted: they run in a worker process
//! (`concordd profile-worker`, a private copy of this binary and of bin/curl under /dev) that has
//! dropped root before it starts (uid 9999; gid 3005, the core's, so the TProxy rules leave it
//! alone, or gid 9999 for the try through the core). The worker runs curl, reads at most
//! MAX_PROFILE bytes from it, strips BOM / CR, checks that the text is a Clash profile and picks
//! the three headers the store keeps; the daemon only moves the checked bytes into place.
//! Every attempt is bounded by curl's own limits, the whole job by CONCORDD_LIMIT_DOWNLOAD.
//! Test hooks (env): PROFILE_NO_DROP=1 runs the worker as the caller, CONCORD_JS_TMP=DIR puts
//! its scratch there instead of /dev.
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use crate::fetch::{self, Opts};
use crate::paths::Layout;
use crate::settings::Ini;
use crate::util::{self, cat, digits, json_str, kv_get, meta_set, nonempty, read_text, valid_id, write_atomic, Limit};

/// largest subscription accepted (NetProxy's maxSubscriptionSize)
pub const MAX_PROFILE: u64 = 20 << 20;
/// largest override script accepted
pub const MAX_SCRIPT: u64 = 4 << 20;
/// the core's gid (bin/gidrun): traffic of this gid is exempt from the TProxy rules
const CORE_GID: u32 = 3005;
/// Android's AID_INET (sockets on kernels with paranoid networking)
const AID_INET: u32 = 3003;
/// nobody
const NOBODY: u32 = 9999;

const USAGE: &str = "usage: concordd profile list|add-url|add-yaml|update|update-all|delete|select|set|set-url|get-url|get-yaml|put-yaml|get-script|get-script-url|put-script|rules|put-rules|groups|migrate";

/// What a command printed: stdout, and warnings for stderr (the command still succeeded).
#[derive(Default, Debug)]
pub struct Done {
    pub out: Vec<u8>,
    pub warn: String,
}

type R<T> = Result<T, String>;

fn done(s: impl Into<Vec<u8>>) -> R<Done> {
    Ok(Done { out: s.into(), warn: String::new() })
}

// ------------------------------------------------------------------ small helpers

fn dir(lay: &Layout, id: &str) -> PathBuf {
    lay.prof.join(id)
}

fn meta(lay: &Layout, id: &str) -> PathBuf {
    dir(lay, id).join("meta")
}

pub fn meta_get(lay: &Layout, id: &str, k: &str) -> String {
    read_text(&meta(lay, id)).and_then(|t| kv_get(&t, k)).unwrap_or_default()
}

fn need_id(lay: &Layout, id: &str) -> R<()> {
    if valid_id(id) && dir(lay, id).is_dir() {
        Ok(())
    } else {
        Err("配置不存在".into())
    }
}

fn new_id() -> String {
    let mut b = [0u8; 4];
    if fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).is_err() {
        let n = util::now_secs() as u32 ^ std::process::id().rotate_left(16);
        b = n.to_le_bytes();
    }
    format!("p{:02x}{:02x}{:02x}{:02x}", b[0], b[1], b[2], b[3])
}

/// name as stored: no CR, LF or backslash, at most 64 characters
fn clean_name(s: &str) -> String {
    s.chars().filter(|c| !matches!(c, '\r' | '\n' | '\\')).take(64).collect()
}

/// a Clash / mihomo profile: some line starts with proxies: or proxy-providers:
pub fn is_profile(text: &[u8]) -> bool {
    text.split(|&b| b == b'\n').any(|l| l.starts_with(b"proxies:") || l.starts_with(b"proxy-providers:"))
}

/// sed -e '1s/^BOM//' -e 's/\r$//': a leading BOM and one CR at the end of each line removed
pub fn normalize_yaml(b: &[u8]) -> Vec<u8> {
    let b = b.strip_prefix(b"\xef\xbb\xbf").unwrap_or(b);
    let mut o = Vec::with_capacity(b.len());
    for (i, l) in b.split(|&c| c == b'\n').enumerate() {
        if i > 0 {
            o.push(b'\n');
        }
        o.extend_from_slice(l.strip_suffix(b"\r").unwrap_or(l));
    }
    o
}

fn strip_cr(b: &[u8]) -> Vec<u8> {
    b.iter().copied().filter(|&c| c != b'\r').collect()
}

/// first line of stdin, CR / LF removed (IFS= read -r url; tr -d '\r\n')
fn first_line(stdin: &[u8]) -> String {
    let s = String::from_utf8_lossy(stdin);
    s.split('\n').next().unwrap_or("").replace('\r', "")
}

/// A subscription / override-script address: http:// or https:// (lower case, as written), no
/// quote, backtick, dollar, backslash, whitespace or control character. r13 #6 / #11: the one
/// rule for set-url, add-url and put-script (put-script used to check the scheme only), and the
/// panel's URL fields use the same one (panel/src/api.ts URL_RE).
pub fn check_url(u: &str) -> R<()> {
    if !(u.starts_with("http://") || u.starts_with("https://")) {
        return Err("地址要以 http:// 或 https:// 开头".into());
    }
    if u.contains(['"', '`', '$', '\\']) || u.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("地址里有不允许的字符".into());
    }
    Ok(())
}

pub fn check_mode(m: &str) -> R<()> {
    match m {
        "full" | "nodes" => Ok(()),
        _ => Err("模式只能是 full 或 nodes".into()),
    }
}

/// r13 #10: an update interval in hours as the user typed it: the whole value digits (no "12h",
/// no sign, no spaces; it used to be the digits picked out of anything), 0 ..= 8760, stored
/// without leading zeros. NetProxy subscription/edit.go:59-73 ValidateSettings refuses an
/// interval out of range instead of reading part of it.
pub fn parse_interval(v: &str) -> R<String> {
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
        return Err("间隔必须是 0 到 8760 的整数小时".into());
    }
    let t = v.trim_start_matches('0');
    if t.len() > 4 || t.parse::<u32>().unwrap_or(0) > 8760 {
        return Err("间隔最多 8760 小时".into());
    }
    Ok(if t.is_empty() { "0".into() } else { t.into() })
}

/// r13 #6: the value `set ID KEY VALUE` would store, checked before anything is written (the API
/// checks every field of a profile_set with this before the first write)
pub fn check_set(key: &str, val: &str) -> R<String> {
    match key {
        "name" => {
            let n = clean_name(val);
            if n.is_empty() {
                return Err("名称不能为空".into());
            }
            Ok(n)
        }
        "mode" => check_mode(val).map(|()| val.to_string()),
        "interval" => parse_interval(val),
        _ => Err("unknown key".into()),
    }
}

fn put(p: &Path, data: &[u8]) -> R<()> {
    write_atomic(p, data, 0o600)
        .map_err(|e| format!("cannot write {}: {e}", p.file_name().unwrap_or_default().to_string_lossy()))
}

fn mkdir_private(p: &Path) -> R<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::create_dir_all(p).map_err(|e| format!("cannot create {}: {e}", p.display()))?;
    let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o700));
    Ok(())
}

/// the list order: profiles/order, then every profile directory (sorted), each once
pub fn ids(lay: &Layout) -> Vec<String> {
    let mut v: Vec<String> = cat(&lay.prof.join("order")).lines().map(str::to_string).collect();
    let mut dirs: Vec<String> = fs::read_dir(&lay.prof)
        .map(|r| r.flatten().filter(|e| e.path().is_dir()).filter_map(|e| e.file_name().into_string().ok()).collect())
        .unwrap_or_default();
    dirs.sort();
    v.extend(dirs);
    let mut seen = std::collections::HashSet::new();
    v.retain(|i| seen.insert(i.clone()));
    v
}

fn add_to_order(lay: &Layout, id: &str) {
    let mut t = cat(&lay.prof.join("order"));
    if !t.is_empty() {
        t.push('\n');
    }
    t.push_str(id);
    t.push('\n');
    let _ = write_atomic(&lay.prof.join("order"), t.as_bytes(), 0o600);
    if util::current_id(lay).is_empty() {
        let _ = write_atomic(&lay.prof.join("current"), format!("{id}\n").as_bytes(), 0o600);
    }
}

// ------------------------------------------------------------------ list / groups (read only)

fn esc(s: &str) -> String {
    let j = json_str(s);
    j[1..j.len() - 1].to_string()
}

fn num(s: &str) -> String {
    let d = digits(s);
    let t = d.trim_start_matches('0');
    if t.is_empty() {
        "0".to_string()
    } else {
        t.to_string()
    }
}

fn profile_json(lay: &Layout, id: &str, cur: &str) -> String {
    let d = dir(lay, id);
    let meta = read_text(&d.join("meta")).unwrap_or_default();
    let m = |k: &str| kv_get(&meta, k).unwrap_or_default();
    let nr = read_text(&d.join("rules")).map(|t| t.lines().filter(|l| !l.trim().is_empty()).count()).unwrap_or(0);
    let sc = if nonempty(&d.join("script_url")) {
        "remote"
    } else if nonempty(&d.join("script.js")) {
        "local"
    } else {
        "none"
    };
    let ui = m("userinfo");
    let userinfo = if ui.is_empty() {
        "null".to_string()
    } else {
        let mut u: Vec<(String, String)> = Vec::new();
        for part in ui.split(';') {
            let q: String = part.chars().filter(|c| *c != ' ').collect();
            if let Some((k, v)) = q.split_once('=') {
                if !u.iter().any(|(x, _)| x == k) {
                    u.push((k.to_string(), v.to_string()));
                }
            }
        }
        let g = |k: &str| num(&u.iter().find(|(x, _)| x == k).map(|(_, v)| v.clone()).unwrap_or_default());
        format!(
            "{{\"upload\":{},\"download\":{},\"total\":{},\"expire\":{}}}",
            g("upload"),
            g("download"),
            g("total"),
            g("expire")
        )
    };
    format!(
        "{{\"id\":\"{}\",\"name\":\"{}\",\"type\":\"{}\",\"mode\":\"{}\",\"updated\":{},\"interval\":{},\"current\":{},\"hasConfig\":{},\"rules\":{},\"script\":\"{}\",\"userinfo\":{}}}",
        id,
        esc(&m("name")),
        esc(&m("type")),
        esc(&m("mode")),
        num(&m("updated")),
        num(&m("interval")),
        id == cur,
        nonempty(&d.join("config.yaml")),
        nr,
        sc,
        userinfo
    )
}

/// `list`: the panel's profile list (JSON array, one line)
pub fn list_json(lay: &Layout) -> String {
    let cur = util::current_id(lay);
    let items: Vec<String> =
        ids(lay).iter().filter(|i| valid_id(i) && dir(lay, i).is_dir()).map(|id| profile_json(lay, id, &cur)).collect();
    format!("[{}]\n", items.join(","))
}

/// proxy-group names in a profile's text (line rules of the old awk: proxy-groups: block,
/// `- name:` / `- {name:` / indented `name:` lines, quoted or plain values, comments dropped)
pub fn group_names(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut on = false;
    for raw in text.lines() {
        let l = raw.trim_end_matches('\r');
        if let Some(c) = l.chars().next() {
            if !matches!(c, ' ' | '\t' | '#' | '-') {
                on = l.starts_with("proxy-groups:");
                continue;
            }
        }
        if !on {
            continue;
        }
        let Some(pos) = l.find("name:") else { continue };
        let t = l.trim_start_matches(' ');
        let lead_ok = {
            let after_dash = t.strip_prefix('-').map(|r| r.trim_start_matches(' '));
            match after_dash {
                Some(r) => r.starts_with("name:") || r.starts_with("{name:") || r.starts_with('{'),
                None => l.starts_with(' ') && t.starts_with("name:"),
            }
        };
        if !lead_ok {
            continue;
        }
        let v = l[pos + 5..].trim_start_matches([' ', '\t']);
        let name = if let Some(r) = v.strip_prefix('"') {
            r.split('"').next().unwrap_or("").to_string()
        } else if let Some(r) = v.strip_prefix('\'') {
            r.split('\'').next().unwrap_or("").to_string()
        } else {
            let mut s = v.split([',', '}']).next().unwrap_or("").to_string();
            // a comment after blanks
            let b = s.as_bytes();
            if let Some(i) = (1..b.len()).find(|&i| b[i] == b'#' && (b[i - 1] == b' ' || b[i - 1] == b'\t')) {
                s.truncate(i);
            }
            s.trim_end_matches([' ', '\t']).to_string()
        };
        if !name.is_empty() && !out.contains(&name) {
            out.push(name);
        }
    }
    out
}

/// `groups ID`: the proxy groups rules can target (the profile's own in full mode, else the
/// template's), then DIRECT and REJECT
pub fn groups_json(lay: &Layout, id: &str) -> R<String> {
    need_id(lay, id)?;
    let src = if meta_get(lay, id, "mode") == "full" {
        dir(lay, id).join("config.yaml")
    } else {
        let pf = lay.profile_yaml();
        if read_text(&pf).map(|t| t.contains("__SUB_URL__")).unwrap_or(false) {
            pf
        } else {
            lay.default_template()
        }
    };
    let mut names = group_names(&read_text(&src).unwrap_or_default());
    names.push("DIRECT".into());
    names.push("REJECT".into());
    let items: Vec<String> = names.iter().map(|n| json_str(n)).collect();
    Ok(format!("[{}]\n", items.join(",")))
}

// ------------------------------------------------------------------ downloads (worker)

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Kind {
    Profile,
    Script,
}

/// What a download brought: the checked text and the headers the store keeps.
#[derive(Default, Debug)]
pub struct Got {
    pub body: Vec<u8>,
    pub userinfo: String,
    pub interval: String,
    pub disposition: String,
}

/// How the worker runs: as the core's gid (exempt from the TProxy rules, i.e. direct) or as
/// nobody (through the TProxy rules, i.e. through the core while it runs).
#[derive(Clone, Copy, PartialEq)]
enum Route {
    Direct,
    Core,
}

fn opts() -> Opts {
    let n = |k: &str, d: u64| std::env::var(k).ok().and_then(|v| v.trim().parse().ok()).unwrap_or(d);
    let mut o = Opts::download();
    o.ct = n("PROFILE_CT", o.ct);
    o.mt = n("PROFILE_MT", o.mt);
    o
}

fn no_drop() -> bool {
    std::env::var("PROFILE_NO_DROP").as_deref() == Ok("1")
}

/// Download `url` through the worker: directly first, then (while the core runs) through it.
/// The message of a failure names the host and curl's reason, never the address.
pub fn download(lay: &Layout, url: &str, kind: Kind, deadline: Instant) -> R<Got> {
    if !no_drop() && unsafe { libc::geteuid() } != 0 {
        return Err("无法降权（concordd 不是以 root 运行），不下载不可信内容".into());
    }
    let first = worker(lay, url, kind, Route::Direct, deadline);
    match first {
        Ok(g) => Ok(g),
        Err(e) if e.starts_with('!') => Err(e[1..].to_string()),
        Err(e) => {
            if fetch::core_running(lay) && Instant::now() < deadline {
                match worker(lay, url, kind, Route::Core, deadline) {
                    Ok(g) => return Ok(g),
                    Err(e2) => return Err(format!("{e}；经核心：{}", e2.trim_start_matches('!'))),
                }
            }
            Err(e)
        }
    }
}

/// scratch under /dev (tmpfs; /data/adb is closed to nobody): base dir for one worker run
fn scratch_base() -> PathBuf {
    std::env::var_os("CONCORD_JS_TMP").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/dev"))
}

fn seq() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    N.fetch_add(1, Ordering::SeqCst)
}

/// One worker run. Err("!msg") is final (the content was refused, a second route would not help);
/// Err("msg") a download failure.
fn worker(lay: &Layout, url: &str, kind: Kind, route: Route, deadline: Instant) -> R<Got> {
    use std::os::unix::fs::PermissionsExt;
    let ini = Ini::load(&lay.settings_ini());
    let o = opts();
    let tok = util::token(lay);
    let curl = lay.bin("curl");
    if !curl.is_file() {
        return Err(format!("下载失败：{}", fetch::why(127, "", &fetch::host(url), &o, &[], &tok)));
    }
    let t = scratch_base().join(format!("concord-dl.{}.{}", std::process::id(), seq()));
    let _ = fs::remove_dir_all(&t);
    let res = (|| -> R<Got> {
        let io = |e: std::io::Error| format!("下载准备失败：{e}");
        fs::create_dir_all(t.join("w")).map_err(io)?;
        fs::set_permissions(&t, fs::Permissions::from_mode(0o755)).map_err(io)?;
        // the installed bin/concordd (after a module upgrade /proc/self/exe names the deleted old copy)
        let exe = util::self_exe(lay);
        fs::copy(&exe, t.join("concordd")).map_err(io)?;
        fs::copy(&curl, t.join("curl")).map_err(io)?;
        fs::set_permissions(t.join("concordd"), fs::Permissions::from_mode(0o755)).map_err(io)?;
        fs::set_permissions(t.join("curl"), fs::Permissions::from_mode(0o755)).map_err(io)?;
        let mut req = String::new();
        let mut line = |k: &str, v: &str| {
            let v: String = v.chars().filter(|c| *c != '\n' && *c != '\r').collect();
            req.push_str(&format!("{k}={v}\n"));
        };
        if let Some(ca) = fetch::ca_file(lay) {
            if fs::copy(&ca, t.join("ca.pem")).is_ok() {
                let _ = fs::set_permissions(t.join("ca.pem"), fs::Permissions::from_mode(0o644));
                line("ca", &t.join("ca.pem").display().to_string());
            }
        }
        line("curl", &t.join("curl").display().to_string());
        line("out", &t.join("w").display().to_string());
        line("url", url);
        line("ua", &fetch::user_agent(&ini));
        line("ct", &o.ct.to_string());
        line("mt", &o.mt.to_string());
        line("retry", &o.retry.to_string());
        line("kind", if kind == Kind::Profile { "profile" } else { "script" });
        line("max", &(if kind == Kind::Profile { MAX_PROFILE } else { MAX_SCRIPT }).to_string());
        if std::env::var_os("CURL_NO_DOH").is_none() {
            for d in fetch::doh_servers(&ini) {
                line("doh", &d);
            }
        }
        let (uid, gid) = match route {
            Route::Direct => (NOBODY, CORE_GID),
            Route::Core => (NOBODY, NOBODY),
        };
        if !no_drop() {
            let c = std::ffi::CString::new(t.join("w").as_os_str().as_encoded_bytes()).map_err(|e| e.to_string())?;
            if unsafe { libc::chown(c.as_ptr(), uid, gid) } != 0 {
                return Err(io(std::io::Error::last_os_error()));
            }
        }
        fs::set_permissions(t.join("w"), fs::Permissions::from_mode(0o700)).map_err(io)?;
        let mut c = Command::new(t.join("concordd"));
        c.arg("profile-worker").env_clear().current_dir(t.join("w"));
        if !no_drop() {
            use std::os::unix::process::CommandExt;
            unsafe {
                c.pre_exec(move || drop_ids(uid, gid));
            }
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(format!("下载失败：{}", fetch::why(124, "", &fetch::host(url), &o, &[], &tok)));
        }
        let r = util::run_limited(c, Some(req.as_bytes()), left);
        if r.timed_out {
            return Err(format!("下载失败：{}", fetch::why(124, "", &fetch::host(url), &o, &[], &tok)));
        }
        let mut g = Got::default();
        let mut err = None;
        for l in r.stdout.lines() {
            if let Some(v) = l.strip_prefix("userinfo=") {
                g.userinfo = v.to_string();
            } else if let Some(v) = l.strip_prefix("interval=") {
                g.interval = v.to_string();
            } else if let Some(v) = l.strip_prefix("disposition=") {
                g.disposition = v.to_string();
            } else if let Some(v) = l.strip_prefix("error=") {
                err = Some(v.to_string());
            }
        }
        if let Some(e) = err {
            // refused content is final: another route would bring the same bytes
            let fin = e == NOT_PROFILE || e.contains("内容超过");
            return Err(format!("{}{}", if fin { "!" } else { "" }, util::redact(&e, &tok)));
        }
        if r.code != 0 {
            let e = r.stderr.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("").to_string();
            return Err(format!(
                "下载失败（下载进程退出 {}{}）",
                r.code,
                if e.is_empty() { String::new() } else { format!("：{}", util::redact(&e, &tok)) }
            ));
        }
        let max = if kind == Kind::Profile { MAX_PROFILE } else { MAX_SCRIPT };
        let bf = t.join("w").join("body");
        let len = fs::metadata(&bf).map(|m| m.len()).unwrap_or(0);
        if len > max {
            return Err(format!("!{}：内容超过 {} MB", fetch::host(url), max >> 20));
        }
        g.body = fs::read(&bf).map_err(io)?;
        // the worker checked it already; checked again here before it is kept
        if kind == Kind::Profile && !is_profile(&g.body) {
            return Err(format!("!{NOT_PROFILE}"));
        }
        Ok(g)
    })();
    let _ = fs::remove_dir_all(&t);
    res
}

const NOT_PROFILE: &str =
    "下载到的不是 Clash/mihomo 配置（可能是 base64 节点列表，试试在模块设置里换 UA，或用订阅转换）";

/// setgroups + setresgid + setresuid as raw syscalls (only this thread: the forked child is the
/// only one, and libc's wrappers would try to signal the parent's other threads)
fn drop_ids(uid: u32, gid: u32) -> std::io::Result<()> {
    let groups: [libc::gid_t; 2] = [gid, AID_INET];
    unsafe {
        if libc::syscall(libc::SYS_setgroups, 2 as libc::c_long, groups.as_ptr()) != 0
            || libc::syscall(libc::SYS_setresgid, gid as libc::c_long, gid as libc::c_long, gid as libc::c_long) != 0
            || libc::syscall(libc::SYS_setresuid, uid as libc::c_long, uid as libc::c_long, uid as libc::c_long) != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        // no way back: refuse to go on if root can still be regained
        if libc::syscall(libc::SYS_setresuid, 0 as libc::c_long, 0 as libc::c_long, 0 as libc::c_long) == 0 {
            return Err(std::io::Error::from_raw_os_error(libc::EPERM));
        }
    }
    Ok(())
}

/// `concordd profile-worker` (started by `worker`, already without root): the request on stdin,
/// key=value per line; the body into OUT/body; the result on stdout (userinfo= / interval= /
/// disposition= / error=). Exit 0 also when the download failed (error= says why).
pub fn worker_main() -> i32 {
    let mut req = String::new();
    let _ = std::io::stdin().take(64 << 10).read_to_string(&mut req);
    let get = |k: &str| kv_get(&req, k).unwrap_or_default();
    let all = |k: &str| -> Vec<String> {
        req.lines().filter_map(|l| l.split_once('=')).filter(|(x, _)| *x == k).map(|(_, v)| v.to_string()).collect()
    };
    let url = get("url");
    let out = PathBuf::from(get("out"));
    let max: u64 = get("max").parse().unwrap_or(MAX_PROFILE);
    let kind = if get("kind") == "script" { Kind::Script } else { Kind::Profile };
    let n = |k: &str, d: u64| get(k).parse().unwrap_or(d);
    let o = Opts { ct: n("ct", 15), mt: n("mt", 120), retry: n("retry", 1) as u32, ..Opts::download() };
    let say = |k: &str, v: &str| {
        let v: String = v.chars().filter(|c| !c.is_control()).take(1024).collect();
        println!("{k}={v}");
    };
    let mut base: Vec<String> = vec!["-q".into(), "-fsSL".into(), "--proto".into(), "=https,http".into()];
    base.extend(["--connect-timeout".into(), o.ct.to_string(), "--max-time".into(), o.mt.to_string()]);
    base.extend(["--retry".into(), o.retry.to_string(), "-A".into(), get("ua")]);
    base.extend(["--max-filesize".into(), max.to_string()]);
    let ca = get("ca");
    if !ca.is_empty() {
        base.extend(["--cacert".into(), ca]);
    }
    let hdr = out.join("headers");
    base.extend(["-D".into(), hdr.display().to_string()]);
    let mut dohs: Vec<Option<String>> = all("doh").into_iter().map(Some).collect();
    if dohs.is_empty() {
        dohs.push(None);
    }
    let doh_names = all("doh");
    let mut body = Vec::new();
    let mut last: Option<(i32, String)> = None;
    for d in &dohs {
        let _ = fs::remove_file(&hdr);
        let mut c = Command::new(get("curl"));
        c.args(&base);
        if let Some(d) = d {
            c.args(["--doh-url", d]);
        }
        c.args(["-o", "-", "--", &url]).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut ch = match c.spawn() {
            Ok(ch) => ch,
            Err(_) => {
                last = Some((127, String::new()));
                break;
            }
        };
        let mut err_pipe = ch.stderr.take();
        let et = std::thread::spawn(move || {
            let mut s = Vec::new();
            if let Some(e) = err_pipe.as_mut() {
                let _ = e.take(64 << 10).read_to_end(&mut s);
            }
            String::from_utf8_lossy(&s).into_owned()
        });
        body.clear();
        let mut over = false;
        if let Some(mut so) = ch.stdout.take() {
            let mut buf = [0u8; 65536];
            loop {
                match so.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(k) => {
                        if body.len() as u64 + k as u64 > max {
                            over = true;
                            let _ = ch.kill();
                            break;
                        }
                        body.extend_from_slice(&buf[..k]);
                    }
                }
            }
        }
        let st = ch.wait().ok().and_then(|s| s.code()).unwrap_or(1);
        let stderr = et.join().unwrap_or_default();
        if over {
            say("error", &format!("{}：内容超过 {} MB", fetch::host(&url), max >> 20));
            return 0;
        }
        if st == 63 {
            say("error", &format!("{}：内容超过 {} MB（curl 63）", fetch::host(&url), max >> 20));
            return 0;
        }
        if st == 0 {
            last = None;
            break;
        }
        last = Some((st, stderr));
        if st != 6 {
            break;
        }
    }
    if let Some((rc, e)) = last {
        say("error", &format!("下载失败：{}", fetch::why(rc, &e, &fetch::host(&url), &o, &doh_names, "")));
        return 0;
    }
    let text = match kind {
        Kind::Profile => normalize_yaml(&body),
        Kind::Script => strip_cr(&body),
    };
    if text.is_empty() {
        say("error", &format!("下载失败：{}：返回空内容", fetch::host(&url)));
        return 0;
    }
    if kind == Kind::Profile && !is_profile(&text) {
        say("error", NOT_PROFILE);
        return 0;
    }
    if fs::write(out.join("body"), &text).is_err() {
        say("error", "下载失败：无法写入临时文件");
        return 0;
    }
    let h =
        fs::read(&hdr).map(|b| String::from_utf8_lossy(&b[..b.len().min(256 << 10)]).into_owned()).unwrap_or_default();
    say("userinfo", &header(&h, "subscription-userinfo"));
    say("interval", &header(&h, "profile-update-interval"));
    say("disposition", &header(&h, "content-disposition"));
    0
}

/// last value of a header (case-insensitive name) in curl's -D dump (all responses of the
/// redirect chain, like the old awk over wget -S)
pub fn header(dump: &str, name: &str) -> String {
    let mut last = String::new();
    for l in dump.lines() {
        let l = l.trim_start_matches(' ').trim_end_matches('\r');
        if let Some((k, v)) = l.split_once(':') {
            if k.eq_ignore_ascii_case(name) {
                let v = v.trim_start_matches(' ');
                if !v.is_empty() {
                    last = v.to_string();
                }
            }
        }
    }
    last
}

/// %XX decoding (busybox httpd -d), invalid sequences kept as they are
fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut o = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let h = |c: u8| (c as char).to_digit(16);
            if let (Some(x), Some(y)) = (h(b[i + 1]), h(b[i + 2])) {
                o.push((x * 16 + y) as u8);
                i += 3;
                continue;
            }
        }
        o.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&o).into_owned()
}

/// the file name a Content-Disposition suggests: filename*=UTF-8''..., else filename="..."
pub fn disposition_name(cd: &str) -> String {
    let lower = cd.to_ascii_lowercase();
    if let Some(p) = lower.find("filename*=utf-8''") {
        let v = &cd[p + "filename*=utf-8''".len()..];
        let v = v.split(';').next().unwrap_or("");
        if !v.is_empty() {
            return pct_decode(v);
        }
    }
    if let Some(p) = cd.find("filename=") {
        let v = &cd[p + "filename=".len()..];
        let v = v.strip_prefix('"').unwrap_or(v);
        return v.split(['"', ';']).next().unwrap_or("").to_string();
    }
    String::new()
}

// ------------------------------------------------------------------ store operations

/// download profile `id` into place; the previous copy stays when the new one is not usable
fn update_one(lay: &Layout, id: &str, deadline: Instant) -> R<String> {
    let f = fetch_update(lay, id, deadline)?;
    commit_update(lay, id, f)
}

/// A subscription's new content, downloaded but not yet written (BUG-8: the auto update downloads
/// without the state lock and takes it only to write and apply)
pub struct Fetched {
    url: String,
    g: Got,
    /// the remote override script, when the profile has one: its download or why it failed
    script: Option<R<Got>>,
}

/// Download a URL profile's subscription (and its remote override script); nothing is written.
pub fn fetch_update(lay: &Layout, id: &str, deadline: Instant) -> R<Fetched> {
    need_id(lay, id)?;
    let d = dir(lay, id);
    let url = read_text(&d.join("url")).unwrap_or_default();
    let url = url.lines().next().unwrap_or("").to_string();
    if !nonempty(&d.join("url")) {
        return Err("这个配置不是 URL 订阅".into());
    }
    fetch_from(lay, id, url, deadline)
}

/// A2-5 (r14): download profile `id`'s subscription from `url`, the address a=profile_set is
/// about to save (its remote override script as fetch_update does); nothing is written. Its
/// commit_update succeeds once `url` is the saved address.
pub fn fetch_update_url(lay: &Layout, id: &str, url: &str, deadline: Instant) -> R<Fetched> {
    need_id(lay, id)?;
    check_url(url)?;
    fetch_from(lay, id, url.to_string(), deadline)
}

fn fetch_from(lay: &Layout, id: &str, url: String, deadline: Instant) -> R<Fetched> {
    let d = dir(lay, id);
    let g = download(lay, &url, Kind::Profile, deadline)?;
    let su = cat(&d.join("script_url"));
    let su = su.lines().next().unwrap_or("").to_string();
    let script = if nonempty(&d.join("script_url")) && !su.is_empty() {
        Some(download(lay, &su, Kind::Script, deadline))
    } else {
        None
    };
    Ok(Fetched { url, g, script })
}

/// Write what fetch_update downloaded (the caller holds the state lock): refused when the profile
/// was deleted or given another URL meanwhile. Ok: a warning ("" when none).
pub fn commit_update(lay: &Layout, id: &str, f: Fetched) -> R<String> {
    need_id(lay, id)?;
    let d = dir(lay, id);
    let now = read_text(&d.join("url")).unwrap_or_default();
    if now.lines().next().unwrap_or("") != f.url {
        return Err("订阅地址在下载期间被修改，已放弃这次更新".into());
    }
    let g = f.g;
    put(&d.join("config.yaml"), &g.body)?;
    let m = meta(lay, id);
    meta_set(&m, "updated", &util::now_secs().to_string());
    meta_set(&m, "userinfo", &g.userinfo.replace('\\', ""));
    let iv = digits(&g.interval);
    if !iv.is_empty() && meta_get(lay, id, "interval_user") != "1" {
        meta_set(&m, "interval", &iv);
    }
    if meta_get(lay, id, "name").is_empty() {
        let f = disposition_name(&g.disposition);
        let f = f.strip_suffix(".yaml").unwrap_or(&f);
        if !f.is_empty() {
            meta_set(&m, "name", &clean_name(f));
        }
    }
    let mut warn = String::new();
    match f.script {
        Some(Ok(s)) => {
            put(&d.join("script.js"), &s.body)?;
            meta_set(&m, "script_updated", &util::now_secs().to_string());
        }
        Some(Err(_)) => warn = "WARN: 覆写脚本下载失败，继续用旧脚本".into(),
        None => {}
    }
    Ok(warn)
}

/// remote override script -> script.js (kept when the new one cannot be downloaded)
fn fetch_script(lay: &Layout, id: &str, deadline: Instant) -> R<()> {
    let d = dir(lay, id);
    let u = cat(&d.join("script_url"));
    let u = u.lines().next().unwrap_or("").to_string();
    if u.is_empty() {
        return Ok(());
    }
    let g = download(lay, &u, Kind::Script, deadline)?;
    put(&d.join("script.js"), &g.body)?;
    meta_set(&meta(lay, id), "script_updated", &util::now_secs().to_string());
    Ok(())
}

fn add_url(lay: &Layout, name: &str, mode: &str, stdin: &[u8]) -> R<Done> {
    let (url, f) = fetch_new(lay, mode, stdin, job_deadline())?;
    commit_new(lay, name, mode, &url, f)
}

/// r13 #3: the download half of add-url (the mode and the address checked, the subscription
/// downloaded; nothing written), run by the API before it takes the state lock, like the auto
/// update's fetch_update (BUG-8). Ok: the address and what it brought.
pub fn fetch_new(lay: &Layout, mode: &str, stdin: &[u8], deadline: Instant) -> R<(String, Fetched)> {
    check_mode(mode)?;
    let url = first_line(stdin);
    check_url(&url)?;
    let g = download(lay, &url, Kind::Profile, deadline)?;
    Ok((url.clone(), Fetched { url, g, script: None }))
}

/// r13 #3: the write half of add-url (the caller holds the state lock): the new profile's
/// directory, its address and meta, the downloaded subscription, its place in the order (and
/// current when there was none). Nothing stays behind when a write fails.
pub fn commit_new(lay: &Layout, name: &str, mode: &str, url: &str, f: Fetched) -> R<Done> {
    let id = new_id();
    let d = dir(lay, &id);
    mkdir_private(&d)?;
    let r = (|| -> R<String> {
        put(&d.join("url"), format!("{url}\n").as_bytes())?;
        let m = meta(lay, &id);
        meta_set(&m, "name", &clean_name(name));
        meta_set(&m, "type", "url");
        meta_set(&m, "mode", mode);
        commit_update(lay, &id, f)
    })();
    let warn = match r {
        Ok(w) => w,
        Err(e) => {
            let _ = fs::remove_dir_all(&d);
            return Err(e);
        }
    };
    if meta_get(lay, &id, "name").is_empty() {
        meta_set(&meta(lay, &id), "name", "订阅");
    }
    add_to_order(lay, &id);
    Ok(Done { out: format!("{id}\n").into_bytes(), warn })
}

fn add_yaml(lay: &Layout, name: &str, mode: &str, stdin: &[u8]) -> R<Done> {
    check_mode(mode)?;
    let body = normalize_yaml(stdin);
    if !is_profile(&body) {
        return Err("不是 Clash/mihomo 配置（需要 proxies 或 proxy-providers）".into());
    }
    let id = new_id();
    let d = dir(lay, &id);
    mkdir_private(&d)?;
    if let Err(e) = put(&d.join("config.yaml"), &body) {
        let _ = fs::remove_dir_all(&d);
        return Err(e);
    }
    let n = clean_name(name);
    let m = meta(lay, &id);
    meta_set(&m, "name", if n.is_empty() { "本地配置" } else { &n });
    meta_set(&m, "type", "file");
    meta_set(&m, "mode", mode);
    meta_set(&m, "updated", &util::now_secs().to_string());
    add_to_order(lay, &id);
    done(format!("{id}\n"))
}

/// one download job (CONCORDD_LIMIT_DOWNLOAD, 180 s)
fn job_deadline() -> Instant {
    Instant::now() + Limit::Download.dur()
}

/// One subscription of an update-all: its id, its name (when the run began) and its download
pub struct AllItem {
    pub id: String,
    pub name: String,
    pub fetched: R<Fetched>,
}

/// r13 #3 / #4: the download half of update-all: every URL profile, one after the other, the whole
/// run within CONCORDD_LIMIT_UPDATE_ALL (300 s): what has not started by then is an error of its
/// own, not downloaded. Nothing is written (the API runs this before it takes the state lock).
pub fn fetch_all(lay: &Layout) -> Vec<AllItem> {
    let end = Instant::now() + Limit::UpdateAll.dur();
    let mut v = Vec::new();
    for id in ids(lay) {
        if !(valid_id(&id) && nonempty(&dir(lay, &id).join("url"))) {
            continue;
        }
        let name = meta_get(lay, &id, "name");
        let fetched = if Instant::now() >= end {
            Err(format!("超过 {} 秒，没有更新", Limit::UpdateAll.secs()))
        } else {
            fetch_update(lay, &id, job_deadline().min(end))
        };
        v.push(AllItem { id, name, fetched });
    }
    v
}

/// every URL profile (fetch_all, then each one written); each failure is "name: why"
fn update_all(lay: &Layout) -> R<Done> {
    let mut errs: Vec<String> = Vec::new();
    let mut warn = String::new();
    for it in fetch_all(lay) {
        match it.fetched.and_then(|f| commit_update(lay, &it.id, f)) {
            Ok(w) => {
                if !w.is_empty() {
                    warn.push_str(&format!("{}: {w}\n", it.name));
                }
            }
            Err(e) => errs.push(format!("{}: {e}", it.name)),
        }
    }
    if errs.is_empty() {
        Ok(Done { out: Vec::new(), warn: warn.trim_end().to_string() })
    } else {
        Err(errs.join("\n"))
    }
}

fn delete(lay: &Layout, id: &str) -> R<Done> {
    need_id(lay, id)?;
    fs::remove_dir_all(dir(lay, id)).map_err(|e| format!("cannot delete: {e}"))?;
    let order: String = cat(&lay.prof.join("order")).lines().filter(|l| *l != id).map(|l| format!("{l}\n")).collect();
    let _ = write_atomic(&lay.prof.join("order"), order.as_bytes(), 0o600);
    if cat(&lay.prof.join("current")) == id {
        match ids(lay).into_iter().find(|i| dir(lay, i).is_dir()) {
            Some(nx) => {
                let _ = write_atomic(&lay.prof.join("current"), format!("{nx}\n").as_bytes(), 0o600);
            }
            None => {
                let _ = fs::remove_file(lay.prof.join("current"));
            }
        }
    }
    done("")
}

fn set(lay: &Layout, id: &str, key: &str, val: &str) -> R<Done> {
    need_id(lay, id)?;
    let v = check_set(key, val)?;
    let m = meta(lay, id);
    meta_set(&m, key, &v);
    if key == "interval" {
        meta_set(&m, "interval_user", "1");
    }
    done("")
}

fn put_script(lay: &Layout, id: &str, url: &str, stdin: &[u8]) -> R<Done> {
    need_id(lay, id)?;
    let d = dir(lay, id);
    let u: String = url.chars().filter(|c| *c != '\r' && *c != '\n').collect();
    let code = strip_cr(stdin);
    if !u.is_empty() {
        // r13 #11: the address passes the same check as a subscription's (check_url; it used to
        // be the scheme only), and an address with code is refused instead of dropping the code
        // silently. NetProxy httpapi/configs.go:79-80 refuses a request that names both of two
        // exclusive inputs ("只指定 content 或 reset").
        check_url(&u).map_err(|e| format!("脚本{e}"))?;
        if !code.iter().all(u8::is_ascii_whitespace) {
            return Err("远程脚本地址和脚本代码只能给一个".into());
        }
        let old = read_text(&d.join("script_url")).unwrap_or_default();
        let old = old.lines().next().unwrap_or("").to_string();
        put(&d.join("script_url"), format!("{u}\n").as_bytes())?;
        if let Err(e) = fetch_script(lay, id, job_deadline()) {
            if old.is_empty() {
                let _ = fs::remove_file(d.join("script_url"));
            } else {
                let _ = put(&d.join("script_url"), format!("{old}\n").as_bytes());
            }
            return Err(format!("脚本下载失败，没有改动：{}", e.trim_start_matches("下载失败：")));
        }
    } else {
        let _ = fs::remove_file(d.join("script_url"));
        if code.is_empty() {
            let _ = fs::remove_file(d.join("script.js"));
        } else {
            put(&d.join("script.js"), &code)?;
        }
    }
    done("")
}

/// one rule per line (TYPE,VALUE,TARGET[,no-resolve]; MATCH,TARGET): lines with a comma that
/// are not comments, trimmed
fn put_rules(lay: &Layout, id: &str, stdin: &[u8]) -> R<Done> {
    need_id(lay, id)?;
    let text = String::from_utf8_lossy(&strip_cr(stdin)).into_owned();
    let mut o = String::new();
    for l in text.lines() {
        if l.split(',').count() < 2 || l.trim_start_matches([' ', '\t']).starts_with('#') {
            continue;
        }
        o.push_str(l.trim_matches([' ', '\t']));
        o.push('\n');
    }
    put(&dir(lay, id).join("rules"), o.as_bytes())?;
    done("")
}

fn put_yaml(lay: &Layout, id: &str, stdin: &[u8]) -> R<Done> {
    need_id(lay, id)?;
    let d = dir(lay, id);
    let body = normalize_yaml(stdin);
    if !is_profile(&body) {
        return Err("不是 Clash/mihomo 配置（需要 proxies 或 proxy-providers）".into());
    }
    if d.join("config.yaml").is_file() {
        let _ = fs::copy(d.join("config.yaml"), d.join("config.bak"));
    }
    put(&d.join("config.yaml"), &body)?;
    meta_set(&meta(lay, id), "updated", &util::now_secs().to_string());
    done("")
}

/// r7 -> r8: SUB_URL in settings.ini becomes the "默认订阅" profile (nodes mode), reusing the
/// subscription r7 already downloaded as the provider file
fn migrate(lay: &Layout) -> R<Done> {
    let sub = Ini::load(&lay.settings_ini()).raw("SUB_URL").unwrap_or("").to_string();
    if sub.is_empty() || fs::read_dir(&lay.prof).map(|r| r.flatten().any(|e| e.path().is_dir())).unwrap_or(false) {
        return done("");
    }
    let id = new_id();
    let d = dir(lay, &id);
    mkdir_private(&d)?;
    put(&d.join("url"), format!("{sub}\n").as_bytes())?;
    let m = meta(lay, &id);
    meta_set(&m, "name", "默认订阅");
    meta_set(&m, "type", "url");
    meta_set(&m, "mode", "nodes");
    let prov = lay.sub_provider();
    if let Ok(b) = fs::read(&prov) {
        if !b.is_empty() && is_profile(&b) {
            put(&d.join("config.yaml"), &b)?;
            meta_set(&m, "updated", &util::mtime(&prov).unwrap_or_else(util::now_secs).to_string());
        }
    }
    let _ = write_atomic(&lay.prof.join("order"), format!("{id}\n").as_bytes(), 0o600);
    let _ = write_atomic(&lay.prof.join("current"), format!("{id}\n").as_bytes(), 0o600);
    done(format!("{id}\n"))
}

fn read_file(lay: &Layout, id: &str, f: &str) -> R<Done> {
    need_id(lay, id)?;
    done(fs::read(dir(lay, id).join(f)).unwrap_or_default())
}

/// One command (the CLI's arguments after `profile`), stdin given as bytes.
pub fn run(lay: &Layout, args: &[&str], stdin: &[u8]) -> R<Done> {
    let _ = mkdir_private(&lay.prof);
    let a = |i: usize| args.get(i).copied().unwrap_or("");
    match a(0) {
        "list" => done(list_json(lay)),
        "add-url" => add_url(lay, a(1), a(2), stdin),
        "add-yaml" => add_yaml(lay, a(1), a(2), stdin),
        "update" => {
            need_id(lay, a(1))?;
            update_one(lay, a(1), job_deadline()).map(|warn| Done { out: Vec::new(), warn })
        }
        "update-all" => update_all(lay),
        "delete" => delete(lay, a(1)),
        "select" => {
            need_id(lay, a(1))?;
            write_atomic(&lay.prof.join("current"), format!("{}\n", a(1)).as_bytes(), 0o600)
                .map_err(|e| e.to_string())?;
            done("")
        }
        "set" => set(lay, a(1), a(2), a(3)),
        "set-url" => {
            need_id(lay, a(1))?;
            let url = first_line(stdin);
            check_url(&url)?;
            put(&dir(lay, a(1)).join("url"), format!("{url}\n").as_bytes())?;
            meta_set(&meta(lay, a(1)), "type", "url");
            done("")
        }
        "get-url" => read_file(lay, a(1), "url"),
        "get-yaml" => read_file(lay, a(1), "config.yaml"),
        "put-yaml" => put_yaml(lay, a(1), stdin),
        "get-script" => read_file(lay, a(1), "script.js"),
        "get-script-url" => read_file(lay, a(1), "script_url"),
        "put-script" => put_script(lay, a(1), a(2), stdin),
        "rules" => read_file(lay, a(1), "rules"),
        "put-rules" => put_rules(lay, a(1), stdin),
        "groups" => groups_json(lay, a(1)).map(|s| Done { out: s.into_bytes(), warn: String::new() }),
        "migrate" => migrate(lay),
        _ => Err(USAGE.into()),
    }
}

/// `concordd profile ...`: stdout as the command printed it, errors on stderr, exit 1.
pub fn main(lay: &Layout, args: &[String]) -> i32 {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    let needs_stdin = matches!(
        a.first().copied(),
        Some("add-url" | "add-yaml" | "set-url" | "put-yaml" | "put-script" | "put-rules")
    );
    let mut stdin = Vec::new();
    if needs_stdin {
        // a pasted profile is bounded like a downloaded one
        let _ = std::io::stdin().take(MAX_PROFILE + 1).read_to_end(&mut stdin);
        if stdin.len() as u64 > MAX_PROFILE {
            eprintln!("内容超过 {} MB", MAX_PROFILE >> 20);
            return 1;
        }
    }
    match run(lay, &a, &stdin) {
        Ok(d) => {
            let _ = std::io::stdout().write_all(&d.out);
            if !d.warn.is_empty() {
                eprintln!("{}", d.warn);
            }
            0
        }
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yaml_normalized_like_sed() {
        assert_eq!(normalize_yaml(b"\xef\xbb\xbfa: 1\r\nb: 2\r\n"), b"a: 1\nb: 2\n");
        assert_eq!(normalize_yaml(b"a\r\r\nb"), b"a\r\nb");
        assert!(is_profile(b"x: 1\nproxies:\n"));
        assert!(is_profile(b"proxy-providers: {}"));
        assert!(!is_profile(b" proxies:\n"));
    }

    #[test]
    fn headers_and_names() {
        let d = "HTTP/1.1 302 Found\r\nLocation: /x\r\n\r\nHTTP/1.1 200 OK\r\nSubscription-Userinfo: upload=1; download=2\r\ncontent-disposition: attachment; filename*=UTF-8''%E6%9C%BA%E5%9C%BA%20Z.yaml\r\n\r\n";
        assert_eq!(header(d, "subscription-userinfo"), "upload=1; download=2");
        assert_eq!(header(d, "profile-update-interval"), "");
        assert_eq!(disposition_name(&header(d, "content-disposition")), "机场 Z.yaml");
        assert_eq!(disposition_name("attachment; filename=\"a b.yaml\""), "a b.yaml");
        assert_eq!(disposition_name("attachment; filename=c.yaml; x=1"), "c.yaml");
        assert_eq!(pct_decode("%zz%41"), "%zzA");
    }

    // r13 #10: the interval is the whole value's digits or an error (it used to be the digits
    // picked out of anything: "12h" was 12, "-1" was 1); NetProxy subscription/edit.go:59-73
    // ValidateSettings refuses an interval out of range
    #[test]
    fn interval_whole_digits_only() {
        assert_eq!(parse_interval("12").unwrap(), "12");
        assert_eq!(parse_interval("0").unwrap(), "0");
        assert_eq!(parse_interval("000").unwrap(), "0");
        assert_eq!(parse_interval("0024").unwrap(), "24");
        assert_eq!(parse_interval("8760").unwrap(), "8760");
        assert_eq!(parse_interval("8761").unwrap_err(), "间隔最多 8760 小时");
        assert_eq!(parse_interval("99999").unwrap_err(), "间隔最多 8760 小时");
        for bad in ["", "12h", "-1", "+1", " 12", "1 2", "１２", "1.5"] {
            assert_eq!(parse_interval(bad).unwrap_err(), "间隔必须是 0 到 8760 的整数小时", "{bad:?}");
        }
        // r13 #6: every profile_set field checked before anything is written
        assert_eq!(check_set("name", " a\\b ").unwrap(), " ab ");
        assert!(check_set("name", "\r\n").is_err());
        assert!(check_set("mode", "nodes").is_ok() && check_set("mode", "x").is_err());
        assert_eq!(check_set("interval", "007").unwrap(), "7");
        assert!(check_set("color", "red").is_err());
    }

    #[test]
    fn groups_like_the_old_awk() {
        let y = "proxies:\n  - {name: n1}\nproxy-groups:\n  - name: PROXY\n    type: select\n  - {name: \"A B\", type: url-test}\n  - {name: 'C', type: select}\n  - name: D # note\nrules:\n  - name: X\n";
        assert_eq!(group_names(y), vec!["PROXY", "A B", "C", "D"]);
    }

    #[test]
    fn names_urls_rules() {
        assert_eq!(clean_name(" a\\b\r\nc "), " abc ");
        assert_eq!(clean_name(&"字".repeat(70)).chars().count(), 64);
        assert!(check_url("https://x.example/a?b=1").is_ok());
        assert!(check_url("https://x.example/a b").is_err());
        assert!(check_url("ftp://x").is_err());
        // r13 #6 / #11: the one address rule (panel/src/api.ts URL_RE mirrors it)
        for bad in [
            "https://x/a\tb",
            "https://x/a\u{7f}",
            "https://x/a\u{a0}b",
            "https://x/$a",
            "https://x/`",
            "https://x/\\",
            "HTTPS://x",
        ] {
            assert!(check_url(bad).is_err(), "{bad:?}");
        }
        assert!(check_url("http://127.0.0.1:8080/s.js?a=1&b=%20").is_ok());
        assert_eq!(new_id().len(), 9);
        assert!(valid_id(&new_id()));
    }
}
