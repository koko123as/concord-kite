//! The panel API (GET/POST /cgi-bin/api?a=...), answered natively. Same contract as the shell CGI
//! of r8-fix29 (native/concordd/tests/api.rs holds its recorded answers): token / Host / Origin checks, status
//! codes, JSON shapes and messages. Reads are done here without starting any process; changes
//! that start / stop / apply run `concordd service ...` (and `concordd ebpf`) as a child process, under
//! the state lock; module / core updates are update.rs, Geo updates geo.rs.
use std::fs;
use std::path::Path;
use std::time::Duration;

use crate::http::{percent_decode, Request, Response};
use crate::settings::{ini_set, Def, Ini};
use crate::util::{
    alive, cat, current_id, digits, json_str, kv_get, mtime, nonempty, read_text, redact, run_ebpf, run_service,
    tail_lines, token, valid_id, Limit, Out, Paths, STATE_LOCK,
};

type R = Result<Response, Response>;

fn out(status: &'static str, ctype: &str, body: Vec<u8>) -> Response {
    let mut r = Response::new(status, ctype, body);
    r.headers.push(("Cache-Control", "no-store".into()));
    r.headers.push(("X-Content-Type-Options", "nosniff".into()));
    r
}
fn json(status: &'static str, body: String) -> Response {
    out(status, "application/json; charset=utf-8", body.into_bytes())
}
fn text(body: String) -> Response {
    out("200 OK", "text/plain; charset=utf-8", body.into_bytes())
}
fn ok(extra: &str) -> Response {
    json("200 OK", if extra.is_empty() { "{\"ok\":true}".into() } else { format!("{{\"ok\":true,{extra}}}") })
}
fn fail(msg: &str, status: &'static str) -> Response {
    json(status, format!("{{\"ok\":false,\"error\":{}}}", json_str(msg)))
}
/// an error with the underlying reason (script stderr, curl's message, the exit code) as `detail`;
/// the panel shows both
fn fail_d(msg: &str, detail: &str, status: &'static str) -> Response {
    if detail.trim().is_empty() || detail.trim() == msg {
        return fail(msg, status);
    }
    json(status, format!("{{\"ok\":false,\"error\":{},\"detail\":{}}}", json_str(msg), json_str(detail.trim())))
}
/// the last `n` non-empty lines of a script's stderr (then stdout), redacted, on one line, and its
/// exit code: why a script failed when it printed no "ERROR ..." line of its own
fn why(o: &Out, tok: &str, n: usize) -> String {
    let pick = |t: &str| -> String {
        let r = redact(t, tok);
        let v: Vec<&str> = r.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
        v[v.len().saturating_sub(n)..].join(" | ")
    };
    let mut w = pick(&o.stderr);
    if w.is_empty() {
        w = pick(&o.stdout);
    }
    if o.code != 0 {
        w = if w.is_empty() { format!("退出码 {}", o.code) } else { format!("{w}（退出码 {}）", o.code) };
    }
    if w.is_empty() {
        "脚本没有任何输出".into()
    } else {
        w
    }
}
fn bad(msg: &str) -> Response {
    fail(msg, "400 Bad Request")
}
/// a script that ran into its time limit (killed with its process group, the lock is released
/// when the handler returns): 504 with what it was doing
fn timeout(what: &str, l: Limit) -> Response {
    json(
        "504 Gateway Timeout",
        format!(
            "{{\"ok\":false,\"error\":{},\"detail\":{},\"timeout\":{}}}",
            json_str(&format!("{what}超时（{} 秒），已终止", l.secs())),
            json_str(&format!("脚本 {} 秒内没有结束，已连同它启动的进程一起终止（service.log 有记录）", l.secs())),
            l.secs()
        ),
    )
}
/// Err(504) when the script timed out
fn in_time(o: Out, what: &str, l: Limit) -> Result<Out, Response> {
    if o.timed_out {
        Err(timeout(what, l))
    } else {
        Ok(o)
    }
}

/// Value of query parameter `k` (first match), url-decoded.
fn qs(q: &str, k: &str) -> String {
    for kv in q.split('&') {
        if let Some(v) = kv.strip_prefix(k).and_then(|r| r.strip_prefix('=')) {
            return if v.contains(['%', '+']) { percent_decode(v) } else { v.to_string() };
        }
    }
    String::new()
}

struct Ctx<'a> {
    p: &'a Paths,
    req: &'a Request,
    ini: Ini,
    tok: String,
    id: String,
}

impl Ctx<'_> {
    fn q(&self, k: &str) -> String {
        qs(&self.req.query, k)
    }
    fn post_only(&self) -> Result<(), Response> {
        if self.req.method == "POST" {
            Ok(())
        } else {
            Err(fail("use POST", "405 Method Not Allowed"))
        }
    }
    fn need_id(&self) -> Result<(), Response> {
        if self.id.is_empty() {
            Err(bad("id?"))
        } else {
            Ok(())
        }
    }
    fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.req.body).into_owned()
    }
    fn first_line_body(&self) -> Vec<u8> {
        let b = self.body_text();
        let l = b.split('\n').next().unwrap_or("").replace('\r', "");
        if l.is_empty() && b.is_empty() {
            Vec::new()
        } else {
            format!("{l}\n").into_bytes()
        }
    }
    fn running(&self) -> bool {
        alive(&self.p.run.join("concord.pid"), "concord").is_some()
    }
    /// `profile::run` ARGS (in-process; the caller holds the state lock); its error (last 3
    /// lines, redacted) as a 400 answer
    fn profiles(&self, args: &[&str], stdin: Option<&[u8]>) -> Result<String, Response> {
        match crate::profile::run(self.p, args, stdin.unwrap_or(b"")) {
            Ok(d) => {
                if !d.warn.is_empty() {
                    crate::util::log(self.p, "profile", &redact(&d.warn, &self.tok));
                }
                let mut s = String::from_utf8_lossy(&d.out).into_owned();
                while s.ends_with('\n') {
                    s.pop();
                }
                Ok(s)
            }
            Err(e) => {
                let e = redact(&e, &self.tok);
                let e = tail_lines(&e, 3);
                let m: String = e.split('\n').map(|l| format!("{l} ")).collect();
                Err(bad(&m))
            }
        }
    }
    /// service apply -> "apply":{"state":..,"message":..}
    fn apply_json(&self) -> String {
        let o = run_service(self.p, &["apply"], true, Limit::Apply);
        let last = if o.timed_out {
            format!("ERROR 生成并应用配置超时（{} 秒），已终止", Limit::Apply.secs())
        } else {
            let l = tail_lines(o.stdout.trim_end(), 1);
            if l.trim().is_empty() {
                // no "STATE message" line at all: the script died early, say why
                format!("ERROR 生成并应用配置失败：{}", why(&o, &self.tok, 3))
            } else {
                l
            }
        };
        let (st, m) = match last.split_once(' ') {
            Some((a, b)) => (a.to_string(), b.to_string()),
            None => (last.clone(), String::new()),
        };
        crate::updater::wake();
        format!("\"apply\":{{\"state\":{},\"message\":{}}}", json_str(&st), json_str(&m))
    }
}

/// how long a request waits for the state lock before answering 409 (every holder now has a
/// time limit, so a short wait is enough and the panel learns at once that something else runs)
const LOCK_WAIT: Duration = Duration::from_secs(20);

macro_rules! lock {
    ($c:expr) => {
        match STATE_LOCK.take($c.p, LOCK_WAIT) {
            Some(g) => g,
            None => return Err(fail("正在执行其他操作，请稍后再试", "409 Conflict")),
        }
    };
}

pub fn handle(p: &Paths, req: &Request) -> Response {
    if req.path != "/cgi-bin/api" {
        if req.method == "GET" || req.method == "HEAD" {
            return crate::http::static_file(p, &req.path);
        }
        return Response::new("405 Method Not Allowed", "text/plain", b"method not allowed\n".to_vec());
    }
    match api(p, req) {
        Ok(r) | Err(r) => r,
    }
}

fn api(p: &Paths, req: &Request) -> R {
    let ini = Ini::load(&p.dir.join("settings.ini"));
    let port = ini.num("WEB_PORT", 9091);
    // ---- access checks
    let host = req.header("Host").unwrap_or("");
    if host != format!("127.0.0.1:{port}") && host != format!("localhost:{port}") {
        return Err(fail("bad host", "403 Forbidden"));
    }
    if let Some(o) = req.header("Origin").filter(|o| !o.is_empty()) {
        if o != format!("http://127.0.0.1:{port}") && o != format!("http://localhost:{port}") {
            return Err(fail("bad origin", "403 Forbidden"));
        }
    }
    let tok = token(p);
    let given = req.header("X-Token").unwrap_or("");
    if tok.is_empty() || !ct_eq(given.as_bytes(), tok.as_bytes()) {
        std::thread::sleep(Duration::from_secs(1));
        return Err(fail("需要密码（token）", "401 Unauthorized"));
    }
    let a = qs(&req.query, "a");
    let id = qs(&req.query, "id");
    if !id.is_empty() && !valid_id(&id) {
        return Err(bad("bad id"));
    }
    // the trigger every child this request runs logs (service / ebpf state changes)
    let op = qs(&req.query, "op");
    crate::util::set_caller(&if op.is_empty() { format!("api:{a}") } else { format!("api:{a}:{op}") });
    let c = Ctx { p, req, ini, tok, id };
    match a.as_str() {
        "status" => status(&c),
        "core" => core(&c),
        "profiles" => Ok(json("200 OK", profiles_list(p))),
        "profile_add" => profile_add(&c),
        "profile_update" => profile_update(&c),
        "profile_delete" => profile_delete(&c),
        "profile_select" => profile_select(&c),
        "profile_get" => profile_get(&c),
        "profile_set" => profile_set(&c),
        "profile_yaml" => profile_yaml(&c),
        "rules" => rules(&c),
        "script" => script(&c),
        "groups" => groups(&c),
        "options" => options(&c),
        "settings" => settings(&c),
        "apps" => Ok(json("200 OK", apps(p))),
        "apply" => {
            c.post_only()?;
            let _g = lock!(c);
            Ok(ok(&c.apply_json()))
        }
        "revisions" => revisions(&c),
        "geo_update" => geo_update(&c),
        "appicon" => appicon(&c),
        "groupicon" => groupicon(&c),
        "update" => update(&c),
        "logs" => logs(&c),
        "resources" => Ok(json("200 OK", resources(p))),
        "diag" => diag(&c),
        "exitip" => exitip(&c),
        "ebpf_probe" => ebpf_probe(&c),
        "ebpf_diag" => ebpf_diag(&c),
        "mode" => mode(&c),
        _ => Err(fail("unknown action", "404 Not Found")),
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |x, (p, q)| x | (p ^ q)) == 0
}

// ------------------------------------------------------------------ status
fn status(c: &Ctx) -> R {
    let p = c.p;
    let pid = alive(&p.run.join("concord.pid"), "concord");
    let sv = crate::supervisor::state();
    let me = std::process::id();
    let wd = if sv.supervising { format!("running pid {me}") } else { "stopped".into() };
    let up = if crate::updater::active() { format!("running pid {me}") } else { "stopped".into() };
    let cur = current_id(p);
    let (mode, name) = if cur.is_empty() {
        ("legacy".to_string(), String::new())
    } else {
        let m = read_text(&p.prof.join(&cur).join("meta")).unwrap_or_default();
        (kv_get(&m, "mode").unwrap_or_default(), kv_get(&m, "name").unwrap_or_default())
    };
    let ver = read_text(&p.module_prop).and_then(|t| kv_get(&t, "version")).unwrap_or_default();
    let le = {
        let raw = read_text(&p.run.join("last_error")).unwrap_or_default();
        if raw.is_empty() {
            String::new()
        } else {
            let mut r = redact(&raw, &c.tok);
            let mut cut = r.len().min(500);
            while !r.is_char_boundary(cut) {
                cut -= 1;
            }
            r.truncate(cut);
            while r.ends_with('\n') {
                r.pop();
            }
            r
        }
    };
    let dpa = cat(&p.run.join("dataplane"));
    let ign = cat(&p.run.join("ebpf.ignored"));
    Ok(json(
        "200 OK",
        format!(
            "{{\"running\":{},\"pid\":{},\"version\":{},\"dataplane\":\"ebpf\",\"dataplaneActive\":{},\"ebpfIgnored\":{},\"controllerPort\":{},\"current\":{},\"currentName\":{},\"mode\":{},\"lastError\":{},\"dnsHijack\":{},\"watchdog\":{},\"updater\":{},\"fake6\":{},\"cnDirect\":{},\"wifiPolicy\":{},\"localPlane\":{},\"configAt\":{}}}",
            pid.is_some(),
            pid.unwrap_or(0),
            json_str(&ver),
            json_str(&dpa),
            json_str(&ign),
            c.ini.controller_port(),
            json_str(&cur),
            json_str(&name),
            json_str(&mode),
            json_str(&le),
            json_str(&c.ini.raw("DNS_HIJACK").unwrap_or("").to_string()),
            json_str(&wd),
            json_str(&up),
            crate::fake6::status_json(p, &c.ini),
            // the rule-order gate of eBPF CN direct, as the last generation decided (cngate.rs)
            crate::cngate::status_json(&p.run),
            // Wi-Fi policy (docs/ebpf-config.md §12.4): enabled, mode, wifi, ssid, active,
            // defaultMode, note (wifipolicy.rs)
            crate::wifipolicy::status_json(p, &c.ini),
            crate::ebpf::local_plane_status(p, &c.ini),
            // when the running profile was last generated: the panel reads groups / mode again
            mtime(&p.run.join("profile.gen.yaml")).unwrap_or(0)
        ),
    ))
}

// ------------------------------------------------------------------ core
fn core(c: &Ctx) -> R {
    c.post_only()?;
    let _g = lock!(c);
    let op = c.q("op");
    if !matches!(op.as_str(), "start" | "stop" | "restart") {
        return Err(bad("bad op"));
    }
    let l = if op == "stop" { Limit::Stop } else { Limit::Start };
    let o = run_service(c.p, &[op.as_str()], true, l);
    if o.timed_out {
        crate::updater::wake();
        let what = match op.as_str() {
            "stop" => "停止核心",
            "start" => "启动核心",
            _ => "重启核心",
        };
        return Err(timeout(what, l));
    }
    let all = format!("{}{}", o.stdout, o.stderr);
    let r = redact(&all, &c.tok);
    let msg: String = tail_lines(&r, 4).split('\n').map(|l| format!("{l} ")).collect();
    let msg = if r.trim().is_empty() { String::new() } else { msg };
    let st = match alive(&c.p.run.join("concord.pid"), "concord") {
        Some(pid) => format!("running pid {pid}"),
        None => {
            // the stub-friendly path: ask `service status` like the CGI asked concord.sh
            let s = run_service(c.p, &["status"], true, Limit::Quick).stdout;
            let s = s.trim_end().to_string();
            if s.is_empty() {
                "stopped".into()
            } else {
                s
            }
        }
    };
    crate::updater::wake();
    if o.code == 0 {
        Ok(ok(&format!("\"status\":{},\"message\":{}", json_str(&st), json_str(&msg))))
    } else {
        let m = if msg.is_empty() {
            format!("concordd service {op} 失败（退出码 {}，没有输出）", o.code)
        } else {
            msg
        };
        Err(fail(&m, "500 Internal Server Error"))
    }
}

// ------------------------------------------------------------------ profiles
fn profiles_list(p: &Paths) -> String {
    crate::profile::list_json(p)
}

fn profile_add(c: &Ctx) -> R {
    c.post_only()?;
    let _g = lock!(c);
    let (name, mode, kind) = (c.q("name"), c.q("mode"), c.q("kind"));
    let id = if kind == "yaml" {
        c.profiles(&["add-yaml", &name, &mode], Some(&c.req.body))?
    } else {
        c.profiles(&["add-url", &name, &mode], Some(&c.first_line_body()))?
    };
    crate::updater::wake();
    let extra = if current_id(c.p) == id { format!(",{}", c.apply_json()) } else { String::new() };
    Ok(ok(&format!("\"id\":{}{extra}", json_str(&id))))
}

fn profile_update(c: &Ctx) -> R {
    c.post_only()?;
    let _g = lock!(c);
    if c.id.is_empty() {
        c.profiles(&["update-all"], None)?;
    } else {
        c.profiles(&["update", &c.id], None)?;
    }
    crate::updater::wake();
    if c.id.is_empty() || current_id(c.p) == c.id {
        return Ok(ok(&c.apply_json()));
    }
    Ok(ok(""))
}

fn profile_delete(c: &Ctx) -> R {
    c.post_only()?;
    let _g = lock!(c);
    c.need_id()?;
    let was = current_id(c.p);
    c.profiles(&["delete", &c.id], None)?;
    crate::updater::wake();
    if was == c.id {
        return Ok(ok(&c.apply_json()));
    }
    Ok(ok(""))
}

fn profile_select(c: &Ctx) -> R {
    c.post_only()?;
    let _g = lock!(c);
    c.need_id()?;
    c.profiles(&["select", &c.id], None)?;
    Ok(ok(&c.apply_json()))
}

fn profile_get(c: &Ctx) -> R {
    c.need_id()?;
    let d = c.p.prof.join(&c.id);
    if !d.is_dir() {
        return Err(bad("配置不存在 "));
    }
    Ok(json("200 OK", format!("{{\"ok\":true,\"url\":{}}}", json_str(&cat(&d.join("url"))))))
}

fn profile_set(c: &Ctx) -> R {
    c.post_only()?;
    let _g = lock!(c);
    c.need_id()?;
    let (n, m, iv) = (c.q("name"), c.q("mode"), c.q("interval"));
    if !n.is_empty() {
        c.profiles(&["set", &c.id, "name", &n], None)?;
    }
    if !m.is_empty() {
        c.profiles(&["set", &c.id, "mode", &m], None)?;
    }
    if !iv.is_empty() {
        c.profiles(&["set", &c.id, "interval", &iv], None)?;
    }
    let fl = c.first_line_body();
    if fl.len() > 1 {
        c.profiles(&["set-url", &c.id], Some(&fl))?;
    }
    crate::updater::wake();
    if !m.is_empty() && current_id(c.p) == c.id {
        return Ok(ok(&c.apply_json()));
    }
    Ok(ok(""))
}

fn post_then_apply(c: &Ctx, args: &[&str]) -> R {
    let _g = lock!(c);
    c.profiles(args, Some(&c.req.body))?;
    if current_id(c.p) == c.id {
        return Ok(ok(&c.apply_json()));
    }
    Ok(ok(""))
}

fn profile_yaml(c: &Ctx) -> R {
    c.need_id()?;
    if c.req.method == "POST" {
        return post_then_apply(c, &["put-yaml", &c.id]);
    }
    let d = c.p.prof.join(&c.id);
    let body = if d.is_dir() { fs::read(d.join("config.yaml")).unwrap_or_default() } else { Vec::new() };
    Ok(out("200 OK", "text/plain; charset=utf-8", body))
}

fn rules(c: &Ctx) -> R {
    c.need_id()?;
    if c.req.method == "POST" {
        return post_then_apply(c, &["put-rules", &c.id]);
    }
    let d = c.p.prof.join(&c.id);
    Ok(text(if d.is_dir() { cat(&d.join("rules")) } else { String::new() }))
}

fn script(c: &Ctx) -> R {
    c.need_id()?;
    if c.req.method == "POST" {
        let u = c.q("url");
        return post_then_apply(c, &["put-script", &c.id, &u]);
    }
    let d = c.p.prof.join(&c.id);
    if !d.is_dir() {
        return Err(bad("配置不存在 "));
    }
    Ok(json(
        "200 OK",
        format!(
            "{{\"ok\":true,\"code\":{},\"url\":{}}}",
            json_str(&cat(&d.join("script.js"))),
            json_str(&cat(&d.join("script_url")))
        ),
    ))
}

fn groups(c: &Ctx) -> R {
    c.need_id()?;
    match crate::profile::groups_json(c.p, &c.id) {
        Ok(j) => Ok(json("200 OK", j)),
        Err(e) => Err(bad(&format!("{e} "))),
    }
}

// ------------------------------------------------------------------ options / settings
fn options(c: &Ctx) -> R {
    let of = c.p.ovr.join("options");
    if c.req.method == "POST" {
        let _g = lock!(c);
        let _ = fs::create_dir_all(&c.p.ovr);
        let b = c.body_text().replace('\r', "");
        let field = |k: &str| -> String {
            b.lines()
                .filter_map(|l| {
                    let mut f = l.split('=');
                    (f.next() == Some(k)).then(|| f.next().unwrap_or("").to_string())
                })
                .collect::<Vec<_>>()
                .join("\n")
        };
        let (lv, v6, sn, sd) = (field("LOG_LEVEL"), field("IPV6"), field("SNIFFER"), field("SUB_DNS"));
        if !matches!(lv.as_str(), "silent" | "error" | "warning" | "info" | "debug" | "") {
            return Err(bad("bad log level"));
        }
        if !format!("{v6}{sn}").chars().all(|c| c == '0' || c == '1') {
            return Err(bad("bad value"));
        }
        let body = format!(
            "LOG_LEVEL={lv}\nIPV6={}\nSNIFFER={}\n",
            if v6.is_empty() { "0" } else { &v6 },
            if sn.is_empty() { "1" } else { &sn }
        );
        let _ = fs::write(&of, body);
        if sd == "0" || sd == "1" {
            let _ = ini_set(&c.p.dir.join("settings.ini"), "SUB_DNS", &sd);
        }
        return Ok(ok(&c.apply_json()));
    }
    let o = read_text(&of).unwrap_or_default();
    let g = |k: &str| kv_get(&o, k).unwrap_or_default();
    let sd = c.ini.raw("SUB_DNS").unwrap_or("").to_string();
    Ok(json(
        "200 OK",
        format!(
            "{{\"LOG_LEVEL\":{},\"IPV6\":{},\"SNIFFER\":{},\"SUB_DNS\":{}}}",
            json_str(&g("LOG_LEVEL")),
            json_str(&g("IPV6")),
            json_str(&g("SNIFFER")),
            json_str(&sd)
        ),
    ))
}

fn settings_get(ini: &Ini) -> String {
    let def = Def::get();
    let mut ed = Vec::new();
    for (k, v) in &def.virtuals {
        ed.push(format!("{}:{}", json_str(k), json_str(v)));
    }
    for k in def.keys.iter().filter(|k| k.edit) {
        ed.push(format!("{}:{}", json_str(&k.name), json_str(&ini.get(&k.name))));
    }
    let ro: Vec<String> = def
        .keys
        .iter()
        .filter(|k| k.ro)
        .map(|k| format!("{}:{}", json_str(&k.name), json_str(ini.raw(&k.name).unwrap_or(""))))
        .collect();
    format!("{{\"editable\":{{{}}},\"readonly\":{{{}}}}}", ed.join(","), ro.join(","))
}

fn settings(c: &Ctx) -> R {
    if c.req.method != "POST" {
        return Ok(json("200 OK", settings_get(&c.ini)));
    }
    let _g = lock!(c);
    let def = Def::get();
    let sp = c.p.dir.join("settings.ini");
    let b = c.body_text().replace('\r', "");
    let lines: Vec<(String, String)> = b
        .split('\n')
        .filter(|l| !l.is_empty())
        .map(|l| match l.split_once('=') {
            Some((k, v)) => (k.to_string(), v.to_string()),
            None => (l.to_string(), l.to_string()),
        })
        .filter(|(k, _)| !k.is_empty())
        .collect();
    // validate every line before writing any, so a bad value changes nothing
    for (k, v) in &lines {
        if def.virtual_value(k).is_some() {
            continue;
        }
        match def.key(k).filter(|d| d.edit) {
            None => return Err(bad(&format!("不能修改 {k}"))),
            Some(d) => def.validate(d, v).map_err(|e| bad(&e))?,
        }
    }
    let (mut changed, mut tp, mut regen, mut upd, mut rs, mut dpi) = (Vec::new(), false, false, false, false, false);
    for (k, v) in &lines {
        if let Some(fixed) = def.virtual_value(k) {
            // DATAPLANE: no-op since r8-fix29 (eBPF only); never written
            if v != fixed {
                dpi = true;
            }
            continue;
        }
        let d = def.key(k).expect("validated");
        let now = Ini::load(&sp);
        if now.raw(k).is_some() && now.get(k) == *v {
            continue;
        }
        if ini_set(&sp, k, v).is_err() {
            return Err(fail("写入 settings.ini 失败", "500 Internal Server Error"));
        }
        changed.push(k.clone());
        tp |= d.dp;
        regen |= d.regen;
        upd |= d.upd;
        rs |= d.restart;
    }
    if upd {
        crate::updater::wake();
    }
    // the Wi-Fi policy reads WIFI_* itself: let it look again now (wifipolicy.rs)
    if changed.iter().any(|k| k.starts_with("WIFI_")) {
        crate::wifipolicy::wake();
    }
    let mut res = String::new();
    if rs && c.running() {
        // core IPv6 + listener + ip6tables all change: full restart
        let o = run_service(c.p, &["restart"], true, Limit::Start);
        let all = format!("{}{}", o.stdout, o.stderr);
        if o.timed_out {
            res = format!("核心重启超时（{} 秒），已终止", Limit::Start.secs());
        } else if o.code == 0 {
            res = "核心已重启".into();
            if all.contains("IPv6 TProxy up") {
                res.push_str("，IPv6 透明代理已启用");
            }
            if let Some(w) = all.lines().filter(|l| l.contains("WARN: ") && l.contains("IPv6")).last() {
                res.push_str(&format!("；{}", w.split("WARN: ").last().unwrap_or("")));
            }
        } else {
            res = format!("核心重启失败：{}", tail_lines(&redact(&all, &c.tok), 1));
        }
        tp = false;
        regen = false;
    }
    // a key the core's ebpf: section is made from (regen): the profile is generated and applied
    // first, so the core reloads its data plane with it before the helper rules follow (apply
    // after `rules up` left the core on the old section until something else applied)
    let applied = if regen { Some(c.apply_json()) } else { None };
    if tp && c.running() {
        // `service rules up` takes the helper rules down first
        let o = run_ebpf(c.p, &["up"], true, Limit::Dataplane);
        if o.timed_out {
            res = format!("eBPF 数据面应用超时（{} 秒），已终止（当前没有接管流量）", Limit::Dataplane.secs());
        } else if o.code == 0 {
            res = "eBPF 数据面已重新应用".into();
            let ign = cat(&c.p.run.join("ebpf.ignored"));
            if !ign.is_empty() {
                res.push_str(&format!("；未按设置生效：{}", ign.lines().collect::<Vec<_>>().join("；")));
            }
        } else {
            let le = redact(&read_text(&c.p.run.join("last_error")).unwrap_or_default(), &c.tok);
            let mut why = le.lines().next().unwrap_or("").to_string();
            if why.is_empty() {
                why = tail_lines(&redact(&format!("{}{}", o.stdout, o.stderr), &c.tok), 1);
            }
            res = format!("eBPF 数据面应用失败：{why}（没有可退回的数据面，当前没有接管流量）");
        }
    }
    if dpi {
        res = format!(
            "iptables 数据面已在 r8-fix29 移除，数据面固定为 eBPF（DATAPLANE 设置已忽略）{}",
            if res.is_empty() { String::new() } else { format!("；{res}") }
        );
    }
    let mut extra = format!("\"changed\":{},\"message\":{}", json_str(&changed.join(" ")), json_str(&res));
    if let Some(a) = applied {
        extra.push(',');
        extra.push_str(&a);
    }
    Ok(ok(&extra))
}

// ------------------------------------------------------------------ apps / icons
fn apps(p: &Paths) -> String {
    let sp = p.run.join("syspkgs");
    let stale = !nonempty(&sp) || mtime(&p.pkg_list).unwrap_or(0) > mtime(&sp).unwrap_or(0);
    if stale {
        // `pm` starts a JVM (about a second); its answer is cached until packages.list changes
        {
            let o = pm(&["list", "packages", "-s"]);
            let s: String =
                o.lines().map(|l| l.trim_end_matches('\r').trim_start_matches("package:").to_string() + "\n").collect();
            if !s.trim().is_empty() {
                let _ = crate::util::write_atomic(&sp, s.as_bytes(), 0o644);
            }
        }
    }
    let sys: std::collections::HashSet<String> =
        cat(&sp).lines().map(|l| l.split_whitespace().next().unwrap_or("").to_string()).collect();
    let list = read_text(&p.pkg_list).unwrap_or_default();
    // Android users besides the main one (work profile, app clones): the per-user selection
    // (`user:package` entries) needs to know which of them have each app
    let mut others: Vec<u32> = fs::read_dir(&p.user_dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str().and_then(|n| n.parse::<u32>().ok()))
        .filter(|u| *u != 0)
        .collect();
    others.sort_unstable();
    let mut items = Vec::new();
    let mut known = std::collections::HashSet::new();
    for l in list.lines() {
        let mut f = l.split_whitespace();
        let (Some(pk), Some(uid)) = (f.next(), f.next()) else { continue };
        known.insert(pk.to_string());
        if !pk.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_')
            || !uid.bytes().all(|b| b.is_ascii_digit())
        {
            continue;
        }
        // the app's label once its icon was read from the APK (run/icons/<pkg>.label)
        let n = read_text(&p.run.join("icons").join(format!("{pk}.label")))
            .and_then(|t| t.split_once('\n').map(|(_, l)| l.trim().to_string()))
            .filter(|l| !l.is_empty())
            .map(|l| format!(",\"n\":{}", json_str(&l)))
            .unwrap_or_default();
        // other users that have it (`us`, only when there are any)
        let us: Vec<String> =
            others.iter().filter(|u| crate::apps::installed(p, &u.to_string(), pk)).map(|u| u.to_string()).collect();
        let us = if us.is_empty() { String::new() } else { format!(",\"us\":[{}]", us.join(",")) };
        items.push(format!(
            "{{\"p\":\"{pk}\",\"u\":{},\"s\":{}{n}{us}}}",
            uid.trim_start_matches('0').parse::<u64>().unwrap_or(0),
            sys.contains(pk) as u8
        ));
    }
    icon_housekeeping(p, &known);
    format!("{{\"apps\":[{}]}}", items.join(","))
}

/// drop icons of uninstalled apps, anything older than 7 days, keep the folder under 8 MB; at
/// most every 6 hours
fn icon_housekeeping(p: &Paths, known: &std::collections::HashSet<String>) {
    let ic = p.run.join("icons");
    if !ic.is_dir() {
        return;
    }
    let stamp = p.run.join("icons.stamp");
    let now = crate::util::now_secs();
    if mtime(&stamp).map(|t| now.saturating_sub(t) < 360 * 60).unwrap_or(false) {
        return;
    }
    let _ = fs::write(&stamp, "");
    let mut files: Vec<(u64, u64, std::path::PathBuf)> = Vec::new();
    for e in fs::read_dir(&ic).into_iter().flatten().flatten() {
        let path = e.path();
        let name = e.file_name().to_string_lossy().into_owned();
        let pkg = name
            .strip_suffix(".png")
            .or_else(|| name.strip_suffix(".none"))
            .or_else(|| name.strip_suffix(".label"))
            .unwrap_or(&name)
            .to_string();
        let pkg = pkg.strip_suffix(".png").unwrap_or(&pkg).to_string();
        let mt = mtime(&path).unwrap_or(0);
        if !known.contains(&pkg) || now.saturating_sub(mt) > 7 * 86400 {
            let _ = fs::remove_file(&path);
            continue;
        }
        files.push((mt, fs::metadata(&path).map(|m| m.len()).unwrap_or(0), path));
    }
    files.sort();
    let mut total: u64 = files.iter().map(|f| f.1).sum();
    for (_, sz, path) in files {
        if total <= 8 * 1024 * 1024 {
            break;
        }
        let _ = fs::remove_file(&path);
        total -= sz;
    }
}

fn appicon(c: &Ctx) -> R {
    let pkg = c.q("p");
    if pkg.is_empty() || !pkg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_') {
        return Err(bad("bad package"));
    }
    let ic = c.p.run.join("icons");
    let _ = fs::create_dir_all(&ic);
    let f = ic.join(format!("{pkg}.png"));
    let none = ic.join(format!("{pkg}.png.none"));
    let lab = ic.join(format!("{pkg}.label"));
    let apk = apk_path(c.p, &pkg);
    let am = apk.as_deref().and_then(mtime).unwrap_or(0);
    // a cached answer holds while the APK is the same file (an app update changes its mtime)
    let fresh_png = nonempty(&f) && mtime(&f).unwrap_or(0) >= am;
    let fresh_none = none.exists() && {
        let t = cat(&none);
        apk.is_none() || t.trim() == am.to_string()
    };
    if !fresh_png && !fresh_none {
        if let Some(a) = apk.as_deref() {
            extract_icon(a, am, &f, &none, &lab);
        } else {
            let _ = fs::write(&none, "");
        }
    }
    let label = read_text(&lab).and_then(|t| t.split_once('\n').map(|(_, l)| l.trim().to_string())).unwrap_or_default();
    let with_label = |mut r: Response| {
        if !label.is_empty() {
            r.headers.push(("X-App-Label", crate::http::percent_encode(&label)));
        }
        r
    };
    let data = fs::read(&f).unwrap_or_default();
    if data.is_empty() || (none.exists() && !nonempty(&f)) {
        return Err(with_label(fail("no icon", "404 Not Found")));
    }
    let ct = crate::apk::image_type(&data).unwrap_or("image/png");
    Ok(with_label(out("200 OK", ct, data)))
}

/// APK of an installed package: `pm list packages -f` once (cached in run/pkgapks until
/// packages.list changes), `pm path` for one that is not in the list, /data/app last
fn apk_path(p: &Paths, pkg: &str) -> Option<std::path::PathBuf> {
    let cache = p.run.join("pkgapks");
    let stale = !cache.exists() || mtime(&p.pkg_list).unwrap_or(0) > mtime(&cache).unwrap_or(0);
    let find = |t: &str| {
        t.lines().find_map(|l| l.split_once(' ').filter(|(k, _)| *k == pkg).map(|(_, v)| std::path::PathBuf::from(v)))
    };
    let mut text = cat(&cache);
    if stale || find(&text).is_none() && crate::util::now_secs().saturating_sub(mtime(&cache).unwrap_or(0)) > 60 {
        let o = pm(&["list", "packages", "-f"]);
        let mut s = String::new();
        for l in o.lines() {
            let l = l.trim_end_matches('\r').trim_start_matches("package:");
            if let Some((path, name)) = l.rsplit_once('=') {
                if path.ends_with(".apk") && !name.is_empty() && !name.contains(' ') {
                    s.push_str(&format!("{name} {path}\n"));
                }
            }
        }
        if !s.is_empty() {
            let _ = crate::util::write_atomic(&cache, s.as_bytes(), 0o644);
            text = s;
        } else {
            // remember the attempt (no busy retries when pm cannot answer)
            let _ = crate::util::write_atomic(&cache, text.as_bytes(), 0o644);
        }
    }
    if let Some(a) = find(&text).filter(|a| a.is_file()) {
        return Some(a);
    }
    let o = pm(&["path", pkg]);
    if let Some(a) =
        o.lines().find_map(|l| l.trim_end_matches('\r').strip_prefix("package:")).map(std::path::PathBuf::from)
    {
        if a.is_file() {
            return Some(a);
        }
    }
    // /data/app/<pkg>-*/base.apk, /data/app/~~*/<pkg>-*/base.apk
    let app = std::path::Path::new("/data/app");
    let pre = format!("{pkg}-");
    for e in fs::read_dir(app).into_iter().flatten().flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        if n.starts_with(&pre) {
            let b = e.path().join("base.apk");
            if b.is_file() {
                return Some(b);
            }
        } else if n.starts_with("~~") {
            for e2 in fs::read_dir(e.path()).into_iter().flatten().flatten() {
                if e2.file_name().to_string_lossy().starts_with(&pre) {
                    let b = e2.path().join("base.apk");
                    if b.is_file() {
                        return Some(b);
                    }
                }
            }
        }
    }
    None
}

/// `pm ARGS` (starts a JVM, about a second) with a time limit; its stdout
fn pm(args: &[&str]) -> String {
    let mut c = std::process::Command::new("pm");
    c.args(args);
    crate::util::run_limited(c, None, Limit::Quick.dur()).stdout
}

fn extract_icon(apk: &Path, am: u64, f: &Path, none: &Path, lab: &Path) {
    let info = crate::apk::app_info(apk);
    if let Some(l) = info.as_ref().and_then(|i| i.label.as_ref()) {
        let _ = fs::write(lab, format!("{am}\n{}\n", l.replace('\n', " ")));
    }
    match info.and_then(|i| i.icon) {
        Some(b) => {
            let tmp = f.with_extension("png.tmp");
            if fs::write(&tmp, &b).is_ok() && fs::rename(&tmp, f).is_ok() {
                let _ = fs::remove_file(none);
            }
        }
        None => {
            let _ = fs::remove_file(f);
            let _ = fs::write(none, format!("{am}\n"));
        }
    }
}

// ------------------------------------------------------------------ proxy-group icons
/// `icon:` of a proxy group (an http(s) address, usually GitHub raw / jsDelivr): fetched once by
/// `fetch::icon` with short time limits (through the core when it runs, then direct), kept in
/// run/groupicons, served from this origin so the panel needs no outside access. A failure is
/// remembered for an hour; the panel shows the group's first letter meanwhile.
fn groupicon(c: &Ctx) -> R {
    let u = c.q("u");
    if !(u.starts_with("https://") || u.starts_with("http://"))
        || u.len() > 2048
        || u.bytes().any(|b| b <= b' ' || b == b'"' || b == b'\'' || b == b'\\' || b == 0x7f)
    {
        return Err(bad("bad url"));
    }
    let dir = c.p.run.join("groupicons");
    let _ = fs::create_dir_all(&dir);
    let key = format!("{:016x}", fnv64(u.as_bytes()));
    let f = dir.join(format!("{key}.img"));
    let none = dir.join(format!("{key}.none"));
    let now = crate::util::now_secs();
    if !nonempty(&f) && !(none.exists() && now.saturating_sub(mtime(&none).unwrap_or(0)) < 3600) {
        static FETCH: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _g = FETCH.lock();
        if !nonempty(&f) {
            let tmp = dir.join(format!("{key}.tmp"));
            let ok = crate::fetch::icon(c.p, &u, &tmp, std::time::Instant::now() + Limit::Icon.dur()).is_ok();
            let data = fs::read(&tmp).unwrap_or_default();
            let _ = fs::remove_file(&tmp);
            if ok && crate::apk::image_type(&data).is_some() {
                let _ = fs::write(&f, &data);
                let _ = fs::remove_file(&none);
            } else {
                let _ = fs::write(&none, "");
            }
        }
    }
    let data = fs::read(&f).unwrap_or_default();
    let Some(ct) = crate::apk::image_type(&data) else { return Err(fail("no icon", "404 Not Found")) };
    let mut r = out("200 OK", ct, data);
    // an SVG opened by itself must not run anything on this origin
    r.headers.push(("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox".into()));
    r.headers.push(("Cache-Control", "private, max-age=86400".into()));
    r.headers.retain(|h| !(h.0 == "Cache-Control" && h.1 == "no-store"));
    Ok(r)
}

fn fnv64(b: &[u8]) -> u64 {
    b.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &x| (h ^ x as u64).wrapping_mul(0x0100_0000_01b3))
}

// ------------------------------------------------------------------ revisions / logs / resources
pub fn revisions_json(p: &Paths) -> String {
    let revd = p.dir.join("revisions");
    let gen = fs::read(p.run.join("profile.gen.yaml")).ok();
    let same = |f: &Path| gen.is_some() && fs::read(f).ok() == gen;
    let mut rc = cat(&p.run.join("rev.cur"));
    if !(nonempty(&revd.join(format!("{rc}.yaml"))) && same(&revd.join(format!("{rc}.yaml")))) {
        rc.clear();
    }
    let mut ts: Vec<u64> = fs::read_dir(&revd)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str().and_then(|n| n.strip_suffix(".yaml")).and_then(|n| n.parse().ok()))
        .collect();
    ts.sort_unstable_by(|a, b| b.cmp(a));
    let mut items = Vec::new();
    for t in ts {
        let meta = read_text(&revd.join(format!("{t}.meta"))).unwrap_or_default();
        let how = kv_get(&meta, "how").unwrap_or_default();
        let pn = kv_get(&meta, "profile").unwrap_or_default();
        let f = revd.join(format!("{t}.yaml"));
        let size = fs::metadata(&f).map(|m| m.len()).unwrap_or(0);
        let cur = if !rc.is_empty() {
            rc == t.to_string()
        } else if same(&f) {
            rc = t.to_string();
            true
        } else {
            false
        };
        items.push(format!(
            "{{\"ts\":{t},\"how\":{},\"profile\":{},\"size\":{size},\"current\":{cur}}}",
            json_str(&how),
            json_str(&pn)
        ));
    }
    format!("[{}]", items.join(","))
}

fn revisions(c: &Ctx) -> R {
    if c.req.method == "POST" {
        let _g = lock!(c);
        let ts = digits(&c.q("ts"));
        if ts.is_empty() {
            return Err(bad("ts?"));
        }
        let o = in_time(run_service(c.p, &["rollback", &ts], true, Limit::Apply), "回滚", Limit::Apply)?;
        return script_result(&o, "回滚失败", &c.tok);
    }
    Ok(json("200 OK", revisions_json(c.p)))
}

/// "OK message" / "ERROR message" last line of a script -> ok / 500
fn script_result(o: &Out, dflt: &str, tok: &str) -> R {
    let r = tail_lines(o.stdout.trim_end(), 1);
    let (st, m) = match r.split_once(' ') {
        Some((a, b)) => (a, b.to_string()),
        None => (r.as_str(), String::new()),
    };
    if st == "OK" {
        return Ok(ok(&format!("\"message\":{}", json_str(&m))));
    }
    // REJECTED: the core refused it (rollback); its reason is the message like an ERROR's
    if matches!(st, "ERROR" | "REJECTED") && !m.is_empty() {
        // the script's own reason; its stderr (curl's message and the like) as detail
        let d = if o.stderr.trim().is_empty() { String::new() } else { why(o, tok, 2) };
        return Err(fail_d(&m, &d, "500 Internal Server Error"));
    }
    // no "OK/ERROR ..." line: the script died early (syntax error, missing tool, killed)
    Err(fail_d(dflt, &why(o, tok, 3), "500 Internal Server Error"))
}

/// `geo::update` in-process; downloads that run past CONCORDD_LIMIT_DOWNLOAD are killed and the
/// answer is the same 504 as for a script that timed out
fn geo_update(c: &Ctx) -> R {
    c.post_only()?;
    let _g = lock!(c);
    let l = Limit::Download;
    let t0 = std::time::Instant::now();
    let r = crate::geo::update(c.p, true, t0 + l.dur());
    crate::updater::wake();
    match r {
        Ok(m) => Ok(ok(&format!("\"message\":{}", json_str(&m.unwrap_or_default())))),
        Err(_) if t0.elapsed() >= l.dur() => {
            crate::util::log(c.p, "concordd", &format!("geo update force timed out after {} s, killed", l.secs()));
            Err(timeout("更新 Geo 数据", l))
        }
        Err(e) => Err(fail(&redact(&e, &c.tok), "500 Internal Server Error")),
    }
}

fn update(c: &Ctx) -> R {
    let op = c.q("op");
    let ch = c.q("channel");
    if !matches!(ch.as_str(), "" | "auto" | "release" | "alpha") {
        return Err(bad("bad channel"));
    }
    match op.as_str() {
        "check" | "" => {
            let ch = if ch.is_empty() { "release" } else { &ch };
            // no state lock: a check changes nothing; both parts are bounded (update.rs)
            Ok(json("200 OK", crate::update::check(c.p, ch)))
        }
        "module" | "core" => {
            c.post_only()?;
            let _g = lock!(c);
            let ch = if ch.is_empty() { "auto" } else { &ch };
            let r = if op == "module" { crate::update::module(c.p) } else { crate::update::core(c.p, ch, true) };
            match r {
                Ok(m) => Ok(ok(&format!("\"message\":{}", json_str(&m)))),
                Err(e) => Err(fail(&e, "500 Internal Server Error")),
            }
        }
        _ => Err(bad("bad op")),
    }
}

/// a=exitip: the core's exit address, looked up through the core (crate::exitip)
fn exitip(c: &Ctx) -> R {
    if !c.running() {
        // not a failure of the lookup: the panel asks right as the core stops or restarts
        return Ok(json("200 OK", "{\"ok\":false,\"running\":false,\"error\":\"核心未运行\"}".into()));
    }
    let port = c.ini.num("PROBE_PORT", 7894) as u16;
    match crate::exitip::lookup(port, &c.tok, Duration::from_secs(10), crate::exitip::PROVIDERS) {
        Ok(i) => Ok(json("200 OK", crate::exitip::to_json(&i, port))),
        Err(e) => {
            static LAST: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());
            // one line per new reason, not one per dashboard poll
            if let Ok(mut l) = LAST.lock() {
                if *l != e {
                    crate::util::log(c.p, "concordd", &format!("exitip: {e}"));
                    *l = e.clone();
                }
            }
            Err(fail_d("出口查询失败", &redact(&e, &c.tok), "502 Bad Gateway"))
        }
    }
}

fn logs(c: &Ctx) -> R {
    let f = match c.q("f").as_str() {
        "core" => c.p.run.join("concord.log"),
        "web" => c.p.run.join("web.log"),
        _ => c.p.svc.clone(),
    };
    let n = digits(&c.q("n"));
    let n: usize = if n.is_empty() { 300 } else { n.parse::<usize>().unwrap_or(2000).min(2000) };
    let t = read_text(&f).unwrap_or_default();
    let mut s = redact(&tail_lines(&t, n), &c.tok);
    while s.ends_with('\n') {
        s.pop();
    }
    Ok(text(s))
}

fn resources(p: &Paths) -> String {
    let mut items = Vec::new();
    for f in ["Country.mmdb", "GeoSite.dat", "GeoIP.dat", "geoip.metadb", "GeoLite2-ASN.mmdb", "ASN.mmdb"] {
        let path = p.run.join(f);
        if let Ok(m) = fs::metadata(&path) {
            items.push(format!("{{\"name\":\"{f}\",\"size\":{},\"mtime\":{}}}", m.len(), mtime(&path).unwrap_or(0)));
        }
    }
    format!("[{}]", items.join(","))
}

fn diag(c: &Ctx) -> R {
    c.post_only()?;
    // a report is a read: no state lock, so a slow probe never blocks start / stop / save; one
    // report at a time
    static DIAG: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let Ok(_g) = DIAG.try_lock() else { return Err(fail("诊断正在进行，请稍后再试", "409 Conflict")) };
    let _ = fs::remove_file(&c.p.diag_file);
    let o = run_service(c.p, &["diag"], false, Limit::Diag);
    if o.timed_out {
        return Err(timeout("诊断", Limit::Diag));
    }
    let t = read_text(&c.p.diag_file).unwrap_or_else(|| o.stdout.clone());
    let mut s = redact(&t, &c.tok);
    while s.ends_with('\n') {
        s.pop();
    }
    Ok(text(s))
}

/// eBPF capability diagnosis (`concordd ebpf probe --json`, ebpfprobe.rs): `{tc, lpm_v4, lpm_v6,
/// cgroup_sock, btf, kernel, ok, reasons[], conclusion, warnings[], items[], checks[], at}`. A read
/// (no state lock, GET or POST); run in a child with a cap, one at a time. `ok:false` is a normal
/// answer (200): the reasons are the content.
fn ebpf_probe(c: &Ctx) -> R {
    static PROBE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let Ok(_g) = PROBE.try_lock() else {
        return Err(fail("eBPF 诊断正在进行，请稍后再试", "409 Conflict"));
    };
    let o = run_ebpf(c.p, &["probe", "--json"], false, Limit::Quick);
    if o.timed_out {
        return Err(timeout("eBPF 诊断", Limit::Quick));
    }
    match crate::json::parse(o.stdout.trim()) {
        Ok(v) if v.get("ok").is_some() => Ok(json("200 OK", crate::json::compact(&v))),
        _ => {
            let why = o.stderr.trim();
            let d = if why.is_empty() { format!("退出码 {}", o.code) } else { why.to_string() };
            Err(fail_d("eBPF 诊断失败", &d, "500 Internal Server Error"))
        }
    }
}

/// a=ebpf_diag (GET): the core's eBPF preflight for the current settings, run by concordd
/// (`concord tools ebpf status --json`, docs/ebpf-config.md §11); `scope` = configured (default) /
/// all / local / shared; `raw=1` answers the report itself (snake_case fields as the core writes
/// them) instead of the readable text.
fn ebpf_diag(c: &Ctx) -> R {
    static DIAG: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let Ok(_g) = DIAG.try_lock() else {
        return Err(fail("eBPF 诊断正在进行，请稍后再试", "409 Conflict"));
    };
    let scope = qs(&c.req.query, "scope");
    let raw = qs(&c.req.query, "raw") == "1";
    match crate::ebpfdiag::run(c.p, &c.ini, &scope, raw) {
        Ok(crate::ebpfdiag::Diag::Raw(r)) => Ok(ok(&format!("\"report\":{r}"))),
        Ok(crate::ebpfdiag::Diag::Text(t)) => Ok(ok(&format!("\"text\":{}", json_str(&t)))),
        Err(e) => Err(fail_d("eBPF 诊断失败", &e, "500 Internal Server Error")),
    }
}

/// a=mode: GET the default / actual / core mode; POST `mode=rule|global|direct` saves the default
/// mode (run/mode.json) and brings the core to the actual mode (mode.rs). As NetProxy
/// `internal/host/mode.go::ApplyMode`: the saved default mode is kept when the runtime switch
/// fails (no rollback), and the answer says it was saved but not applied.
fn mode(c: &Ctx) -> R {
    use crate::mode::{self as m, State};
    let p = c.p;
    let body_mode = || {
        let q = qs(&c.req.query, "mode");
        if q.is_empty() {
            qs(c.body_text().trim(), "mode")
        } else {
            q
        }
    };
    let view = |st: &State| {
        let prof = m::profile_mode(&p.run);
        format!(
            "\"defaultMode\":{},\"actualMode\":{},\"available\":[\"rule\",\"global\",\"direct\"]",
            json_str(&m::default_mode_for(st, &prof)),
            json_str(&m::actual_for(st, &c.ini, &prof))
        )
    };
    if c.req.method != "POST" {
        let st = State::load(&p.run);
        let core = if c.running() { m::core_mode(p, &c.ini).unwrap_or_default() } else { String::new() };
        return Ok(ok(&format!("{},\"coreMode\":{}", view(&st), json_str(&core))));
    }
    let want = m::norm(&body_mode());
    if want.is_empty() {
        return Err(bad("mode 只能是 rule、global 或 direct"));
    }
    let _g = lock!(c);
    let mut st = State::load(&p.run);
    if st.saved != want {
        st.saved = want.clone();
        st.save(&p.run);
    }
    crate::util::log(p, "mode", &format!("默认模式已保存为 {want}"));
    let apply = || -> Result<(), String> {
        let last = c.apply_json();
        // the same success the Wi-Fi policy takes (wifipolicy.rs evaluate): OK or SAVED
        if last.contains("\"state\":\"OK\"") || last.contains("\"state\":\"SAVED\"") {
            Ok(())
        } else {
            Err(last)
        }
    };
    let st = State::load(&p.run);
    match m::switch(p, &c.ini, &apply) {
        Ok(sw) => {
            let how = match sw {
                m::Switched::Saved => "saved",
                m::Switched::Patched(_) => "patched",
                m::Switched::Reloaded(_) => "reloaded",
            };
            Ok(ok(&format!("{},\"persisted\":true,\"runtimeSynced\":{},\"how\":\"{how}\"", view(&st), how != "saved")))
        }
        Err(e) => Ok(json(
            "500 Internal Server Error",
            format!(
                "{{\"ok\":false,\"error\":{},\"detail\":{},{},\"persisted\":true,\"runtimeSynced\":false}}",
                json_str("默认模式已保存，但运行时同步失败"),
                json_str(&redact(&e, &c.tok)),
                view(&st)
            ),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn script_lines_ok_error_rejected() {
        let o = |out: &str, code: i32| Out { code, stdout: out.into(), stderr: String::new(), timed_out: false };
        let body = |r: R| -> (String, String) {
            let r = match r {
                Ok(r) | Err(r) => r,
            };
            (r.status.to_string(), String::from_utf8_lossy(&r.body).into_owned())
        };
        let (st, b) = body(script_result(&o("OK 已回滚到 12-29 09:00\n", 0), "回滚失败", ""));
        assert!(st.starts_with("200") && b.contains("\"message\":\"已回滚到 12-29 09:00\""), "{b}");
        let (st, b) = body(script_result(&o("REJECTED 核心没有接受这份修订\n", 2), "回滚失败", ""));
        assert!(st.starts_with("500") && b.contains("\"error\":\"核心没有接受这份修订\""), "{b}");
        let (_, b) = body(script_result(&o("", 1), "回滚失败", ""));
        assert!(b.contains("\"error\":\"回滚失败\""), "{b}");
    }

    #[test]
    fn query_values() {
        assert_eq!(qs("a=status&id=pa", "id"), "pa");
        assert_eq!(qs("ab=1&a=2", "a"), "2");
        assert_eq!(qs("name=%E6%96%B0+x", "name"), "新 x");
        assert_eq!(qs("a=1", "b"), "");
    }
}
