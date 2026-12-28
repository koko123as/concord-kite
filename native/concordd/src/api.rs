//! The panel API (GET/POST /cgi-bin/api?a=...), answered natively. Same contract as the shell CGI
//! of r8-fix29 (tests/api.sh holds its recorded answers): token / Host / Origin checks, status
//! codes, JSON shapes and messages. Reads are done here without starting any process; changes
//! that need the module's scripts (profiles.sh, concord.sh apply / start / stop, geo.sh,
//! upgrade.sh, ebpf.sh) still run them, under the state lock.
use std::fs;
use std::path::Path;
use std::time::Duration;

use crate::http::{percent_decode, Request, Response};
use crate::settings::{ini_set, Def, Ini};
use crate::util::{
    alive, cat, current_id, digits, json_str, kv_get, mtime, nonempty, read_text, redact, run_script, tail_lines,
    token, valid_id, Limit, Out, Paths, STATE_LOCK,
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
    /// profiles.sh ARGS (stdin optional); its error (last 3 lines, redacted) as a 400 answer
    fn profiles(&self, args: &[&str], stdin: Option<&[u8]>) -> Result<String, Response> {
        let l = match args.first().copied().unwrap_or("") {
            "add-url" | "update" | "set-url" | "put-script" => Limit::Download,
            "update-all" => Limit::UpdateAll,
            _ => Limit::Profile,
        };
        let o = run_script(self.p, "profiles.sh", args, Some(stdin.unwrap_or(b"")), true, l);
        let o = in_time(o, "配置操作", l)?;
        if o.code != 0 {
            let e = redact(&o.stderr, &self.tok);
            let e = tail_lines(&e, 3);
            let mut m: String = e.split('\n').map(|l| format!("{l} ")).collect();
            if e.is_empty() {
                m = format!("操作失败：{}", why(&o, &self.tok, 3));
            }
            return Err(bad(&m));
        }
        let mut s = o.stdout;
        while s.ends_with('\n') {
            s.pop();
        }
        Ok(s)
    }
    /// concord.sh apply -> "apply":{"state":..,"message":..}
    fn apply_json(&self) -> String {
        let o = run_script(self.p, "concord.sh", &["apply"], None, true, Limit::Apply);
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
    // the trigger every script this request runs logs (concord.sh / ebpf.sh state changes)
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
            "{{\"running\":{},\"pid\":{},\"version\":{},\"dataplane\":\"ebpf\",\"dataplaneActive\":{},\"ebpfIgnored\":{},\"controllerPort\":{},\"current\":{},\"currentName\":{},\"mode\":{},\"lastError\":{},\"dnsHijack\":{},\"watchdog\":{},\"updater\":{},\"fake6\":{},\"configAt\":{}}}",
            pid.is_some(),
            pid.unwrap_or(0),
            json_str(&ver),
            json_str(&dpa),
            json_str(&ign),
            c.ini.num("CONTROLLER_PORT", 9090),
            json_str(&cur),
            json_str(&name),
            json_str(&mode),
            json_str(&le),
            json_str(&c.ini.raw("DNS_HIJACK").unwrap_or("").to_string()),
            json_str(&wd),
            json_str(&up),
            crate::fake6::status_json(p, &c.ini),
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
    let o = run_script(c.p, "concord.sh", &[op.as_str()], None, true, l);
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
            // the stub-friendly path: ask concord.sh like the CGI did
            let s = run_script(c.p, "concord.sh", &["status"], None, true, Limit::Quick).stdout;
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
            format!("concord.sh {op} 失败（退出码 {}，没有输出）", o.code)
        } else {
            msg
        };
        Err(fail(&m, "500 Internal Server Error"))
    }
}

// ------------------------------------------------------------------ profiles
fn esc(s: &str) -> String {
    let j = json_str(s);
    j[1..j.len() - 1].to_string()
}

fn profile_ids(p: &Paths) -> Vec<String> {
    let mut ids: Vec<String> = Vec::new();
    for l in cat(&p.prof.join("order")).lines() {
        ids.push(l.to_string());
    }
    let mut dirs: Vec<String> = fs::read_dir(&p.prof)
        .map(|r| r.flatten().filter(|e| e.path().is_dir()).filter_map(|e| e.file_name().into_string().ok()).collect())
        .unwrap_or_default();
    dirs.sort();
    ids.extend(dirs);
    let mut seen = std::collections::HashSet::new();
    ids.into_iter().filter(|i| seen.insert(i.clone())).filter(|i| valid_id(i) && p.prof.join(i).is_dir()).collect()
}

fn profile_json(p: &Paths, id: &str, cur: &str) -> String {
    let d = p.prof.join(id);
    let meta = read_text(&d.join("meta")).unwrap_or_default();
    let m = |k: &str| kv_get(&meta, k).unwrap_or_default();
    let num = |s: String| {
        let d = digits(&s);
        let t = d.trim_start_matches('0');
        if t.is_empty() {
            "0".to_string()
        } else {
            t.to_string()
        }
    };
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
        let g = |k: &str| num(u.iter().find(|(x, _)| x == k).map(|(_, v)| v.clone()).unwrap_or_default());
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
        num(m("updated")),
        num(m("interval")),
        id == cur,
        nonempty(&d.join("config.yaml")),
        nr,
        sc,
        userinfo
    )
}

fn profiles_list(p: &Paths) -> String {
    let cur = current_id(p);
    let items: Vec<String> = profile_ids(p).iter().map(|id| profile_json(p, id, &cur)).collect();
    format!("[{}]\n", items.join(","))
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

/// proxy-group names of a profile (profiles.sh groups, the same line rules)
fn group_names(text: &str) -> Vec<String> {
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
            // sub(/[ \t]+#.*$/, ""): a comment after blanks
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

fn groups(c: &Ctx) -> R {
    c.need_id()?;
    let d = c.p.prof.join(&c.id);
    if !d.is_dir() {
        return Err(bad("配置不存在 "));
    }
    let meta = read_text(&d.join("meta")).unwrap_or_default();
    let src = if kv_get(&meta, "mode").as_deref() == Some("full") {
        d.join("config.yaml")
    } else {
        let pf = c.p.dir.join("profile.yaml");
        if read_text(&pf).map(|t| t.contains("__SUB_URL__")).unwrap_or(false) {
            pf
        } else {
            c.p.script("profile.default.yaml")
        }
    };
    let mut names = group_names(&read_text(&src).unwrap_or_default());
    names.push("DIRECT".into());
    names.push("REJECT".into());
    let items: Vec<String> = names.iter().map(|n| json_str(n)).collect();
    Ok(json("200 OK", format!("[{}]\n", items.join(","))))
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
    let mut res = String::new();
    if rs && c.running() {
        // core IPv6 + listener + ip6tables all change: full restart
        let o = run_script(c.p, "concord.sh", &["restart"], None, true, Limit::Start);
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
    if tp && c.running() {
        // ebpf.sh up takes the running data plane down first
        let o = run_script(c.p, "ebpf.sh", &["up"], None, true, Limit::Dataplane);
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
    if regen {
        extra.push(',');
        extra.push_str(&c.apply_json());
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
        items.push(format!(
            "{{\"p\":\"{pk}\",\"u\":{},\"s\":{}{n}}}",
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
/// fetchicon.sh with short time limits (through the core when it runs, then direct), kept in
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
            let o =
                run_script(c.p, "fetchicon.sh", &[u.as_str(), tmp.to_str().unwrap_or("")], None, false, Limit::Icon);
            let data = fs::read(&tmp).unwrap_or_default();
            let _ = fs::remove_file(&tmp);
            if o.code == 0 && !o.timed_out && crate::apk::image_type(&data).is_some() {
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
        let o =
            in_time(run_script(c.p, "concord.sh", &["rollback", &ts], None, true, Limit::Apply), "回滚", Limit::Apply)?;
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
    if st == "ERROR" && !m.is_empty() {
        // the script's own reason; its stderr (curl's message and the like) as detail
        let d = if o.stderr.trim().is_empty() { String::new() } else { why(o, tok, 2) };
        return Err(fail_d(&m, &d, "500 Internal Server Error"));
    }
    // no "OK/ERROR ..." line: the script died early (syntax error, missing tool, killed)
    Err(fail_d(dflt, &why(o, tok, 3), "500 Internal Server Error"))
}

fn geo_update(c: &Ctx) -> R {
    c.post_only()?;
    let _g = lock!(c);
    let o = run_script(c.p, "geo.sh", &["update", "force"], None, true, Limit::Download);
    crate::updater::wake();
    let o = in_time(o, "更新 Geo 数据", Limit::Download)?;
    script_result(&o, "更新 Geo 数据失败", &c.tok)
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
            // no state lock: a check changes nothing
            let o = run_script(c.p, "upgrade.sh", &["check", ch], None, false, Limit::Check);
            let o = in_time(o, "检查更新", Limit::Check)?;
            match check_json(&o.stdout) {
                Some(s) => Ok(json("200 OK", s)),
                None => {
                    // the script printed no answer: say why (its stderr / last output / exit code),
                    // in service.log too, so a device report can be read without the panel
                    let w = why(&o, &c.tok, 3);
                    crate::util::log(c.p, "concordd", &format!("upgrade.sh check: no answer: {w}"));
                    Err(fail_d("检查更新失败（upgrade.sh 没有给出结果）", &w, "502 Bad Gateway"))
                }
            }
        }
        "module" | "core" => {
            c.post_only()?;
            let _g = lock!(c);
            let ch = if ch.is_empty() { "auto" } else { &ch };
            let o = run_script(c.p, "upgrade.sh", &[op.as_str(), ch], None, true, Limit::Download);
            let o = in_time(o, if op == "module" { "升级模块" } else { "升级核心" }, Limit::Download)?;
            script_result(&o, if op == "module" { "升级模块失败" } else { "升级核心失败" }, &c.tok)
        }
        _ => Err(bad("bad op")),
    }
}

/// The JSON object upgrade.sh check printed, from its first line that opens one to the end of the
/// output, made valid: a raw newline / tab / control byte inside a string (a shell whose json_str
/// let one through, a multi-line `concord --version`) is escaped instead of failing the whole
/// check. None when there is no balanced object.
fn check_json(stdout: &str) -> Option<String> {
    let start = stdout
        .find("{\"module\"")
        .or_else(|| stdout.lines().find(|l| l.starts_with('{')).and_then(|l| stdout.find(l)))?;
    let mut o = String::new();
    let (mut ins, mut esc, mut depth) = (false, false, 0i32);
    for ch in stdout[start..].chars() {
        if ins {
            if esc {
                esc = false;
                o.push(ch);
            } else if ch == '\\' {
                esc = true;
                o.push(ch);
            } else if ch == '"' {
                ins = false;
                o.push(ch);
            } else if ch == '\n' {
                o.push_str("\\n");
            } else if ch == '\t' {
                o.push_str("\\t");
            } else if !ch.is_control() {
                o.push(ch);
            }
            continue;
        }
        match ch {
            '"' => ins = true,
            '{' | '[' => depth += 1,
            '}' | ']' => depth -= 1,
            c if c.is_whitespace() => continue,
            _ => {}
        }
        o.push(ch);
        if depth == 0 {
            return Some(o);
        }
        if depth < 0 {
            return None;
        }
    }
    None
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
    let o = run_script(c.p, "concord.sh", &["diag"], None, false, Limit::Diag);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_answer_is_made_valid() {
        let good = "{\"module\":{\"installed\":\"a\"},\"core\":{\"error\":\"x\",\"detail\":\"y\"}}\n";
        assert_eq!(check_json(good).unwrap(), good.trim_end());
        // a raw newline / tab inside a string (older mksh json_str, multi-line --version)
        let raw =
            "noise\n{\"module\":{\"installed\":\"v1\nbuilt x\"},\n\"core\":{\"error\":\"e\",\"detail\":\"a\tb\"}}\n";
        assert_eq!(
            check_json(raw).unwrap(),
            "{\"module\":{\"installed\":\"v1\\nbuilt x\"},\"core\":{\"error\":\"e\",\"detail\":\"a\\tb\"}}"
        );
        assert!(check_json("ERROR x\n").is_none());
        assert!(check_json("{\"module\":{\"installed\":\"cut").is_none());
    }

    #[test]
    fn query_values() {
        assert_eq!(qs("a=status&id=pa", "id"), "pa");
        assert_eq!(qs("ab=1&a=2", "a"), "2");
        assert_eq!(qs("name=%E6%96%B0+x", "name"), "新 x");
        assert_eq!(qs("a=1", "b"), "");
    }

    #[test]
    fn groups_like_profiles_sh() {
        let y = "proxies:\n  - {name: n1}\nproxy-groups:\n  - name: PROXY\n    type: select\n  - {name: \"A B\", type: url-test}\n  - {name: 'C', type: select}\n  - name: D # note\nrules:\n  - name: X\n";
        assert_eq!(group_names(y), vec!["PROXY", "A B", "C", "D"]);
    }
}
