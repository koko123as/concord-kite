//! `concordd web` / `concordd service` (and the daemon's guard) against golden output recorded
//! from the old scripts/web.sh / concord.sh / action.sh: stdout, stderr, exit code, the
//! service.log lines, the data plane / core calls and the controller requests of every case, with
//! pids, times, ports and the temp dir normalized. The core is a fake (python: TProxy listener +
//! controller). UPDATE_GOLDEN=1 rewrites tests/service/golden.txt from the current binary (the
//! old scripts it was recorded from are gone). (Was tests/service.sh.)
mod common;
use common::*;
use std::path::PathBuf;
use std::process::Command;

const CORE_PY: &str = r#"import http.server, os, socket, sys
tp, cp, t = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
l = socket.socket(); l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); l.bind(("127.0.0.1", tp)); l.listen()
def pop():
    q = os.path.join(t, "ctl.queue")
    try: w = open(q).read().split()
    except OSError: w = []
    open(q, "w").write(" ".join(w[1:]))
    return w[0] if w else "204"
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_PUT(self):
        n = int(self.headers.get("Content-Length") or 0); body = self.rfile.read(n).decode()
        with open(os.path.join(t, "ctl.log"), "a") as f: f.write("PUT %s auth=%s %s\n" % (self.path, self.headers.get("Authorization"), body))
        m = pop()
        if m == "drop": self.close_connection = True; self.connection.close(); return
        if m.startswith("400"):
            out = b'{"message":"DNS nameserver bad: x"}' if m == "400dns" else b'{"message":"proxy group G: unknown proxy X"}'
            self.send_response(400); self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out); return
        self.send_response(int(m)); self.send_header("Content-Length", "0"); self.end_headers()
http.server.ThreadingHTTPServer(("127.0.0.1", cp), H).serve_forever()
"#;

struct S {
    t: Tmp,
    d: PathBuf,
    ports: [u16; 4],
    env: Vec<(String, String)>,
    result: String,
}

impl S {
    fn cmd(&self, prog: impl AsRef<std::ffi::OsStr>) -> Command {
        let mut c = Command::new(prog);
        c.env_remove("CONCORD_LOCKED").env_remove("CONCORD_CALLER").env_remove("CONCORD_NO_SUPERVISE");
        for (k, v) in &self.env {
            c.env(k, v);
        }
        c
    }
    fn setenv(&mut self, k: &str, v: Option<&str>) {
        self.env.retain(|(a, _)| a != k);
        if let Some(v) = v {
            self.env.push((k.into(), v.into()));
        }
    }
    fn bin(&self) -> PathBuf {
        self.d.join("bin/concordd")
    }
    fn web(&self, args: &[&str]) -> Out {
        run(self.cmd(self.bin()).arg("web").args(args))
    }
    fn svc(&self, args: &[&str]) -> Out {
        run(self.cmd(self.bin()).arg("service").args(args))
    }
    fn action(&self) -> Out {
        run(self.cmd(self.bin()).args(["service", "action"]).env("CONCORD_CALLER", "action.sh"))
    }
    fn ini(&self, k: &str, v: &str) {
        sed_key(&self.d.join("settings.ini"), k, v);
    }
    fn core_up(&self) -> bool {
        proc_alive(read(self.d.join("run/concord.pid")).trim())
    }
    /// normalize: temp dir, ports, pids, times, the program's name in usage lines
    fn norm(&self, s: &str) -> String {
        let [wp, tp, dp, cp] = self.ports;
        let tok = read(self.d.join("token")).replace('\n', "");
        let tok = if tok.is_empty() { "NOTOKEN".to_string() } else { tok };
        let r = |p: &str| Regex::new(p).unwrap();
        let rules_all = [(r(r"pid [0-9]+"), "pid <N>")];
        let mut out = String::new();
        for line in s.lines() {
            let mut l = rules_all[0].0.replace_all(line, rules_all[0].1).into_owned();
            l = l.replacen(&self.t.s(), "<T>", usize::MAX);
            l = r(&format!(r":{wp}\b")).replace(&l, ":<WEB>").into_owned();
            l = l.replacen(&format!("port {wp} "), "port <WEB> ", 1);
            l = r(&format!(r"\b{tp}\b")).replace(&l, "<TP>").into_owned();
            l = r(&format!(r"\b{dp}\b")).replace(&l, "<DNS>").into_owned();
            l = r(&format!(r"\b{cp}\b")).replace(&l, "<CTL>").into_owned();
            l = l.replacen("] concord.sh ", "] <svc> ", 1);
            l = l.replacen("] concordd service ", "] <svc> ", 1);
            l = r(r"; parents: .*").replace(&l, "; parents: <p>").into_owned();
            l = r(r"^usage: [^ ]*concord\.sh ").replace(&l, "usage: <svc> ").into_owned();
            l = r(r"^usage: concordd service ").replace(&l, "usage: <svc> ").into_owned();
            l = r(r"\(password: .*\)$").replace(&l, "(password: <token command>)").into_owned();
            l = r(r"\(sign in: .*\)$").replace(&l, "(sign in: <panel command>)").into_owned();
            l = r(r"^Panel: http://127\.0\.0\.1:[^ ]*/ ").replace(&l, "Panel: <url> ").into_owned();
            l = l.replace(&tok, "<tok>");
            l = r(r"revision [0-9]{6,}").replace(&l, "revision <ts>").into_owned();
            l = r(r" rollback [0-9]{6,}: by ").replace(&l, " rollback <ts>: by ").into_owned();
            l = r(r#""ts":[0-9]*"#).replace_all(&l, "\"ts\":<ts>").into_owned();
            l = r(r"已回滚到 [0-9-]* [0-9:]*（").replace(&l, "已回滚到 <when>（").into_owned();
            l = r(r"^== .* version=.*").replace(&l, "== <date> <version>").into_owned();
            l = r(r"^\[[0-9-]* [0-9:]*\]").replace(&l, "[<time>]").into_owned();
            l = r(r"^usage: web\.sh ").replace(&l, "usage: <web> ").into_owned();
            l = r(r"^usage: concordd web ").replace(&l, "usage: <web> ").into_owned();
            out.push_str(&l);
            out.push('\n');
        }
        out
    }
    /// case NAME: run it, record stdout / stderr / exit code / new service.log lines, the calls
    fn case(&mut self, name: &str, f: impl FnOnce(&S) -> Out) {
        let log = self.d.join("run/service.log");
        let l0 = read(&log).lines().count();
        let o = f(self);
        let mut r = format!("== {name} (exit {})\n", o.rc);
        for l in self.norm(&o.out).lines() {
            r.push_str(&format!("out: {l}\n"));
        }
        for l in self.norm(&o.err).lines() {
            r.push_str(&format!("err: {l}\n"));
        }
        if log.is_file() {
            let new: String =
                read(&log).lines().skip(l0).filter(|l| !l.contains("] concordd: ")).map(|l| format!("{l}\n")).collect();
            for l in self.norm(&new).lines() {
                r.push_str(&format!("log: {l}\n"));
            }
        }
        for (f, tag) in [("calls", "call"), ("ctl.log", "ctl")] {
            let p = self.t.join(f);
            if p.is_file() {
                for l in self.norm(&read(&p)).lines() {
                    r.push_str(&format!("{tag}: {l}\n"));
                }
            }
            rm(&p);
        }
        self.result.push_str(&r);
    }
}

struct WebStop(PathBuf, PathBuf);
impl Drop for WebStop {
    fn drop(&mut self) {
        let _ = Command::new(&self.0).args(["web", "stop"]).env("CONCORD_DIR", &self.1).output();
    }
}

fn listen_tcp(port: u16) -> Bg {
    Bg::spawn(Command::new("python3").arg("-c").arg("import socket,sys,time; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((\"127.0.0.1\", int(sys.argv[1]))); s.listen(); time.sleep(600)").arg(port.to_string()))
}

fn curl_code(url: &str) -> String {
    run(Command::new("curl").args(["-s", "-o", "/dev/null", "-w", "%{http_code}", url])).out
}

#[test]
fn service() {
    need(&["python3", "curl"]);
    let mut c = Checks::new("service");
    let t = Tmp::new("service");
    let d = t.join("data");
    let ps = free_ports(4);
    let ports = [ps[0], ps[1], ps[2], ps[3]];
    let [wp, tp, dp, cp] = ports;
    for s in ["run", "bin", "scripts", "profiles", "override", "lib"] {
        mkdirs(d.join(s));
    }
    mkdirs(t.join("fbin"));
    mkdirs(t.join("modules/concord_tproxy"));
    let repo = repo();
    let ini = d.join("settings.ini");
    copy(repo.join("files/settings.ini"), &ini);
    // no automatic Geo update (no network here); the panel / supervisor only where a case asks
    for (k, v) in [
        ("WEB_PORT", wp.to_string()),
        ("TPROXY_PORT", tp.to_string()),
        ("DNS_PORT", dp.to_string()),
        ("CONTROLLER_PORT", cp.to_string()),
        ("GEO_AUTO_UPDATE", "0".into()),
        ("WEB_AUTO_START", "0".into()),
        ("WATCHDOG", "0".into()),
    ] {
        sed_key(&ini, k, &v);
    }
    copy(repo.join("files/scripts/settings.def"), d.join("scripts/settings.def"));
    copy(repo.join("files/profile.yaml"), d.join("profile.yaml"));
    copy(repo.join("files/scripts/profile.default.yaml"), d.join("scripts/profile.default.yaml"));
    write(d.join("override/options"), "LOG_LEVEL=\nIPV6=0\nSNIFFER=1\n");
    write(d.join("token"), "tok0123456789abcdef0123456789abc\n");
    chmod(d.join("token"), 0o600);
    write(t.join("modules/concord_tproxy/module.prop"), "id=concord_tproxy\nversion=r8-fixTEST\nversionCode=99\n");
    // the old scripts talked to the controller through the bundled curl
    symlink(which("curl").unwrap(), d.join("bin/curl"));
    let ts = t.s();
    // the data plane: a stub that records its calls (ebpf.fail: "up" fails); `concordd service`
    // runs it through CONCORDD_EBPF_CMD; its "ebpf.sh" label keeps the golden recorded from the
    // old scripts
    write_exec(
        d.join("scripts/ebpf.sh"),
        &format!(
            "#!/bin/sh\necho \"ebpf.sh $1 caller=${{CONCORD_CALLER:-}} locked=${{CONCORD_LOCKED:+yes}}\" >> \"{ts}/calls\"\ncase \"$1\" in\n  up) [ -f \"{ts}/ebpf.fail\" ] && {{ echo \"eBPF refused\"; exit 1; }} ;;\n  status) echo \"eBPF data plane: active (stub)\" ;;\n  diag) echo \"noise\"; echo \"== ip -4 rule\"; echo \"rule line\" ;;\nesac\nexit 0\n"
        ),
    );
    // bin/gidrun: passes the self test, runs the core as is
    write_exec(d.join("bin/gidrun"), "#!/bin/sh\n[ \"$1\" = /system/bin/true ] && exit 0\nexec \"$@\"\n");
    // the core (run through the loader): a TProxy listener and a controller whose PUT /configs
    // answers come from ctl.queue (204 | 400 | 400dns | 500 | drop; 204 when empty); core.exit:
    // dies at once, core.reject: rejects the profile once
    write(t.join("core.py"), CORE_PY);
    write_exec(
        d.join("lib/ld-musl-aarch64.so.1"),
        &format!(
            "#!/bin/sh\necho \"core $*\" >> \"{ts}/calls\"\n[ -f \"{ts}/core.exit\" ] && {{ echo \"fatal: boom\"; exit 1; }}\n[ -f \"{ts}/core.reject\" ] && {{ rm -f \"{ts}/core.reject\"; echo 'level=error msg=\"config apply failed: proxy X: bad\"'; sleep 0.5; exit 1; }}\nexec python3 \"{ts}/core.py\" {tp} {cp} \"{ts}\" concord-fake-core\n"
        ),
    );
    write_exec(
        t.join("fbin/am"),
        &format!(
            "#!/bin/sh\necho \"am $*\" | sed \"s/token=.*/token=<t>/\" >> \"{ts}/calls\"\n[ -f \"{ts}/am.ok\" ]\n"
        ),
    );
    copy(concordd(), d.join("bin/concordd"));
    chmod(d.join("bin/concordd"), 0o755);
    let _stop = WebStop(d.join("bin/concordd"), d.clone());
    let path = format!("{}:{}", t.join("fbin").display(), std::env::var("PATH").unwrap_or_default());
    // the daemon serves the panel only here: no supervisor, no timers
    let env: Vec<(String, String)> = vec![
        ("CONCORD_NO_SUPERVISE".into(), "1".into()),
        ("CONCORDD_EBPF_CMD".into(), d.join("scripts/ebpf.sh").display().to_string()),
        ("TZ".into(), "UTC0".into()),
        ("CONCORD_DIR".into(), d.display().to_string()),
        ("DIR".into(), d.display().to_string()),
        ("CONCORD_DIAG_FILE".into(), t.join("diag.txt").display().to_string()),
        ("PATH".into(), path),
        ("CONCORD_MODULE_PROP".into(), t.join("modules/concord_tproxy/module.prop").display().to_string()),
    ];
    let mut s = S { t, d: d.clone(), ports, env, result: String::new() };
    let tp_ = |n: &str| s.t.join(n);
    let (calls, ctlq, diag, amok, ebpf_fail, core_exit, core_reject) = (
        tp_("calls"),
        tp_("ctl.queue"),
        tp_("diag.txt"),
        tp_("am.ok"),
        tp_("ebpf.fail"),
        tp_("core.exit"),
        tp_("core.reject"),
    );
    let _ = calls;
    let web_url = format!("http://127.0.0.1:{wp}/");

    // ---- web
    s.case("web status (stopped)", |s| s.web(&["status"]));
    rm(d.join("token"));
    s.case("web start (no token yet)", |s| s.web(&["start"]));
    c.check(
        !read(d.join("token")).is_empty() && mode(d.join("token")) == "600",
        "web start: token created, 0600",
        format!("token mode {}", mode(d.join("token"))),
    );
    c.check(
        std::fs::metadata(d.join("token")).map(|m| m.len()).unwrap_or(0) == 32,
        "web start: 32-character token",
        read(d.join("token")),
    );
    c.check(curl_code(&web_url) != "000", "web start: panel answers", "panel does not answer");
    s.case("web start (running)", |s| s.web(&["start"]));
    s.case("web status (running)", |s| s.web(&["status"]));
    s.case("web restart", |s| s.web(&["restart"]));
    s.case("web stop", |s| s.web(&["stop"]));
    c.check(!exists(d.join("run/concordd.pid")), "web stop: pid file removed", "pid file left");
    let answers = run(Command::new("curl").args(["-s", "-o", "/dev/null", &web_url])).rc == 0;
    c.check(!answers, "web stop: panel gone", "panel still answers");
    s.case("web stop (stopped)", |s| s.web(&["stop"]));
    let lst = listen_tcp(wp);
    sleep(0.5);
    s.case("web start (port in use)", |s| s.web(&["start"]));
    drop(lst);
    sleep(0.3);
    s.case("web bad command", |s| s.web(&["nope"]));

    // ---- service (was concord.sh)
    s.case("service status (stopped)", |s| s.svc(&["status"]));
    s.case("service token", |s| s.svc(&["token"]));
    s.case("service bad command", |s| s.svc(&["nope"]));
    s.case("service revisions (none)", |s| s.svc(&["revisions"]));
    s.case("service apply (core stopped)", |s| s.svc(&["apply"]));
    c.check(
        std::fs::metadata(d.join("run/profile.gen.yaml")).map(|m| m.len() > 0).unwrap_or(false),
        "apply: profile generated",
        "no profile.gen.yaml",
    );
    s.setenv("CONCORD_CALLER", Some("test"));
    s.case("service reload (core stopped)", |s| s.svc(&["reload"]));
    s.setenv("CONCORD_CALLER", None);
    s.case("service rollback (bad revision)", |s| s.svc(&["rollback", "x1"]));
    s.case("service rollback (missing)", |s| s.svc(&["rollback", "123"]));
    s.case("service start", |s| s.svc(&["start"]));
    c.check(s.core_up(), "start: core running", "no core");
    s.case("service status (running)", |s| s.svc(&["status"]));
    s.case("service start (already running)", |s| s.svc(&["start"]));
    s.case("service apply (hot reload)", |s| s.svc(&["apply"]));
    write(&ctlq, "400\n");
    s.case("service apply (rejected)", |s| s.svc(&["apply"]));
    let le = d.join("run/last_error");
    s.case("last_error after the rejection", |_| run(Command::new("cat").arg(&le)));
    s.ini("SUB_DNS", "1");
    write(&ctlq, "400dns\n");
    s.case("service apply (DNS rejected, built-in DNS)", |s| s.svc(&["apply"]));
    s.ini("SUB_DNS", "0");
    s.case("service reload (running)", |s| s.svc(&["reload"]));
    write(&ctlq, "500\n");
    s.case("service reload (controller error)", |s| s.svc(&["reload"]));
    let mut revs: Vec<u64> = std::fs::read_dir(d.join("revisions"))
        .unwrap()
        .flatten()
        .filter_map(|e| e.file_name().to_string_lossy().strip_suffix(".yaml").and_then(|n| n.parse().ok()))
        .collect();
    revs.sort();
    let rev = revs.first().map(|r| r.to_string()).unwrap_or_default();
    s.case("service rollback", |s| s.svc(&["rollback", &rev]));
    write(&ctlq, "400\n");
    s.case("service rollback (rejected)", |s| s.svc(&["rollback", &rev]));
    s.case("service revisions", |s| s.svc(&["revisions"]));
    write(&ctlq, "drop\n");
    s.case("service apply (controller does not answer: restart)", |s| s.svc(&["apply"]));
    c.check(s.core_up(), "apply without an answer: core restarted", "no core");
    s.case("service panel (no browser)", |s| s.svc(&["panel"]));
    write(&amok, "");
    s.case("service panel", |s| s.svc(&["panel"]));
    s.web(&["stop"]);
    s.case("service web status", |s| s.svc(&["web", "status"]));
    let heads =
        Regex::new(r"^(-- |== |running|stopped|panel|current|legacy|last error|fake v6|core tcp6|rule line|eBPF)")
            .unwrap();
    s.case("service diag (report headings)", |s| {
        let o = run(s.cmd(s.bin()).args(["service", "diag"]));
        let out: String = o.out.lines().filter(|l| heads.is_match(l)).map(|l| format!("{l}\n")).collect();
        // (the old case piped through grep: the exit status is grep's, stderr is the test's)
        Out { rc: if out.is_empty() { 1 } else { 0 }, out, err: o.err }
    });
    c.check(
        std::fs::metadata(&diag).map(|m| m.len() > 0).unwrap_or(false),
        "diag: report file written",
        "no report file",
    );
    s.case("service restart", |s| s.svc(&["restart"]));
    s.case("service stop", |s| s.svc(&["stop"]));
    c.check(!s.core_up(), "stop: core gone", "core still running");
    s.case("service stop (stopped)", |s| s.svc(&["stop"]));
    let prof = d.join("profile.yaml");
    let keep = std::fs::read(&prof).unwrap();
    write(&prof, "proxies: [\n");
    s.case("service start (profile error)", |s| s.svc(&["start"]));
    write(&prof, keep);
    write(&core_exit, "");
    s.case("service start (core exits)", |s| s.svc(&["start"]));
    rm(&core_exit);
    write(&core_reject, "");
    s.case("service start (core rejects: last good profile)", |s| s.svc(&["start"]));
    s.svc(&["stop"]);
    rm(s.t.join("calls"));
    let lst = Bg::spawn(Command::new("python3").arg("-c").arg("import socket,sys,time; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((\"127.0.0.1\", int(sys.argv[1]))); time.sleep(600)").arg(dp.to_string()));
    sleep(0.5);
    s.case("service start (DNS port in use)", |s| s.svc(&["start"]));
    drop(lst);
    sleep(0.3);
    write(&ebpf_fail, "");
    s.case("service start (data plane refused)", |s| s.svc(&["start"]));
    rm(&ebpf_fail);
    s.case("action (start)", |s| s.action());
    s.case("action (stop)", |s| s.action());
    // supervised by the daemon (WATCHDOG=1): the core is started and stopped through it
    s.setenv("CONCORD_NO_SUPERVISE", None);
    s.ini("WATCHDOG", "1");
    s.ini("WEB_AUTO_START", "1");
    s.case("service start (supervised)", |s| s.svc(&["start"]));
    s.case("service stop (supervised)", |s| s.svc(&["stop"]));
    s.web(&["stop"]);
    s.setenv("CONCORD_NO_SUPERVISE", Some("1"));
    s.ini("WATCHDOG", "0");
    s.ini("WEB_AUTO_START", "0");

    // ---- golden
    let gold = repo.join("tests/service/golden.txt");
    let result = s.result.clone();
    golden(
        &mut c,
        &gold,
        &result,
        "output matches the golden recorded from the old scripts",
        "output differs from the golden:",
    );

    // ---- guard (new: nothing to record)
    s.web(&["start"]);
    let pidf = d.join("run/concordd.pid");
    let s1 = read(&pidf).trim().to_string();
    let g = read(d.join("run/concordd.guard.pid")).trim().to_string();
    c.check(proc_alive(&g), format!("guard running (pid {g})"), "no guard process");
    kill(&s1, "9");
    let mut s2 = String::new();
    for _ in 0..50 {
        s2 = read(&pidf).trim().to_string();
        if !s2.is_empty()
            && s2 != s1
            && proc_alive(&s2)
            && run(Command::new("curl").args(["-s", "-o", "/dev/null", &web_url])).rc == 0
        {
            break;
        }
        sleep(0.1);
    }
    c.check(
        !s2.is_empty() && s2 != s1,
        format!("serve killed (SIGKILL): the guard started it again ({s1} -> {s2})"),
        "serve not restarted after SIGKILL",
    );
    c.has(
        &d.join("run/service.log"),
        &format!("serve (pid {s1}) died (signal 9); restarting in 1 s"),
        "guard: the crash is logged",
    );
    s.web(&["stop"]);
    sleep(1.5);
    c.check(!proc_alive(&g), "web stop ends the guard", "guard still running after web stop");
    c.check(
        !(pidf.is_file() && proc_alive(read(&pidf).trim())),
        "web stop: serve not restarted",
        "serve restarted after web stop",
    );
    // the guard waits before a restart; a start meanwhile wakes it instead of starting a second
    // guard
    s.web(&["start"]);
    let g = read(d.join("run/concordd.guard.pid")).trim().to_string();
    let s1 = read(&pidf).trim().to_string();
    kill(&s1, "9");
    sleep(0.2);
    let s2 = read(&pidf).trim().to_string();
    if !s2.is_empty() {
        kill(&s2, "9");
    }
    sleep(0.2);
    c.check(s.web(&["start"]).rc == 0, "start while the guard waits (2 s back-off)", "");
    let guards = run(Command::new("pgrep").arg("-fc").arg(format!("{} guard", d.join("bin/concordd").display()))).out;
    c.check(
        read(d.join("run/concordd.guard.pid")).trim() == g && guards.trim() == "1",
        "one guard only",
        format!("guards: {guards}"),
    );
    s.web(&["stop"]);
    c.done();
}
