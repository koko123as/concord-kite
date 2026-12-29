//! `concordd web` / `concordd service` (and how the daemon runs: own session, no watcher) against golden output recorded
//! from the old scripts/web.sh / concord.sh / action.sh: stdout, stderr, exit code, the
//! service.log lines, the data plane / core calls and the controller requests of every case, with
//! pids, times, ports and the temp dir normalized. The core is a fake (concord-stub roles
//! core-loader / concord-fake-core: TProxy listener + controller). UPDATE_GOLDEN=1 rewrites tests/service/golden.txt from the current binary (the
//! old scripts it was recorded from are gone). (Was tests/service.sh.)
mod common;
use common::*;
use std::path::PathBuf;
use std::process::Command;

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
            // a profile's size as if the temp dir were <T>: the generated profile's ebpf: section
            // names files under the data directory
            if let Some(m) = r(r#""size":([0-9]+)"#).captures(&l) {
                let k = read(self.d.join("run/profile.gen.yaml")).matches(&self.t.s()).count();
                let n: usize = m[1].parse().unwrap_or(0);
                let n = n.saturating_sub(k * (self.t.s().len() - "<T>".len()));
                l = l.replacen(&m[0], &format!("\"size\":{n}"), 1);
            }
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

/// Another program's listener on the port (held by this process until dropped).
fn listen_tcp(port: u16) -> std::net::TcpListener {
    std::net::TcpListener::bind(("127.0.0.1", port)).unwrap_or_else(|e| panic!("bind {port}: {e}"))
}

fn curl_code(url: &str) -> String {
    run(Command::new("curl").args(["-s", "-o", "/dev/null", "-w", "%{http_code}", url])).out
}

#[test]
fn service() {
    need(&["curl"]);
    let mut c = Checks::new("service");
    let t = Tmp::new("service");
    let d = t.join("data");
    let ps = free_ports(4);
    let ports = [ps[0], ps[1], ps[2], ps[3]];
    let [wp, tp, dp, cp] = ports;
    for s in ["run", "bin", "scripts", "profiles", "override"] {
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
    stub_with(d.join("scripts/ebpf.sh"), "service-ebpf", &[("STUB_DIR", &ts)]);
    // bin/gidrun: passes the self test, runs the core as is
    stub_with(d.join("bin/gidrun"), "gidrun", &[]);
    // the core: a TProxy listener and a controller whose PUT /configs answers come from
    // ctl.queue (204 | 400 | 400dns | 500 | drop; 204 when empty); core.exit: dies at once,
    // core.reject: rejects the profile once (concord-stub roles core-loader / concord-fake-core).
    // `concordd service` and the daemon's supervisor (the supervised case) both run the static
    // core directly (bin/concord)
    let core_cfg = [
        ("STUB_DIR", ts.as_str()),
        ("STUB_CORE", "controller"),
        ("STUB_TP", &tp.to_string()),
        ("STUB_CP", &cp.to_string()),
    ];
    stub_with(d.join("bin/concord"), "core-loader", &core_cfg);
    stub_with(t.join("fbin/am"), "am", &[("STUB_DIR", &ts)]);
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
    let lst = std::net::UdpSocket::bind(("127.0.0.1", dp)).unwrap();
    sleep(0.5);
    s.case("service start (DNS port in use)", |s| s.svc(&["start"]));
    drop(lst);
    sleep(0.3);
    write(&ebpf_fail, "");
    s.case("service start (data plane refused)", |s| s.svc(&["start"]));
    rm(&ebpf_fail);
    // eBPF capability preflight (ebpfprobe.rs) with a saved probe instead of the kernel: missing
    // required capabilities stop the start before the core runs, with the reason in service.log,
    // run/last_error and run/ebpf.probe.json; nothing falls back. Outside the golden transcript.
    let chk =
        |n: &str, ok: bool| format!("{{\"name\":\"{n}\",\"ok\":{ok},\"critical\":false,\"detail\":\"{n} detail\"}}");
    let probe = |lpm6: bool| {
        let cs: Vec<String> = [
            ("kernel", true),
            ("root", true),
            ("tc_prog", true),
            ("clsact_lo", true),
            ("lpm_v4", true),
            ("lpm_v6", lpm6),
            ("btf", false),
            ("cgroup_sock", true),
        ]
        .iter()
        .map(|(n, ok)| chk(n, *ok))
        .collect();
        format!("{{\"ok\":true,\"checks\":[{}]}}", cs.join(","))
    };
    let le = d.join("run/last_error");
    let le_keep = std::fs::read(&le).ok();
    let pf = s.t.join("probe.json");
    write(&pf, probe(false));
    s.setenv("CONCORD_EBPF_PROBE_FILE", Some(&pf.display().to_string()));
    let l0 = read(d.join("run/service.log")).lines().count();
    let o = s.svc(&["start"]);
    let new_log: String = read(d.join("run/service.log")).lines().skip(l0).collect::<Vec<_>>().join("\n");
    c.check(
        o.rc != 0 && !s.core_up(),
        "preflight: start refused, no core",
        format!("preflight: rc {} core {}", o.rc, s.core_up()),
    );
    c.check(
        new_log.contains("ERROR: eBPF 能力不足，模块不启动（不会自动降级）：IPv6 直连表（LPM trie）：lpm_v6 detail"),
        "preflight: reason in service.log",
        format!("preflight: log {new_log}"),
    );
    c.check(
        read(d.join("run/last_error")).contains("eBPF 能力不足") && !new_log.contains("core started"),
        "preflight: reason in run/last_error, core never started",
        format!("preflight: last_error {}", read(d.join("run/last_error"))),
    );
    let pj = read(d.join("run/ebpf.probe.json"));
    c.check(
        pj.contains("\"lpm_v6\":false") && pj.contains("\"ok\":false") && pj.contains("\"checks\":["),
        "preflight: run/ebpf.probe.json written",
        format!("preflight: probe file {pj}"),
    );
    write(&pf, probe(true));
    let l0 = read(d.join("run/service.log")).lines().count();
    let o = s.svc(&["start"]);
    let new_log: String = read(d.join("run/service.log")).lines().skip(l0).collect::<Vec<_>>().join("\n");
    c.check(
        o.rc == 0 && s.core_up(),
        "preflight passed: core started",
        format!("preflight passed: rc {} {}", o.rc, o.both()),
    );
    c.check(
        new_log.contains("eBPF 能力预检通过，注意：BTF：btf detail")
            && read(d.join("run/ebpf.probe.json")).contains("\"ok\":true"),
        "preflight passed: warning logged, report saved",
        format!("preflight passed: log {new_log}"),
    );
    // a hot reload the core took but its eBPF data plane did not (F1-1): GET /ebpf before the
    // PUT runs, after it reports the error -> no "已热重载", ERROR with the reason, exit 1, the
    // reason in run/last_error; a data plane that keeps running after the reload stays OK.
    // Outside the golden transcript.
    s.setenv("CONCORD_EBPF_RELOAD_WAIT", Some("1"));
    s.setenv("CONCORD_EBPF_WAIT", Some("2"));
    let ej = s.t.join("ebpf.json");
    let ea = s.t.join("ebpf.after.json");
    write(&ej, r#"{"running":true,"generation":1,"last_error":null}"#);
    write(&ea, r#"{"running":false,"generation":2,"last_error":"cgroup socket plane: kernel 5.4 < 5.7"}"#);
    let o = s.svc(&["apply"]);
    c.check(
        o.rc == 1
            && !o.out.contains("已热重载")
            && o.out.contains("ERROR 核心已接受配置，但 eBPF 数据面没有接受：cgroup socket plane: kernel 5.4 < 5.7"),
        "apply: data plane error after the hot reload is reported, not 已热重载",
        format!("apply (data plane refused): rc {} {}", o.rc, o.both()),
    );
    c.check(
        read(d.join("run/last_error")).contains("eBPF 数据面：cgroup socket plane"),
        "apply: data plane error in run/last_error",
        format!("apply (data plane refused): last_error {}", read(d.join("run/last_error"))),
    );
    write(&ej, r#"{"running":true,"generation":2,"last_error":null}"#);
    let o = s.svc(&["apply"]);
    c.check(
        o.rc == 0 && o.out.contains("OK 已热重载"),
        "apply: data plane still running after the hot reload: OK",
        format!("apply (data plane ok): rc {} {}", o.rc, o.both()),
    );
    write(&ea, r#"{"running":false,"generation":3,"last_error":"restart failed"}"#);
    let o = s.svc(&["reload"]);
    c.check(
        o.rc == 1 && o.out.contains("eBPF 数据面没有接受：restart failed"),
        "reload: data plane error after the hot reload is reported",
        format!("reload (data plane refused): rc {} {}", o.rc, o.both()),
    );
    rm(&ej);
    rm(&ea);
    // a controller error other than 401 (F1-2): REJECTED with the code, the running profile and
    // core kept (no restart)
    let pid0 = read(d.join("run/concord.pid"));
    write(&ctlq, "500\n");
    let o = s.svc(&["apply"]);
    c.check(
        o.rc == 2 && o.out.contains("REJECTED HTTP 500") && read(d.join("run/concord.pid")) == pid0 && s.core_up(),
        "apply: controller 500 is REJECTED, core not restarted",
        format!("apply (controller 500): rc {} {}", o.rc, o.both()),
    );
    // DNS rejected and the built-in DNS rejected too (F1-3): the second try's REJECTED status
    s.ini("SUB_DNS", "1");
    write(&ctlq, "400dns 400\n");
    let o = s.svc(&["apply"]);
    c.check(
        o.rc == 2 && o.out.contains("REJECTED") && !o.out.contains("OK"),
        "apply: built-in DNS rejected too: exit 2",
        format!("apply (DNS retry rejected): rc {} {}", o.rc, o.both()),
    );
    s.ini("SUB_DNS", "0");
    s.setenv("CONCORD_EBPF_RELOAD_WAIT", None);
    s.setenv("CONCORD_EBPF_WAIT", None);
    rm(s.t.join("ctl.log"));
    s.svc(&["stop"]);
    s.setenv("CONCORD_EBPF_PROBE_FILE", None);
    rm(d.join("run/ebpf.probe.json"));
    match le_keep {
        Some(b) => write(&le, b),
        None => rm(&le),
    }
    rm(s.t.join("calls"));
    rm(s.t.join("ctl.log"));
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

    // ---- the daemon has no watcher process (new: nothing to record). These checks replace the
    // r9 guard's seven (restart after SIGKILL, back-off wake-up, one guard only): serve is started
    // directly in its own session with oom_score_adj -1000, and nothing restarts it.
    let live = |pid: &str| {
        proc_alive(pid) && !read(format!("/proc/{pid}/stat")).rsplit(')').next().unwrap_or("").starts_with(" Z")
    };
    s.web(&["start"]);
    let pidf = d.join("run/concordd.pid");
    let s1 = read(&pidf).trim().to_string();
    let stat = read(format!("/proc/{s1}/stat"));
    // fields after "(comm)": state ppid pgrp session
    let f: Vec<String> = stat.rsplit(')').next().unwrap_or("").split_whitespace().map(String::from).collect();
    c.check(
        live(&s1) && f.get(3).map(String::as_str) == Some(s1.as_str()),
        format!("web start: serve (pid {s1}) leads its own session"),
        format!("stat: {stat}"),
    );
    let ppid = f.get(1).cloned().unwrap_or_default();
    let pcmd = read(format!("/proc/{ppid}/cmdline")).replace('\0', " ");
    c.check(
        !pcmd.contains("concordd") && !d.join("run/concordd.guard.pid").exists(),
        "web start: no guard process (serve's parent is not concordd)",
        format!("parent {ppid}: {pcmd}"),
    );
    let adj = read(format!("/proc/{s1}/oom_score_adj")).trim().to_string();
    let mine = read("/proc/self/oom_score_adj").trim().to_string();
    let root = run(Command::new("id").arg("-u")).out.trim() == "0";
    c.check(
        if root { adj == "-1000" } else { adj.parse::<i32>().unwrap_or(1) <= mine.parse::<i32>().unwrap_or(0) },
        format!("serve's oom_score_adj: {adj} (-1000 as root; not root here: not above the caller's {mine})"),
        format!("oom_score_adj {adj}"),
    );
    kill(&s1, "9");
    sleep(1.5);
    let again = read(&pidf).trim().to_string();
    c.check(
        !live(&s1) && (again.is_empty() || again == s1 || !live(&again)),
        "serve killed (SIGKILL): nothing starts it again",
        format!("pid file {again}"),
    );
    c.check(
        s.web(&["status"]).out.trim() == "panel stopped",
        "web status after the crash: panel stopped (stale pid file)",
        "",
    );
    let r = s.web(&["start"]);
    let s2 = read(&pidf).trim().to_string();
    c.check(
        r.rc == 0
            && s2 != s1
            && live(&s2)
            && run(Command::new("curl").args(["-s", "-o", "/dev/null", &web_url])).rc == 0,
        format!("web start after the crash: a new serve ({s1} -> {s2}), panel answers"),
        format!("rc {} pid {s2}", r.rc),
    );
    // an r9 guard left running from before an upgrade: web stop ends it (it would start serve
    // again otherwise)
    let lg = s.t.join("legacy/concordd");
    stub_with(&lg, "sleep", &[]);
    let mut g = Command::new(&lg).arg("60").spawn().unwrap();
    write(d.join("run/concordd.guard.pid"), format!("{}\n", g.id()));
    s.web(&["stop"]);
    let gone = (0..20).any(|_| {
        if let Ok(Some(_)) = g.try_wait() {
            return true;
        }
        sleep(0.1);
        false
    });
    if !gone {
        let _ = g.kill();
        let _ = g.wait();
    }
    c.check(
        gone && !live(&s2) && !d.join("run/concordd.guard.pid").exists(),
        "web stop: serve and an r9 guard left from before an upgrade both end",
        "guard or serve still running",
    );
    c.done();
}
