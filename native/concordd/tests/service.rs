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
    // the panel / supervisor only where a case asks (GEO_AUTO_UPDATE retired with geo.rs)
    for (k, v) in [
        ("WEB_PORT", wp.to_string()),
        ("DNS_PORT", dp.to_string()),
        ("CONTROLLER_PORT", cp.to_string()),
        ("WEB_AUTO_START", "0".into()),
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
    // (no data plane stub: the eBPF data plane is the core's kite-ebpf listener, concordd runs no
    // `ebpf up|down|status` since b3 step 5; MIGRATION.md)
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
        ("TZ".into(), "UTC0".into()),
        ("CONCORD_DIR".into(), d.display().to_string()),
        ("DIR".into(), d.display().to_string()),
        ("CONCORD_DIAG_FILE".into(), t.join("diag.txt").display().to_string()),
        ("PATH".into(), path),
        ("CONCORD_MODULE_PROP".into(), t.join("modules/concord_tproxy/module.prop").display().to_string()),
    ];
    let mut s = S { t, d: d.clone(), ports, env, result: String::new() };
    let tp_ = |n: &str| s.t.join(n);
    let (calls, ctlq, diag, amok, core_exit, core_reject) =
        (tp_("calls"), tp_("ctl.queue"), tp_("diag.txt"), tp_("am.ok"), tp_("core.exit"), tp_("core.reject"));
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
    // r14 A1-5: a reload the core refused left its error while the core kept running; the user's
    // stop that succeeds clears it (NetProxy host/lifecycle.go:305 StopService writes state
    // stopped with error ""), so the panel does not badge the stopped core 启动失败
    write(d.join("run/last_error"), "监听器没有启动：listener kite-ebpf is not started: e2e\n");
    s.case("service stop", |s| s.svc(&["stop"]));
    c.check(!s.core_up(), "stop: core gone", "core still running");
    c.check(
        !d.join("run/last_error").exists(),
        "stop: a successful stop clears run/last_error (A1-5)",
        format!("last_error {:?}", read(d.join("run/last_error"))),
    );
    s.case("service stop (stopped)", |s| s.svc(&["stop"]));
    let prof = d.join("profile.yaml");
    let keep = std::fs::read(&prof).unwrap();
    write(&prof, "proxies: [\n");
    s.case("service start (profile error)", |s| s.svc(&["start"]));
    write(&prof, keep);
    write(&core_exit, "");
    s.case("service start (core exits)", |s| s.svc(&["start"]));
    // B2 (outside the golden transcript): the core's own failure line, not a generic text
    // (NetProxy dfa0788 lifecycle_process.go:104 service.core_exit + lifecycle_diagnostics.go
    // :158-178 coreFailureLine)
    c.check(
        read(d.join("run/last_error")) == "核心在就绪前退出：fatal: boom\n",
        "start: core exits before ready: its failure line in run/last_error",
        format!("start (core exits): last_error {:?}", read(d.join("run/last_error"))),
    );
    rm(&core_exit);
    write(&core_reject, "");
    s.case("service start (core rejects: last good profile)", |s| s.svc(&["start"]));
    s.svc(&["stop"]);
    rm(s.t.join("calls"));
    let lst = std::net::UdpSocket::bind(("127.0.0.1", dp)).unwrap();
    sleep(0.5);
    s.case("service start (DNS port in use)", |s| s.svc(&["start"]));
    // B3 (outside the golden transcript): this start's reason replaces the last one's error
    // (NetProxy dfa0788 lifecycle.go:242-243 the "starting" state with an empty error, then
    // failServiceStart with this stage's reason)
    c.check(
        read(d.join("run/last_error")).starts_with(&format!("端口 {dp} 已被其他应用占用"))
            && !read(d.join("run/last_error")).contains("config apply failed"),
        "start: port in use: its own reason in run/last_error, not the last start's",
        format!("start (DNS port in use): last_error {:?}", read(d.join("run/last_error"))),
    );
    drop(lst);
    sleep(0.3);
    // no eBPF capability preflight before the start any more (ebpfprobe.rs deleted in b3; NetProxy
    // probes only on request, host/ebpf.go ProbeEBPF = a=ebpf_diag): a saved probe that says a
    // required capability is missing no longer stops the start. Outside the golden transcript.
    let le = d.join("run/last_error");
    let le_keep = std::fs::read(&le).ok();
    let pf = s.t.join("probe.json");
    write(&pf, r#"{"ok":false,"checks":[{"name":"lpm_v6","ok":false,"critical":false,"detail":"lpm_v6 detail"}]}"#);
    s.setenv("CONCORD_EBPF_PROBE_FILE", Some(&pf.display().to_string()));
    rm(d.join("run/ebpf.probe.json"));
    let l0 = read(d.join("run/service.log")).lines().count();
    let o = s.svc(&["start"]);
    let new_log: String = read(d.join("run/service.log")).lines().skip(l0).collect::<Vec<_>>().join("\n");
    c.check(
        o.rc == 0 && s.core_up() && !new_log.contains("eBPF 能力") && !d.join("run/ebpf.probe.json").exists(),
        "no preflight: start not refused by a failing probe, nothing probed",
        format!("no preflight: rc {} core {} log {new_log}", o.rc, s.core_up()),
    );
    // Q-G (same intent as the F1-1 cases b3 step 5 deleted, MIGRATION.md): the core answers a
    // PUT /configs whose listener it cannot start with 204 and only logs the fault
    // (tests/core_listener.rs on the packed core; docs/open-questions.md Q-G), so concordd reads
    // run/concord.log after the answer: not "已热重载", REJECTED with the fault, the running
    // profile put back (a second PUT of run/profile.gen.yaml; NetProxy config.go:323-325
    // rollbackConfigApply), the fault in run/last_error, the core not restarted. Outside the
    // golden transcript.
    let pid0 = read(d.join("run/concord.pid"));
    let gen_before = read(d.join("run/profile.gen.yaml"));
    let puts = |s: &S| -> Vec<String> { read(s.t.join("ctl.log")).lines().map(str::to_string).collect() };
    rm(s.t.join("ctl.log"));
    write(&ctlq, "204listen\n");
    let o = s.svc(&["apply"]);
    let p = puts(&s);
    c.check(
        o.rc == 2
            && !o.out.contains("已热重载")
            && o.out.contains(
                "REJECTED 核心已接受配置，但监听器没有启动：Start Mixed(http+socks) server error: listen 127.0.0.1:7891",
            )
            && o.out.contains("（已回退到上一份配置）"),
        "apply: a listener the core did not start after the hot reload is REJECTED, not 已热重载",
        format!("apply (listener fault): rc {} {}", o.rc, o.both()),
    );
    c.check(
        p.len() == 2
            && p[0].contains("profile.next.yaml")
            && p[1].contains("profile.gen.yaml")
            && !exists(d.join("run/profile.next.yaml"))
            && read(d.join("run/profile.gen.yaml")) == gen_before,
        "apply: listener fault: the running profile is put back",
        format!("apply (listener fault): PUTs {p:?}"),
    );
    c.check(
        read(d.join("run/last_error")).contains("监听器没有启动：Start Mixed(http+socks) server error")
            && read(d.join("run/concord.pid")) == pid0
            && s.core_up(),
        "apply: listener fault in run/last_error, core not restarted",
        format!("apply (listener fault): last_error {}", read(d.join("run/last_error"))),
    );
    write(&ctlq, "204ebpf\n");
    let o = s.svc(&["apply"]);
    c.check(
        o.rc == 2 && o.out.contains("监听器没有启动：listener kite-ebpf is not started: attach tc ingress"),
        "apply: the kite-ebpf listener not started after the hot reload is REJECTED",
        format!("apply (kite-ebpf fault): rc {} {}", o.rc, o.both()),
    );
    write(&ctlq, "204late\n");
    let o = s.svc(&["apply"]);
    c.check(
        o.rc == 2 && o.out.contains("监听器没有启动：Start Mixed(http+socks) server error"),
        "apply: a fault line printed just after the core's answer is still read",
        format!("apply (late fault): rc {} {}", o.rc, o.both()),
    );
    // the faults already in the log are not read again: a clean reload is OK
    let o = s.svc(&["apply"]);
    c.check(
        o.rc == 0 && o.out.contains("OK 已热重载") && !exists(d.join("run/last_error")),
        "apply: listeners started after the hot reload: OK (earlier faults not read again)",
        format!("apply (no fault): rc {} {}", o.rc, o.both()),
    );
    write(&ctlq, "204listen\n");
    let o = s.svc(&["reload"]);
    c.check(
        o.rc == 1 && o.out.contains("ERROR reload：监听器没有启动：Start Mixed(http+socks) server error"),
        "reload: a listener the core did not start after the reload is reported",
        format!("reload (listener fault): rc {} {}", o.rc, o.both()),
    );
    let rev = std::fs::read_dir(d.join("revisions"))
        .ok()
        .and_then(|it| {
            it.flatten().filter_map(|e| e.file_name().to_str()?.strip_suffix(".yaml").map(String::from)).max()
        })
        .unwrap_or_default();
    rm(s.t.join("ctl.log"));
    write(&ctlq, "204listen\n");
    let o = s.svc(&["rollback", &rev]);
    let p = puts(&s);
    c.check(
        o.rc == 2
            && o.out.contains("REJECTED 核心没有接受这份修订：监听器没有启动：Start Mixed(http+socks)")
            && p.len() == 2
            && p[1].contains("profile.gen.yaml"),
        "rollback: a revision whose listener did not start is REJECTED, the running profile put back",
        format!("rollback {rev} (listener fault): rc {} {} PUTs {p:?}", o.rc, o.both()),
    );
    rm(d.join("run/last_error"));
    // a controller error other than 401 (F1-2): REJECTED with the code, the running profile and
    // core kept (no restart)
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
    // fix/audit-listener-state: the running profile put back after a failed apply / rollback /
    // reload does not start its listeners either: the core is stopped, run/last_error names the
    // put-back's fault (NetProxy dfa0788 config_transaction.go:337-359 rollbackConfigApply →
    // reloadConfigSnapshot → startCore → failServiceStart, lifecycle.go:604-630: sing-box exited
    // on the failed reload and the restored snapshot does not become ready either). Outside the
    // golden transcript.
    let stopped_after = |s: &S, c: &mut Checks, o: &Out, rc: i32, what: &str| {
        c.check(
            o.rc == rc
                && o.out.contains("回退后监听器仍没有启动，核心已停止：listener kite-ebpf is not started")
                && !s.core_up()
                && read(s.d.join("run/last_error")).contains("监听器没有启动：listener kite-ebpf is not started"),
            &format!("{what}: the put-back profile's listeners did not start either: core stopped"),
            format!("{what} (put-back fault): rc {} core {} {}", o.rc, s.core_up(), o.both()),
        );
        let o = s.svc(&["start"]);
        c.check(
            o.rc == 0 && s.core_up(),
            &format!("{what}: put-back fault: the core starts again"),
            format!("{what} (restart after put-back fault): rc {} {}", o.rc, o.both()),
        );
    };
    write(&ctlq, "204ebpf 204ebpf\n");
    let o = s.svc(&["apply"]);
    stopped_after(&s, &mut c, &o, 2, "apply");
    write(&ctlq, "204ebpf 204ebpf\n");
    let o = s.svc(&["rollback", &rev]);
    stopped_after(&s, &mut c, &o, 2, "rollback");
    write(&ctlq, "204ebpf 204ebpf\n");
    let o = s.svc(&["reload"]);
    stopped_after(&s, &mut c, &o, 1, "reload");
    // the put-back started its listeners: the core keeps running (the cases above)
    write(&ctlq, "204ebpf\n");
    let o = s.svc(&["reload"]);
    c.check(
        o.rc == 1 && !o.out.contains("核心已停止") && s.core_up(),
        "reload: listener fault, the profile put back starts them: core kept",
        format!("reload (fault, put-back ok): rc {} core {} {}", o.rc, s.core_up(), o.both()),
    );
    rm(d.join("run/last_error"));
    rm(s.t.join("ctl.log"));
    s.svc(&["stop"]);
    // Q-G ④ (docs/open-questions.md Q-G): a listener the core cannot start at `service start`
    // fails the start, as it fails NetProxy's (sing-box exits before it is ready, lifecycle.go
    // :247-251 startCore → failServiceStart stops it): the core keeps running and only logs the
    // fault (tests/core_listener.rs), so concordd reads its log once it has started: exit 1, the
    // fault in run/last_error, the core stopped, no start revision and the last good profile
    // kept. Outside the golden transcript.
    let listenfault = s.t.join("core.listenfault");
    let revs = |d: &std::path::Path| std::fs::read_dir(d.join("revisions")).map(|it| it.count()).unwrap_or(0);
    let (revs0, good0) = (revs(&d), read(d.join("run/profile.good.yaml")));
    rm(d.join("run/last_error"));
    write(&listenfault, "");
    let o = s.svc(&["start"]);
    c.check(
        o.rc == 1
            && o.out.contains(
                "ERROR: the core started but its listeners did not: listener kite-ebpf is not started: attach tc ingress",
            )
            && !o.out.contains("running. Panel"),
        "start: a listener the core did not start fails the start",
        format!("start (listener fault): rc {} {}", o.rc, o.both()),
    );
    c.check(
        read(d.join("run/last_error")).contains("监听器没有启动：listener kite-ebpf is not started")
            && !s.core_up()
            && revs(&d) == revs0
            && read(d.join("run/profile.good.yaml")) == good0,
        "start: listener fault: in run/last_error, core stopped, no revision, last good profile kept",
        format!(
            "start (listener fault): last_error {} core {} revisions {revs0}->{}",
            read(d.join("run/last_error")),
            s.core_up(),
            revs(&d)
        ),
    );
    rm(&listenfault);
    let o = s.svc(&["start"]);
    c.check(
        o.rc == 0 && s.core_up() && !exists(d.join("run/last_error")),
        "start: listeners started: running, last_error cleared",
        format!("start (no fault): rc {} {}", o.rc, o.both()),
    );
    s.svc(&["stop"]);
    // B1: a core that exits after its controller answered and before it started, with no
    // listener fault, fails the start with its log (NetProxy dfa0788 lifecycle_process.go:104/:122
    // service.core_exit "sing-box 进程在就绪前退出", lifecycle.go:248-249 failServiceStart with the
    // log evidence): exit 1, the reason in run/last_error (the last start's error gone, B3:
    // lifecycle.go:242-243), no start revision, the last good profile kept
    let readyexit = s.t.join("core.readyexit");
    let (revs1, good1) = (revs(&d), read(d.join("run/profile.good.yaml")));
    write(d.join("run/last_error"), "旧错误：上一次启动的原因\n");
    write(&readyexit, "");
    let o = s.svc(&["start"]);
    let le1 = read(d.join("run/last_error"));
    c.check(
        o.rc == 1
            && !o.out.contains("running. Panel")
            && !o.out.contains("core started")
            && le1.starts_with("核心在就绪前退出：ebpf inbound: attach cgroup SO_MARK probe: Operation not permitted")
            && !s.core_up()
            && revs(&d) == revs1
            && read(d.join("run/profile.good.yaml")) == good1,
        "start: core exits after its controller answered: start fails, its reason in run/last_error",
        format!("start (exit before ready): rc {} {} last_error {le1:?}", o.rc, o.both()),
    );
    rm(&readyexit);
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
    // supervised by the daemon (always, since schema 6 retired WATCHDOG; the other cases run the
    // core directly through the test-only CONCORD_NO_SUPERVISE): started and stopped through it
    s.setenv("CONCORD_NO_SUPERVISE", None);
    s.ini("WEB_AUTO_START", "1");
    s.case("service start (supervised)", |s| s.svc(&["start"]));
    s.case("service stop (supervised)", |s| s.svc(&["stop"]));
    s.web(&["stop"]);
    s.setenv("CONCORD_NO_SUPERVISE", Some("1"));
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

    // ---- NetProxy terminateService / StopService (dfa0788 lifecycle_process.go:134-157,
    // lifecycle.go:100-103, :285-317): a core that does not exit on SIGTERM is killed after the
    // stop timeout (10 s, CONCORDD_STOP_TIMEOUT_MS here) and the stop fails (ErrForcedTermination:
    // its inbounds and routes may be left), a restart then starts nothing, and a stale core that
    // had to be killed fails the start. Outside the golden transcript.
    let mut stubborn = core_cfg.to_vec();
    stubborn.push(("STUB_IGNORE_TERM", "1"));
    stub_with(d.join("bin/concord"), "core-loader", &stubborn);
    s.setenv("CONCORDD_STOP_TIMEOUT_MS", Some("500"));
    let le = d.join("run/last_error");
    let forced = "核心已强制终止，无法确认入站及路由清理，请重启设备后重试";
    let r = s.svc(&["start"]);
    c.check(r.rc == 0 && s.core_up(), "stubborn core: service start", format!("rc {} {}", r.rc, r.out));
    let r = s.svc(&["stop"]);
    c.check(
        r.rc == 1 && !s.core_up() && read(&le).contains(forced),
        "forced stop: status 1, the core is gone, last_error says it was killed",
        format!("rc {} out {} last_error {}", r.rc, r.out, read(&le)),
    );
    c.check(
        read(d.join("run/service.log")).contains(&format!("ERROR: core stop failed: {forced}")),
        "forced stop: logged as a failed stop",
        "no 'core stop failed' line in service.log",
    );
    let r = s.svc(&["start"]);
    c.check(r.rc == 0 && s.core_up(), "stubborn core: started again", format!("rc {} {}", r.rc, r.out));
    let calls_before = read(s.t.join("calls")).lines().filter(|l| l.contains(" run ")).count();
    let r = s.svc(&["restart"]);
    let calls_after = read(s.t.join("calls")).lines().filter(|l| l.contains(" run ")).count();
    c.check(
        r.rc == 1 && !s.core_up() && calls_after == calls_before,
        "restart after a forced stop: status 1, no new core started",
        format!("rc {} up {} core runs {calls_before} -> {calls_after}", r.rc, s.core_up()),
    );
    // a stale core (no pid file) that ignores SIGTERM: killed, the start fails. Its command line
    // must read `<d>/bin/concord run …` as a real stale core's does (service.rs procs_matching), so
    // the loader does not rename it concord-fake-core here (STUB_KEEP_ARGV0)
    rm(d.join("run/concord.pid"));
    let mut stale_cfg = stubborn.clone();
    stale_cfg.push(("STUB_KEEP_ARGV0", "1"));
    stub_with(d.join("bin/concord"), "core-loader", &stale_cfg);
    let mut stale = Bg::spawn(Command::new(d.join("bin/concord")).args(["run", "-c", "x", "-d", "y"]));
    sleep(0.5);
    let r = s.svc(&["start"]);
    sleep(0.2);
    c.check(
        r.rc == 1 && !stale.alive() && !s.core_up() && read(&le).contains(forced),
        "stale core that had to be killed: the start fails",
        format!("rc {} stale alive {} out {}", r.rc, stale.alive(), r.out),
    );
    c.check(
        read(d.join("run/service.log"))
            .contains(&format!("stale core (pid {}) did not exit after SIGTERM", stale.pid())),
        "stale core kill logged",
        "no stale core line in service.log",
    );
    s.setenv("CONCORDD_STOP_TIMEOUT_MS", None);
    stub_with(d.join("bin/concord"), "core-loader", &core_cfg);
    rm(&le);

    // ---- R1 (r12): run/cleanup_failed of this boot (a core killed while a profile change ran)
    // refuses `service start` until the device reboots; an earlier boot's marker does not
    // (NetProxy dfa0788 lifecycle.go:118 startService → recoverConfigApply, config_transaction.go
    // :363-368 cleanup_failed in the same boot → ErrForcedTermination). Outside the golden.
    let cf = d.join("run/cleanup_failed");
    let boot = read("/proc/sys/kernel/random/boot_id").trim().to_string();
    std::fs::write(&cf, format!("{boot}\n")).unwrap();
    let runs_before = read(s.t.join("calls")).lines().filter(|l| l.contains(" run ")).count();
    let r = s.svc(&["start"]);
    let runs_after = read(s.t.join("calls")).lines().filter(|l| l.contains(" run ")).count();
    c.check(
        r.rc == 1 && !s.core_up() && runs_after == runs_before && read(&le).contains("自动恢复运行已暂停"),
        "forced kill during a profile change: start refused in the same boot, no core started",
        format!("rc {} up {} core runs {runs_before} -> {runs_after} last_error {}", r.rc, s.core_up(), read(&le)),
    );
    if !boot.is_empty() {
        std::fs::write(&cf, "an-earlier-boot\n").unwrap();
        let r = s.svc(&["start"]);
        c.check(
            r.rc == 0 && s.core_up(),
            "cleanup marker of an earlier boot: start goes on",
            format!("rc {} {}", r.rc, r.out),
        );
        let _ = s.svc(&["stop"]);
    }
    rm(&cf);
    rm(&le);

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
