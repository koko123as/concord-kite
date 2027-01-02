//! concordd's supervisor and updater with a fake core and stub scripts (no device, no root):
//! crash handling and the state lock, the updater, time limits on everything a panel request
//! runs, app / proxy-group icons, error details, the exit address and updates through the core.
//! (Was tests/daemon.sh.)
mod common;
use common::*;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

struct Dm {
    t: PathBuf,
    d: PathBuf,
    env: Vec<(String, String)>,
    wp: u16,
}

impl Dm {
    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(concordd());
        c.args(args).env_remove("CONCORD_LOCKED").env_remove("CONCORD_CALLER").env_remove("BB");
        for (k, v) in &self.env {
            c.env(k, v);
        }
        c
    }
    fn b(&self, args: &[&str]) -> Out {
        run(&mut self.cmd(args))
    }
    fn setenv(&mut self, k: &str, v: impl Into<String>) {
        self.env.retain(|(a, _)| a != k);
        self.env.push((k.into(), v.into()));
    }
    /// the panel API: (status code, body)
    fn api(&self, method: &str, q: &str) -> (String, String) {
        let body = self.t.join("body");
        rm(&body);
        let o = run(Command::new("curl")
            .args(["-s", "-m", "30", "-o"])
            .arg(&body)
            .args(["-w", "%{http_code}", "-X", method, "-H", "X-Token: tok"])
            .arg(format!("http://127.0.0.1:{}/cgi-bin/api?{q}", self.wp)));
        (o.out, read(&body))
    }
    /// a POST with a body (text/plain, as the panel sends it): (status code, body)
    fn post_body(&self, q: &str, data: &str) -> (String, String) {
        let body = self.t.join("body");
        rm(&body);
        let o = run(Command::new("curl")
            .args(["-s", "-m", "60", "-o"])
            .arg(&body)
            .args(["-w", "%{http_code}", "-X", "POST", "-H", "X-Token: tok", "-H", "Content-Type: text/plain"])
            .arg("--data-binary")
            .arg(data)
            .arg(format!("http://127.0.0.1:{}/cgi-bin/api?{q}", self.wp)));
        (o.out, read(&body))
    }
    fn headers(&self, q: &str) -> String {
        run(Command::new("curl")
            .args(["-s", "-D", "-", "-o", "/dev/null", "-H", "X-Token: tok"])
            .arg(format!("http://127.0.0.1:{}/cgi-bin/api?{q}", self.wp)))
        .out
    }
    fn pid(&self, f: &str) -> String {
        read(self.d.join("run").join(f)).trim().to_string()
    }
    /// the panel's module upgrade (N-1): POST starts the background job (202), then its progress
    /// is read until it ends (a read may fail while the install restarts the backend): (POST's
    /// status, the last progress)
    fn upgrade(&self, secs: u64) -> (String, String) {
        let (code, body) = self.api("POST", "a=update&op=module");
        if code != "202" {
            return (code, body);
        }
        let t0 = Instant::now();
        loop {
            sleep(0.3);
            let (c2, b2) = self.api("GET", "a=update&op=progress");
            if (c2 == "200" && !b2.contains("\"state\":\"running\"")) || t0.elapsed().as_secs() > secs {
                return (code, b2);
            }
        }
    }
    fn no_lock(&self) -> bool {
        !self.d.join("run/api.lock").is_dir()
    }
}

fn gone(pat: &str) -> bool {
    sleep(0.3);
    !pgrep(pat)
}

fn gone_within(pat: &str, tenths: u32) -> bool {
    wait_until(tenths, || !pgrep(pat))
}

fn json_ok(body: &str, py: &str) -> bool {
    run(Command::new("python3").arg("-c").arg(format!("import json,sys; j=json.loads(sys.argv[1]); {py}")).arg(body)).rc
        == 0
}

fn file_grep(p: &Path, s: &str) -> bool {
    read(p).contains(s)
}

#[test]
fn daemon() {
    need(&["python3", "curl", "pgrep"]);
    let mut c = Checks::new("daemon");
    let tmp = Tmp::new("daemon");
    let t = tmp.path().to_path_buf();
    let ts = tmp.s();
    let d = t.join("data");
    for s in ["scripts", "bin", "run", "profiles/pa"] {
        mkdirs(d.join(s));
    }
    mkdirs(t.join("calls.d"));
    let repo = repo();
    let ini = d.join("settings.ini");
    copy(repo.join("files/settings.ini"), &ini);
    let ps = free_ports(2);
    let (tp, wp) = (ps[0], ps[1]);
    sed_key(&ini, "WEB_PORT", &wp.to_string());
    write(d.join("token"), "tok\n");
    let calls = t.join("calls");
    let slog = d.join("run/service.log");
    // fake core: listens on the TProxy port until killed (bin/concord, the static core the
    // supervisor runs directly: concord-stub role core-loader records the call and becomes
    // concord-fake-core)
    stub_with(
        d.join("bin/concord"),
        "core-loader",
        &[("STUB_DIR", &ts), ("STUB_CORE", "listen"), ("STUB_TP", &tp.to_string())],
    );
    // `concordd service` (CONCORDD_SERVICE_CMD): a stub that records its calls (concord-stub role
    // daemon-cmd). The daemon runs no data plane command since b3 step 5 (CONCORDD_EBPF_CMD gone):
    // the "no data plane command" checks below look for a `service rules` / `ebpf` call
    stub_with(t.join("service"), "daemon-cmd", &[("STUB_DIR", &ts), ("STUB_LABEL", "service")]);
    write(&calls, "");
    // bin/curl for the updater's downloads (subscriptions in concordd profile's worker, kite-cn's
    // list from KITE_CN_URL in kitecn.rs): /a is a profile, anything else fails like curl -f with
    // the address in its message (the Geo update is gone, MIGRATION.md b3 geo)
    mkdirs(t.join("js"));
    // (concord-stub role daemon-dl; its settings travel with the copy the profile worker runs)
    stub_with(d.join("bin/curl"), "daemon-dl", &[("STUB_DIR", &ts)]);
    // kite-cn (kitecn.rs) downloaded a moment ago: not due until the updater case below makes it due
    write(d.join("run/providers/kite-cn.txt"), "1.0.1.0/24\n");
    write(d.join("run/kite-cn.stamp"), format!("{}\n", now()));
    let mut m = Dm {
        t: t.clone(),
        d: d.clone(),
        wp,
        env: vec![
            ("CONCORD_DIR".into(), d.display().to_string()),
            ("CONCORDD_SERVICE_CMD".into(), t.join("service").display().to_string()),
            ("CONCORDD_UPDATE_GRACE".into(), "0".into()),
            ("CONCORD_JS_TMP".into(), t.join("js").display().to_string()),
            ("PROFILE_NO_DROP".into(), "1".into()),
            ("CURL_NO_DOH".into(), "1".into()),
            ("KITE_CN_URL".into(), "https://kitecn.example/geo/geoip/cn.list".into()),
        ],
    };
    struct Stop(PathBuf);
    impl Drop for Stop {
        fn drop(&mut self) {
            let p = read(self.0.join("run/concordd.pid"));
            if !p.trim().is_empty() {
                kill(p.trim(), "TERM");
            }
        }
    }
    let _stop = Stop(d.clone());

    let o = m.b(&["web", "start"]);
    if o.rc == 0 {
        c.ok("start");
    } else {
        c.bad(format!("start: {} {}", o.both(), read(d.join("run/web.log"))));
        c.done();
        return;
    }
    c.check(m.b(&["web", "start"]).out.contains("panel running pid"), "start again: already running", "second start");
    let st = m.b(&["web", "status"]).out;
    c.check(Regex::new(&format!("running pid .* on 127.0.0.1:{wp}")).unwrap().is_match(&st), "status", &st);
    c.check(m.b(&["ctl", "ping"]).out.starts_with("OK"), "ctl ping", "");
    // the terminal calls concordd update directly (scripts/upgrade.sh is gone); the core has no
    // update of its own any more (NetProxy has none): `update core` is refused with the usage
    let o = m.b(&["update", "core"]);
    c.check(
        o.rc == 2 && o.both().contains("usage: concordd update check|module"),
        "update core: gone (usage, exit 2)",
        format!("rc={} {}", o.rc, o.both()),
    );

    // ---- supervision
    let r = m.b(&["ctl", "core-start", ""]).out;
    c.check(r.starts_with("OK "), format!("core-start: {}", r.trim_end()), &r);
    let p1 = m.pid("concord.pid");
    // (the loader stub execs the fake core a moment after the pid file is written)
    let cmdline = PathBuf::from(format!("/proc/{p1}/cmdline"));
    c.check(
        wait_until(20, || file_grep(&cmdline, "concord-fake-core")),
        "core runs (pid file written)",
        "core not running",
    );
    c.check(
        m.b(&["ctl", "core-start", ""]).out.trim_end() == format!("OK running {p1}"),
        "core-start while running: no second core",
        "second core-start",
    );
    let (_, body) = m.api("GET", "a=status");
    c.check(
        body.contains(&format!("\"watchdog\":\"running pid {}\"", m.pid("concordd.pid"))),
        "api status: watchdog running",
        "api status watchdog",
    );
    // a crash is reported, not handled (NetProxy lifecycle.go unexpectedExit; schema 6 retired
    // WATCHDOG / WATCHDOG_MAX / FAIL_MODE): no data plane command, no eBPF clean-up by the daemon
    // (the core's eBPF inbound reclaims at its next start), no restart
    write(&calls, "");
    kill(&p1, "9");
    c.check(
        wait_for(&slog, 30, "core exited unexpectedly (status -1); not restarted"),
        "crash logged",
        "crash not logged",
    );
    c.check(
        wait_for(&d.join("run/last_error"), 10, "核心意外退出"),
        "crash: run/last_error says the core exited and was not restarted",
        "crash: no last_error",
    );
    c.check(wait_until(10, || !exists(d.join("run/concord.pid"))), "crash: pid file removed", "crash: pid file left");
    sleep(3.0);
    c.check(!has(&calls, "^ebpf \\|^service rules"), "crash: no data plane command (no rules down / up)", read(&calls));
    c.check(!file_grep(&slog, "eBPF cleanup"), "crash: no eBPF clean-up in the daemon", "crash: daemon cleaned up");
    c.check(
        !file_grep(&slog, "core restarted") && m.b(&["ctl", "core-start", ""]).out.starts_with("OK "),
        "crash: not restarted (core-start starts a new one)",
        "crash: restarted",
    );
    let p2 = m.pid("concord.pid");
    c.check(p2 != p1, "new core pid", "same pid");
    c.check(wait_until(30, || m.no_lock()), "no lock left behind", "lock left behind");
    // stop: not a crash
    m.b(&["ctl", "core-stop"]);
    m.b(&["ctl", "core-start", ""]);
    let p4 = m.pid("concord.pid");
    write(&calls, "");
    c.check(m.b(&["ctl", "core-stop"]).out.starts_with("OK"), "core-stop", "");
    sleep(2.5);
    c.check(!proc_alive(&p4), "core stopped", "core still running");
    c.check(!has(&calls, "^ebpf \\|^service rules"), "stop is not a crash", "stop treated as a crash");
    c.check(!exists(d.join("run/concord.pid")), "pid file removed", "pid file left");
    // daemon restart adopts a running core
    m.b(&["ctl", "core-start", ""]);
    let p5 = m.pid("concord.pid");
    m.b(&["web", "stop"]);
    sleep(0.3);
    c.check(proc_alive(&p5), "core survives a daemon stop", "core died with the daemon");
    // nothing is due when the daemon starts again (kite-cn.stamp fresh, no profile url yet): its
    // startup holds the state lock, and a job due at that moment would meet the busy lock and wait
    // a minute (updater.rs busy_until), longer than the updater checks below wait
    m.b(&["web", "start"]);
    sleep(0.5);
    c.has(&slog, &format!("watching the running core (pid {p5})"), "restarted daemon adopts the core (pidfd)");
    write(&calls, "");
    kill(&p5, "9");
    c.check(
        wait_for(&slog, 40, "core exited unexpectedly (status -1); not restarted"),
        "adopted core's crash noticed",
        "adopted core crash missed",
    );
    c.check(!has(&calls, "^ebpf \\|^service rules"), "adopted core's crash: no data plane command", read(&calls));

    // ---- updater: due profile updated at once (grace 0), failure retried later, no busy loop
    write(d.join("profiles/pa/url"), "https://sub.example.com/a\n");
    write(d.join("profiles/pa/meta"), "name=A\ninterval=1\nupdated=1000\n");
    write(d.join("profiles/current"), "pa\n");
    // the panel lock free when the replan comes
    wait_until(30, || m.no_lock());
    write(&calls, "");
    m.b(&["ctl", "replan"]);
    c.check(
        wait_for(&calls, 50, "profile-dl https://sub.example.com/a"),
        "updater: due profile updated after a replan (in-process, no script)",
        "updater did not run",
    );
    c.check(wait_for(&calls, 30, "service apply"), "updater: current profile applied", "no apply");
    c.check(has(&d.join("profiles/pa/meta"), "^retry_at=0$"), "updater: retry_at reset", "retry_at");
    let cfg = read(d.join("profiles/pa/config.yaml"));
    c.check(cfg.trim_end() == "proxies: []", "updater: downloaded profile in place", format!("config.yaml: {cfg}"));
    write(d.join("profiles/pa/meta"), "name=A\ninterval=1\nupdated=1000\n");
    write(&calls, "");
    m.b(&["ctl", "replan"]);
    sleep(1.0);
    c.check(
        !file_grep(&calls, "profile-dl https://sub.example.com/a"),
        "updater: a profile that just ran waits (no busy loop)",
        "updater: same profile run again at once",
    );
    mkdirs(d.join("profiles/pb"));
    write(d.join("profiles/pb/url"), "https://sub.example.com/b\n");
    write(d.join("profiles/pb/meta"), "name=B\ninterval=1\nupdated=1000\n");
    write(&calls, "");
    // kite-cn due too (its stamp a day old): the download fails, the old list stays
    write(d.join("run/kite-cn.stamp"), "1\n");
    m.b(&["ctl", "replan"]);
    c.check(
        wait_for(&slog, 50, "update failed for B: 下载失败：sub.example.com：服务器返回错误（curl 22：boom <url>）"),
        "updater: failure logged (host and reason, address redacted)",
        format!(
            "failure not logged: {:?}",
            read(&slog).lines().filter(|l| l.contains("failed for B")).collect::<Vec<_>>()
        ),
    );
    sleep(1.0);
    let n = count(&calls, "profile-dl https://sub.example.com/b");
    c.check(
        n == 1,
        "updater: failed profile waits (no retry loop; worker.go retry delay)",
        format!("updater retried {n} times"),
    );
    let r: i64 = read(d.join("profiles/pb/meta"))
        .lines()
        .find_map(|l| l.strip_prefix("retry_at=").map(|v| v.parse().unwrap_or(0)))
        .unwrap_or(0);
    c.check(r > now(), "updater: retry_at in the future", format!("retry_at {r}"));
    c.check(
        wait_for(&slog, 50, "kite-cn: update failed: kitecn.example：服务器返回错误（curl 22：boom <url>）"),
        "updater: kite-cn failure logged in-process (host and curl's reason)",
        format!(
            "kite-cn failure not logged: {:?}",
            read(&slog).lines().filter(|l| l.contains("kite-cn")).collect::<Vec<_>>()
        ),
    );
    sleep(1.0);
    let n = count(&calls, "profile-dl .*/cn.list");
    c.check(
        n == 1,
        "updater: failed kite-cn job not repeated at once (retry delay)",
        format!("kite-cn downloaded {n} times"),
    );
    c.check(
        read(d.join("run/providers/kite-cn.txt")) == "1.0.1.0/24\n",
        "updater: failed kite-cn download keeps the old list",
        "updater: kite-cn list changed after a failed download",
    );
    c.check(!has(&calls, "service reload"), "updater: failed kite-cn download reloads nothing", read(&calls));
    // A2-1 (r14): the current profile's update that the core rejects is put back (the old
    // config.yaml and meta), counted as a failure and retried later (NetProxy
    // host/catalog_runtime.go ProviderCommitGuard: a rejected candidate is never committed)
    mkdirs(d.join("profiles/pc"));
    write(d.join("profiles/pc/url"), "https://sub.example.com/a\n");
    write(d.join("profiles/pc/meta"), "name=C\ninterval=1\nupdated=1000\n");
    write(d.join("profiles/pc/config.yaml"), "proxies:\n  - {name: old, type: direct}\n");
    write(d.join("profiles/current"), "pc\n");
    write(t.join("apply.reject"), "");
    write(&calls, "");
    m.b(&["ctl", "replan"]);
    c.check(
        wait_for(&slog, 50, "update failed for C: 应用失败，已恢复原设置"),
        "updater: rejected apply of the current profile is a failed update",
        format!("not logged as failed: {:?}", read(&slog).lines().filter(|l| l.contains(" C")).collect::<Vec<_>>()),
    );
    c.check(has(&calls, "service apply"), "updater: rejected update was applied once", read(&calls));
    c.check(
        read(d.join("profiles/pc/config.yaml")) == "proxies:\n  - {name: old, type: direct}\n",
        "updater: rejected update puts the old config.yaml back",
        format!("config.yaml: {}", read(d.join("profiles/pc/config.yaml"))),
    );
    c.check(
        has(&d.join("profiles/pc/meta"), "^updated=1000$"),
        "updater: rejected update keeps the old updated",
        read(d.join("profiles/pc/meta")),
    );
    let r: i64 = read(d.join("profiles/pc/meta"))
        .lines()
        .find_map(|l| l.strip_prefix("retry_at=").map(|v| v.parse().unwrap_or(0)))
        .unwrap_or(0);
    c.check(r > now(), "updater: rejected update retried later (retry_at)", read(d.join("profiles/pc/meta")));
    let _ = std::fs::remove_file(t.join("apply.reject"));
    // A2-5 (r14): a new URL saved with a=profile_set is downloaded at once; a failed download (or
    // an apply that does not keep the new subscription) does not undo the saved URL. NetProxy
    // subscription/edit.go:137-141 (URL changed → requiresUpdate), host/subscriptions.go:142-162
    // (UpdateGroup; 更新失败不撤销已保存的订阅设置)
    mkdirs(d.join("profiles/pd"));
    let old_cfg = "proxies:\n  - {name: old, type: direct}\n";
    write(d.join("profiles/pd/url"), "https://sub.example.com/x\n");
    write(d.join("profiles/pd/meta"), format!("name=D\ntype=url\nmode=full\ninterval=0\nupdated={}\n", now()));
    write(d.join("profiles/pd/config.yaml"), old_cfg);
    write(d.join("profiles/current"), "pd\n");
    wait_until(30, || m.no_lock());
    write(&calls, "");
    let (code, body) = m.post_body("a=profile_set&id=pd", "https://sub.example.com/a");
    c.check(
        code == "200" && has(&calls, "profile-dl https://sub.example.com/a"),
        "profile_set: A2-5 a new URL is downloaded at once",
        format!("{code} {body} calls: {}", read(&calls)),
    );
    c.check(
        read(d.join("profiles/pd/config.yaml")).trim_end() == "proxies: []" && has(&calls, "service apply"),
        "profile_set: A2-5 the current profile's new subscription is written and applied",
        format!("config.yaml: {}", read(d.join("profiles/pd/config.yaml"))),
    );
    write(&calls, "");
    let (code, body) = m.post_body("a=profile_set&id=pd", "https://sub.example.com/b2");
    c.check(
        code == "500"
            && json_ok(&body, "assert j['ok'] is False and j['saved'] is True and '设置已保存' in j['error']")
            && read(d.join("profiles/pd/url")).trim_end() == "https://sub.example.com/b2"
            && read(d.join("profiles/pd/config.yaml")).trim_end() == "proxies: []",
        "profile_set: A2-5 a failed download keeps the saved URL and the old subscription (500, saved)",
        format!("{code} {body} url: {}", read(d.join("profiles/pd/url"))),
    );
    write(&calls, "");
    let (code, _) = m.post_body("a=profile_set&id=pd&name=D2", "");
    c.check(
        code == "200" && !has(&calls, "profile-dl .*/b2"),
        "profile_set: A2-5 no download when the URL is unchanged",
        read(&calls),
    );
    let (code, _) = m.post_body("a=profile_set&id=pd", "https://sub.example.com/b2");
    c.check(
        code == "200" && !has(&calls, "profile-dl .*/b2"),
        "profile_set: A2-5 the same URL again downloads nothing",
        read(&calls),
    );
    write(d.join("profiles/pd/config.yaml"), old_cfg);
    write(t.join("apply.reject"), "");
    write(&calls, "");
    let (code, body) = m.post_body("a=profile_set&id=pd", "https://sub.example.com/a");
    let _ = std::fs::remove_file(t.join("apply.reject"));
    c.check(
        code == "500"
            && json_ok(&body, "assert j['ok'] is False and j['saved'] is True and j['restored'] is True")
            && read(d.join("profiles/pd/url")).trim_end() == "https://sub.example.com/a"
            && read(d.join("profiles/pd/config.yaml")) == old_cfg,
        "profile_set: A2-5 a rejected apply puts the old subscription back, the new URL stays saved",
        format!("{code} {body} config.yaml: {}", read(d.join("profiles/pd/config.yaml"))),
    );
    rm(d.join("profiles/pd"));
    write(d.join("profiles/current"), "pa\n");
    m.b(&["web", "stop"]);
    // not due when the daemon starts again below (its download would meet the next bin/curl)
    write(d.join("profiles/pa/meta"), format!("name=A\ninterval=1\nupdated={}\n", now()));

    // ---- time limits: nothing a script does can hold a panel request or the state lock forever
    // (r8-fix32: a hung `toybox nc -u` in diag kept the lock and every panel button busy), app
    // icons straight from the APK (no BB, no icon cache: common/apk.rs), proxy-group icons
    let apk = t.join("apk");
    apk::make(&apk);
    mkdirs(t.join("fbin"));
    mkdirs(t.join("www"));
    write(t.join("pk.list"), "com.example.chat 10100 0 /data/user/0/com.example.chat default 3003\ncom.example.video 10101 0 x default 3003\ncom.example.plain 10102 0 x default 3003\n");
    stub_with(t.join("fbin/pm"), "daemon-pm", &[("STUB_DIR", &ts), ("STUB_APKS", &apk.display().to_string())]);
    rm(d.join("run/icons"));
    rm(d.join("run/icons.stamp"));
    rm(d.join("run/pkgapks"));
    // bin/curl: a fake GitHub for concordd's update module (update.json / releases, behaviour
    // from $T/gh.mode: hang | t28 | dns | ok; argv and the -K config recorded); kite-cn's
    // cn.list download never ends (with a background child that keeps the output pipe open); anything else is the
    // host's curl (concord-stub role daemon-curl)
    let real_curl = which("curl").unwrap();
    stub_with(
        d.join("bin/curl"),
        "daemon-curl",
        &[("STUB_DIR", &ts), ("STUB_REAL_CURL", &real_curl.display().to_string())],
    );
    write(t.join("gh.mode"), "hang\n");
    write(d.join("bin/concord.tag"), "v0.1.1\n");
    // a fake core that ignores SIGTERM (only SIGKILL ends it)
    stub_with(
        d.join("bin/concord"),
        "core-loader",
        &[("STUB_DIR", &ts), ("STUB_CORE", "listen"), ("STUB_TP", &tp.to_string()), ("STUB_IGNORE_TERM", "1")],
    );
    // scripts that never end, each with a background child that keeps the output pipe open
    // (concord-stub role daemon-service: diag hangs, stop hangs with $T/stop.hang, start / stop
    // drive the daemon's own core control)
    stub_with(
        t.join("service"),
        "daemon-service",
        &[
            ("STUB_DIR", &ts),
            ("STUB_DATA", &d.display().to_string()),
            ("STUB_CONCORDD", &concordd().display().to_string()),
        ],
    );
    // the automatic kite-cn refresh is not due after the restart: only the panel's request meets
    // the hung download
    write(d.join("run/kite-cn.stamp"), format!("{}\n", now()));
    for (k, v) in [
        ("CONCORD_PKG_LIST", t.join("pk.list").display().to_string()),
        ("CONCORDD_LIMIT_DOWNLOAD", "3".into()),
        ("CONCORDD_LIMIT_DIAG", "6".into()),
        ("CONCORDD_LIMIT_CHECK", "3".into()),
        ("CONCORDD_LIMIT_STOP", "4".into()),
        // the supervisor's SIGTERM grace (NetProxy serviceStopTimeout, 10 s) cut to 1 s here
        ("CONCORDD_STOP_TIMEOUT_MS", "1000".into()),
        ("CURL_NO_DOH", "1".into()),
        // the installer's limit (update.rs install_limit, 300 s) cut to 20 s: shorter than the
        // 120 s customize.sh's `service stop` waits for a state lock someone else holds (N-1)
        ("CONCORDD_LIMIT_INSTALL", "20".into()),
    ] {
        m.setenv(k, v);
    }
    let path = format!("{}:{}", t.join("fbin").display(), std::env::var("PATH").unwrap_or_default());
    let o = run(m.cmd(&["web", "start"]).env("PATH", &path));
    if o.rc != 0 {
        c.bad("daemon restart for the time limit tests");
    }

    // a download that never ends: 504 at its limit, the lock is free right after
    // BUG-8: the download runs without the state lock: a panel action meanwhile is not held up
    let t0 = Instant::now();
    let (code, body, ac, ams) = std::thread::scope(|sc| {
        let h = sc.spawn(|| m.api("POST", "a=kitecn_update"));
        sleep(0.8);
        let t1 = Instant::now();
        let (ac, _) = m.api("POST", "a=apply");
        let ams = elapsed_ms(t1);
        let (code, body) = h.join().unwrap();
        (code, body, ac, ams)
    });
    let ms = elapsed_ms(t0);
    c.check(
        ac == "200" && ams < 3000,
        format!("kite-cn download holds no state lock: apply meanwhile runs at once ({ams} ms)"),
        format!("apply during the kite-cn download: {ac} in {ams} ms"),
    );
    c.check(code == "504", "hung kitecn_update: 504", format!("{code} {body}"));
    c.check(
        ms < 7000,
        format!("hung kitecn_update answered at its limit ({ms} ms)"),
        format!("kitecn_update took {ms} ms"),
    );
    c.check(
        body.contains("\"error\":\"更新 kite-cn 网段超时（3 秒），已终止\""),
        "timeout answer names what timed out",
        format!("timeout body: {body}"),
    );
    c.check(m.no_lock(), "lock released after the timeout", "lock left after the timeout");
    // (the curl of the hung download and its background child are killed with their process
    // group)
    c.check(
        gone_within("sleep 1001", 45),
        "whole process group killed (background child too)",
        "hung download's process group still alive",
    );
    let t0 = Instant::now();
    let (code, _) = m.api("POST", "a=apply");
    let ms = elapsed_ms(t0);
    c.check(
        code == "200" && ms < 3000,
        format!("next locked action runs at once ({ms} ms)"),
        format!("apply after timeout: {code} in {ms} ms"),
    );
    c.has(&slog, "kite-cn update timed out after 3 s, killed", "timeout logged");

    // update check whose downloads never answer: each part says it did not finish in time, no lock
    let t0 = Instant::now();
    let (code, body) = m.api("GET", "a=update&op=check");
    let ms = elapsed_ms(t0);
    c.check(
        code == "200" && json_ok(&body, r#"assert "3 秒内没有完成" in j["module"]["detail"] and "core" not in j, j"#),
        "hung update check: {error, detail}",
        format!("update check: {code} {body}"),
    );
    c.check(
        ms < 7000,
        format!("hung update check answered at its limit ({ms} ms)"),
        format!("update check took {ms} ms"),
    );
    c.check(gone("sleep 1002"), "update check downloads killed", "update check processes left");

    // a diagnosis that hangs takes no state lock: start / stop still work meanwhile
    let port = wp;
    let diag_bg = std::thread::spawn(move || {
        run(Command::new("curl")
            .args(["-s", "-m", "30", "-o", "/dev/null", "-w", "%{http_code}", "-X", "POST", "-H", "X-Token: tok"])
            .arg(format!("http://127.0.0.1:{port}/cgi-bin/api?a=diag")))
        .out
    });
    sleep(0.5);
    let t0 = Instant::now();
    let (code, body) = m.api("POST", "a=core&op=start");
    let ms = elapsed_ms(t0);
    c.check(
        code == "200" && ms < 3000,
        format!("core start during a hung diagnosis ({ms} ms)"),
        format!("core start during diag: {code} in {ms} ms {body}"),
    );
    // the pause button during a hung diagnosis: not held behind it (the diagnosis takes no
    // state lock), `service stop` really runs and the answer comes in time
    write(&calls, "");
    sleep(0.5);
    let t0 = Instant::now();
    let (code, body) = m.api("POST", "a=core&op=stop");
    let ms = elapsed_ms(t0);
    c.check(
        code == "200" && ms < 4000,
        format!("pause during a hung diagnosis answered ({ms} ms)"),
        format!("stop during diag: {code} in {ms} ms {body}"),
    );
    c.check(
        has(&calls, "^service stop locked="),
        "pause during a hung diagnosis ran service stop",
        format!("service stop not called during diag: {}", read(&calls)),
    );
    c.check(!diag_bg.is_finished(), "the diagnosis was still running meanwhile", "diag ended before the stop test");
    let dcode = diag_bg.join().unwrap();
    c.check(dcode == "504", "hung diagnosis: 504 at its limit", format!("diag: {dcode}"));
    m.api("POST", "a=core&op=start");
    c.check(gone("sleep 1003"), "diag processes killed (a hung nc cannot stay)", "diag processes left");
    let (code, _) = m.api("POST", "a=diag");
    c.check(code == "504", "a diagnosis can run again", format!("second diag: {code}"));

    // stop while the core ignores SIGTERM: the supervisor SIGKILLs it, answer in time, lock free
    sleep(0.5);
    let p = m.pid("concord.pid");
    c.check(proc_alive(&p), "core running (ignores SIGTERM)", "no core to stop");
    let t0 = Instant::now();
    let (code, body) = m.api("POST", "a=core&op=stop");
    let ms = elapsed_ms(t0);
    c.check(
        code == "200" && ms < 5000,
        format!("stop with a core that ignores SIGTERM: {ms} ms"),
        format!("stop: {code} in {ms} ms {body}"),
    );
    sleep(0.3);
    let zombie = read(format!("/proc/{p}/stat")).contains(") Z ");
    c.check(!(proc_alive(&p) && !zombie), "core killed (SIGKILL after 1 s)", "core survived the stop");
    // NetProxy ErrForcedTermination: the forced kill is said, not passed off as a clean stop
    c.has(&slog, "watchdog: core did not exit within 1s of SIGTERM, killed", "forced kill logged");
    c.check(
        read(d.join("run/last_error")).contains("核心已强制终止，无法确认入站及路由清理"),
        "forced kill in run/last_error",
        format!("last_error: {}", read(d.join("run/last_error"))),
    );
    c.check(m.no_lock(), "lock released after the stop", "lock left after the stop");
    // stop whose script hangs (kited / data plane down stuck): 504 at the limit, lock free
    m.api("POST", "a=core&op=start");
    write(t.join("stop.hang"), "");
    let t0 = Instant::now();
    let (code, body) = m.api("POST", "a=core&op=stop");
    let ms = elapsed_ms(t0);
    c.check(
        code == "504" && ms < 8000,
        format!("hung stop: 504 after {ms} ms"),
        format!("hung stop: {code} in {ms} ms"),
    );
    c.check(body.contains("停止核心超时"), "hung stop: message", format!("hung stop body: {body}"));
    c.check(m.no_lock(), "lock released after the hung stop", "lock left after the hung stop");
    c.check(gone("sleep 1004"), "hung stop processes killed", "hung stop processes left");
    rm(t.join("stop.hang"));
    m.b(&["ctl", "core-stop"]);

    // app icons: no BB in the environment, no cached icons, a fake pm and real (test) APKs
    // (apk.rs restored in fix/http-api-icons for managers without ksu://icon, MIGRATION.md)
    let body_bytes = || std::fs::read(t.join("body")).unwrap_or_default();
    let exp = |n: &str| std::fs::read(apk.join("expect").join(n)).unwrap_or_default();
    let (code, _) = m.api("GET", "a=appicon&p=com.example.chat");
    c.check(
        code == "200" && body_bytes() == exp("chat.icon"),
        "appicon: obfuscated names, xxxhdpi bitmap chosen",
        format!("appicon chat: {code}"),
    );
    let (code, _) = m.api("GET", "a=appicon&p=com.example.video");
    c.check(
        code == "200" && body_bytes() == exp("video.icon"),
        "appicon: adaptive icon -> foreground WebP (sparse table)",
        format!("appicon video: {code}"),
    );
    let (code, _) = m.api("GET", "a=appicon&p=com.example.plain");
    c.check(code == "404", "appicon: framework icon -> 404 (panel placeholder)", format!("appicon plain: {code}"));
    let pmc = t.join("pm.calls");
    let n = count(&pmc, "list packages -f");
    c.check(n == 1, "pm list packages -f once for all icons", format!("pm list -f ran {n} times"));
    c.check(!file_grep(&pmc, "pm path"), "no pm path per package", "pm path per package");
    let none = read(d.join("run/icons/com.example.plain.png.none"));
    c.check(
        none.contains(&mtime(apk.join("plain.apk")).to_string()),
        "no-icon cache records the APK's mtime",
        format!(".none content: {none}"),
    );
    let h = m.headers("a=appicon&p=com.example.chat").to_ascii_lowercase();
    c.check(
        h.lines().any(|l| l.starts_with("content-type: image/png"))
            && h.lines().any(|l| l.starts_with("cache-control: private, max-age=86400")),
        "appicon: cached icon served with a day's browser cache",
        format!("appicon headers: {h}"),
    );
    // an app update (new APK mtime) is read again
    copy(apk.join("chat.apk"), apk.join("plain.apk"));
    set_mtime(apk.join("plain.apk"), 1893456000); // 2030-01-01
    let (code, _) = m.api("GET", "a=appicon&p=com.example.plain");
    c.check(code == "200", "updated APK read again despite the no-icon cache", format!("after update: {code}"));
    let (code, _) = m.api("GET", "a=appicon&p=../x");
    c.check(code == "400", "appicon: bad package refused", format!("appicon ../x: {code}"));

    // HTTP hardening (API-1 / API-8 / API-10, NetProxy httpapi/server.go:159, :321-328)
    let curl = |args: &[&str]| {
        run(Command::new("curl")
            .args(["-s", "-m", "20", "-o", "/dev/null", "-w", "%{http_code}"])
            .args(args)
            .arg(format!("http://127.0.0.1:{}/cgi-bin/api?a=rules&id=pa", m.wp)))
        .out
    };
    let rules_before = read(d.join("profiles/pa/rules"));
    let code = curl(&["-X", "POST", "-H", "X-Token: tok", "-H", "Transfer-Encoding: chunked", "--data-binary", "X"]);
    c.check(
        code == "411" && read(d.join("profiles/pa/rules")) == rules_before,
        "http: chunked POST refused (411), rules kept",
        format!("chunked POST: {code}"),
    );
    let code = curl(&["-I", "-H", "X-Token: tok"]);
    c.check(code == "405", "http: HEAD on the API refused (405), nothing run", format!("HEAD: {code}"));
    // a 16 MiB Content-Length without the token: refused on the headers, no body waited for
    let t0 = Instant::now();
    let o = run(Command::new("python3").arg("-c").arg(
        "import socket,sys; s=socket.create_connection(('127.0.0.1',int(sys.argv[1])),10); s.settimeout(10); \
         s.sendall(b'POST /cgi-bin/api?a=rules&id=pa HTTP/1.1\\r\\nHost: 127.0.0.1:'+sys.argv[1].encode()+b'\\r\\nContent-Length: 16777216\\r\\n\\r\\n'); \
         print(s.recv(64).decode(errors='replace').split('\\r\\n')[0])",
    )
    .arg(m.wp.to_string()));
    let ms = elapsed_ms(t0);
    c.check(
        o.out.contains(" 401") && ms < 8000,
        format!("http: big Content-Length without token answered 401 from the headers ({ms} ms)"),
        format!("big body no token: {:?} in {ms} ms", o.out),
    );

    // proxy-group icons: fetched once, cached, same origin; failures remembered, bad URLs refused
    let www = t.join("www");
    write(www.join("icon.png"), apk::png([200, 40, 40], 48));
    write(
        www.join("i.svg"),
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 2 2\"><rect width=\"2\" height=\"2\"/></svg>",
    );
    let hp = free_port();
    let hs = http::static_files(hp, &www);
    // bin/gidrun records that a download ran as the core's gid (concordd fetch::icon, no script)
    let gc = t.join("gidrun.calls");
    stub_with(d.join("bin/gidrun"), "gidrun", &[("STUB_GIDRUN_LOG", &gc.display().to_string())]);
    write(&gc, "");
    let (code, body) = m.api("GET", &format!("a=groupicon&u=http://127.0.0.1:{hp}/icon.png"));
    c.check(
        code == "200" && body_bytes() == std::fs::read(www.join("icon.png")).unwrap(),
        "groupicon: downloaded and served",
        format!("groupicon: {code} {}", body.chars().take(200).collect::<String>()),
    );
    c.check(
        file_grep(&gc, "icon.png"),
        "groupicon: core stopped -> direct as the core's gid",
        format!("groupicon: gidrun not used: {}", read(&gc)),
    );
    c.check(!exists(d.join("scripts/fetchicon.sh")), "groupicon: no fetchicon.sh needed", "fetchicon.sh present");
    // while the core runs the first try is as root (through the TProxy rules, i.e. the core)
    copy(www.join("icon.png"), www.join("icon2.png"));
    // (BUG-3: a running core is a process of bin/concord, NetProxy service/control.go:381-406;
    // the fake core of this test is put back after)
    let core_bin = std::fs::read(d.join("bin/concord")).unwrap();
    stub_with(d.join("bin/concord"), "sleep", &[]);
    let fc = Bg::spawn(Command::new(d.join("bin/concord")).arg("600"));
    write(d.join("run/concord.pid"), format!("{}\n", fc.pid()));
    write(&gc, "");
    sleep(0.3);
    let (code, _) = m.api("GET", &format!("a=groupicon&u=http://127.0.0.1:{hp}/icon2.png"));
    c.check(
        code == "200" && read(&gc).is_empty(),
        "groupicon: core running -> root first, no gidrun",
        format!("groupicon via core: {code} {}", read(&gc)),
    );
    drop(fc);
    rm(d.join("run/concord.pid"));
    rm(d.join("bin/concord"));
    write(d.join("bin/concord"), core_bin);
    chmod(d.join("bin/concord"), 0o755);
    rm(d.join("bin/gidrun"));
    // more than 1 MB is refused (curl --max-filesize), nothing partial kept
    let mut big = b"\x89PNG\r\n\x1a\n".to_vec();
    big.extend(vec![0u8; 1_100_000]);
    write(www.join("big.png"), big);
    let (code, _) = m.api("GET", &format!("a=groupicon&u=http://127.0.0.1:{hp}/big.png"));
    c.check(code == "404", "groupicon: over 1 MB refused", format!("groupicon big: {code}"));
    let gi = d.join("run/groupicons");
    let any_ext = |ext: &str| {
        std::fs::read_dir(&gi)
            .map(|r| r.flatten().any(|e| e.file_name().to_string_lossy().ends_with(ext)))
            .unwrap_or(false)
    };
    c.check(!any_ext(".tmp"), "groupicon: no partial file left", "groupicon: partial file left");
    let h = m.headers(&format!("a=groupicon&u=http://127.0.0.1:{hp}/i.svg")).to_ascii_lowercase();
    c.check(
        h.lines().any(|l| l.starts_with("content-type: image/svg+xml"))
            && h.lines().any(|l| l.starts_with("content-security-policy: ") && l.contains("sandbox")),
        "groupicon: SVG served sandboxed",
        format!("groupicon svg: {h}"),
    );
    drop(hs);
    let (code, _) = m.api("GET", &format!("a=groupicon&u=http://127.0.0.1:{hp}/icon.png"));
    c.check(code == "200", "groupicon: served from the cache (source gone)", format!("groupicon cache: {code}"));
    let t0 = Instant::now();
    let (code, _) = m.api("GET", &format!("a=groupicon&u=http://127.0.0.1:{hp}/missing.png"));
    let ms = elapsed_ms(t0);
    c.check(
        code == "404",
        format!("groupicon: unreachable -> 404 ({ms} ms)"),
        format!("groupicon unreachable: {code}"),
    );
    c.check(any_ext(".none"), "groupicon: failure remembered", "groupicon: no .none");
    let (code, _) = m.api("GET", "a=groupicon&u=file:///etc/passwd");
    c.check(code == "400", "groupicon: non-http URL refused", format!("groupicon file url: {code}"));

    // ---- errors carry their reason (detail) to the panel
    // each part says its host and curl's reason in words; failures in service.log
    let cc = t.join("curl.calls");
    write(t.join("gh.mode"), "t28\n");
    let (code, body) = m.api("GET", "a=update&op=check");
    c.check(
        code == "200"
            && json_ok(
                &body,
                r#"m=j["module"]; assert m["error"]=="无法读取 update.json" and "raw.githubusercontent.com" in m["detail"] and "curl 28" in m["detail"], m; assert "core" not in j, j"#,
            ),
        "update check: says its host and curl's reason",
        format!("update check parts: {code} {body}"),
    );
    c.has(&slog, "upgrade: check failed: module", "update check failure in service.log");
    c.check(!file_grep(&cc, "--doh-url"), "update check: CURL_NO_DOH honoured", "CURL_NO_DOH ignored");
    let (code, body) = m.upgrade(30);
    c.check(
        code == "202"
            && json_ok(
                &body,
                r#"assert j["state"]=="error" and j["message"].startswith("读取 update.json 失败：raw.githubusercontent.com：超时"), j"#,
            ),
        "module upgrade: the reason with host and curl's message",
        format!("module upgrade: {code} {body}"),
    );
    write(t.join("gh.mode"), "dns\n");
    let (code, body) = m.upgrade(30);
    c.check(
        code == "202"
            && json_ok(&body, r#"assert j["state"]=="error" and j["message"].startswith("读取 update.json 失败：raw.githubusercontent.com：域名解析失败"), j"#)
            && body.contains("Could not resolve host"),
        "module upgrade: DNS failure in words",
        format!("module upgrade dns: {code} {body}"),
    );
    c.check(m.no_lock(), "lock released after a failed upgrade", "lock left after an upgrade");
    write(t.join("gh.mode"), "ok\n");
    let (code, body) = m.api("GET", "a=update&op=check");
    c.check(
        code == "200" && json_ok(&body, r#"assert j=={"module":{"installed":"","latest":"v2","available":True}}, j"#),
        "update check: versions from update.json",
        format!("update check ok: {code} {body}"),
    );
    let (code, _) = m.api("POST", "a=update&op=core");
    c.check(code == "400", "core upgrade: gone (bad op)", format!("op=core: {code}"));

    // N-1: the upgrade through the root manager's installer with the repository's customize.sh
    // (device paths pointed at this test's): its `service stop` is the real concordd's, which takes
    // the state lock itself (the job holds none; before, the backend held it while the installer
    // ran, the stop waited its 120 s for it and the installer was killed at its limit, here 20 s).
    // The new module's concordd stands in for `concordd install` (records its call, runs the
    // installed concordd's `web restart` as install does, removes MODPATH/files): the backend
    // is restarted under the job, whose result the new backend still answers (run/upgrade.json).
    m.b(&["ctl", "core-stop"]);
    rm(d.join("run/concord.pid"));
    rm(d.join("bin/concordd"));
    std::os::unix::fs::symlink(concordd(), d.join("bin/concordd")).unwrap();
    let cz = read(repo.join("customize.sh")).replace("/data/adb/concord", &d.display().to_string());
    write(t.join("customize.sh"), cz);
    let inst = format!(
        "#!/bin/sh\necho \"install $*\" >> {ts}/install.calls\n\"{}\" web restart >/dev/null 2>&1\nrm -rf \"$2/files\"\n",
        d.join("bin/concordd").display()
    );
    let mzip = apk::zip_with(
        &[
            ("module.prop", b"id=concord_tproxy\nversion=v2\nversionCode=100\n".to_vec()),
            ("files/bin/concordd", inst.into_bytes()),
        ],
        |_| true,
    );
    mkdirs(t.join("gh"));
    write(t.join("gh/m.zip.sha256"), format!("{}  m.zip\n", sha256_hex(&mzip)));
    write(t.join("gh/m.zip"), mzip);
    // the root manager's installer (ksud module install ZIP): the zip extracted to MODPATH (0644),
    // util_functions' ui_print / abort / set_perm, customize.sh sourced with BOOTMODE=true; a 2 s
    // pause first so a second request meets the running job
    write(
        t.join("fbin/ksud"),
        format!(
            "#!/bin/sh\n[ \"$1 $2\" = \"module install\" ] || exit 2\necho \"ksud $1 $2\" >> {ts}/install.calls\n/bin/sleep 2\n\
             L=$(cat {ts}/data/run/api.lock/pid 2>/dev/null)\n\
             echo \"lock ${{L:-none}} env ${{CONCORD_LOCKED:-none}} cmd $(tr '\\0' ' ' < /proc/$L/cmdline 2>/dev/null)\" >> {ts}/install.calls\n\
             M={ts}/modpath; rm -rf \"$M\"; mkdir -p \"$M\"\n\
             python3 -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])' \"$3\" \"$M\" || exit 1\n\
             ui_print() {{ echo \"$1\"; }}\nabort() {{ echo \"$1\"; exit 1; }}\nset_perm() {{ chmod \"$4\" \"$1\"; }}\n\
             MODPATH=$M; BOOTMODE=true; ARCH=arm64\n. {ts}/customize.sh\n"
        ),
    );
    chmod(t.join("fbin/ksud"), 0o755);
    let dpid = m.pid("concordd.pid");
    let (code, body) = m.api("POST", "a=update&op=module");
    c.check(
        code == "202" && body == r#"{"ok":true,"state":"running"}"#,
        "module upgrade: a background job (202 at once)",
        format!("upgrade start: {code} {body}"),
    );
    let (code, _) = m.api("POST", "a=update&op=module");
    c.check(
        code == "409",
        "module upgrade: a second one while it runs is refused (409)",
        format!("second upgrade: {code}"),
    );
    let t0 = Instant::now();
    let mut last = String::new();
    while t0.elapsed().as_secs() < 60 {
        sleep(0.3);
        let (c2, b2) = m.api("GET", "a=update&op=progress");
        if c2 == "200" && !b2.contains("\"state\":\"running\"") {
            last = b2;
            break;
        }
    }
    c.check(
        json_ok(&last, r#"assert j["state"]=="ok" and j["step"]=="done" and "已安装 v2 并已生效" in j["message"] and "重启手机后生效" not in j["message"], j"#),
        format!("module upgrade: installed through customize.sh in {} s, applied", t0.elapsed().as_secs()),
        format!("upgrade result: {last} (install: {}; service.log: {:?})", read(t.join("install.calls")), read(&slog).lines().rev().take(8).collect::<Vec<_>>()),
    );
    let ic = read(t.join("install.calls"));
    c.check(
        ic.contains("ksud module install") && ic.contains(&format!("install {} true", t.join("modpath").display())),
        "module upgrade: the installer ran customize.sh, which ran the new concordd install",
        format!("install calls: {ic}"),
    );
    // 问题 3: the installer runs under the state lock, held by the job itself (not the backend,
    // which the install restarts) and handed down with CONCORD_LOCKED, so nothing starts between
    // customize.sh's stop and start and its own stop / start do not wait for it (N-1)
    let lk = ic.lines().find(|l| l.starts_with("lock ")).unwrap_or("");
    let w: Vec<&str> = lk.split_whitespace().collect();
    c.check(
        w.len() > 4 && w[1] != "none" && w[1] == w[3] && w[1] != dpid && lk.contains("update module-job"),
        "module upgrade: the installer runs under the state lock held by the job (CONCORD_LOCKED)",
        format!("lock during install: {lk:?}"),
    );
    c.has(
        &slog,
        "concordd service stop: by panel:update module",
        "module upgrade: customize.sh stopped the installed version (its service stop took the lock)",
    );
    let np = m.pid("concordd.pid");
    c.check(
        !np.is_empty() && np != dpid,
        "module upgrade: the backend was restarted by the install",
        format!("daemon pid {dpid} -> {np}"),
    );
    c.check(
        !t.join("modpath/files").exists(),
        "module upgrade: MODPATH/files removed (install done)",
        "modpath files left",
    );
    c.check(m.no_lock(), "lock released after the upgrade", "lock left after the upgrade");
    rm(d.join("bin/concordd"));

    // the exit address lookup (a=exitip, exitip.rs) is gone: NetProxy has none
    let (code, _) = m.api("GET", "a=exitip");
    c.check(code == "404", "exitip: gone (unknown action)", format!("exitip: {code}"));
    m.b(&["ctl", "core-stop"]);
    rm(d.join("run/concord.pid"));

    m.b(&["web", "stop"]);
    c.done();
}
