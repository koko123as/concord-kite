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
    fn headers(&self, q: &str) -> String {
        run(Command::new("curl")
            .args(["-s", "-D", "-", "-o", "/dev/null", "-H", "X-Token: tok"])
            .arg(format!("http://127.0.0.1:{}/cgi-bin/api?{q}", self.wp)))
        .out
    }
    fn pid(&self, f: &str) -> String {
        read(self.d.join("run").join(f)).trim().to_string()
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
    for s in ["scripts", "bin", "lib", "run", "profiles/pa"] {
        mkdirs(d.join(s));
    }
    mkdirs(t.join("calls.d"));
    let repo = repo();
    let ini = d.join("settings.ini");
    copy(repo.join("files/settings.ini"), &ini);
    let ps = free_ports(2);
    let (tp, wp) = (ps[0], ps[1]);
    sed_key(&ini, "TPROXY_PORT", &tp.to_string());
    sed_key(&ini, "WEB_PORT", &wp.to_string());
    sed_key(&ini, "WATCHDOG_MAX", "2");
    write(d.join("token"), "tok\n");
    let calls = t.join("calls");
    let slog = d.join("run/service.log");
    // fake core: listens on the TProxy port until killed (the loader stub runs it)
    write_exec(
        d.join("lib/ld-musl-aarch64.so.1"),
        &format!("#!/bin/sh\necho \"core $*\" >> \"{ts}/calls\"\nexec python3 -c 'import socket,time; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((\"127.0.0.1\", {tp})); s.listen(); time.sleep(3600)' concord-fake-core\n"),
    );
    write(d.join("bin/concord"), "");
    // `concordd ebpf` (CONCORDD_EBPF_CMD) and `concordd service` (CONCORDD_SERVICE_CMD): stubs
    // that record their calls
    for s in ["ebpf", "service"] {
        write_exec(
            t.join(s),
            &format!("#!/bin/sh\necho \"{s} $* locked=${{CONCORD_LOCKED:-}}\" >> \"{ts}/calls\"\n[ \"$1 $2\" = \"update pb\" ] && {{ echo \"boom https://sub.example.com/x\" >&2; exit 1; }}\necho OK\n"),
        );
    }
    write(&calls, "");
    // bin/curl for the updater's downloads (subscriptions in concordd profile's worker, Geo
    // databases in concordd geo): /a is a profile, anything else fails like curl -f with the
    // address in its message. run/Country.mmdb is there, so the automatic Geo update really
    // downloads (and fails)
    mkdirs(t.join("js"));
    write_exec(
        d.join("bin/curl"),
        &format!("#!/bin/sh\nfor a; do U=$a; done\necho \"profile-dl $U\" >> \"{ts}/calls\"\ncase \"$U\" in */a) echo \"proxies: []\" ;; *) echo \"curl: (22) boom https://sub.example.com/x\" >&2; exit 22 ;; esac\n"),
    );
    write(d.join("run/Country.mmdb"), "country v1");
    let mut m = Dm {
        t: t.clone(),
        d: d.clone(),
        wp,
        env: vec![
            ("CONCORD_DIR".into(), d.display().to_string()),
            ("CONCORDD_SERVICE_CMD".into(), t.join("service").display().to_string()),
            ("CONCORDD_EBPF_CMD".into(), t.join("ebpf").display().to_string()),
            ("CONCORDD_UPDATE_GRACE".into(), "0".into()),
            ("CONCORD_JS_TMP".into(), t.join("js").display().to_string()),
            ("PROFILE_NO_DROP".into(), "1".into()),
            ("CURL_NO_DOH".into(), "1".into()),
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
    // the terminal calls concordd update directly (scripts/upgrade.sh is gone): a bad channel is
    // refused
    let o = m.b(&["update", "core", "al pha"]);
    c.check(
        o.rc == 2 && o.both().contains("bad channel al pha"),
        "update: bad channel -> exit 2 with usage",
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
    write(&calls, "");
    kill(&p1, "9");
    c.check(
        wait_for(&calls, 30, "ebpf down locked="),
        "crash (FAIL_MODE=open): data plane down",
        "crash: no ebpf down",
    );
    c.has(&slog, "core exited unexpectedly (status -1, crash 1", "crash logged");
    c.check(wait_for(&calls, 60, "ebpf up"), "core restarted after the backoff, data plane up", "no restart");
    let p2 = m.pid("concord.pid");
    c.check(p2 != p1, "new core pid", "same pid");
    c.check(
        file_grep(&calls, &format!("locked={}", m.pid("concordd.pid"))),
        "scripts run with the daemon's lock (CONCORD_LOCKED)",
        "lock not passed",
    );
    // the stub logs "ebpf up" while the watchdog still holds the lock: give it a moment to drop it
    c.check(wait_until(30, || m.no_lock()), "lock released after the restart", "lock left behind");
    // lock busy: the restart waits
    mkdirs(d.join("run/api.lock"));
    write(d.join("run/api.lock/pid"), format!("{}\n", std::process::id()));
    write(&calls, "");
    kill(&p2, "9");
    sleep(1.5);
    c.check(!file_grep(&calls, "ebpf down"), "lock busy: crash handling waits", "ran while the lock was held");
    rm(d.join("run/api.lock"));
    c.check(
        wait_for(&calls, 80, "ebpf down"),
        "lock free again: crash handled (retry)",
        "no retry after the lock was freed",
    );
    c.check(wait_for(&calls, 120, "ebpf up"), "restarted after the retry", "no restart after the retry");
    // more than WATCHDOG_MAX crashes: give up
    let p3 = m.pid("concord.pid");
    write(&calls, "");
    kill(&p3, "9");
    c.check(
        wait_for(&d.join("run/last_error"), 120, "已停止自动重启"),
        "gives up after WATCHDOG_MAX crashes",
        "did not give up",
    );
    // stop: no restart
    m.b(&["ctl", "core-start", ""]);
    let p4 = m.pid("concord.pid");
    write(&calls, "");
    c.check(m.b(&["ctl", "core-stop"]).out.starts_with("OK"), "core-stop", "");
    sleep(2.5);
    c.check(!proc_alive(&p4), "core stopped", "core still running");
    c.check(!has(&calls, "^ebpf "), "stop is not a crash", "stop treated as a crash");
    c.check(!exists(d.join("run/concord.pid")), "pid file removed", "pid file left");
    // daemon restart adopts a running core
    m.b(&["ctl", "core-start", ""]);
    let p5 = m.pid("concord.pid");
    m.b(&["web", "stop"]);
    sleep(0.3);
    c.check(proc_alive(&p5), "core survives a daemon stop", "core died with the daemon");
    m.b(&["web", "start"]);
    sleep(0.5);
    c.has(&slog, &format!("watching the running core (pid {p5})"), "restarted daemon adopts the core (pidfd)");
    write(&calls, "");
    kill(&p5, "9");
    c.check(wait_for(&calls, 40, "ebpf down"), "adopted core's crash noticed", "adopted core crash missed");
    c.check(wait_for(&calls, 60, "ebpf up"), "adopted core restarted", "adopted core not restarted");
    m.b(&["ctl", "core-stop"]);

    // ---- updater: due profile updated at once (grace 0), failure retried later, no busy loop
    write(d.join("profiles/pa/url"), "https://sub.example.com/a\n");
    write(d.join("profiles/pa/meta"), "name=A\ninterval=1\nupdated=1000\n");
    write(d.join("profiles/current"), "pa\n");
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
    c.check(n == 1, "updater: failed profile waits 30 min (no retry loop)", format!("updater retried {n} times"));
    let r: i64 = read(d.join("profiles/pb/meta"))
        .lines()
        .find_map(|l| l.strip_prefix("retry_at=").map(|v| v.parse().unwrap_or(0)))
        .unwrap_or(0);
    c.check(r > now(), "updater: retry_at in the future", format!("retry_at {r}"));
    let n = count(&calls, "profile-dl .*/country-lite.mmdb");
    c.check(
        n <= 1,
        format!("updater: failed geo job not repeated ({n} downloads)"),
        format!("geo downloaded {n} times"),
    );
    c.has(
        &slog,
        "geo: failed Country.mmdb: github.com：服务器返回错误（curl 22：boom <url>）",
        "updater: geo failure logged in-process (host and curl's reason)",
    );
    m.b(&["web", "stop"]);
    // not due when the daemon starts again below (its download would meet the next bin/curl)
    write(d.join("profiles/pa/meta"), format!("name=A\ninterval=1\nupdated={}\n", now()));

    // ---- time limits: nothing a script does can hold a panel request or the state lock forever
    // (r8-fix32: a hung `toybox nc -u` in diag kept the lock and every panel button busy), app
    // icons straight from the APK (no BB, no icon cache: tests/apk/mkapk.py), proxy-group icons
    let apk = t.join("apk");
    let o = run(Command::new("python3").arg(repo.join("tests/apk/mkapk.py")).arg(&apk));
    if o.rc != 0 {
        c.bad("mkapk.py");
    }
    mkdirs(t.join("fbin"));
    mkdirs(t.join("www"));
    write(t.join("pk.list"), "com.example.chat 10100 0 /data/user/0/com.example.chat default 3003\ncom.example.video 10101 0 x default 3003\ncom.example.plain 10102 0 x default 3003\n");
    let apks = apk.display();
    write_exec(
        t.join("fbin/pm"),
        &format!("#!/bin/sh\necho \"pm $*\" >> \"{ts}/pm.calls\"\n[ \"$*\" = 'list packages -f' ] && for a in chat video plain; do echo \"package:{apks}/$a.apk=com.example.$a\"; done\nexit 0\n"),
    );
    rm(d.join("run/icons"));
    rm(d.join("run/icons.stamp"));
    rm(d.join("run/pkgapks"));
    // bin/curl: a fake GitHub for concordd's update module (update.json / releases, behaviour
    // from $T/gh.mode: hang | t28 | dns | ok; argv and the -K config recorded); anything else is
    // the host's curl
    let real_curl = which("curl").unwrap();
    write_exec(
        d.join("bin/curl"),
        &format!(
            r#"#!/bin/sh
U=; prev=; out=; cfg=
for a; do case "$a" in *update.json|*update.json.sha256|*/releases*) U=$a ;; esac; [ "$prev" = -o ] && out=$a; [ "$prev" = -K ] && cfg=$a; prev=$a; done
# a Geo download that never ends, with a background child that keeps the output pipe open
case "$*" in *country-lite.mmdb*) ( sleep 1001 ) & sleep 1001 ;; esac
[ -n "$U" ] || exec "{rc}" "$@"
echo "curl $*" >> "{ts}/curl.calls"; [ -n "$cfg" ] && cat "$cfg" >> "{ts}/curl.calls"
case "$(cat "{ts}/gh.mode" 2>/dev/null)" in
  hang) ( sleep 1002 ) & sleep 1002 ;;
  t28) echo "curl: (28) Connection timed out after 8001 milliseconds" >&2; exit 28 ;;
  dns) echo "curl: (6) Could not resolve host: api.github.com" >&2; exit 6 ;;
esac
case "$U" in
  *update.json) echo '{{"version":"v2","versionCode":100,"zipUrl":"https://x.invalid/m.zip"}}' > "$out" ;;
  *) echo '[{{"tag_name":"v9.9.9","prerelease":false,"assets":[{{"browser_download_url":"https://x.invalid/c-aarch64-unknown-linux-musl"}}]}}]' > "$out" ;;
esac
"#,
            rc = real_curl.display()
        ),
    );
    write(t.join("gh.mode"), "hang\n");
    write(d.join("bin/concord.tag"), "v0.1.1\n");
    // a fake core that ignores SIGTERM (only SIGKILL ends it)
    write_exec(
        d.join("lib/ld-musl-aarch64.so.1"),
        &format!("#!/bin/sh\necho \"core $*\" >> \"{ts}/calls\"\nexec python3 -c 'import signal,socket,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((\"127.0.0.1\", {tp})); s.listen(); time.sleep(3600)' concord-fake-core\n"),
    );
    // scripts that never end, each with a background child that keeps the output pipe open
    let b = concordd();
    let bs = b.display();
    let ds = d.display();
    write_exec(
        t.join("service"),
        &format!(
            r#"#!/bin/sh
echo "service $* locked=${{CONCORD_LOCKED:-}}" >> "{ts}/calls"
case "$1" in
  diag) ( sleep 1003 ) & sleep 1003 ;;
  stop) [ -f "{ts}/stop.hang" ] && {{ ( sleep 1004 ) & sleep 1004; }}
        "{bs}" ctl core-stop; rm -f "{ds}/run/concord.pid"; echo 'core stopped' ;;
  start) "{bs}" ctl core-start '' ;;
  status) echo stopped ;;
  apply) echo 'OK 已热重载' ;;
esac
exit 0
"#
        ),
    );
    // the automatic Geo update is not due after the restart: only the panel's request meets the
    // hung download
    write(d.join("run/geo.stamp"), format!("{}\n", now()));
    for (k, v) in [
        ("CONCORD_PKG_LIST", t.join("pk.list").display().to_string()),
        ("CONCORDD_LIMIT_DOWNLOAD", "3".into()),
        ("CONCORDD_LIMIT_DIAG", "6".into()),
        ("CONCORDD_LIMIT_CHECK", "3".into()),
        ("CONCORDD_LIMIT_STOP", "4".into()),
        ("CURL_NO_DOH", "1".into()),
    ] {
        m.setenv(k, v);
    }
    let path = format!("{}:{}", t.join("fbin").display(), std::env::var("PATH").unwrap_or_default());
    let o = run(m.cmd(&["web", "start"]).env("PATH", &path));
    if o.rc != 0 {
        c.bad("daemon restart for the time limit tests");
    }

    // a download that never ends: 504 at its limit, the lock is free right after
    let t0 = Instant::now();
    let (code, body) = m.api("POST", "a=geo_update");
    let ms = elapsed_ms(t0);
    c.check(code == "504", "hung geo_update: 504", format!("{code} {body}"));
    c.check(ms < 7000, format!("hung geo_update answered at its limit ({ms} ms)"), format!("geo_update took {ms} ms"));
    c.check(
        body.contains("\"error\":\"更新 Geo 数据超时（3 秒），已终止\""),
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
    c.has(&slog, "geo update force timed out after 3 s, killed", "timeout logged");

    // update check whose downloads never answer: each part says it did not finish in time, no lock
    let t0 = Instant::now();
    let (code, body) = m.api("GET", "a=update&op=check");
    let ms = elapsed_ms(t0);
    c.check(
        code == "200"
            && json_ok(&body, r#"assert all("3 秒内没有完成" in j[k]["detail"] for k in ("module","core")), j"#),
        "hung update check: each part {error, detail}",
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
    let body_bytes = || std::fs::read(t.join("body")).unwrap_or_default();
    let exp = |n: &str| std::fs::read(apk.join("expect").join(n)).unwrap_or_default();
    let (code, _) = m.api("GET", "a=appicon&p=com.example.chat");
    c.check(
        code == "200" && body_bytes() == exp("chat.icon"),
        "appicon: obfuscated names, xxxhdpi bitmap chosen",
        format!("appicon chat: {code}"),
    );
    let h = m.headers("a=appicon&p=com.example.chat");
    c.check(
        h.to_ascii_lowercase().contains("x-app-label: %e8%81%8a%e5%a4%a9"),
        "appicon: zh-CN label (X-App-Label)",
        format!("label header: {h}"),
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
    let (_, body) = m.api("GET", "a=apps");
    c.check(
        body.contains("\"n\":\"聊天\"") && body.contains("\"n\":\"Video Player\""),
        "apps: labels from the APKs",
        format!("apps labels: {body}"),
    );
    let none = read(d.join("run/icons/com.example.plain.png.none"));
    c.check(
        none.contains(&mtime(apk.join("plain.apk")).to_string()),
        "no-icon cache records the APK's mtime",
        format!(".none content: {none}"),
    );
    // an app update (new APK mtime) is read again
    copy(apk.join("chat.apk"), apk.join("plain.apk"));
    set_mtime(apk.join("plain.apk"), 1893456000); // 2030-01-01
    let (code, _) = m.api("GET", "a=appicon&p=com.example.plain");
    c.check(code == "200", "updated APK read again despite the no-icon cache", format!("after update: {code}"));

    // proxy-group icons: fetched once, cached, same origin; failures remembered, bad URLs refused
    let www = t.join("www");
    copy(apk.join("expect/chat.icon"), www.join("icon.png"));
    write(
        www.join("i.svg"),
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 2 2\"><rect width=\"2\" height=\"2\"/></svg>",
    );
    let hp = free_port();
    let mut hs = Bg::spawn(
        Command::new("python3").args(["-m", "http.server", &hp.to_string(), "--bind", "127.0.0.1"]).current_dir(&www),
    );
    sleep(1.0);
    // bin/gidrun records that a download ran as the core's gid (concordd fetch::icon, no script)
    write_exec(d.join("bin/gidrun"), &format!("#!/bin/sh\n[ \"$1\" = /system/bin/true ] && exit 0\necho \"gidrun $*\" >> \"{ts}/gidrun.calls\"\nexec \"$@\"\n"));
    let gc = t.join("gidrun.calls");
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
    let fc = Bg::spawn(Command::new("python3").args(["-c", "import time; time.sleep(600)", "concord-fake-icon-core"]));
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
    hs.0.kill().ok();
    hs.wait();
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
                r#"m,c=j["module"],j["core"]; assert m["error"]=="无法读取 update.json" and "raw.githubusercontent.com" in m["detail"] and "curl 28" in m["detail"], m; assert c["error"]=="无法读取核心 Release" and "api.github.com" in c["detail"] and "超时（连接 8 秒 / 总共 20 秒）" in c["detail"], c"#,
            ),
        "update check: each part says its host and curl's reason",
        format!("update check parts: {code} {body}"),
    );
    c.has(&slog, "upgrade: check failed: module", "update check failure in service.log");
    c.check(!file_grep(&cc, "--doh-url"), "update check: CURL_NO_DOH honoured", "CURL_NO_DOH ignored");
    let (code, body) = m.api("POST", "a=update&op=module");
    c.check(
        code == "500" && body.contains("\"error\":\"读取 update.json 失败：raw.githubusercontent.com：超时"),
        "module upgrade: the reason with host and curl's message",
        format!("module upgrade: {code} {body}"),
    );
    write(t.join("gh.mode"), "dns\n");
    let (code, body) = m.api("POST", "a=update&op=core");
    c.check(
        code == "500"
            && body.contains("\"error\":\"读取核心 Release 失败：api.github.com：域名解析失败")
            && body.contains("Could not resolve host"),
        "core upgrade: DNS failure in words",
        format!("core upgrade: {code} {body}"),
    );
    c.check(m.no_lock(), "lock released after a failed upgrade", "lock left after an upgrade");
    write(t.join("gh.mode"), "ok\n");
    let (code, body) = m.api("GET", "a=update&op=check&channel=alpha");
    c.check(
        code == "200"
            && json_ok(
                &body,
                r#"assert j["module"]=={"installed":"","latest":"v2","available":True}, j; assert j["core"]["latest"]=="v9.9.9" and j["core"]["available"] is True, j"#,
            ),
        "update check: versions from update.json and the releases",
        format!("update check ok: {code} {body}"),
    );
    let (code, _) = m.api("GET", "a=update&op=check&channel=beta");
    c.check(code == "400", "update check: bad channel refused", format!("bad channel: {code}"));

    // ---- exit address through the core's probe listener (fake listener checks the proxy request)
    let pp = free_port();
    sed_key(&ini, "PROBE_PORT", &pp.to_string());
    m.b(&["ctl", "core-stop"]);
    rm(d.join("run/concord.pid"));
    let (code, body) = m.api("GET", "a=exitip");
    c.check(
        code == "200" && body.contains("\"running\":false"),
        "exitip: core stopped -> running:false (not an error answer)",
        format!("exitip stopped: {code} {body}"),
    );
    m.api("POST", "a=core&op=start");
    write(
        t.join("probe.py"),
        r#"import socket, sys, base64
port, mode = int(sys.argv[1]), sys.argv[2]
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", port)); s.listen()
want = "Basic " + base64.b64encode(b"probe:tok").decode()
while True:
    c, _ = s.accept(); req = c.recv(4096).decode("latin1")
    open(sys.argv[3], "a").write(req.split("\r\n")[0] + "\n")
    if want not in req:
        c.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
    elif mode == "down":
        c.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 11\r\n\r\ndial failed")
    elif req.startswith("GET http://ip-api.com/json/"):
        b = b'{"status":"success","country":"Singapore","countryCode":"SG","city":"Singapore","org":"Example Net","as":"AS1 X","query":"203.0.113.7"}'
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" % len(b) + b)
    else:
        c.sendall(b"HTTP/1.1 404 Not Found\r\n\r\n")
    c.close()
"#,
    );
    let plog = t.join("probe.log");
    let probe = |mode: &str| {
        Bg::spawn(Command::new("python3").arg(t.join("probe.py")).arg(pp.to_string()).arg(mode).arg(&plog))
    };
    let prb = probe("ok");
    sleep(0.5);
    let (code, body) = m.api("GET", "a=exitip");
    c.check(
        code == "200"
            && body.contains("\"ip\":\"203.0.113.7\"")
            && body.contains("\"countryCode\":\"SG\"")
            && body.contains("\"org\":\"Example Net\""),
        "exitip: through the core's probe listener",
        format!("exitip: {code} {body}"),
    );
    c.check(
        has(&plog, "^GET http://ip-api.com/json/"),
        "exitip: absolute-form proxy request with the panel token",
        format!("probe log: {}", read(&plog)),
    );
    drop(prb);
    let prb = probe("down");
    sleep(0.5);
    let (code, body) = m.api("GET", "a=exitip");
    c.check(
        code == "502"
            && body.contains("\"error\":\"出口查询失败\"")
            && body.contains("HTTP 502")
            && body.contains("dial failed"),
        "exitip: node down -> 502 with the core's answer",
        format!("exitip down: {code} {body}"),
    );
    drop(prb);
    let (code, body) = m.api("GET", "a=exitip");
    c.check(
        code == "502" && body.contains(&format!("127.0.0.1:{pp} 没有打开")),
        "exitip: no listener -> says the port and what to do",
        format!("exitip refused: {code} {body}"),
    );
    c.has(&slog, "exitip: ", "exitip failure logged");
    // UPDATE_VIA_CORE=1 with the core running: the update requests go to the probe listener, the
    // token only in curl's -K config file, never on its command line
    sed_key(&ini, "UPDATE_VIA_CORE", "1");
    write(&cc, "");
    let (code, _) = m.api("GET", "a=update&op=check");
    c.check(
        code == "200" && file_grep(&cc, &format!("-x http://127.0.0.1:{pp} -K ")),
        "update via core: through the probe listener (-x, -K)",
        format!("update via core: {code} {}", read(&cc)),
    );
    c.check(
        file_grep(&cc, "proxy-user = \"probe:tok\""),
        "update via core: credentials in the -K file",
        format!("no proxy-user in -K file: {}", read(&cc)),
    );
    let on_cmdline = read(&cc).lines().any(|l| l.starts_with("curl ") && l.contains("probe:tok"));
    c.check(!on_cmdline, "update via core: token not on the command line", "token on curl's command line");
    m.b(&["ctl", "core-stop"]);
    rm(d.join("run/concord.pid"));
    write(&cc, "");
    let (code, _) = m.api("GET", "a=update&op=check");
    c.check(
        code == "200" && !file_grep(&cc, " -x "),
        "update via core: direct while the core is stopped",
        format!("via core while stopped: {}", read(&cc)),
    );
    sed_key(&ini, "UPDATE_VIA_CORE", "0");

    m.b(&["web", "stop"]);
    c.done();
}
