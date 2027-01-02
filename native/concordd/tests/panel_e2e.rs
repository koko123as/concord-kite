//! End-to-end test of the web panel (panel/, built into files/run/ui): a real concordd with fake
//! module dirs (like tests/api.rs: heavy `concordd service` commands are stubs, profiles are
//! concordd's own), a mock core controller (common/doubles.rs, in
//! this process; was tests/panel/mock-controller.mjs), and headless
//! Chromium (Python Playwright, tests/panel/e2e.py) driving the panel through every call path.
//! Fails on any browser console error or unexpected failed request. (Was tests/panel-e2e.sh.)
//! Needs the built panel, python3 with playwright + chromium, curl. Without them the test
//! is skipped, unless REQUIRE_PANEL=1 (CI).
//!   SHOTS=DIR     also save screenshots (390x844, light and dark) to DIR
//!   SERVE=SECONDS only keep the servers up (for looking at the panel by hand)
mod common;
use common::*;
use std::process::Command;

const TOK: &str = "e2e0123456789abcdef0123456789ab";

#[test]
fn panel_e2e() {
    let mut c = Checks::new("panel-e2e");
    let repo = repo();
    let ui = repo.join("files/run/ui");
    let required = std::env::var("REQUIRE_PANEL").as_deref() == Ok("1");
    let playwright = have("python3") && run(Command::new("python3").args(["-c", "import playwright"])).rc == 0;
    let missing = if !ui.join("index.html").is_file() {
        Some("files/run/ui/index.html missing: build the panel first (cargo xtask build-panel)")
    } else if !have("curl") {
        Some("curl is needed")
    } else if !playwright {
        Some("python3 playwright is needed (pip install playwright && python3 -m playwright install chromium)")
    } else {
        None
    };
    if let Some(why) = missing {
        if required {
            panic!("{why}");
        }
        c.skip(why);
        c.done();
        return;
    }
    let tmp = Tmp::new("panel-e2e");
    let t = tmp.path().to_path_buf();
    let ts = tmp.s();
    // (e2e.py expects the mock controller on the panel's port + 10000)
    let (web, ctl) = loop {
        let w = 20000 + (free_port() % 20000);
        let free = |p: u16| std::net::TcpListener::bind(("127.0.0.1", p)).is_ok();
        if free(w) && free(w + 10000) {
            break (w, w + 10000);
        }
    };
    let probe = free_port();
    let cb = concordd();
    let cbs = cb.display().to_string();

    // ---- fixture (see tests/api.rs)
    let d = t.join("data");
    let ds = d.display().to_string();
    for s in ["scripts", "run", "profiles", "override", "revisions", "bin"] {
        mkdirs(d.join(s));
    }
    for s in ["bin", "sys", "gh", "js"] {
        mkdirs(t.join(s));
    }
    for e in std::fs::read_dir(repo.join("files/scripts")).unwrap().flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        if n.ends_with(".sh") || n.ends_with(".mjs") || n == "settings.def" || n == "profile.default.yaml" {
            copy(e.path(), d.join("scripts").join(&n));
        }
    }
    let cp = run(Command::new("cp").arg("-R").arg(&ui).arg(d.join("run/ui")));
    assert_eq!(cp.rc, 0, "cp ui");
    // the fake core: the stub's sleep role as bin/concord (BUG-3: status takes the pid file's
    // process only when /proc/PID/exe is bin/concord, NetProxy service/control.go:381-406)
    stub_with(d.join("bin/concord"), "sleep", &[]);
    // `concordd service` (CONCORDD_SERVICE_CMD): heavy commands are stubs, revisions and diag
    // are real (concord-stub role panel-service: the core is bin/concord above; $T/stop.hang,
    // $T/diag.hang make stop / diag hang)
    stub_with(
        t.join("service-stub"),
        "panel-service",
        &[("STUB_DIR", &ts), ("STUB_DATA", &ds), ("STUB_CONCORDD", &cbs)],
    );
    // bin/curl: a fake GitHub for concordd's updates (update.json / releases / the module zip
    // and its .sha256) and for kite-cn's cn.list (1000 networks, KITE_CN_URL): answers at once,
    // hangs ($T/check.hang), fails for both parts
    // ($T/check.fail) or for the core only ($T/check.partial); anything else (subscriptions) is
    // the host's curl
    let real_curl = which("curl").unwrap().display().to_string();
    // the module update: a zip holding module.prop (stored) and its sha256 file
    let mzip =
        apk::zip_with(&[("module.prop", b"id=concord_tproxy\nversion=r8-fix31\nversionCode=100\n".to_vec())], |_| true);
    write(t.join("gh/m.zip.sha256"), format!("{}  m.zip\n", sha256_hex(&mzip)));
    write(t.join("gh/m.zip"), mzip);
    // (concord-stub role panel-curl; its settings travel with the copy the profile worker runs)
    stub_with(d.join("bin/curl"), "panel-curl", &[("STUB_DIR", &ts), ("STUB_REAL_CURL", &real_curl)]);
    write(d.join("bin/concord.tag"), "v0.1.1+3\n");
    // the root manager's installer for the module upgrade (concordd update module): records the
    // call, checks it got the verified zip
    stub_with(t.join("bin/ksud"), "ksud", &[("STUB_DIR", &ts)]);
    // subscriptions are downloaded by concordd (profile worker, run as the caller here:
    // PROFILE_NO_DROP) with the host's curl (no DoH; bin/curl above)
    let ini = d.join("settings.ini");
    copy(repo.join("files/settings.ini"), &ini);
    sed_key(&ini, "WEB_PORT", &web.to_string());
    sed_key(&ini, "CONTROLLER_PORT", &ctl.to_string());
    sed_key(&ini, "PROBE_PORT", &probe.to_string());
    write(d.join("token"), format!("{TOK}\n"));
    write(d.join("override/options"), "LOG_LEVEL=info\nIPV6=0\nSNIFFER=1\n");
    write(t.join("sys/module.prop"), "id=concord_tproxy\nversion=v0.1.1+3-r8-fixE2E\nversionCode=99\n");
    write(t.join("sys/packages.list"), "com.example.chat 10123 0 /data/user/0/com.example.chat default 3003\ncom.android.settings 1000 0 /data/system default 3003\ncom.example.video 10200 0 /data/user/0/com.example.video default 3003\n");
    write(d.join("run/syspkgs"), "com.android.settings\n");
    // icons and labels come from test APKs (common/apk.rs) through a fake pm: no BB, no icon
    // cache (chat: PNG + label 聊天, video: adaptive icon -> WebP, settings: framework icon -> none)
    apk::make(&t.join("apk"));
    stub_with(t.join("bin/pm"), "panel-pm", &[("STUB_DIR", &ts)]);
    // what `concordd service diag` runs: a toybox nc without -q whose UDP query never gets an
    // answer (the r8-fix31 hang), TCP probes refused; ip / iptables / ping answer at once
    stub_with(t.join("bin/toybox"), "toybox", &[]);
    for cmd in ["ip", "iptables", "ip6tables"] {
        stub_with(t.join("bin").join(cmd), "panel-net", &[]);
    }
    stub(t.join("bin/ping"));
    mkdirs(d.join("profiles/pa"));
    write(d.join("profiles/pa/meta"), "name=机场 A\ntype=url\nmode=full\nupdated=1766800000\ninterval=24\nuserinfo=upload=1073741824; download=21474836480; total=107374182400; expire=1900000000\n");
    write(d.join("profiles/pa/url"), format!("http://127.0.0.1:{ctl}/sub.yaml\n"));
    copy(repo.join("tests/gen/fixtures/full.yaml"), d.join("profiles/pa/config.yaml"));
    write(d.join("profiles/pa/rules"), "DOMAIN-SUFFIX,a.example,PROXY\n");
    write(d.join("profiles/order"), "pa\n");
    write(d.join("profiles/current"), "pa\n");
    write(d.join("revisions/1766000000.yaml"), "mixed-port: 0\n# rev a\n");
    write(d.join("revisions/1766000000.meta"), "how=apply\nprofile=机场 A\n");
    write(d.join("revisions/1766100000.yaml"), "mixed-port: 0\n# rev b\n");
    write(d.join("revisions/1766100000.meta"), "how=start\nprofile=机场 A\n");
    copy(d.join("revisions/1766100000.yaml"), d.join("run/profile.gen.yaml"));
    write(d.join("run/rev.cur"), "1766100000\n");
    write(d.join("run/Country.mmdb"), vec![0u8; 2000]);
    write(d.join("run/GeoSite.dat"), vec![0u8; 5000]);
    // kite-cn downloaded a moment ago: the updater's daily refresh is not due, only the panel's
    // 更新国内网段 downloads the new list (the Geo update is gone, MIGRATION.md b3 geo)
    write(d.join("run/providers/kite-cn.txt"), "1.0.1.0/24\n");
    write(d.join("run/kite-cn.stamp"), format!("{}\n", now()));
    write(d.join("run/concord.log"), "core line 1\ncore line 2\n");
    write(d.join("run/service.log"), "[2026-12-28 10:00:00] module started\n");
    write(t.join("calls"), "");
    write(t.join("ctl-calls"), "");

    // ---- servers
    let mock =
        doubles::MockController::start(ctl, TOK, &t.join("ctl-calls"), &repo.join("tests/gen/fixtures/full.yaml"));
    // (the core's probe listener double for the exit address went with exitip.rs in b3; the
    // dashboard's exit card is b4's, MIGRATION.md)
    let _mock = mock;
    let mut servers = Vec::new();
    // no BB in concordd's environment (on the phone it never had one: the r8-fix31 icon bug)
    let path = format!("{}:{}", t.join("bin").display(), std::env::var("PATH").unwrap_or_default());
    let daemon_log = t.join("daemon.log");
    let logf = std::fs::File::create(&daemon_log).unwrap();
    servers.push(Bg(Command::new(&cb)
        .arg("serve")
        .env_remove("BB")
        .env_remove("CONCORD_LOCKED")
        .env("PATH", &path)
        .env("CURL_NO_DOH", "1")
        .env("PROFILE_NO_DROP", "1")
        .env("CONCORD_JS_TMP", t.join("js"))
        .env("CONCORD_DIR", &d)
        .env("KITE_CN_URL", "https://kitecn.example/geo/geoip/cn.list")
        .env("CONCORDD_LIMIT_DIAG", "25")
        .env("CONCORDD_LIMIT_CHECK", "4")
        .env("CONCORDD_LIMIT_STOP", "4")
        .env("CONCORD_PKG_LIST", t.join("sys/packages.list"))
        .env("CONCORD_MODULE_PROP", t.join("sys/module.prop"))
        .env("CONCORD_DIAG_FILE", t.join("diag.txt"))
        .env("CONCORD_NO_SUPERVISE", "1")
        .env("CONCORDD_SERVICE_CMD", t.join("service-stub"))
        .stdin(std::process::Stdio::null())
        .stdout(logf.try_clone().unwrap())
        .stderr(logf)
        .spawn()
        .unwrap()));
    let up =
        wait_http(&format!("http://127.0.0.1:{web}/"), 50) && wait_http(&format!("http://127.0.0.1:{ctl}/version"), 50);
    assert!(up, "servers did not start: {}", read(&daemon_log));
    if let Ok(s) = std::env::var("SERVE") {
        println!("panel http://127.0.0.1:{web}/#/?token={TOK} (data {})", d.display());
        sleep(s.parse().unwrap_or(600.0));
        return;
    }

    // ---- browser
    let o = run(Command::new("python3")
        .arg(repo.join("tests/panel/e2e.py"))
        .env("WEB_PORT", web.to_string())
        .env("TOKEN", TOK)
        .env("DATA", &d)
        .env("CALLS", t.join("calls"))
        .env("FLAGS", &t)
        .env("CTL_CALLS", t.join("ctl-calls"))
        // r14 A1-10: e2e.py opens webroot/index.html with a fake ksu.exec running this concordd
        .env("CONCORDD", &cb)
        .env("WEBROOT", repo.join("webroot"))
        .env("SHOTS", std::env::var("SHOTS").unwrap_or_default()));
    for l in o.out.lines().chain(o.err.lines()) {
        if let Some(m) = l.strip_prefix("ok   ").or_else(|| l.strip_prefix("ok ")) {
            c.ok(m);
        } else if let Some(m) = l.strip_prefix("FAIL ") {
            c.bad(m);
        } else {
            println!("{l}");
        }
    }
    if o.rc != 0 {
        if c.fail == 0 {
            c.bad(format!("e2e.py exited with {}", o.rc));
        }
        let dl = read(&daemon_log);
        println!(
            "--- daemon.log\n{}\n--- calls\n{}",
            dl.lines().rev().take(20).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join("\n"),
            read(t.join("calls"))
        );
    }
    drop(servers);
    let pid = read(d.join("run/concord.pid"));
    if !pid.trim().is_empty() {
        kill(pid.trim(), "TERM");
    }
    c.done();
}
