//! End-to-end test of the web panel (panel/, built into files/run/ui): a real concordd with fake
//! module dirs (like tests/api.rs: heavy `concordd service` commands are stubs, profiles are
//! concordd's own), a mock core controller (tests/panel/mock-controller.mjs), and headless
//! Chromium (Python Playwright, tests/panel/e2e.py) driving the panel through every call path.
//! Fails on any browser console error or unexpected failed request. (Was tests/panel-e2e.sh.)
//! Needs the built panel, node, python3 with playwright + chromium, curl. Without them the test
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
    } else if !have("node") || !have("curl") {
        Some("node and curl are needed")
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
    // the fake core: a copy of sleep named concord (status reads /proc/PID/cmdline)
    copy(which("sleep").unwrap(), t.join("bin/concord"));
    // `concordd service` (CONCORDD_SERVICE_CMD): heavy commands are stubs, revisions and diag
    // are real
    write_exec(
        t.join("service-stub"),
        &format!(
            r#"#!/bin/sh
echo "service $*" >> "{ts}/calls"
start() {{ "{ts}/bin/concord" 100000 > /dev/null 2>&1 & echo $! > "{ds}/run/concord.pid"; echo "core started"; }}
stop() {{ [ -f "{ds}/run/concord.pid" ] && kill "$(cat "{ds}/run/concord.pid")" 2>/dev/null; rm -f "{ds}/run/concord.pid"; echo "core stopped"; }}
case "$1" in
  revisions) exec "{cbs}" service revisions ;;
  status) if [ -f "{ds}/run/concord.pid" ]; then echo "running pid $(cat "{ds}/run/concord.pid")"; else echo stopped; fi ;;
  apply) echo "OK 已热重载" ;;
  start) start ;;
  stop) [ -f "{ts}/stop.hang" ] && {{ ( sleep 1004 ) & sleep 1004; }}; stop ;;
  restart) stop > /dev/null; start ;;
  rollback) echo "OK 已回滚到 $2" ;;
  diag) [ -f "{ts}/diag.hang" ] && {{ ( sleep 1003 ) & sleep 1003; }}
        exec "{cbs}" service diag ;;
esac
exit 0
"#
        ),
    );
    // bin/curl: a fake GitHub for concordd's updates (update.json / releases / the module zip
    // and its .sha256) and for the Geo release (newer Country.mmdb / GeoSite.dat than run/ has,
    // with their .sha256sum): answers at once, hangs ($T/check.hang), fails for both parts
    // ($T/check.fail) or for the core only ($T/check.partial); anything else (subscriptions) is
    // the host's curl
    let real_curl = which("curl").unwrap().display().to_string();
    let mkzip = r#"import hashlib, sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as z:
    z.writestr("module.prop", "id=concord_tproxy\nversion=r8-fix31\nversionCode=100\n")
with open(sys.argv[1], "rb") as f, open(sys.argv[1] + ".sha256", "w") as o:
    o.write(hashlib.sha256(f.read()).hexdigest() + "  m.zip\n")
"#;
    assert_eq!(run(Command::new("python3").arg("-c").arg(mkzip).arg(t.join("gh/m.zip"))).rc, 0, "making m.zip failed");
    write_exec(
        d.join("bin/curl"),
        &format!(
            r#"#!/bin/sh
U=; prev=; out=
for a; do case "$a" in *update.json|*/releases*|*/m.zip|*/m.zip.sha256|*/country-lite.mmdb*|*/geosite.dat*) U=$a ;; esac; [ "$prev" = -o ] && out=$a; prev=$a; done
[ -n "$U" ] || exec "{real_curl}" "$@"
echo "curl $U" >> "{ts}/calls"
case "$U" in
  */country-lite.mmdb) printf 'country v2' > "$out"; exit 0 ;;
  */geosite.dat) printf 'geosite v2' > "$out"; exit 0 ;;
  */country-lite.mmdb.sha256sum) printf 'country v2' | sha256sum > "$out"; exit 0 ;;
  */geosite.dat.sha256sum) printf 'geosite v2' | sha256sum > "$out"; exit 0 ;;
esac
[ -f "{ts}/check.hang" ] && {{ ( sleep 1002 ) & sleep 1002; }}
t28() {{ echo "curl: (28) Connection timed out after 8001 milliseconds" >&2; exit 28; }}
[ -f "{ts}/check.fail" ] && t28
case "$U" in
  *update.json) echo '{{"version":"r8-fix31","versionCode":100,"zipUrl":"https://x.invalid/m.zip"}}' > "$out" ;;
  */m.zip) cp "{ts}/gh/m.zip" "$out" ;;
  */m.zip.sha256) cp "{ts}/gh/m.zip.sha256" "$out" ;;
  *) [ -f "{ts}/check.partial" ] && t28
     echo '[{{"tag_name":"v0.1.1+3","prerelease":false,"assets":[{{"browser_download_url":"https://x.invalid/c-aarch64-unknown-linux-musl"}}]}}]' > "$out" ;;
esac
"#
        ),
    );
    write(d.join("bin/concord.tag"), "v0.1.1+3\n");
    // `concordd ebpf` (CONCORDD_EBPF_CMD): a stub that records its calls
    write_exec(t.join("ebpf-stub"), &format!("#!/bin/sh\necho \"ebpf $*\" >> \"{ts}/calls\"\nexit 0\n"));
    // the root manager's installer for the module upgrade (concordd update module): records the
    // call, checks it got the verified zip
    write_exec(
        t.join("bin/ksud"),
        &format!("#!/bin/sh\necho \"ksud $1 $2\" >> \"{ts}/calls\"\n[ \"$1 $2\" = \"module install\" ] && cmp -s \"$3\" \"{ts}/gh/m.zip\" || {{ echo \"ksud: bad call $*\"; exit 1; }}\necho \"module installed\"\n"),
    );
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
    // icons and labels come from test APKs (tests/apk/mkapk.py) through a fake pm: no BB, no icon
    // cache (chat: PNG + label 聊天, video: adaptive icon -> WebP, settings: framework icon -> none)
    assert_eq!(
        run(Command::new("python3").arg(repo.join("tests/apk/mkapk.py")).arg(t.join("apk"))).rc,
        0,
        "mkapk.py failed"
    );
    write_exec(
        t.join("bin/pm"),
        &format!(
            "#!/bin/sh\necho \"pm $*\" >> \"{ts}/calls\"\ncase \"$*\" in\n  \"list packages -s\") echo package:com.android.settings ;;\n  \"list packages -f\") echo \"package:{ts}/apk/chat.apk=com.example.chat\"; echo \"package:{ts}/apk/video.apk=com.example.video\"; echo \"package:{ts}/apk/plain.apk=com.android.settings\" ;;\nesac\n"
        ),
    );
    // what `concordd service diag` runs: a toybox nc without -q whose UDP query never gets an
    // answer (the r8-fix31 hang), TCP probes refused; ip / iptables / ping answer at once
    write_exec(
        t.join("bin/toybox"),
        "#!/bin/sh\n[ \"$1\" = nc ] || exit 1\nshift\ncase \" $* \" in *\" --help \"*) echo \"usage: nc [-46ELlntUu] [-pWw #] [-s addr] {IPADDR PORTNUM|-f FILENAME}\"; exit 0 ;; esac\ncase \" $* \" in *\" -u \"*) exec sleep 1000 ;; esac\necho \"nc: connect: Connection refused\" >&2; exit 1\n",
    );
    for cmd in ["ip", "iptables", "ip6tables"] {
        write_exec(t.join("bin").join(cmd), &format!("#!/bin/sh\necho \"fake {cmd} $*\"\n"));
    }
    write_exec(t.join("bin/ping"), "#!/bin/sh\necho \"PING $4: unknown host\"; exit 2\n");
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
    // the automatic Geo update is not due (only the panel's 全部更新 downloads the newer databases)
    write(d.join("run/geo.stamp"), format!("{}\n", now()));
    write(d.join("run/concord.log"), "core line 1\ncore line 2\n");
    write(d.join("run/service.log"), "[2026-12-28 10:00:00] module started\n");
    write(t.join("calls"), "");
    write(t.join("ctl-calls"), "");

    // ---- servers
    let mut servers = vec![
        Bg::spawn(
            Command::new("node")
                .arg(repo.join("tests/panel/mock-controller.mjs"))
                .arg(ctl.to_string())
                .arg(TOK)
                .arg(t.join("ctl-calls"))
                .arg(repo.join("tests/gen/fixtures/full.yaml")),
        ),
        // the core's probe listener: the exit address follows the node selected in PROXY
        Bg::spawn(
            Command::new("python3")
                .arg(repo.join("tests/panel/mock-probe.py"))
                .arg(probe.to_string())
                .arg(TOK)
                .arg(ctl.to_string())
                .arg(&t)
                .arg(t.join("probe.log")),
        ),
    ];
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
        .env("CONCORDD_LIMIT_DIAG", "25")
        .env("CONCORDD_LIMIT_CHECK", "4")
        .env("CONCORDD_LIMIT_STOP", "4")
        .env("CONCORD_PKG_LIST", t.join("sys/packages.list"))
        .env("CONCORD_MODULE_PROP", t.join("sys/module.prop"))
        .env("CONCORD_DIAG_FILE", t.join("diag.txt"))
        .env("CONCORD_NO_SUPERVISE", "1")
        .env("CONCORDD_SERVICE_CMD", t.join("service-stub"))
        .env("CONCORDD_EBPF_CMD", t.join("ebpf-stub"))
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
