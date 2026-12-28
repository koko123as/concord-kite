//! Contract tests for the panel HTTP API (GET/POST /cgi-bin/api?a=...): input -> expected
//! status, content type and body. The compiled panel bundle depends on exactly these answers.
//! (Was tests/api.sh.)
//!   API_SERVER=daemon (default): concordd
//!   API_SERVER=cgi:              busybox httpd + the shell CGI of r8-fix29 (tests/api/cgi-r8-fix29),
//!                                how the golden answers were recorded
//! JSON bodies are compared by meaning (python3 json, key order free); keys listed for a case are
//! only checked for presence (random ids). Heavy commands (`concordd service start/apply`) are a
//! stub that records its calls (CONCORDD_SERVICE_CMD; the old CGI runs it as scripts/concord.sh);
//! the module / core update and the Geo update talk to a fake bin/curl (it serves the databases
//! already in run/, so the Geo answer stays "已是最新").
//! UPDATE_GOLDEN=1 rewrites tests/api/golden/ (only with API_SERVER=cgi). BENCH=1 prints latencies.
mod common;
use common::*;
use std::path::{Path, PathBuf};
use std::process::Command;

const TOK: &str = "0123456789abcdef0123456789abcdef";

const JSON_CMP: &str = r#"import json, sys
want, got, ign = sys.argv[1], sys.argv[2], [k for k in sys.argv[3].split(",") if k]
new = [k for k in sys.argv[4].split(",") if k]
def load(p):
    with open(p, encoding="utf-8") as f: return json.load(f)
w, g = load(want), load(got)
def strip(o):
    if isinstance(o, dict):
        return {k: ("<present>" if k in ign else strip(v)) for k, v in o.items() if k not in new}
    if isinstance(o, list): return [strip(x) for x in o]
    return o
if strip(w) != strip(g):
    print("want", json.dumps(strip(w), ensure_ascii=False, sort_keys=True)); print("got ", json.dumps(strip(g), ensure_ascii=False, sort_keys=True)); sys.exit(1)
"#;

const BENCH_PY: &str = r#"import http.client, sys, time
port, tok, srv = int(sys.argv[1]), sys.argv[2], sys.argv[3]
for a in ("status", "settings", "apps", "profiles", "logs"):
    n = 50; ts = []
    for _ in range(n):
        t = time.perf_counter(); c = http.client.HTTPConnection("127.0.0.1", port)
        c.request("GET", "/cgi-bin/api?a=" + a, headers={"X-Token": tok}); r = c.getresponse(); r.read(); c.close()
        ts.append((time.perf_counter() - t) * 1000)
    ts.sort()
    print("bench %-6s %-9s median %.2f ms  p90 %.2f ms" % (srv, a, ts[n // 2], ts[int(n * 0.9)]))
"#;

struct Api {
    t: PathBuf,
    port: u16,
    gold: PathBuf,
    new_keys: String,
    host: String,
    origin: String,
    token: String,
}

impl Api {
    /// req NAME METHOD QUERY [BODY] [IGNORE_KEYS], with the Host / Origin / X-Token headers set
    fn req(&self, c: &mut Checks, name: &str, method: &str, query: &str, body: &str, ign: &str) {
        let (bodyf, hdrf) = (self.t.join("body"), self.t.join("hdr"));
        let mut cmd = Command::new("curl");
        cmd.args(["-s", "-o"]).arg(&bodyf).arg("-D").arg(&hdrf).args(["-X", method]);
        if !self.host.is_empty() {
            cmd.arg("-H").arg(format!("Host: {}", self.host));
        }
        if !self.origin.is_empty() {
            cmd.arg("-H").arg(format!("Origin: {}", self.origin));
        }
        if !self.token.is_empty() {
            cmd.arg("-H").arg(format!("X-Token: {}", self.token));
        }
        if method == "POST" {
            cmd.arg("--data-binary").arg(body).args(["-H", "Content-Type: text/plain"]);
        }
        cmd.arg(format!("http://127.0.0.1:{}{query}", self.port));
        run(&mut cmd);
        let hdr = read(&hdrf);
        let st = hdr.lines().next().unwrap_or("").trim_end_matches('\r').split(' ').nth(1).unwrap_or("").to_string();
        let ct = hdr
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("content-type:"))
            .map(|l| l.trim_end_matches('\r').split_once(':').unwrap().1.trim_start().to_string())
            .unwrap_or_default();
        let meta = self.gold.join(format!("{name}.meta"));
        let gbody = self.gold.join(format!("{name}.body"));
        if std::env::var("UPDATE_GOLDEN").as_deref() == Ok("1") {
            write(&meta, format!("{st}\n{ct}\n"));
            copy(&bodyf, &gbody);
            c.ok(format!("{name} (golden written)"));
            return;
        }
        if !meta.is_file() {
            c.bad(format!("{name}: no golden"));
            return;
        }
        let m = read(&meta);
        let mut ml = m.lines();
        let (wst, wct) = (ml.next().unwrap_or(""), ml.next().unwrap_or(""));
        let mut f = String::new();
        if st != wst {
            f.push_str(&format!(" status {st}, want {wst}"));
        }
        if ct != wct {
            f.push_str(&format!(" content-type '{ct}', want '{wct}'"));
        }
        if ct.starts_with("application/json") {
            let o = run(Command::new("python3")
                .arg("-c")
                .arg(JSON_CMP)
                .arg(&gbody)
                .arg(&bodyf)
                .arg(ign)
                .arg(&self.new_keys));
            if o.rc != 0 {
                let d = o.both();
                f.push_str(&format!(" body: {}", &d[..d.len().min(400)]));
            }
        } else if std::fs::read(&bodyf).ok() != std::fs::read(&gbody).ok() {
            let b = read(&bodyf);
            f.push_str(&format!(" body differs: {}", b.chars().take(200).collect::<String>()));
        }
        if ct.starts_with("application/json") || ct.starts_with("text/plain") {
            let h = hdr.to_ascii_lowercase();
            if !(h.lines().any(|l| l.starts_with("cache-control: no-store"))
                && h.lines().any(|l| l.starts_with("x-content-type-options: nosniff")))
            {
                f.push_str(" missing no-store/nosniff headers");
            }
        }
        if f.is_empty() {
            c.ok(name)
        } else {
            c.bad(format!("{name}:{f}"))
        }
    }
    fn get(&self, c: &mut Checks, name: &str, q: &str) {
        self.req(c, name, "GET", q, "", "")
    }
    fn post(&self, c: &mut Checks, name: &str, q: &str, body: &str) {
        self.req(c, name, "POST", q, body, "")
    }
}

fn first_real(prog: &str, skip: &Path) -> PathBuf {
    let path = std::env::var_os("PATH").unwrap();
    std::env::split_paths(&path)
        .filter(|d| !d.starts_with(skip))
        .map(|d| d.join(prog))
        .find(|p| p.is_file())
        .unwrap_or_else(|| panic!("no {prog}"))
}

#[test]
fn api() {
    need(&["curl", "python3"]);
    let server = std::env::var("API_SERVER").unwrap_or_else(|_| "daemon".into());
    let mut c = Checks::new(&format!("api ({server})"));
    let tmp = Tmp::new("api");
    let t = tmp.path().to_path_buf();
    let ts = tmp.s();
    let repo = repo();
    let gold = repo.join("tests/api/golden");
    let port = free_port();
    let d = t.join("data");
    for s in ["scripts", "run/ui/assets", "profiles", "override", "www/cgi-bin", "revisions", "bin", "sys", "tools"] {
        mkdirs(if s == "bin" || s == "sys" || s == "tools" { t.join(s) } else { d.join(s) });
    }
    copy(repo.join("files/scripts/settings.def"), d.join("scripts/settings.def"));
    for e in std::fs::read_dir(repo.join("files/scripts")).unwrap().flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        if n.ends_with(".sh") || n.ends_with(".mjs") || n.ends_with(".awk") {
            copy(e.path(), d.join("scripts").join(&n));
        }
    }
    let cb = concordd();
    let ds = d.display().to_string();
    // heavy commands are stubs; revisions (read only) is the real one
    let stub = format!(
        "#!/bin/sh\necho \"service $*\" >> \"{ts}/calls\"\ncase \"$1\" in\n  revisions) CONCORD_DIR=\"{ds}\" exec \"{cb}\" service revisions ;;\n  status) if [ -f \"{ts}/core.running\" ]; then echo \"running pid 4242\"; else echo stopped; fi ;;\n  apply) echo \"SAVED 核心未运行，启动时生效\" ;;\n  start) touch \"{ts}/core.running\"; echo \"core started\" ;;\n  stop) rm -f \"{ts}/core.running\"; echo \"core stopped\" ;;\n  restart) touch \"{ts}/core.running\"; echo \"core started\" ;;\n  rollback) echo \"OK 已回滚到 $2\" ;;\n  diag) echo \"diag report\" > \"{ts}/diag.txt\" ;;\nesac\nexit 0\n",
        cb = cb.display()
    );
    write_exec(t.join("service-stub"), &stub);
    write_exec(d.join("scripts/concord.sh"), &stub);
    // bin/curl: a fake GitHub for concordd's update module (update.json / releases) and concordd geo
    mkdirs(d.join("bin"));
    write(d.join("bin/concord.tag"), "v0.1.1+3\n");
    write_exec(
        d.join("bin/curl"),
        &format!(
            r#"#!/bin/sh
U=; prev=; out=
for a; do case "$a" in http*) U=$a ;; esac; [ "$prev" = -o ] && out=$a; prev=$a; done
echo "curl $U" >> "{ts}/calls"
case "$U" in
  */country-lite.mmdb) head -c 1000 /dev/zero > "$out" ;;
  */geosite.dat) head -c 2500 /dev/zero > "$out" ;;
  */country-lite.mmdb.sha256sum) head -c 1000 /dev/zero | sha256sum > "$out" ;;
  */geosite.dat.sha256sum) head -c 2500 /dev/zero | sha256sum > "$out" ;;
  *update.json) echo '{{"version":"v0.1.1+3-r8-fixTEST","versionCode":99,"zipUrl":"https://x.invalid/m.zip"}}' > "$out" ;;
  */releases*) echo '[{{"tag_name":"v0.1.1+3","prerelease":false,"assets":[{{"browser_download_url":"https://x.invalid/c-aarch64-unknown-linux-musl"}}]}}]' > "$out" ;;
  *) echo "curl: (6) Could not resolve host" >&2; exit 6 ;;
esac
"#
        ),
    );
    // `concordd ebpf` (CONCORDD_EBPF_CMD): a stub that records its calls (the old CGI runs it as
    // scripts/ebpf.sh)
    let ebpf = format!("#!/bin/sh\necho \"ebpf $* caller=$CONCORD_CALLER\" >> \"{ts}/calls\"\nexit 0\n");
    write_exec(t.join("ebpf-stub"), &ebpf);
    write_exec(d.join("scripts/ebpf.sh"), &ebpf);
    write_exec(d.join("scripts/updater.sh"), &format!("#!/bin/sh\necho \"updater.sh $*\" >> \"{ts}/calls\"\nexit 0\n"));
    let ini = d.join("settings.ini");
    copy(repo.join("files/settings.ini"), &ini);
    sed_key(&ini, "WEB_PORT", &port.to_string());
    write(d.join("token"), format!("{TOK}\n"));
    write(d.join("override/options"), "LOG_LEVEL=info\nIPV6=0\nSNIFFER=1\n");
    write(t.join("sys/module.prop"), "id=concord_tproxy\nversion=v0.1.1+3-r8-fixTEST\nversionCode=99\n");
    write(t.join("sys/packages.list"), "com.a 10123 0 /data/user/0/com.a default 3003\ncom.android.x 1000 0 /data/system default 3003\nbad|pkg 1 0 x\ncom.b 10200 0 /data/user/0/com.b default 3003\n");
    set_mtime(t.join("sys/packages.list"), 1767225600); // 2026-01-01 00:00:00 UTC
    write(d.join("run/syspkgs"), "com.android.x\n");
    set_mtime(d.join("run/syspkgs"), 1767312000); // 2026-01-02
    write_exec(
        t.join("bin/pm"),
        &format!("#!/bin/sh\necho \"pm $*\" >> \"{ts}/calls\"\ncase \"$1 $2\" in \"list packages\") echo package:com.android.x ;; \"path com.c\") echo package:/nonexistent.apk ;; esac\n"),
    );
    // profiles: one URL profile (current, with rules and a remote script), one pasted file
    let fx = repo.join("tests/gen/fixtures");
    mkdirs(d.join("profiles/pa"));
    mkdirs(d.join("profiles/pb"));
    write(d.join("profiles/pa/meta"), "name=机场 A\ntype=url\nmode=full\nupdated=1700000000\ninterval=24\nuserinfo=upload=1; download=2; total=1000; expire=1800000000\n");
    write(d.join("profiles/pa/url"), "https://sub.example.com/a?token=s3cret\n");
    copy(fx.join("full.yaml"), d.join("profiles/pa/config.yaml"));
    write(d.join("profiles/pa/rules"), "DOMAIN,a.example,PROXY\nMATCH,DIRECT\n");
    write(d.join("profiles/pa/script_url"), "https://example.com/s.js\n");
    write(d.join("profiles/pa/script.js"), "const main = c => c\n");
    write(d.join("profiles/pb/meta"), "name=本地 \"quoted\"\ntype=file\nmode=nodes\nupdated=1700000500\n");
    copy(fx.join("nodes.yaml"), d.join("profiles/pb/config.yaml"));
    write(d.join("profiles/order"), "pa\npb\n");
    write(d.join("profiles/current"), "pa\n");
    // logs, resources, revisions, icons
    write(d.join("run/concord.log"), "core line 1\ncore line 2\ncore line 3\n");
    write(d.join("run/Country.mmdb"), vec![0u8; 1000]);
    write(d.join("run/GeoSite.dat"), vec![0u8; 2500]);
    set_mtime(d.join("run/Country.mmdb"), 1796083200); // 2026-12-01 00:00:00 UTC
    set_mtime(d.join("run/GeoSite.dat"), 1796083200);
    write(d.join("revisions/1766000000.yaml"), "mixed-port: 0\n# rev a\n");
    write(d.join("revisions/1766000000.meta"), "how=apply\nprofile=机场 A\n");
    write(d.join("revisions/1766100000.yaml"), "mixed-port: 0\n# rev b\n");
    write(d.join("revisions/1766100000.meta"), "how=start\nprofile=\n");
    copy(d.join("revisions/1766100000.yaml"), d.join("run/profile.gen.yaml"));
    write(d.join("run/rev.cur"), "1766100000\n");
    write(d.join("run/icons/com.a.png"), b"\x89PNG\r\n\x1a\nfakepng");
    write(d.join("run/icons/com.b.png.none"), "");
    write(d.join("run/icons/com.w.png"), "RIFFxxxxWEBP");
    write(d.join("run/icons.stamp"), "");
    write(d.join("run/ui/index.html"), "<!doctype html><title>panel</title>\n");
    write(d.join("run/ui/assets/app.js"), "console.log(1)\n");
    let orig_ini = read(&ini);

    // ---- busybox stand-in (chpst drops nothing, httpd -d url-decodes, the rest runs as is)
    write_exec(
        t.join("tools/bbwrap"),
        r#"#!/bin/sh
case "$1" in
  chpst) shift 3; exec "$@" ;;
  httpd) [ "$2" = -d ] || exit 1
    printf '%s\n' "$3" | LC_ALL=C awk 'function h(c) { return index("0123456789abcdef", tolower(c)) - 1 }
      { s = $0; gsub(/\+/, " ", s); o = ""
        while (match(s, /%[0-9A-Fa-f][0-9A-Fa-f]/)) { o = o substr(s, 1, RSTART - 1) sprintf("%c", h(substr(s, RSTART + 1, 1)) * 16 + h(substr(s, RSTART + 2, 1))); s = substr(s, RSTART + 3) }
        print o s }' ;;
  *) exec "$@" ;;
esac
"#,
    );
    let path = format!("{}:{}", t.join("bin").display(), std::env::var("PATH").unwrap_or_default());

    // ---- server
    let _srv = match server.as_str() {
        "cgi" => {
            need(&["busybox"]);
            let cgi = read(repo.join("tests/api/cgi-r8-fix29"))
                .lines()
                .enumerate()
                .map(|(i, l)| {
                    let mut l = if l == "DIR=/data/adb/concord" { format!("DIR={ds}") } else { l.to_string() };
                    l = l.replace("/data/system/packages.list", &format!("{ts}/sys/packages.list"));
                    l = l.replace("/data/adb/modules/concord_tproxy/module.prop", &format!("{ts}/sys/module.prop"));
                    l = l.replace("/sdcard/concord-diag.txt", &format!("{ts}/diag.txt"));
                    if i == 0 && l == "#!/system/bin/sh" {
                        l = "#!/bin/sh".into();
                    }
                    // ... with the lib.sh it was released with (the module no longer ships one)
                    if l == ". \"$DIR/scripts/lib.sh\"" {
                        l = format!(". \"{ts}/lib-r8-fix32.sh\"");
                    }
                    l + "\n"
                })
                .collect::<String>();
            assert!(cgi.contains("lib-r8-fix32.sh"), "cgi: lib.sh line not found");
            write_exec(d.join("www/cgi-bin/api"), &cgi);
            copy(repo.join("tests/api/lib-r8-fix32.sh"), t.join("lib-r8-fix32.sh"));
            // the old CGI still calls the scripts that moved into concordd: test-only stand-ins
            for (f, g) in [("profiles.sh", "profile"), ("upgrade.sh", "update"), ("geo.sh", "geo")] {
                write_exec(
                    d.join("scripts").join(f),
                    &format!("#!/bin/sh\nCONCORD_DIR=\"{ds}\" exec \"{}\" {g} \"$@\"\n", cb.display()),
                );
            }
            for e in std::fs::read_dir(d.join("run/ui")).unwrap().flatten() {
                symlink(e.path(), d.join("www").join(e.file_name()));
            }
            write(d.join("www/httpd.conf"), "A:127.0.0.1\nD:*\n.js:application/javascript\n");
            Bg::spawn(
                Command::new("busybox")
                    .args(["httpd", "-f", "-p", &format!("127.0.0.1:{port}"), "-h"])
                    .arg(d.join("www"))
                    .arg("-c")
                    .arg(d.join("www/httpd.conf"))
                    .current_dir(d.join("www"))
                    .env("PATH", &path)
                    .env("BB", t.join("tools/bbwrap")),
            )
        }
        "daemon" => Bg::spawn(
            Command::new(&cb)
                .arg("serve")
                .env("PATH", &path)
                .env("BB", t.join("tools/bbwrap"))
                .env("CONCORD_DIR", &d)
                .env("CONCORD_PKG_LIST", t.join("sys/packages.list"))
                .env("CONCORD_MODULE_PROP", t.join("sys/module.prop"))
                .env("CONCORD_DIAG_FILE", t.join("diag.txt"))
                .env("CONCORD_NO_SUPERVISE", "1")
                .env("CONCORDD_SERVICE_CMD", t.join("service-stub"))
                .env("CONCORDD_EBPF_CMD", t.join("ebpf-stub"))
                .env_remove("CONCORD_LOCKED")
                .env_remove("CONCORD_CALLER"),
        ),
        _ => panic!("API_SERVER=cgi|daemon"),
    };
    assert!(wait_http(&format!("http://127.0.0.1:{port}/"), 50), "server did not start");
    // service.log after the start (the daemon logs its own start there)
    let mut log = String::new();
    for i in 1..=5 {
        log.push_str(&format!("[2026-12-28 10:00:0{i}] line {i} token {TOK} url https://sub.example.com/x?k=1 local http://127.0.0.1:9090/ok\n"));
    }
    write(d.join("run/service.log"), log);

    // ---- requests
    // keys concordd added after the shell CGI the goldens were recorded with (additions only):
    // not compared for the cgi server (that CGI is frozen at r8-fix29); configAt (the generated
    // profile's mtime) depends on when the test ran: present, never compared
    let new_keys = if server == "cgi" { "fake6,FAKE6_PREFER,configAt,PROBE_PORT" } else { "configAt" };
    let mut a = Api {
        t: t.clone(),
        port,
        gold,
        new_keys: new_keys.into(),
        host: String::new(),
        origin: String::new(),
        token: TOK.into(),
    };
    let q = |s: &str| format!("/cgi-bin/api?{s}");
    let daemon = server == "daemon";
    let calls = t.join("calls");

    // access checks
    a.token = String::new();
    a.get(&mut c, "auth-no-token", &q("a=status"));
    a.token = "wrong".into();
    a.get(&mut c, "auth-bad-token", &q("a=status"));
    a.token = TOK.into();
    a.host = format!("evil.example:{port}");
    a.get(&mut c, "auth-bad-host", &q("a=status"));
    a.host = format!("localhost:{port}");
    a.get(&mut c, "auth-localhost", &q("a=status"));
    a.host = String::new();
    a.origin = "http://evil.example".into();
    a.get(&mut c, "auth-bad-origin", &q("a=status"));
    a.origin = format!("http://localhost:{port}");
    a.get(&mut c, "auth-origin-ok", &q("a=status"));
    a.origin = String::new();
    a.get(&mut c, "unknown-action", &q("a=nope"));
    a.get(&mut c, "bad-id", &q("a=profile_get&id=../x"));
    a.get(&mut c, "core-get", &q("a=core&op=start"));
    a.post(&mut c, "core-bad-op", &q("a=core&op=boom"), "");

    // read-only actions
    a.get(&mut c, "status", &q("a=status"));
    a.req(&mut c, "settings", "GET", &q("a=settings"), "", "WEB_PORT");
    for (n, s) in [
        ("options", "a=options"),
        ("profiles", "a=profiles"),
        ("profile-get", "a=profile_get&id=pa"),
        ("profile-get-missing", "a=profile_get&id=zz"),
        ("profile-get-noid", "a=profile_get"),
        ("profile-yaml", "a=profile_yaml&id=pb"),
        ("rules", "a=rules&id=pa"),
        ("script", "a=script&id=pa"),
        ("groups", "a=groups&id=pa"),
        ("groups-nodes", "a=groups&id=pb"),
        ("logs-default", "a=logs"),
        ("logs-core-2", "a=logs&f=core&n=2"),
        ("logs-n-junk", "a=logs&f=web&n=x9"),
        ("resources", "a=resources"),
        ("revisions", "a=revisions"),
        ("apps", "a=apps"),
        ("appicon-png", "a=appicon&p=com.a"),
        ("appicon-webp", "a=appicon&p=com.w"),
        ("appicon-none", "a=appicon&p=com.b"),
        ("appicon-bad", "a=appicon&p=../x"),
        ("appicon-noapk", "a=appicon&p=com.c"),
        ("update-check", "a=update&op=check"),
        ("update-bad-channel", "a=update&channel=beta"),
    ] {
        a.get(&mut c, n, &q(s));
    }

    // settings writes: everything is validated before anything is written
    a.post(&mut c, "settings-bad-bool", &q("a=settings"), "AUTO_START=2");
    a.post(&mut c, "settings-ro-key", &q("a=settings"), "WEB_PORT=1");
    a.post(&mut c, "settings-bad-second", &q("a=settings"), "SUB_UA=ok-ua\nGEO_UPDATE_HOURS=5");
    c.check(
        read(&ini) == orig_ini,
        "settings: nothing written when a later line is invalid",
        "settings: partial write",
    );
    for (n, b) in [
        ("settings-hours-big", "GEO_UPDATE_HOURS=169"),
        ("settings-interval", "HEALTH_MIN_INTERVAL=59"),
        ("settings-app-mode", "APP_MODE=all"),
        ("settings-dns", "DNS_UPSTREAMS=dns.google"),
        ("settings-ua-dollar", "SUB_UA=a$b"),
        ("settings-ua-empty", "SUB_UA="),
        ("settings-ifaces", "HOTSPOT_IFACES=ap+ wl;an"),
        ("settings-pkgs", "BYPASS_PACKAGES=com.a com/b"),
    ] {
        a.post(&mut c, n, &q("a=settings"), b);
    }
    if daemon {
        // r8-fix31 keys (the r8-fix29 CGI does not know them)
        a.post(&mut c, "settings-fake6-prefer-bad", &q("a=settings"), "FAKE6_PREFER=auto");
        a.post(&mut c, "settings-fake6-raw", &q("a=settings"), "FAKE6=fd00::1");
    }
    a.post(&mut c, "settings-dataplane", &q("a=settings"), "DATAPLANE=iptables");
    c.not(&ini, "^DATAPLANE", "settings: DATAPLANE never written");
    a.post(
        &mut c,
        "settings-write",
        &q("a=settings"),
        "SUB_UA=test-ua\nDATAPLANE=ebpf\nAUTO_START=1\nGEO_UPDATE_HOURS=48",
    );
    c.check(
        has(&ini, "^SUB_UA=\"test-ua\"$") && has(&ini, "^GEO_UPDATE_HOURS=\"48\"$"),
        "settings: values written quoted",
        "settings: not written",
    );
    a.req(&mut c, "settings-after", "GET", &q("a=settings"), "", "WEB_PORT");
    a.post(&mut c, "settings-subdns", &q("a=settings"), "SUB_DNS=1");
    c.has(&calls, "service apply", "settings: SUB_DNS change applies the profile");
    write(&calls, "");
    write(t.join("core.running"), "");
    // a real sleep binary named like the core (status reads /proc/PID/cmdline)
    copy(first_real("sleep", &t), t.join("bin/concord-fake"));
    let fake = Bg::spawn(Command::new(t.join("bin/concord-fake")).arg("300"));
    write(d.join("run/concord.pid"), format!("{}\n", fake.pid()));
    a.req(&mut c, "status-running", "GET", &q("a=status"), "", "pid");
    a.post(&mut c, "settings-dp-key", &q("a=settings"), "BLOCK_IPV6=0");
    c.has(&calls, "ebpf up", "settings: data plane key re-applies eBPF while the core runs");
    if daemon {
        write(&calls, "");
        a.post(&mut c, "settings-fake6-prefer", &q("a=settings"), "FAKE6_PREFER=ipv6");
        c.check(
            has(&ini, "^FAKE6_PREFER=\"ipv6\"$"),
            "settings: FAKE6_PREFER written",
            "settings: FAKE6_PREFER not written",
        );
        c.has(&calls, "ebpf up", "settings: FAKE6_PREFER re-applies eBPF (down with the old address, up with the new)");
        c.has(&calls, "caller=concordd api:settings", "settings: scripts get CONCORD_CALLER=api:settings");
    }
    drop(fake);
    rm(t.join("core.running"));
    rm(d.join("run/concord.pid"));
    a.post(&mut c, "settings-crlf", &q("a=settings"), "KEEPALIVE_TUNE=0\r");
    c.check(has(&ini, "^KEEPALIVE_TUNE=\"0\"$"), "settings: CRLF body", "settings: CRLF body");

    // options
    a.post(&mut c, "options-bad-level", &q("a=options"), "LOG_LEVEL=loud");
    a.post(&mut c, "options-bad-v6", &q("a=options"), "LOG_LEVEL=info\nIPV6=2");
    a.post(&mut c, "options-write", &q("a=options"), "LOG_LEVEL=debug\nIPV6=1\nSNIFFER=0\nSUB_DNS=0");
    let opts = read(d.join("override/options"));
    c.check(
        opts.trim_end_matches('\n') == "LOG_LEVEL=debug\nIPV6=1\nSNIFFER=0",
        "options: file written",
        format!("options: {opts}"),
    );
    a.get(&mut c, "options-after", &q("a=options"));

    // profiles (concordd's profile module does the work)
    a.post(&mut c, "profile-select-missing", &q("a=profile_select&id=zz"), "");
    a.post(&mut c, "profile-select", &q("a=profile_select&id=pb"), "");
    c.check(read(d.join("profiles/current")).trim() == "pb", "profile_select: current switched", "profile_select");
    a.post(&mut c, "profile-set", &q("a=profile_set&id=pb&name=%E6%96%B0%E5%90%8D&interval=12"), "");
    a.post(&mut c, "profile-set-badinterval", &q("a=profile_set&id=pb&interval=99999"), "");
    a.post(&mut c, "rules-post", &q("a=rules&id=pb"), "DOMAIN,x.example,DIRECT\n# comment\njunk");
    let rules = read(d.join("profiles/pb/rules"));
    c.check(rules.trim_end_matches('\n') == "DOMAIN,x.example,DIRECT", "rules: stored", format!("rules: {rules}"));
    a.post(&mut c, "profile-yaml-bad", &q("a=profile_yaml&id=pb"), "hello: world");
    a.req(
        &mut c,
        "profile-add-yaml",
        "POST",
        &q("a=profile_add&kind=yaml&name=Pasted&mode=full"),
        "proxies:\n  - {name: x, type: socks5, server: 127.0.0.1, port: 1}",
        "id",
    );
    a.post(&mut c, "profile-add-badmode", &q("a=profile_add&kind=yaml&name=P&mode=weird"), "proxies: []");
    a.post(&mut c, "profile-delete", &q("a=profile_delete&id=pa"), "");
    c.check(!d.join("profiles/pa").is_dir(), "profile_delete: removed", "profile_delete: still there");
    a.req(&mut c, "profiles-after", "GET", &q("a=profiles"), "", "id,updated");
    a.post(&mut c, "apply", &q("a=apply"), "");
    a.get(&mut c, "apply-get", &q("a=apply"));
    a.post(&mut c, "revisions-rollback", &q("a=revisions&ts=1766000000"), "");
    a.post(&mut c, "revisions-rollback-nots", &q("a=revisions"), "");
    a.post(&mut c, "geo-update", &q("a=geo_update"), "");
    a.post(&mut c, "update-module", &q("a=update&op=module"), "");
    a.post(&mut c, "core-restart", &q("a=core&op=restart"), "");
    a.post(&mut c, "diag", &q("a=diag"), "");

    // static panel files (same server)
    let base = format!("http://127.0.0.1:{port}");
    let code = |u: &str| {
        run(Command::new("curl").args(["-s", "-o", "/dev/null", "-w", "%{http_code}"]).arg(format!("{base}{u}"))).out
    };
    let idx = run(Command::new("curl").args(["-s", "-w", "\n%{http_code}"]).arg(format!("{base}/"))).out;
    c.check(
        idx.ends_with("\n200") && idx.contains("<title>panel"),
        "static: / serves index.html",
        format!("static: / ({idx})"),
    );
    let heads = |u: &str| {
        run(Command::new("curl").args(["-s", "-D", "-", "-o", "/dev/null"]).arg(format!("{base}{u}")))
            .out
            .to_ascii_lowercase()
    };
    let h = heads("/assets/app.js");
    c.check(
        h.lines().any(|l| l.starts_with("content-type: application/javascript")),
        "static: .js content type",
        format!("static: .js type {h}"),
    );
    c.check(code("/nope.js") == "404", "static: 404", "static: missing file not 404");
    if daemon {
        write(d.join("run/ui/sw.js"), "self.addEventListener(\"install\",()=>{})\n");
        for f in ["/", "/index.html", "/sw.js"] {
            c.check(
                heads(f).lines().any(|l| l.starts_with("cache-control: no-cache")),
                format!("static: {f} sent with Cache-Control: no-cache"),
                format!("static: {f} may be cached"),
            );
        }
        c.check(
            heads("/assets/app.js")
                .lines()
                .any(|l| l.starts_with("cache-control: public, max-age=31536000, immutable")),
            "static: hashed assets cacheable",
            "static: assets cache header",
        );
        c.check(code("/../settings.ini") == "404", "static: no way out of run/ui", "static: path traversal");
        c.check(
            code("/assets/%2e%2e/%2e%2e/settings.ini") == "404",
            "static: no way out of run/ui (encoded)",
            "static: encoded traversal",
        );
    }

    // ---- latency (BENCH=1): in-process client, so the number is the server's own cost
    if std::env::var("BENCH").as_deref() == Ok("1") {
        let o = run(Command::new("python3").arg("-c").arg(BENCH_PY).arg(port.to_string()).arg(TOK).arg(&server));
        print!("{}", o.out);
    }
    c.done();
}
