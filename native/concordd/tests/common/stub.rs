//! concord-stub: one multi-call stand-in for the programs a phone has, for the integration tests
//! (it replaced the `#!/bin/sh` stubs the tests wrote into their temp dirs). Each role records its
//! call and answers the way the old script did, byte for byte, so the goldens recorded with the
//! scripts still hold.
//!
//! Which role runs:
//! - a role the test baked into its copy of the stub (common::stub_with: `STUB_ROLE` in the
//!   trailer, see `baked`), else
//! - the name it was run as (argv[0]): the tests symlink it under the program's name
//!   (common::stub).
//!
//! By name (symlinks, common::stub):
//!
//!   ping                                        no network: `PING <host>: unknown host`, 2
//!
//! Baked roles (common::stub_with: a copy of this binary with its settings appended, so they hold
//! where the caller clears the environment, e.g. concordd's profile worker, and do not leak into
//! what the stub runs): see `main` for the list; each names the test it serves. Settings every
//! role reads: STUB_DIR (where calls are recorded, the test's temp dir), STUB_CONCORDD (the
//! concordd under test), STUB_DATA (its data dir), STUB_REAL_CURL (the host's curl).
//!
//! Calls are appended to $STUB_DIR/calls, canned answers are read from there too. (The helper
//! rules' ip / iptables / ip6tables / tc / pidof and `cmd` / `dumpsys` went with tests/dataplane.rs
//! and tests/wifi_direct.rs, MIGRATION.md.)
#[allow(dead_code)]
#[path = "http.rs"]
mod http;
#[allow(dead_code)]
#[path = "../../src/sha256.rs"]
mod sha256;
#[allow(dead_code)]
#[path = "yaml.rs"]
mod yaml;

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{exit, Command, Stdio};
use std::sync::OnceLock;

fn out(s: &str) {
    let mut o = std::io::stdout().lock();
    let _ = o.write_all(s.as_bytes());
    let _ = o.flush();
}

fn err(s: &str) {
    let _ = std::io::stderr().write_all(s.as_bytes());
}

fn env(k: &str) -> String {
    std::env::var(k).unwrap_or_default()
}

/// `echo "$line" >> file`
fn append(file: &Path, line: &str) {
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(file) {
        let _ = f.write_all(format!("{line}\n").as_bytes());
    }
}

/// The core run by the generator's sanitize (`... -d DIR`): reports the first proxy of type
/// bogus in DIR/p.yaml like the core would, or starts.
fn sanitize_core(args: &[String]) -> i32 {
    let mut d = String::new();
    for w in args.windows(2) {
        if w[0] == "-d" {
            d = w[1].clone();
        }
    }
    let text = fs::read_to_string(Path::new(&d).join("p.yaml")).unwrap_or_default();
    let doc = match yaml::load(&text) {
        Ok(v) => v,
        Err(e) => {
            err(&format!("p.yaml: {e}\n"));
            return 1;
        }
    };
    let proxies = match &doc {
        yaml::Y::Map(m) => match m.get("proxies") {
            Some(yaml::Y::Seq(s)) => s.clone(),
            _ => Vec::new(),
        },
        _ => Vec::new(),
    };
    let bad = proxies
        .iter()
        .position(|p| matches!(p, yaml::Y::Map(m) if m.get("type") == Some(&yaml::Y::Str("bogus".into()))));
    match bad {
        Some(i) => out(&format!("ERROR initial proxy provider v error: proxy {i} error\n")),
        None => out("INFO started\n"),
    }
    0
}

// ------------------------------------------------------------------ baked settings

/// The end of a baked copy: `<settings>` `CSTUBENV` `<u64 LE length of the settings>`.
const MAGIC: &[u8; 8] = b"CSTUBENV";

/// Settings appended to this copy of the binary (KEY=VALUE lines, common::stub_with). They
/// stay with the file when the caller copies it (concordd's profile worker runs a private copy
/// of bin/curl with an empty environment) and are not passed on to what the stub runs.
fn baked() -> &'static BTreeMap<String, String> {
    static B: OnceLock<BTreeMap<String, String>> = OnceLock::new();
    B.get_or_init(|| {
        let mut m = BTreeMap::new();
        let Ok(b) = fs::read("/proc/self/exe") else { return m };
        if b.len() < 16 || &b[b.len() - 16..b.len() - 8] != MAGIC {
            return m;
        }
        let n = u64::from_le_bytes(b[b.len() - 8..].try_into().unwrap()) as usize;
        let Some(start) = (b.len() - 16).checked_sub(n) else { return m };
        for l in String::from_utf8_lossy(&b[start..b.len() - 16]).lines() {
            if let Some((k, v)) = l.split_once('=') {
                m.insert(k.to_string(), v.to_string());
            }
        }
        m
    })
}

/// A setting: baked into this copy, else from the environment.
fn cfg(k: &str) -> String {
    baked().get(k).cloned().unwrap_or_else(|| env(k))
}

fn cfg_path(k: &str) -> PathBuf {
    PathBuf::from(cfg(k))
}

/// $STUB_DIR/<name>
fn rec_file(name: &str) -> PathBuf {
    cfg_path("STUB_DIR").join(name)
}

fn flag(name: &str) -> bool {
    rec_file(name).exists()
}

/// `$(cat file)`: the content without trailing newlines
fn cat_s(file: &Path) -> String {
    fs::read_to_string(file).unwrap_or_default().trim_end_matches('\n').to_string()
}

/// `echo "$line" > file`
fn put(file: &Path, line: &str) {
    let _ = fs::write(file, format!("{line}\n"));
}

/// `printf %s data > "$out"` (an empty name fails like the shell's redirection)
fn write_out(out: &str, data: &[u8]) -> bool {
    if out.is_empty() || fs::write(out, data).is_err() {
        err(&format!("sh: cannot create {out}: No such file or directory\n"));
        return false;
    }
    true
}

/// `exec prog args...` (PATH lookup like the shell); a failure is the shell's 127
fn exec(prog: impl AsRef<std::ffi::OsStr>, args: &[String]) -> ! {
    let e = Command::new(prog.as_ref()).args(args).exec();
    err(&format!("{}: {e}\n", prog.as_ref().to_string_lossy()));
    exit(127)
}

/// `( sleep N ) & sleep N`: a script that never ends, with a background child that keeps its
/// output open (what the time-limit tests kill)
fn hang(secs: &str) -> ! {
    let _ = Command::new("sleep").arg(secs).spawn();
    exec("sleep", &[secs.to_string()])
}

/// What the shell's `"$*"` gives.
fn star(args: &[String]) -> String {
    args.join(" ")
}

fn arg(args: &[String], i: usize) -> &str {
    args.get(i).map(String::as_str).unwrap_or("")
}

/// The argument after `opt` (`[ "$prev" = -o ] && out=$a`, the last one wins)
fn after(args: &[String], opt: &str) -> String {
    let mut v = String::new();
    for w in args.windows(2) {
        if w[0] == opt {
            v = w[1].clone();
        }
    }
    v
}

// ------------------------------------------------------------------ geo, lock, api

/// `echo "<label> $*" >> $STUB_DIR/calls` (tests/kitecn.rs: the core reload after an update)
fn record(args: &[String]) -> i32 {
    append(&rec_file("calls"), &format!("{} {}", cfg("STUB_LABEL"), star(args)));
    0
}

/// tests/api.rs: `concordd service` with the heavy commands stubbed, revisions the real one
fn api_service(args: &[String]) -> i32 {
    append(&rec_file("calls"), &format!("service {} caller={}", star(args), env("CONCORD_CALLER")));
    let running = rec_file("core.running");
    match arg(args, 0) {
        "revisions" => {
            let e = Command::new(cfg("STUB_CONCORDD"))
                .args(["service", "revisions"])
                .env("CONCORD_DIR", cfg("STUB_DATA"))
                .exec();
            err(&format!("concordd: {e}\n"));
            return 127;
        }
        "status" => out(if running.exists() { "running pid 4242\n" } else { "stopped\n" }),
        // BUG-1: `$STUB_DIR/apply.reject` answers like a hot reload whose listeners did not start;
        // N-2: `apply.reject.once` does so once (the recovery apply after it succeeds), and
        // `apply.phase` is copied to run/apply.phase (how far service apply got)
        "apply" => {
            if let Ok(ph) = fs::read(rec_file("apply.phase")) {
                let _ = fs::write(cfg_path("STUB_DATA").join("run/apply.phase"), ph);
            }
            let once = flag("apply.reject.once");
            if once {
                let _ = fs::remove_file(rec_file("apply.reject.once"));
            }
            // A2-4 (r14): `apply.scriptwarn` answers as the generator does when the override
            // script did not run (the profile applied without it)
            out(if once || flag("apply.reject") {
                "REJECTED 核心已接受配置，但监听器没有启动：stub（已回退到上一份配置）\n"
            } else if flag("apply.scriptwarn") {
                "SAVED 核心未运行，启动时生效；覆写脚本未执行（ReferenceError: x is not defined），配置照常应用\n"
            } else {
                "SAVED 核心未运行，启动时生效\n"
            })
        }
        "start" | "restart" => {
            let _ = fs::write(&running, "");
            out("core started\n")
        }
        "stop" => {
            let _ = fs::remove_file(&running);
            out("core stopped\n")
        }
        "rollback" => out(&format!("OK 已回滚到 {}\n", arg(args, 1))),
        "diag" => put(&rec_file("diag.txt"), "diag report"),
        // d6: the panel API checks the candidate settings before a regen write (api.rs
        // check_before_save); `$STUB_DIR/check.fail` makes the check fail, otherwise the
        // candidate is kept as `$STUB_DIR/check.ini` for the test to read
        "check-settings" => {
            if flag("check.fail") {
                out("ERROR 核心配置检查失败：stub\n")
            } else {
                let _ = fs::copy(arg(args, 1), rec_file("check.ini"));
                out("OK 配置检查通过\n")
            }
        }
        _ => {}
    }
    0
}

/// tests/api.rs: bin/curl, a fake GitHub for the update module, and kite-cn's cn.list (1000
/// networks, KITE_CN_URL)
fn api_curl(args: &[String]) -> i32 {
    let u = args.iter().rev().find(|a| a.starts_with("http")).cloned().unwrap_or_default();
    let o = after(args, "-o");
    append(&rec_file("calls"), &format!("curl {u}"));
    let ok = if u.ends_with("/cn.list") {
        let l: String = (0..1000).map(|i| format!("10.{}.{}.0/24\n", i / 256, i % 256)).collect();
        write_out(&o, l.as_bytes())
    } else if u.ends_with("update.json") {
        write_out(
            &o,
            b"{\"version\":\"v0.1.1+3-r8-fixTEST\",\"versionCode\":99,\"zipUrl\":\"https://x.invalid/m.zip\"}\n",
        )
    } else if u.contains("/releases") {
        write_out(&o, b"[{\"tag_name\":\"v0.1.1+3\",\"prerelease\":false,\"assets\":[{\"browser_download_url\":\"https://x.invalid/c-aarch64-unknown-linux-musl\"}]}]\n")
    } else {
        err("curl: (6) Could not resolve host\n");
        return 6;
    };
    if ok {
        0
    } else {
        2
    }
}

/// tests/api.rs: pm
fn api_pm(args: &[String]) -> i32 {
    append(&rec_file("calls"), &format!("pm {}", star(args)));
    match format!("{} {}", arg(args, 0), arg(args, 1)).as_str() {
        "list packages" => out("package:com.android.x\n"),
        "path com.c" => out("package:/nonexistent.apk\n"),
        _ => {}
    }
    0
}

// ------------------------------------------------------------------ daemon

/// tests/daemon.rs: `concordd service` (STUB_LABEL), the lock they inherit
fn daemon_cmd(args: &[String]) -> i32 {
    append(&rec_file("calls"), &format!("{} {} locked={}", cfg("STUB_LABEL"), star(args), env("CONCORD_LOCKED")));
    if format!("{} {}", arg(args, 0), arg(args, 1)) == "update pb" {
        err("boom https://sub.example.com/x\n");
        return 1;
    }
    // A2-1 (r14): the core rejects what the updater applied while $STUB_DIR/apply.reject exists
    if arg(args, 0) == "apply" && flag("apply.reject") {
        out("REJECTED 核心拒绝了新配置：bad proxy\n");
        return 1;
    }
    out("OK\n");
    0
}

/// tests/daemon.rs: bin/curl for the updater (the subscription in the profile worker, which
/// clears the environment, and the Geo database): /a is a profile, the rest fails like curl -f
fn daemon_dl(args: &[String]) -> i32 {
    let u = args.last().cloned().unwrap_or_default();
    append(&rec_file("calls"), &format!("profile-dl {u}"));
    if u.ends_with("/a") {
        out("proxies: []\n");
        0
    } else {
        err("curl: (22) boom https://sub.example.com/x\n");
        22
    }
}

/// tests/daemon.rs: pm listing the test APKs (STUB_APKS)
fn daemon_pm(args: &[String]) -> i32 {
    append(&rec_file("pm.calls"), &format!("pm {}", star(args)));
    if star(args) == "list packages -f" {
        let apks = cfg("STUB_APKS");
        for a in ["chat", "video", "plain"] {
            out(&format!("package:{apks}/{a}.apk=com.example.{a}\n"));
        }
    }
    0
}

/// tests/daemon.rs: bin/curl, a fake GitHub (behaviour from $STUB_DIR/gh.mode: hang | t28 |
/// dns | ok; argv and the -K config recorded; a core release asset is $STUB_DIR/gh.asset); a Geo
/// download never ends; anything else is the host's curl
fn daemon_curl(args: &[String]) -> i32 {
    let u = args
        .iter()
        .rev()
        .find(|a| {
            a.ends_with("update.json")
                || a.ends_with("update.json.sha256")
                || a.ends_with("/m.zip")
                || a.ends_with("/m.zip.sha256")
                || a.contains("/releases")
                || a.ends_with("-aarch64-unknown-linux-musl")
        })
        .cloned()
        .unwrap_or_default();
    let (o, k) = (after(args, "-o"), after(args, "-K"));
    if star(args).contains("/cn.list") {
        hang("1001");
    }
    if u.is_empty() {
        exec(cfg("STUB_REAL_CURL"), args);
    }
    let calls = rec_file("curl.calls");
    append(&calls, &format!("curl {}", star(args)));
    if !k.is_empty() {
        if let Ok(b) = fs::read(&k) {
            if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&calls) {
                let _ = f.write_all(&b);
            }
        }
    }
    match cat_s(&rec_file("gh.mode")).as_str() {
        "hang" => hang("1002"),
        "t28" => {
            err("curl: (28) Connection timed out after 8001 milliseconds\n");
            return 28;
        }
        "dns" => {
            err("curl: (6) Could not resolve host: api.github.com\n");
            return 6;
        }
        _ => {}
    }
    let ok = if u.ends_with("/m.zip") || u.ends_with("/m.zip.sha256") {
        // the module zip update.json names and its sha256: $STUB_DIR/gh/m.zip(.sha256)
        match fs::read(rec_file(&format!("gh/{}", u.rsplit('/').next().unwrap_or("")))) {
            Ok(b) => write_out(&o, &b),
            Err(_) => {
                err("curl: (22) The requested URL returned error: 404\n");
                return 22;
            }
        }
    } else if u.ends_with("-aarch64-unknown-linux-musl") {
        // a core release asset: $STUB_DIR/gh.asset
        match fs::read(rec_file("gh.asset")) {
            Ok(b) => write_out(&o, &b),
            Err(_) => {
                err("curl: (22) The requested URL returned error: 404\n");
                return 22;
            }
        }
    } else if u.ends_with("update.json") {
        write_out(&o, b"{\"version\":\"v2\",\"versionCode\":100,\"zipUrl\":\"https://x.invalid/m.zip\"}\n")
    } else {
        write_out(&o, b"[{\"tag_name\":\"v9.9.9\",\"prerelease\":false,\"assets\":[{\"browser_download_url\":\"https://x.invalid/c-aarch64-unknown-linux-musl\"}]}]\n")
    };
    if ok {
        0
    } else {
        2
    }
}

/// tests/daemon.rs: `concordd service` whose commands hang (diag, stop with $STUB_DIR/stop.hang)
/// or drive the daemon's own core control
fn daemon_service(args: &[String]) -> i32 {
    append(&rec_file("calls"), &format!("service {} locked={}", star(args), env("CONCORD_LOCKED")));
    let b = cfg("STUB_CONCORDD");
    match arg(args, 0) {
        "diag" => hang("1003"),
        "stop" => {
            if flag("stop.hang") {
                hang("1004");
            }
            let _ = Command::new(&b).args(["ctl", "core-stop"]).status();
            let _ = fs::remove_file(cfg_path("STUB_DATA").join("run/concord.pid"));
            out("core stopped\n");
        }
        "start" => {
            let _ = Command::new(&b).args(["ctl", "core-start", ""]).status();
        }
        "status" => out("stopped\n"),
        "apply" => out("OK 已热重载\n"),
        _ => {}
    }
    0
}

/// bin/gidrun: passes the self test, runs the rest as is (tests/service.rs); with STUB_GIDRUN_LOG
/// each run is recorded there (tests/daemon.rs)
fn gidrun(args: &[String]) -> i32 {
    if arg(args, 0) == "/system/bin/true" {
        return 0;
    }
    let log = cfg("STUB_GIDRUN_LOG");
    if !log.is_empty() {
        append(Path::new(&log), &format!("gidrun {}", star(args)));
    }
    match args.split_first() {
        Some((p, rest)) => exec(p, rest),
        None => 0,
    }
}

// ------------------------------------------------------------------ the fake cores

/// The core of tests/daemon.rs and tests/service.rs: bin/concord, run directly (the static core,
/// by `concordd service` and by the daemon's supervisor alike). Records the call
/// (`core PATH ARGS`), then becomes
/// the fake core (STUB_CORE=listen: a TProxy listener; =controller: the
/// listener and a controller). tests/service.rs's flags: $STUB_DIR/core.exit dies at once,
/// core.reject rejects the profile once, core.listenfault logs a listener not started (Q-G ④),
/// core.readyexit exits after its controller answered, before it started (B1).
/// a passing `concord tools ebpf status --json` (the shape ebpfdiag.rs parses)
const EBPF_STATUS_OK: &str = concat!(
    r#"{"platform":"android","kernel_release":"5.10","architecture":"arm64","mode":"local","#,
    r#""local_data_plane":"socket_assign","network":["tcp","udp"],"ipv6":true,"preflight":true,"#,
    r#""findings":[{"status":"PASS","scope":"common","importance":"required","feature":"bpf"}],"#,
    r#""summary":{"pass":1},"result":"preflight_passed"}"#
);

fn core_loader(args: &[String]) -> i32 {
    let me = std::env::args().next().unwrap_or_default();
    append(&rec_file("calls"), &format!("core {me} {}", star(args)));
    // `concord tools ebpf status ... --json` (ebpfdiag.rs: `concordd service diag`, a=ebpf_diag):
    // the core's preflight report, $STUB_DIR/ebpf.status.json or a passing one; never a core
    if arg(args, 0) == "tools" {
        let r = cat_s(&rec_file("ebpf.status.json"));
        out(&if r.is_empty() { EBPF_STATUS_OK.to_string() } else { r });
        out("\n");
        return 0;
    }
    if cfg("STUB_CORE") == "controller" {
        if flag("core.exit") {
            out("fatal: boom\n");
            return 1;
        }
        let rj = rec_file("core.reject");
        if rj.exists() {
            let _ = fs::remove_file(&rj);
            out("level=error msg=\"config apply failed: proxy X: bad\"\n");
            std::thread::sleep(std::time::Duration::from_millis(500));
            return 1;
        }
    }
    // STUB_KEEP_ARGV0=1: the fake core in this same process, its command line left as the caller
    // gave it (`<dir>/bin/concord run …`, what service.rs procs_matching looks for in a stale core)
    if cfg("STUB_KEEP_ARGV0") == "1" {
        return fake_core();
    }
    // the same process goes on as "concord-fake-core" (what the tests look for in its command
    // line; the core's own arguments stay after it)
    let e = Command::new("/proc/self/exe").arg0("concord-fake-core").args(args).exec();
    err(&format!("concord-fake-core: {e}\n"));
    127
}

extern "C" fn ignore(_: libc::c_int) {}

/// The fake core itself: listens on STUB_TP until killed; STUB_IGNORE_TERM=1 ignores SIGTERM
/// (only SIGKILL ends it); STUB_CORE=controller also answers PUT /configs on STUB_CP with the
/// codes queued in $STUB_DIR/ctl.queue (204 | 204listen | 204ebpf | 204late | 400 | 400dns | 500 |
/// drop; 204 when empty),
/// logging each request to $STUB_DIR/ctl.log.
fn fake_core() -> i32 {
    if cfg("STUB_IGNORE_TERM") == "1" {
        unsafe {
            libc::signal(libc::SIGTERM, ignore as extern "C" fn(libc::c_int) as libc::sighandler_t);
        }
    }
    let tp: u16 = cfg("STUB_TP").parse().unwrap_or(0);
    let _l = match std::net::TcpListener::bind(("127.0.0.1", tp)) {
        Ok(l) => l,
        Err(e) => {
            err(&format!("bind 127.0.0.1:{tp}: {e}\n"));
            return 1;
        }
    };
    if cfg("STUB_CORE") == "controller" {
        let cp: u16 = cfg("STUB_CP").parse().unwrap_or(0);
        http::serve(cp, controller);
        // the real core's controller answers before its engine has started, which ends with
        // `[INFO] started` (bins/desktop standalone.rs run); Q-G ④: with $STUB_DIR/core.listenfault
        // a listener it could not start is logged just after (its log task prints it), and the
        // core keeps running (tests/core_listener.rs)
        std::thread::sleep(std::time::Duration::from_millis(50));
        // B1: with $STUB_DIR/core.readyexit the core exits after its controller answered and
        // before `[INFO] started`, with an error line and no listener fault
        if flag("core.readyexit") {
            std::thread::sleep(std::time::Duration::from_millis(600));
            out("[ERROR] ebpf inbound: attach cgroup SO_MARK probe: Operation not permitted (os error 1)\n");
            return 1;
        }
        out("[INFO] started\n");
        if flag("core.listenfault") {
            std::thread::sleep(std::time::Duration::from_millis(120));
            out("[ERROR] listener kite-ebpf is not started: attach tc ingress: Operation not permitted (os error 1)\n");
        }
    }
    std::thread::sleep(std::time::Duration::from_secs(3600));
    0
}

/// The fake core's controller (BaseHTTPRequestHandler of the old python core: HTTP/1.0, 501
/// for anything but PUT and GET /configs; the kited-era GET /ebpf is gone with ebpf.rs).
fn controller(mut s: std::net::TcpStream) {
    let Some(r) = http::read_request(&mut s) else { return };
    // GET /configs: the mode the profile asked for (mode.rs::calibrate reads it after a start /
    // apply / reload; the stub runs every profile in rule mode)
    if r.method == "GET" && r.target == "/configs" {
        return http::respond(&mut s, "HTTP/1.0", 200, &[("Content-Type", "application/json")], br#"{"mode":"rule"}"#);
    }
    if r.method != "PUT" {
        return http::respond(&mut s, "HTTP/1.0", 501, &[("Content-Type", "text/html;charset=utf-8")], b"");
    }
    let auth = r.header("Authorization").unwrap_or("None").to_string();
    append(&rec_file("ctl.log"), &format!("PUT {} auth={auth} {}", r.target, String::from_utf8_lossy(&r.body)));
    // pop the next queued answer
    let q = rec_file("ctl.queue");
    let words: Vec<String> = fs::read_to_string(&q).unwrap_or_default().split_whitespace().map(String::from).collect();
    let _ = fs::write(&q, words.iter().skip(1).cloned().collect::<Vec<_>>().join(" "));
    let m = words.first().cloned().unwrap_or_else(|| "204".into());
    if m == "drop" {
        let _ = s.shutdown(std::net::Shutdown::Both);
        return;
    }
    // Q-G: the real core takes the profile (204) and logs a listener it could not start (the line
    // tests/core_listener.rs gets from the packed core); 204listen: a built-in listener, before the
    // answer; 204ebpf: the kite-ebpf extension listener; 204late: the line just after the answer
    // (the core prints its log on a task of its own)
    let fault = match m.as_str() {
        "204listen" | "204late" => {
            "[ERROR] Start Mixed(http+socks) server error: listen 127.0.0.1:7891: Address already in use (os error 98)\n"
        }
        "204ebpf" => "[ERROR] listener kite-ebpf is not started: attach tc ingress: Operation not permitted (os error 1)\n",
        _ => "",
    };
    if !fault.is_empty() {
        if m != "204late" {
            out(fault);
        }
        http::respond(&mut s, "HTTP/1.0", 204, &[], b"");
        if m == "204late" {
            std::thread::sleep(std::time::Duration::from_millis(120));
            out(fault);
        }
        return;
    }
    if m.starts_with("400") {
        let body: &[u8] = if m == "400dns" {
            b"{\"message\":\"DNS nameserver bad: x\"}"
        } else {
            b"{\"message\":\"proxy group G: unknown proxy X\"}"
        };
        return http::respond(&mut s, "HTTP/1.0", 400, &[], body);
    }
    http::respond(&mut s, "HTTP/1.0", m.parse().unwrap_or(500), &[], b"");
}

// ------------------------------------------------------------------ service

/// tests/service.rs: am (the panel command opens a browser when $STUB_DIR/am.ok exists)
fn am(args: &[String]) -> i32 {
    let mut l = format!("am {}", star(args));
    if let Some(i) = l.find("token=") {
        l = format!("{}token=<t>", &l[..i]);
    }
    append(&rec_file("calls"), &l);
    i32::from(!flag("am.ok"))
}

// ------------------------------------------------------------------ panel end-to-end

/// tests/panel_e2e.rs: `concordd service`, the core a copy of sleep (STUB_DIR/bin/concord);
/// revisions and diag are the real ones; stop.hang / diag.hang make them hang
fn panel_service(args: &[String]) -> i32 {
    append(&rec_file("calls"), &format!("service {}", star(args)));
    let pidf = cfg_path("STUB_DATA").join("run/concord.pid");
    let start = || {
        let pid = Command::new(cfg_path("STUB_DATA").join("bin/concord"))
            .arg("100000")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map(|c| c.id().to_string())
            .unwrap_or_default();
        put(&pidf, &pid);
        out("core started\n");
    };
    let stop = |say: bool| {
        if pidf.exists() {
            if let Ok(pid) = cat_s(&pidf).trim().parse::<i32>() {
                unsafe {
                    libc::kill(pid, libc::SIGTERM);
                }
            }
        }
        let _ = fs::remove_file(&pidf);
        if say {
            out("core stopped\n");
        }
    };
    let b = cfg("STUB_CONCORDD");
    match arg(args, 0) {
        "revisions" => exec(&b, &["service".into(), "revisions".into()]),
        "status" => {
            if pidf.exists() {
                out(&format!("running pid {}\n", cat_s(&pidf)));
            } else {
                out("stopped\n");
            }
        }
        // `$STUB_DIR/apply.fail`: the generation fails (the panel shows the apply error);
        // `$STUB_DIR/apply.reject`: the core took the profile but not its listeners (BUG-2)
        "apply" => {
            if flag("apply.fail") {
                out("ERROR 生成配置失败：stub\n")
            } else if flag("apply.reject") {
                out("REJECTED 核心已接受配置，但监听器没有启动：stub（已回退到上一份配置）\n")
            } else {
                out("OK 已热重载\n")
            }
        }
        "start" => start(),
        "stop" => {
            if flag("stop.hang") {
                hang("1004");
            }
            stop(true);
        }
        "restart" => {
            stop(false);
            start();
        }
        "rollback" => out(&format!("OK 已回滚到 {}\n", arg(args, 1))),
        "diag" => {
            if flag("diag.hang") {
                hang("1003");
            }
            exec(&b, &["service".into(), "diag".into()]);
        }
        // d6: the panel API checks the candidate settings before a regen write (api.rs
        // check_before_save), as api_service does; the core here is a copy of sleep, so the
        // check is stubbed: `$STUB_DIR/settings-check.fail` fails it (not check.fail, which
        // the update-check curl stub uses), otherwise it passes
        "check-settings" => {
            if flag("settings-check.fail") {
                out("ERROR 核心配置检查失败：stub\n")
            } else {
                out("OK 配置检查通过\n")
            }
        }
        _ => {}
    }
    0
}

/// tests/panel_e2e.rs: bin/curl, a fake GitHub (update.json / releases / the module zip and its
/// .sha256) and kite-cn's cn.list (1000 networks); $STUB_DIR/check.hang hangs, check.fail fails both parts,
/// check.partial the core only; anything else (subscriptions, in the profile worker that clears
/// the environment) is the host's curl
fn panel_curl(args: &[String]) -> i32 {
    let pick = |a: &String| {
        a.ends_with("update.json")
            || a.contains("/releases")
            || a.ends_with("/m.zip")
            || a.ends_with("/m.zip.sha256")
            || a.ends_with("/cn.list")
    };
    let u = args.iter().rev().find(|a| pick(a)).cloned().unwrap_or_default();
    let o = after(args, "-o");
    if u.is_empty() {
        exec(cfg("STUB_REAL_CURL"), args);
    }
    append(&rec_file("calls"), &format!("curl {u}"));
    let w = |data: &[u8]| if write_out(&o, data) { 0 } else { 2 };
    if u.ends_with("/cn.list") {
        let l: String = (0..1000).map(|i| format!("10.{}.{}.0/24\n", i / 256, i % 256)).collect();
        return w(l.as_bytes());
    }
    if flag("check.hang") {
        hang("1002");
    }
    let t28 = || {
        err("curl: (28) Connection timed out after 8001 milliseconds\n");
        28
    };
    if flag("check.fail") {
        return t28();
    }
    let gh = |f: &str| fs::read(rec_file(&format!("gh/{f}"))).unwrap_or_default();
    if u.ends_with("update.json") {
        w(b"{\"version\":\"r8-fix31\",\"versionCode\":100,\"zipUrl\":\"https://x.invalid/m.zip\"}\n")
    } else if u.ends_with("/m.zip") {
        w(&gh("m.zip"))
    } else if u.ends_with("/m.zip.sha256") {
        w(&gh("m.zip.sha256"))
    } else if flag("check.partial") {
        t28()
    } else {
        w(b"[{\"tag_name\":\"v0.1.1+3\",\"prerelease\":false,\"assets\":[{\"browser_download_url\":\"https://x.invalid/c-aarch64-unknown-linux-musl\"}]}]\n")
    }
}

/// tests/panel_e2e.rs: the root manager's installer (concordd update module): records the
/// call, checks it got the verified zip
fn ksud(args: &[String]) -> i32 {
    append(&rec_file("calls"), &format!("ksud {} {}", arg(args, 0), arg(args, 1)));
    let same = format!("{} {}", arg(args, 0), arg(args, 1)) == "module install"
        && fs::read(arg(args, 2)).ok().is_some_and(|b| Some(b) == fs::read(rec_file("gh/m.zip")).ok());
    if !same {
        out(&format!("ksud: bad call {}\n", star(args)));
        return 1;
    }
    out("module installed\n");
    0
}

/// tests/panel_e2e.rs: pm listing the test APKs in $STUB_DIR/apk
fn panel_pm(args: &[String]) -> i32 {
    append(&rec_file("calls"), &format!("pm {}", star(args)));
    let t = cfg("STUB_DIR");
    match star(args).as_str() {
        "list packages -s" => out("package:com.android.settings\n"),
        "list packages -f" => out(&format!(
            "package:{t}/apk/chat.apk=com.example.chat\npackage:{t}/apk/video.apk=com.example.video\npackage:{t}/apk/plain.apk=com.android.settings\n"
        )),
        _ => {}
    }
    0
}

/// tests/panel_e2e.rs: a toybox nc without -q whose UDP query never gets an answer (the
/// r8-fix31 hang), TCP probes refused
fn toybox(args: &[String]) -> i32 {
    if arg(args, 0) != "nc" {
        return 1;
    }
    let rest = &args[1..];
    if rest.iter().any(|a| a == "--help") {
        out("usage: nc [-46ELlntUu] [-pWw #] [-s addr] {IPADDR PORTNUM|-f FILENAME}\n");
        return 0;
    }
    if rest.iter().any(|a| a == "-u") {
        exec("sleep", &["1000".into()]);
    }
    err("nc: connect: Connection refused\n");
    1
}

/// `echo "PING $4: unknown host"; exit 2`
fn ping(args: &[String]) -> i32 {
    out(&format!("PING {}: unknown host\n", arg(args, 3)));
    2
}

fn main() {
    let argv: Vec<String> = std::env::args().collect();
    let argv0 = argv.first().cloned().unwrap_or_default();
    let name = Path::new(&argv0).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let args = &argv[1..];
    let line = args.join(" ");
    // the fake core a loader role turned into keeps the baked settings: its name decides first
    let role = match name.as_str() {
        "concord-fake-core" => name.clone(),
        _ => baked().get("STUB_ROLE").cloned().unwrap_or_else(|| name.clone()),
    };
    let rc = match role.as_str() {
        // tests/kitecn.rs
        "record" => record(args),
        // tests/api.rs
        "api-service" => api_service(args),
        "api-curl" => api_curl(args),
        "api-pm" => api_pm(args),
        // tests/daemon.rs
        "daemon-cmd" => daemon_cmd(args),
        "daemon-dl" => daemon_dl(args),
        "daemon-pm" => daemon_pm(args),
        "daemon-curl" => daemon_curl(args),
        "daemon-service" => daemon_service(args),
        // tests/daemon.rs, tests/service.rs
        "gidrun" => gidrun(args),
        "core-loader" => core_loader(args),
        "concord-fake-core" => fake_core(),
        // tests/daemon.rs, tests/panel_e2e.rs: a core that only has to be there (its command
        // line names it concord); tests/service.rs: an r9 guard left from before an upgrade
        "sleep" => {
            std::thread::sleep(std::time::Duration::from_secs_f64(arg(args, 0).parse().unwrap_or(0.0)));
            0
        }
        // tests/service.rs
        "am" => am(args),
        // tests/panel_e2e.rs
        "panel-service" => panel_service(args),
        "panel-curl" => panel_curl(args),
        "ksud" => ksud(args),
        "panel-pm" => panel_pm(args),
        "toybox" => toybox(args),
        "panel-net" => {
            out(&format!("fake {name} {line}\n"));
            0
        }
        "ping" => ping(args),
        // tests/gen.rs: the one-shot core (bin/concord) the generator's sanitize runs, rejects
        // proxies of type bogus
        "sanitize-core" => sanitize_core(args),
        _ => {
            err(&format!("concord-stub: no role for {name:?}\n"));
            127
        }
    };
    exit(rc)
}
