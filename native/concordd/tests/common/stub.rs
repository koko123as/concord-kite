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
//!   ip, iptables, ip6tables, tc, pidof, kited   the data plane's commands (tests/dataplane.rs)
//!   ping                                        no network: `PING <host>: unknown host`, 2
//!
//! Baked roles (common::stub_with: a copy of this binary with its settings appended, so they hold
//! where the caller clears the environment, e.g. concordd's profile worker, and do not leak into
//! what the stub runs): see `main` for the list; each names the test it serves. Settings every
//! role reads: STUB_DIR (where calls are recorded, the test's temp dir), STUB_CONCORDD (the
//! concordd under test), STUB_DATA (its data dir), STUB_REAL_CURL (the host's curl).
//!
//! Calls are appended to $STUB_DIR/calls (default for the named roles: the directory above the
//! link's bin/), canned answers are read from there too. STUB_NOISE=1 / STUB_FAIL=ERE work as
//! before for ip / iptables / ip6tables (the ERE goes to grep -E, as it did).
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

/// `cat file 2>/dev/null`; whether it existed
fn cat(file: &Path) -> bool {
    match fs::read(file) {
        Ok(b) => {
            let mut o = std::io::stdout().lock();
            let _ = o.write_all(&b);
            let _ = o.flush();
            true
        }
        Err(_) => false,
    }
}

/// The file name canned answers use for a command line: `echo "$*" | tr ' /' '__'`.
fn canned(prefix: &str, args: &str) -> String {
    format!("{prefix}.{}", args.replace([' ', '/'], "_"))
}

/// The record directory: $STUB_DIR, else the directory holding the link's bin/ (or the link's
/// own directory when it is not in a bin/).
fn stub_dir(argv0: &str) -> PathBuf {
    let d = env("STUB_DIR");
    if !d.is_empty() {
        return PathBuf::from(d);
    }
    let link = if argv0.contains('/') {
        PathBuf::from(argv0)
    } else {
        std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
            .map(|p| p.join(argv0))
            .find(|p| p.exists())
            .unwrap_or_else(|| PathBuf::from(argv0))
    };
    let dir = link.parent().map(Path::to_path_buf).unwrap_or_default();
    if dir.file_name().is_some_and(|n| n == "bin") {
        dir.parent().map(Path::to_path_buf).unwrap_or(dir)
    } else {
        dir
    }
}

/// STUB_NOISE / STUB_FAIL, shared by ip, iptables and ip6tables.
fn noise_and_fail(name: &str, line: &str) {
    if env("STUB_NOISE") == "1" {
        out(&format!("{name} out: {line}\n"));
        err(&format!("{name} err: {line}\n"));
    }
    let ere = env("STUB_FAIL");
    if !ere.is_empty() {
        // printf '%s\n' "$name $*" | grep -qE -- "$STUB_FAIL"
        let hit = Command::new("grep")
            .args(["-qE", "--", &ere])
            .stdin(Stdio::piped())
            .spawn()
            .and_then(|mut c| {
                if let Some(mut i) = c.stdin.take() {
                    let _ = i.write_all(format!("{name} {line}\n").as_bytes());
                }
                c.wait()
            })
            .map(|s| s.success())
            .unwrap_or(false);
        if hit {
            err(&format!("{name}: forced failure\n"));
            exit(1);
        }
    }
}

fn iptables(t: &Path, name: &str, args: &[String], line: &str) -> i32 {
    noise_and_fail(name, line);
    // chains created/deleted, so "-S CHAIN" answers whether one exists
    let mut prev = "";
    for a in args {
        match prev {
            "-N" => {
                let _ = fs::write(t.join(format!("chains/{name}.{a}")), "");
            }
            "-X" => {
                let _ = fs::remove_file(t.join(format!("chains/{name}.{a}")));
            }
            "-S" => return if t.join(format!("chains/{name}.{a}")).is_file() { 0 } else { 1 },
            _ => {}
        }
        prev = a;
    }
    let spaced = format!(" {line} ");
    if spaced.ends_with(" -S ") {
        cat(&t.join(format!("{name}.S")));
    } else if spaced.contains(" -D ") {
        return 1; // nothing to delete (callers loop "while -D")
    }
    0
}

fn ip(t: &Path, args: &[String], line: &str) -> i32 {
    noise_and_fail("ip", line);
    // canned output for a command line: ip.out.<arguments, spaces and slashes as _>
    if cat(&t.join(canned("ip.out", line))) {
        return 0;
    }
    match line {
        "-4 rule show" => {
            cat(&t.join("ip4.rules"));
        }
        "-6 rule show" => {
            cat(&t.join("ip6.rules"));
        }
        // nothing to delete (callers loop "while ip rule del")
        l if l.contains("rule del") || l.contains("route del") => return 1,
        l if l.contains("route show table") => {
            cat(&t.join(format!("route.{}", args.last().map(String::as_str).unwrap_or(""))));
        }
        _ => {}
    }
    0
}

extern "C" fn exit0(_: libc::c_int) {
    unsafe { libc::_exit(0) }
}

fn kited(t: &Path, args: &[String]) -> i32 {
    let calls = t.join("calls");
    let tz = std::env::var("TZ").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| "unset".into());
    match args.first().map(String::as_str) {
        Some("probe") => {
            let rc = std::env::var("KITED_PROBE_RC").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| "0".into());
            if rc == "0" {
                out("{\"checks\":[{\"critical\":true,\"detail\":\"3 tc programs loaded\",\"name\":\"bpf_load\",\"ok\":true}],\"ok\":true,\"version\":\"0.1.0\"}\n");
            } else {
                out("{\"checks\":[{\"critical\":true,\"detail\":\"verifier rejected kited_lo_ingress: unknown func bpf_sk_assign\",\"name\":\"bpf_load\",\"ok\":false},{\"critical\":true,\"detail\":\"no other ip rule matches\",\"name\":\"steer_mark_unused\",\"ok\":true}],\"ok\":false,\"version\":\"0.1.0\"}\n");
            }
            rc.parse().unwrap_or(2)
        }
        Some("up") => {
            append(&calls, &format!("kited-env TZ={tz}"));
            let up_rc = std::env::var("KITED_UP_RC").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| "0".into());
            if up_rc != "0" {
                out(&format!("{{\"code\":{up_rc},\"event\":\"error\",\"message\":\"tc priority 1 on ifindex 1 ingress is already used by another filter (bpf sb_tc)\"}}\n"));
                return up_rc.parse().unwrap_or(2);
            }
            let pid = std::process::id();
            let _ = fs::write(t.join("kited.up.pid"), format!("{pid}\n"));
            // trap 'exit 0' TERM
            unsafe {
                libc::signal(libc::SIGTERM, exit0 as extern "C" fn(libc::c_int) as libc::sighandler_t);
            }
            let n =
                fs::read_to_string(t.join("kited.starts")).ok().and_then(|s| s.trim().parse::<u32>().ok()).unwrap_or(0)
                    + 1;
            let _ = fs::write(t.join("kited.starts"), format!("{n}\n"));
            out(&format!("{{\"event\":\"ready\",\"ifaces\":[\"wlan0\"],\"missing\":[],\"pid\":{pid}}}\n"));
            // first start only: extra events, then optionally exit with KITED_EXIT_AFTER
            if n == 1 {
                cat(&t.join("kited.events.in"));
                let after = env("KITED_EXIT_AFTER");
                if !after.is_empty() {
                    std::thread::sleep(std::time::Duration::from_millis(300));
                    return after.parse().unwrap_or(2);
                }
            }
            loop {
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
        }
        Some("down") => {
            append(&calls, &format!("kited-down-env TZ={tz}"));
            let p = fs::read_to_string(t.join("kited.up.pid")).unwrap_or_default();
            if let Ok(pid) = p.trim().parse::<i32>() {
                unsafe {
                    libc::kill(pid, libc::SIGTERM);
                }
            }
            let _ = fs::remove_file(t.join("kited.up.pid"));
            out("{\"down\":true}\n");
            0
        }
        Some("status") => {
            out("kited status stub\n");
            0
        }
        _ => 0,
    }
}

fn pidof(args: &[String]) -> i32 {
    let first = args.first().map(String::as_str).unwrap_or("");
    if env("PIDOF_RUNNING").split_whitespace().any(|n| n == first) {
        out("4242\n");
        return 0;
    }
    1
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

fn sha256sum_stdin(data: &[u8]) -> String {
    let mut h = sha256::Sha256::default();
    h.update(data);
    format!("{}  -\n", h.hex())
}

// ------------------------------------------------------------------ geo, lock, api

/// `echo "<label> $*" >> $STUB_DIR/calls` (tests/geo.rs: the core reload after an update)
fn record(args: &[String]) -> i32 {
    append(&rec_file("calls"), &format!("{} {}", cfg("STUB_LABEL"), star(args)));
    0
}

/// tests/lock.rs: what the data plane child of `service stop` sees
fn lock_child() -> i32 {
    let holder = cat_s(&Path::new(&env("CONCORD_DIR")).join("run/api.lock/pid"));
    put(&rec_file("child"), &format!("locked={} holder={holder}", env("CONCORD_LOCKED")));
    0
}

/// tests/api.rs: `concordd service` with the heavy commands stubbed, revisions the real one
fn api_service(args: &[String]) -> i32 {
    append(&rec_file("calls"), &format!("service {}", star(args)));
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
        "apply" => out("SAVED 核心未运行，启动时生效\n"),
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
        _ => {}
    }
    0
}

/// tests/api.rs: `concordd ebpf`
fn api_ebpf(args: &[String]) -> i32 {
    append(&rec_file("calls"), &format!("ebpf {} caller={}", star(args), env("CONCORD_CALLER")));
    0
}

/// tests/api.rs: bin/curl, a fake GitHub for the update module and concordd geo
fn api_curl(args: &[String]) -> i32 {
    let u = args.iter().rev().find(|a| a.starts_with("http")).cloned().unwrap_or_default();
    let o = after(args, "-o");
    append(&rec_file("calls"), &format!("curl {u}"));
    let zeros = |n: usize| vec![0u8; n];
    let ok = if u.ends_with("/country-lite.mmdb") {
        write_out(&o, &zeros(1000))
    } else if u.ends_with("/geosite.dat") {
        write_out(&o, &zeros(2500))
    } else if u.ends_with("/country-lite.mmdb.sha256sum") {
        write_out(&o, sha256sum_stdin(&zeros(1000)).as_bytes())
    } else if u.ends_with("/geosite.dat.sha256sum") {
        write_out(&o, sha256sum_stdin(&zeros(2500)).as_bytes())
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

/// tests/daemon.rs: `concordd service` / `concordd ebpf` (STUB_LABEL), the lock they inherit
fn daemon_cmd(args: &[String]) -> i32 {
    append(&rec_file("calls"), &format!("{} {} locked={}", cfg("STUB_LABEL"), star(args), env("CONCORD_LOCKED")));
    if format!("{} {}", arg(args, 0), arg(args, 1)) == "update pb" {
        err("boom https://sub.example.com/x\n");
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
                || a.contains("/releases")
                || a.ends_with("-aarch64-unknown-linux-musl")
        })
        .cloned()
        .unwrap_or_default();
    let (o, k) = (after(args, "-o"), after(args, "-K"));
    if star(args).contains("country-lite.mmdb") {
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
    let ok = if u.ends_with("-aarch64-unknown-linux-musl") {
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

/// The core of tests/daemon.rs and tests/service.rs: bin/concord run directly (the static core),
/// or lib/ld-musl-aarch64.so.1 where the supervisor still runs the core through the loader.
/// Records the call (`core ARGS` as the loader, `core PATH ARGS` as the core itself), then becomes
/// the fake core (STUB_CORE=listen: a TProxy listener; =controller: the
/// listener and a controller). tests/service.rs's flags: $STUB_DIR/core.exit dies at once,
/// core.reject rejects the profile once.
fn core_loader(args: &[String]) -> i32 {
    let me = std::env::args().next().unwrap_or_default();
    if me.ends_with("/ld-musl-aarch64.so.1") {
        append(&rec_file("calls"), &format!("core {}", star(args)));
    } else {
        append(&rec_file("calls"), &format!("core {me} {}", star(args)));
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
    // the same process goes on as "concord-fake-core" (what the tests look for in its command
    // line; the core's own arguments stay after it)
    let e = Command::new("/proc/self/exe").arg0("concord-fake-core").args(args).exec();
    err(&format!("concord-fake-core: {e}\n"));
    127
}

extern "C" fn ignore(_: libc::c_int) {}

/// The fake core itself: listens on STUB_TP until killed; STUB_IGNORE_TERM=1 ignores SIGTERM
/// (only SIGKILL ends it); STUB_CORE=controller also answers PUT /configs on STUB_CP with the
/// codes queued in $STUB_DIR/ctl.queue (204 | 400 | 400dns | 500 | drop; 204 when empty),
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
    }
    std::thread::sleep(std::time::Duration::from_secs(3600));
    0
}

/// The fake core's controller (BaseHTTPRequestHandler of the old python core: HTTP/1.0, 501
/// for anything but PUT)
fn controller(mut s: std::net::TcpStream) {
    let Some(r) = http::read_request(&mut s) else { return };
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

/// tests/service.rs: the data plane (`concordd ebpf`, run from scripts/ebpf.sh so the golden
/// recorded from the old scripts keeps its "ebpf.sh" label); $STUB_DIR/ebpf.fail: "up" fails
fn service_ebpf(args: &[String]) -> i32 {
    let locked = if env("CONCORD_LOCKED").is_empty() { "" } else { "yes" };
    append(&rec_file("calls"), &format!("ebpf.sh {} caller={} locked={locked}", arg(args, 0), env("CONCORD_CALLER")));
    match arg(args, 0) {
        "up" if flag("ebpf.fail") => {
            out("eBPF refused\n");
            return 1;
        }
        "status" => out("eBPF data plane: active (stub)\n"),
        "diag" => out("noise\n== ip -4 rule\nrule line\n"),
        _ => {}
    }
    0
}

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
        let pid = Command::new(rec_file("bin/concord"))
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
        "apply" => out("OK 已热重载\n"),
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
        _ => {}
    }
    0
}

/// tests/panel_e2e.rs: bin/curl, a fake GitHub (update.json / releases / the module zip and its
/// .sha256) and Geo release; $STUB_DIR/check.hang hangs, check.fail fails both parts,
/// check.partial the core only; anything else (subscriptions, in the profile worker that clears
/// the environment) is the host's curl
fn panel_curl(args: &[String]) -> i32 {
    let pick = |a: &String| {
        a.ends_with("update.json")
            || a.contains("/releases")
            || a.ends_with("/m.zip")
            || a.ends_with("/m.zip.sha256")
            || a.contains("/country-lite.mmdb")
            || a.contains("/geosite.dat")
    };
    let u = args.iter().rev().find(|a| pick(a)).cloned().unwrap_or_default();
    let o = after(args, "-o");
    if u.is_empty() {
        exec(cfg("STUB_REAL_CURL"), args);
    }
    append(&rec_file("calls"), &format!("curl {u}"));
    let w = |data: &[u8]| if write_out(&o, data) { 0 } else { 2 };
    if u.ends_with("/country-lite.mmdb") {
        return w(b"country v2");
    } else if u.ends_with("/geosite.dat") {
        return w(b"geosite v2");
    } else if u.ends_with("/country-lite.mmdb.sha256sum") {
        return w(sha256sum_stdin(b"country v2").as_bytes());
    } else if u.ends_with("/geosite.dat.sha256sum") {
        return w(sha256sum_stdin(b"geosite v2").as_bytes());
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
        // tests/geo.rs
        "record" => record(args),
        // tests/lock.rs
        "lock-child" => lock_child(),
        // tests/api.rs
        "api-service" => api_service(args),
        "api-ebpf" => api_ebpf(args),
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
        "service-ebpf" => service_ebpf(args),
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
        // tests/dataplane.rs (by name)
        "ip" | "iptables" | "ip6tables" | "tc" | "pidof" | "kited" => {
            let t = stub_dir(&argv0);
            append(&t.join("calls"), &format!("{name} {line}"));
            match name.as_str() {
                "ip" => ip(&t, args, &line),
                "tc" => {
                    cat(&t.join(canned("tc.out", &line)));
                    0
                }
                "pidof" => pidof(args),
                "kited" => kited(&t, args),
                n => iptables(&t, n, args, &line),
            }
        }
        _ => {
            err(&format!("concord-stub: no role for {name:?}\n"));
            127
        }
    };
    exit(rc)
}
