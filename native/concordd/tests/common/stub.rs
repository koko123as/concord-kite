//! concord-stub: one multi-call stand-in for the programs a phone has, for the integration tests
//! (it replaced the `#!/bin/sh` stubs the tests wrote into their temp dirs). The tests symlink it
//! under the program's name (common::stub); the name it was run as (argv[0]) picks the role, and
//! each role records its call and answers the way the old script did, byte for byte, so the
//! goldens recorded with the scripts still hold:
//!
//!   ip, iptables, ip6tables, tc, pidof, kited   the data plane's commands (tests/dataplane.rs)
//!   ld-musl-aarch64.so.1                        the one-shot core the generator's sanitize runs
//!                                               (tests/gen.rs): rejects proxies of type bogus
//!
//! Calls are appended to $STUB_DIR/calls (default: the directory above the link's bin/), canned
//! answers are read from there too. STUB_NOISE=1 / STUB_FAIL=ERE work as before for ip /
//! iptables / ip6tables (the ERE goes to grep -E, as it did).
#[allow(dead_code)]
#[path = "yaml.rs"]
mod yaml;

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{exit, Command, Stdio};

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

fn main() {
    let argv: Vec<String> = std::env::args().collect();
    let argv0 = argv.first().cloned().unwrap_or_default();
    let name = Path::new(&argv0).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let args = &argv[1..];
    let line = args.join(" ");
    let rc = match name.as_str() {
        "ld-musl-aarch64.so.1" => sanitize_core(args),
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
