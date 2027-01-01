//! Q-G (docs/open-questions.md): what the real core answers a `PUT /configs` whose listener it
//! cannot start, and what it logs. The packed core (files/bin/concord, static aarch64, the one the
//! module ships; the build job runs on arm64) or $CONCORD_CORE; where neither runs (a developer's
//! x86_64 box) the checks are skipped, but with $CONCORDD set (CI, the packed binaries) the core
//! is required.
//!
//! The answer is 204 (the engine puts listener failures in its service state, engine/listeners.rs
//! ListenerSet::hand_over, which standalone `concord run` shows only in its log), so concordd reads
//! run/concord.log after a reload (service.rs listener_faults); the line checked here is the one
//! tests/common/stub.rs's fake core prints for tests/service.rs's Q-G cases.
mod common;
use common::*;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

const SECRET: &str = "qg-secret";

/// One request to the core's controller: (status, body); None when it did not answer.
fn ctl(port: u16, method: &str, path: &str, body: &str) -> Option<(u16, String)> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(60))).ok()?;
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {SECRET}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).ok()?;
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let code = text.split_whitespace().nth(1)?.parse().ok()?;
    let body = text.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
    Some((code, body))
}

fn profile(mixed: u16, controller: u16, extra: &str) -> String {
    format!(
        "mixed-port: {mixed}\nallow-lan: false\nbind-address: '127.0.0.1'\nmode: direct\nlog-level: info\n\
         ipv6: false\nexternal-controller: 127.0.0.1:{controller}\nsecret: {SECRET}\n\
         dns:\n  enable: false\nproxies: []\nproxy-groups: []\nrules:\n  - MATCH,DIRECT\n{extra}"
    )
}

fn core_path() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("CONCORD_CORE").filter(|p| !p.is_empty()) {
        return Some(PathBuf::from(p));
    }
    let p = repo().join("files/bin/concord");
    p.exists().then_some(p)
}

fn runs(core: &Path) -> bool {
    Command::new(core).arg("-v").stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok()
}

/// The log lines written after `from` bytes.
fn since(log: &Path, from: usize) -> String {
    read(log).get(from..).unwrap_or("").to_string()
}

#[test]
fn core_listener() {
    let mut c = Checks::new("core_listener");
    let required = std::env::var_os("CONCORDD").is_some_and(|v| !v.is_empty());
    let core = match core_path() {
        Some(p) if runs(&p) => p,
        other => {
            let why = format!("no runnable core ({other:?}; files/bin/concord or $CONCORD_CORE)");
            if required {
                c.bad(format!("Q-G: {why}, required with $CONCORDD"));
            } else {
                c.skip(format!("Q-G: {why}"));
            }
            return c.done();
        }
    };
    let t = Tmp::new("core-listener");
    let home = t.join("home");
    mkdirs(&home);
    let ps = free_ports(3);
    let (cp, p1) = (ps[0], ps[1]);
    // the port the second profile wants, held by someone else (0.0.0.0 and 127.0.0.1 both taken)
    let busy = TcpListener::bind(("0.0.0.0", ps[2])).unwrap();
    let p2 = busy.local_addr().unwrap().port();
    let first = t.join("first.yaml");
    write(&first, profile(p1, cp, ""));
    let log = t.join("concord.log");
    let out = std::fs::File::create(&log).unwrap();
    let mut cmd = Command::new(&core);
    cmd.arg("run")
        .arg("-c")
        .arg(&first)
        .arg("-d")
        .arg(&home)
        .current_dir(&home)
        .stdin(Stdio::null())
        .stdout(out.try_clone().unwrap())
        .stderr(out);
    // (not Bg::spawn: it sends stdout / stderr to /dev/null, and the log is what is checked here)
    let mut bg = Bg(cmd.spawn().unwrap());
    // the controller answers before the engine has started (standalone.rs run: controller first,
    // then start, which prints `[INFO] started`): wait for both
    let up = wait_until(300, || {
        ctl(cp, "GET", "/version", "").is_some_and(|(code, _)| code == 200) && read(&log).contains("[INFO] started")
    });
    c.check(up, "Q-G: the core starts on a free mixed port", format!("log:\n{}", read(&log)));
    if !up {
        return c.done();
    }
    c.check(
        wait_until(50, || read(&log).contains(&format!("listening at: 127.0.0.1:{p1}"))),
        "Q-G: its mixed listener is up",
        format!("log:\n{}", read(&log)),
    );

    // a profile whose mixed port is taken
    // under the core's home: its controller refuses a profile path outside it (run 53148656174:
    // `open <tmp>/second.yaml: permission denied`); concordd's run/profile.next.yaml is under -d run
    let second = home.join("second.yaml");
    write(&second, profile(p2, cp, ""));
    let mark = read(&log).len();
    let body = format!("{{\"path\":\"{}\"}}", second.display());
    let answer = ctl(cp, "PUT", "/configs?force=true", &body);
    c.check(
        matches!(answer, Some((204, _))),
        "Q-G: PUT /configs answers 204 although the new mixed listener did not start",
        format!("answer {answer:?}, log:\n{}", since(&log, mark)),
    );
    let want = format!("[ERROR] Start Mixed(http+socks) server error: listen 127.0.0.1:{p2}: ");
    let logged = wait_until(30, || since(&log, mark).lines().any(|l| l.starts_with(&want)));
    c.check(
        logged,
        "Q-G: the core logs the fault as `[ERROR] Start <label> server error: listen <addr>: <reason>` (the line concordd reads)",
        format!("no '{want}' in:\n{}", since(&log, mark)),
    );
    c.check(
        bg.alive() && ctl(cp, "GET", "/configs", "").is_some_and(|(code, _)| code == 200),
        "Q-G: the core keeps running with the new profile",
        format!("log:\n{}", since(&log, mark)),
    );
    // the old port is given up for the one that failed (observed, not a contract of concordd's)
    let old = TcpStream::connect(("127.0.0.1", p1)).is_ok();
    println!("note Q-G: after the failed reconcile the old mixed port {p1} accepts: {old}");

    // the kite-ebpf listener on a runner without CAP_BPF: the same question for the eBPF inbound
    let ebpf = concat!(
        "listeners:\n  - name: kite-ebpf\n    type: ebpf\n    network: [tcp, udp]\n",
        "    local:\n      enabled: true\n      data-plane: socket_assign\n      include-uid: [0]\n",
        "    shared:\n      enabled: false\n"
    );
    let third = home.join("third.yaml");
    write(&third, profile(p1, cp, ebpf));
    let mark = read(&log).len();
    let body = format!("{{\"path\":\"{}\"}}", third.display());
    let answer = ctl(cp, "PUT", "/configs?force=true", &body);
    let lines = || since(&log, mark);
    match &answer {
        Some((204, _)) => {
            let fault = wait_until(30, || {
                lines().lines().any(|l| l.starts_with("[ERROR] listener kite-ebpf is not started: "))
            });
            c.ok("Q-G: PUT /configs with a kite-ebpf listener answers 204 on an unprivileged runner");
            if fault {
                c.ok("Q-G: the kite-ebpf fault is logged as `[ERROR] listener kite-ebpf is not started: <reason>`");
            } else {
                c.skip(format!("Q-G: no kite-ebpf fault line (started, or failing later):\n{}", lines()));
            }
        }
        other => c.skip(format!("Q-G: kite-ebpf profile not taken ({other:?}):\n{}", lines())),
    }
    println!("note Q-G: log after the kite-ebpf profile:\n{}", lines());
    drop(busy);
    kill(bg.pid(), "TERM");
    let _ = wait_until(50, || !bg.alive());
    c.done();
}
