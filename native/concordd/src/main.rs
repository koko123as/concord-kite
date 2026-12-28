//! concordd: Concord TProxy's resident daemon (r8-fix30). One process for
//!   - the panel: static files from run/ui and the HTTP API on 127.0.0.1:WEB_PORT, answered natively
//!     (replaces busybox httpd + the shell CGI, which started a shell per request)
//!   - core supervision (replaces watchdog.sh)
//!   - subscription / geo auto-update on timers (replaces updater.sh's sleep loop)
//! kited stays the eBPF data plane; ebpf.sh keeps supervising it and reading its JSON events. The
//! shell keeps install, boot and the eBPF helper rules.
//!
//!   - profile generation: `concordd gen OUT` (gen.rs; replaces gen.sh + gen.mjs)
//!   - module / core updates: `concordd update check|module|core` (update.rs; upgrade.sh is gone)
//!
//! usage: concordd serve | start | stop | status | ctl COMMAND [ARG] | gen OUT
//!   ctl core-start [GIDRUN] | core-stop | replan | ping   (used by concord.sh)
mod api;
mod apk;
mod exitip;
mod fake6;
mod fetch;
mod gen;
mod geo;
mod http;
mod json;
mod paths;
mod profile;
mod settings;
mod sha256;
mod supervisor;
mod timer;
mod update;
mod updater;
mod util;
mod yaml;

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::mpsc::channel;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::util::{alive, log, Paths};

const USAGE: &str = "usage: concordd serve | start | stop | status | ctl core-start [GIDRUN] | ctl core-stop | ctl replan | ctl ping | gen OUT | gen check FILE | gen json FILE | update check|module|core [CHANNEL] | geo update [force] | settings ini|migrate FILE|list NAME|default KEY|schema | profile list|add-url|add-yaml|update|update-all|delete|select|set|set-url|get-url|get-yaml|put-yaml|get-script|get-script-url|put-script|rules|put-rules|groups|migrate | version";

fn sock(p: &Paths) -> std::path::PathBuf {
    p.run.join("concordd.sock")
}

fn ctl_server(p: Arc<Paths>) {
    let path = sock(&p);
    let _ = std::fs::remove_file(&path);
    let l = match UnixListener::bind(&path) {
        Ok(l) => l,
        Err(e) => {
            log(&p, "concordd", &format!("control socket {}: {e}", path.display()));
            return;
        }
    };
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    for c in l.incoming() {
        let Ok(mut s) = c else { continue };
        let p = p.clone();
        std::thread::spawn(move || {
            let mut line = String::new();
            let _ = BufReader::new(&s).read_line(&mut line);
            let mut w = line.trim_end().splitn(2, ' ');
            let cmd = w.next().unwrap_or("");
            let arg = w.next().unwrap_or("").to_string();
            let ans = match cmd {
                "ping" => "OK pong".to_string(),
                "replan" => {
                    updater::wake();
                    "OK".into()
                }
                "core-start" | "core-stop" => {
                    let (tx, rx) = channel();
                    let ev = if cmd == "core-start" {
                        supervisor::Ev::Start { gidrun: arg, reply: tx }
                    } else {
                        supervisor::Ev::Stop { reply: tx }
                    };
                    // a stop is SIGTERM + 1 s + SIGKILL; when the supervisor is busy with a crash
                    // restart, concord.sh kills the core itself after this answer
                    let wait = Duration::from_secs(if cmd == "core-stop" { 15 } else { 60 });
                    if supervisor::send(ev) {
                        rx.recv_timeout(wait).unwrap_or_else(|_| "ERROR no answer".into())
                    } else {
                        "ERROR supervision is off".into()
                    }
                }
                _ => format!("ERROR unknown command {cmd}"),
            };
            let _ = p;
            let _ = writeln!(s, "{ans}");
        });
    }
}

fn ctl(p: &Paths, cmd: &str) -> Result<String, String> {
    let mut s = UnixStream::connect(sock(p)).map_err(|e| format!("concordd is not running ({e})"))?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(if cmd.starts_with("core-stop") { 20 } else { 90 })));
    writeln!(s, "{cmd}").map_err(|e| e.to_string())?;
    let mut line = String::new();
    BufReader::new(&s).read_line(&mut line).map_err(|e| e.to_string())?;
    Ok(line.trim_end().to_string())
}

fn port(p: &Paths) -> u16 {
    settings::Ini::load(&p.dir.join("settings.ini")).num("WEB_PORT", 9091) as u16
}

fn serve(p: Arc<Paths>) -> i32 {
    let me = std::process::id();
    util::protect_pid(me);
    let _ = std::fs::create_dir_all(&p.run);
    let _ = std::fs::write(p.run.join("concordd.pid"), format!("{me}\n"));
    let supervise = std::env::var_os("CONCORD_NO_SUPERVISE").is_none();
    if supervise {
        supervisor::start(p.clone());
        updater::start(p.clone());
    }
    {
        let p = p.clone();
        std::thread::spawn(move || ctl_server(p));
    }
    let port = port(&p);
    log(&p, "concordd", &format!("started (pid {me}), panel on http://127.0.0.1:{port}/"));
    if let Err(e) = http::serve(p.clone(), port, api::handle) {
        log(&p, "concordd", &format!("ERROR: panel port 127.0.0.1:{port}: {e} (supervision keeps running)"));
        loop {
            std::thread::park();
        }
    }
    0
}

fn start(p: &Paths) -> i32 {
    let pf = p.run.join("concordd.pid");
    if let Some(pid) = alive(&pf, "concordd") {
        println!("panel running pid {pid}");
        return 0;
    }
    let exe = std::env::current_exe().unwrap_or_else(|_| "concordd".into());
    let log = std::fs::OpenOptions::new().create(true).append(true).open(p.run.join("web.log"));
    let (o, e) = match log {
        Ok(f) => (Stdio::from(f.try_clone().unwrap()), Stdio::from(f)),
        Err(_) => (Stdio::null(), Stdio::null()),
    };
    let mut c = Command::new(exe);
    c.arg("serve").stdin(Stdio::null()).stdout(o).stderr(e).env_remove("CONCORD_LOCKED");
    unsafe {
        c.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let child = match c.spawn() {
        Ok(ch) => ch,
        Err(e) => {
            eprintln!("cannot start concordd: {e}");
            return 1;
        }
    };
    // started: the control socket answers (bounded wait right after the start)
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(5) {
        if ctl(p, "ping").is_ok() {
            println!("panel running pid {}", child.id());
            return 0;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    eprintln!("concordd did not start, see run/web.log");
    1
}

fn stop(p: &Paths) -> i32 {
    if let Some(pid) = alive(&p.run.join("concordd.pid"), "concordd") {
        unsafe { libc::kill(pid as i32, libc::SIGTERM) };
        let t = Instant::now();
        while util::pid_alive(pid) && t.elapsed() < Duration::from_secs(2) {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    let _ = std::fs::remove_file(p.run.join("concordd.pid"));
    let _ = std::fs::remove_file(sock(p));
    println!("panel stopped");
    0
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let p = Arc::new(Paths::from_env());
    let code = match args.first().map(String::as_str) {
        Some("serve") => serve(p),
        Some("start") => start(&p),
        Some("stop") => stop(&p),
        Some("status") => match alive(&p.run.join("concordd.pid"), "concordd") {
            Some(pid) => {
                println!("panel running pid {pid} on 127.0.0.1:{}", port(&p));
                0
            }
            None => {
                println!("panel stopped");
                1
            }
        },
        Some("ctl") if args.len() >= 2 => match ctl(&p, &args[1..].join(" ")) {
            Ok(a) => {
                println!("{a}");
                if a.starts_with("OK") {
                    0
                } else {
                    1
                }
            }
            Err(e) => {
                println!("ERROR {e}");
                3
            }
        },
        Some("gen") => gen::main(&p, &args[1..]),
        Some("update") => update::main(&p, &args[1..]),
        Some("profile") => profile::main(&p, &args[1..]),
        Some("settings") => settings::main(&args[1..]),
        Some("geo") => geo::main(&p, &args[1..]),
        Some("profile-worker") => profile::worker_main(),
        Some("version") => {
            println!("concordd {}", env!("CARGO_PKG_VERSION"));
            0
        }
        _ => {
            eprintln!("{USAGE}");
            2
        }
    };
    std::process::exit(code);
}
