//! concordd: Concord TProxy's resident daemon (r8-fix30). One process for
//!   - the panel: static files from run/ui and the HTTP API on 127.0.0.1:WEB_PORT, answered natively
//!     (replaces busybox httpd + the shell CGI, which started a shell per request)
//!   - core supervision (replaces watchdog.sh)
//!   - subscription / geo auto-update on timers (replaces updater.sh's sleep loop)
//! The eBPF data plane runs inside the concord core (no kited process): `concordd ebpf status|diag`
//! read it from the core's `GET /ebpf` (ebpf.rs), its helper netfilter rules are `concordd service
//! rules up|down` (rules.rs, unchanged), and serve follows `GET /ebpf` to keep the FAIL_MODE=closed
//! guard and the feature fallbacks in step (watch.rs). Per-app selection is `concordd apps`
//! (apps.rs). The shell keeps only the module manager's entry points.
//!
//!   - profile generation: `concordd gen OUT` (gen.rs; replaces gen.sh + gen.mjs)
//!   - module / core updates: `concordd update check|module|core` (update.rs; upgrade.sh is gone)
//!
//!   - its own lifecycle: `concordd web start|stop|restart|status` (web.rs; web.sh is gone): `serve`
//!     runs in its own session with oom_score_adj -1000; nothing restarts it after a crash
//!
//!   - start / stop / apply / diagnosis: `concordd service ...` (service.rs; concord.sh is gone)
//!
//! usage: concordd serve | web ... | service ... | ctl COMMAND [ARG] | gen OUT
//!   ctl core-start [GIDRUN] | core-stop | replan | ping   (used by `concordd service`)
mod api;
mod apk;
mod apps;
mod cngate;
mod cnx;
mod corebin;
mod ebpf;
mod ebpfdiag;
mod ebpfprobe;
mod exitip;
mod fake6;
mod fetch;
mod gen;
mod geo;
mod http;
mod json;
mod mmdb;
mod mode;
mod module;
mod paths;
mod profile;
mod service;
mod settings;
mod sha256;
mod supervisor;
mod timer;
mod update;
mod updater;
mod util;
mod web;
mod wifidirect;
mod wifipolicy;
mod yaml;

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::sync::mpsc::channel;
use std::sync::Arc;
use std::time::Duration;

use crate::util::{log, Paths};

const USAGE: &str = "usage: concordd install MODPATH [BOOTMODE] | boot | uninstall | serve | web start|stop|restart|status | service start|stop|restart|status|apply|reload|rollback TS|revisions|token|panel|diag|action | ctl core-start [GIDRUN] | ctl core-stop | ctl replan | ctl ping | ebpf status|diag | apps uids | gen OUT | gen check FILE | gen json FILE | update check|module|core [CHANNEL] | geo update [force] | settings ini|migrate FILE|list NAME|default KEY|schema | profile list|add-url|add-yaml|update|update-all|delete|select|set|set-url|get-url|get-yaml|put-yaml|get-script|get-script-url|put-script|rules|put-rules|groups|migrate | version";

fn ctl_server(p: Arc<Paths>) {
    let path = web::sock(&p);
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
                    // restart, `service stop` kills the core itself after this answer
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

fn serve(p: Arc<Paths>) -> i32 {
    let me = std::process::id();
    util::protect_pid(me);
    let _ = std::fs::create_dir_all(&p.run);
    let _ = std::fs::write(p.run.join("concordd.pid"), format!("{me}\n"));
    let supervise = std::env::var_os("CONCORD_NO_SUPERVISE").is_none();
    if supervise {
        supervisor::start(p.clone());
        updater::start(p.clone());
        // Wi-Fi policy (docs/ebpf-config.md §12.4): idle while WIFI_POLICY_ENABLED=0
        wifipolicy::start(p.clone());
    }
    // the core's eBPF data plane, followed while the helper rules are up (tests: with
    // CONCORD_EBPF_POLL_MS even without supervision)
    if supervise || std::env::var_os("CONCORD_EBPF_POLL_MS").is_some() {
        ebpf::watch::start(p.clone());
    }
    {
        let p = p.clone();
        std::thread::spawn(move || ctl_server(p));
    }
    let port = web::port(&p);
    log(&p, "concordd", &format!("started (pid {me}), panel on http://127.0.0.1:{port}/"));
    if let Err(e) = http::serve(p.clone(), port, api::handle) {
        log(&p, "concordd", &format!("ERROR: panel port 127.0.0.1:{port}: {e} (supervision keeps running)"));
        loop {
            std::thread::park();
        }
    }
    0
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let p = Arc::new(Paths::from_env());
    let code = match args.first().map(String::as_str) {
        Some("serve") => serve(p),
        Some("service") => {
            web::ensure_tz();
            service::main(&p, &args[1..])
        }
        Some("web") => {
            web::ensure_tz();
            web::main(&p, &args[1..])
        }
        Some("ctl") if args.len() >= 2 => match web::ctl(&p, &args[1..].join(" ")) {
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
        Some("ebpf") => {
            web::ensure_tz();
            ebpf::main(&p, &args[1..])
        }
        Some("apps") => apps::main(&p, &args[1..]),
        Some("install" | "boot" | "uninstall") => module::main(&p, &args),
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
