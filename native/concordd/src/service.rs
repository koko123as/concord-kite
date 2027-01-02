//! The `service` command group (replaces scripts/concord.sh): start / stop / restart the core and
//! the eBPF data plane, apply / reload / roll back the profile, the diagnosis report.
//!
//!   concordd service start|stop|restart|status|apply|reload|rollback TS|revisions|token|panel|
//!                    diag|web start|stop|restart|status|action
//!
//! Output, exit codes, service.log lines and files written are those of concord.sh
//! (`tests/service.rs` compares against a golden recorded from it). The panel API, the
//! supervisor's callers and the auto updater run these as a child process (`util::run_service`),
//! which keeps their time limits (the whole process group is killed at the limit).
//!
//! The eBPF data plane is the core's eBPF inbound (listener kite-ebpf from gen.rs): it comes up and
//! goes down with the core (NetProxy: no helper rules, no data plane state of its own). A listener
//! the core cannot start does not fail its `PUT /configs` (it answers 204 and keeps the fault in
//! its service state, which only its log shows: docs/open-questions.md Q-G), so apply / reload /
//! rollback read the core's log after the reload as NetProxy reads sing-box's (listener_faults),
//! and `service start` reads it once the core has started: a fault there fails the start and the
//! core is stopped, as sing-box exits and NetProxy fails the start (Q-G ④).
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::settings::Ini;
use crate::util::{
    cat, deadline_left, kv_get, local_time, nonempty, now_secs, port_listening, protect_pid, read_text, redact,
    run_limited, step_cap, tail_lines, trim_log, udp_bound, Paths, APPLY_GEN_SECS, APPLY_PUT_SECS, APPLY_READY_SECS,
    APPLY_STOP_SECS,
};
use crate::web;

const USAGE: &str = "usage: concordd service start|stop|restart|status|diag|apply|token|panel|web start|stop|status";

struct Svc<'a> {
    p: &'a Paths,
    ini: Ini,
    tok: String,
    no_sub_dns: bool,
    use_good: bool,
    /// stdout captured instead of printed (apply's retry, whose lines are rewritten)
    cap: Option<Vec<String>>,
    lock_mine: bool,
}

fn chmod(p: &Path, mode: u32) {
    let _ = fs::set_permissions(p, fs::Permissions::from_mode(mode));
}

fn copy600(from: &Path, to: &Path) {
    let _ = fs::copy(from, to);
    chmod(to, 0o600);
}

impl<'a> Svc<'a> {
    fn new(p: &'a Paths) -> Self {
        let ini = Ini::load(&p.settings_ini());
        // the whole token file without line breaks (what lib.sh api put in the header)
        let tok = read_text(&p.token).map(|t| t.replace(['\r', '\n'], "")).unwrap_or_default();
        Svc {
            p,
            ini,
            tok,
            no_sub_dns: std::env::var("NO_SUB_DNS").map(|v| v == "1").unwrap_or(false),
            use_good: std::env::var("USE_GOOD").map(|v| v == "1").unwrap_or(false),
            cap: None,
            lock_mine: false,
        }
    }

    /// a setting as the sourced settings.ini gave it ("" when unset)
    fn sv(&self, k: &str) -> String {
        self.ini.raw(k).unwrap_or("").to_string()
    }
    /// `${K:-d}`
    fn svd(&self, k: &str, d: &str) -> String {
        match self.ini.raw(k) {
            Some(v) if !v.is_empty() => v.to_string(),
            _ => d.to_string(),
        }
    }
    fn port(&self, k: &str, d: u64) -> u64 {
        self.svd(k, &d.to_string()).trim().parse().unwrap_or(d)
    }

    fn run(&self) -> PathBuf {
        self.p.run.clone()
    }
    fn pidf(&self) -> PathBuf {
        self.p.run.join("concord.pid")
    }
    fn logf(&self) -> PathBuf {
        self.p.run.join("concord.log")
    }
    fn good(&self) -> PathBuf {
        self.p.run.join("profile.good.yaml")
    }
    fn errf(&self) -> PathBuf {
        self.p.run.join("last_error")
    }
    fn genf(&self) -> PathBuf {
        self.p.run.join("profile.gen.yaml")
    }
    fn revd(&self) -> PathBuf {
        self.p.dir.join("revisions")
    }

    // ------------------------------------------------------------------ output
    fn say(&mut self, line: &str) {
        match &mut self.cap {
            Some(v) => v.push(line.to_string()),
            None => println!("{line}"),
        }
    }
    fn append_svc(&self, line: &str) {
        if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&self.p.svc) {
            let _ = writeln!(f, "{line}");
        }
    }
    /// concord.sh log: "[time] msg" on stdout and in service.log
    fn log(&mut self, msg: &str) {
        let l = format!("[{}] {msg}", local_time());
        self.say(&l);
        self.append_svc(&l);
    }
    /// `... | tee -a service.log` (no time stamp)
    fn tee(&mut self, line: &str) {
        self.say(line);
        self.append_svc(line);
    }

    fn is_running(&self) -> bool {
        crate::util::core_alive(self.p).is_some()
    }

    // ------------------------------------------------------------------ the state lock
    /// lib.sh take_lock (wait up to 120 s); the holder's children inherit it (CONCORD_LOCKED).
    fn take_lock(&mut self) -> bool {
        let dir = self.p.run.join("api.lock");
        if let Ok(h) = std::env::var("CONCORD_LOCKED") {
            let cur = cat(&dir.join("pid"));
            if !h.is_empty() && cur == h && Path::new(&format!("/proc/{cur}")).exists() {
                self.lock_mine = false;
                return true;
            }
        }
        let mut i = 0;
        loop {
            if fs::create_dir(&dir).is_ok() {
                break;
            }
            let h = cat(&dir.join("pid"));
            if !h.is_empty() && !Path::new(&format!("/proc/{h}")).exists() {
                let _ = fs::remove_dir_all(&dir);
                continue;
            }
            i += 1;
            if i > 480 {
                return false;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        let me = std::process::id();
        let _ = fs::write(dir.join("pid"), format!("{me}\n"));
        std::env::set_var("CONCORD_LOCKED", me.to_string());
        self.lock_mine = true;
        true
    }
    fn drop_lock(&mut self) {
        if self.lock_mine {
            let _ = fs::remove_dir_all(self.p.run.join("api.lock"));
            self.lock_mine = false;
        }
    }

    // ------------------------------------------------------------------ helpers
    /// this binary with `args`, the terminal's stdio unless `quiet`
    fn me(&self, args: &[&str], quiet: bool) -> i32 {
        let mut c = Command::new(crate::util::self_exe(self.p));
        c.args(args).env("CONCORD_DIR", &self.p.dir);
        if quiet {
            c.stdout(Stdio::null()).stderr(Stdio::null());
        }
        c.status().map(|s| s.code().unwrap_or(1)).unwrap_or(127)
    }

    /// `concordd gen OUT 2> run/gen.err`
    fn gen(&self, out: &Path) -> bool {
        let err = match fs::File::create(self.run().join("gen.err")) {
            Ok(f) => Stdio::from(f),
            Err(_) => Stdio::null(),
        };
        let mut c = Command::new(crate::util::self_exe(self.p));
        c.arg("gen").arg(out).env("CONCORD_DIR", &self.p.dir).stderr(err);
        if self.no_sub_dns {
            c.env("NO_SUB_DNS", "1");
        } else {
            c.env("NO_SUB_DNS", "");
        }
        c.status().map(|s| s.success()).unwrap_or(false)
    }
    fn gen_err(&self) -> String {
        redact(&read_text(&self.run().join("gen.err")).unwrap_or_default(), &self.tok)
    }
    fn gen_first(&self, what: &str) -> String {
        self.gen_err().lines().find(|l| l.contains(what)).unwrap_or("").to_string()
    }

    /// d6 `service check-settings CANDIDATE`: the whole profile generated from the candidate
    /// settings file (gen with CHECK_SETTINGS_ENV, to run/profile.check.yaml), then the core's own
    /// check of it (`concord -t -c FILE --android`, bins/desktop check.rs), like NetProxy's
    /// validateInboundTree (host/config_validation.go:20-41: Prepare into a temporary runtime dir,
    /// then checkPreparedConfiguration, lifecycle_process.go:32-40 `sing-box check`). Last line:
    /// `OK ...` or `ERROR <reason>`; nothing of the live profile is touched.
    ///
    /// API-5: `check-settings CANDIDATE OPTIONS`: the override/options the write would leave too
    /// (gen::CHECK_OPTIONS_ENV), for a=options
    fn check_settings(&mut self, candidate: &str, options: &str) -> i32 {
        let out = self.run().join("profile.check.yaml");
        let errp = self.run().join("gen.check.err");
        let err = fs::File::create(&errp).map(Stdio::from).unwrap_or_else(|_| Stdio::null());
        let mut c = Command::new(crate::util::self_exe(self.p));
        c.arg("gen").arg(&out).env("CONCORD_DIR", &self.p.dir).env(crate::gen::CHECK_SETTINGS_ENV, candidate);
        c.env(crate::gen::CHECK_OPTIONS_ENV, options);
        c.env("NO_SUB_DNS", if self.no_sub_dns { "1" } else { "" }).stderr(err);
        let gen_ok = c.status().map(|s| s.success()).unwrap_or(false);
        let gen_err = redact(&read_text(&errp).unwrap_or_default(), &self.tok);
        let _ = fs::remove_file(&errp);
        if !gen_ok {
            let _ = fs::remove_file(&out);
            let m = gen_err.lines().find(|l| l.contains("ERROR")).unwrap_or("ERROR: 生成配置失败").to_string();
            self.say(&format!("ERROR {}", m.strip_prefix("ERROR: ").unwrap_or(&m)));
            return 1;
        }
        let mut c = self.p.core_cmd("");
        c.args(["-t", "-c"]).arg(&out).arg("--android").current_dir(self.run());
        let o = run_limited(c, None, Duration::from_secs(60));
        let _ = fs::remove_file(&out);
        if o.code == 0 && !o.timed_out {
            self.say("OK 配置检查通过");
            return 0;
        }
        let why = if o.timed_out {
            "超时（60 秒）".to_string()
        } else {
            core_check_reason(&o.stdout, &o.stderr, o.code)
        };
        self.say(&format!("ERROR 核心配置检查失败：{}", redact(&why, &self.tok)));
        1
    }

    /// one request to the core's controller (lib.sh api): (status, body) when it answered
    fn api(&self, method: &str, path: &str, body: &str) -> Option<(u16, String)> {
        self.api_r(method, path, body, Duration::from_secs(2))
    }
    /// [`Self::api`] leaving `reserve` of the script's deadline for the steps after it (API-3:
    /// each PUT takes at most API_MAX_TIME and at most what is left, util::step_cap)
    fn api_r(&self, method: &str, path: &str, body: &str, reserve: Duration) -> Option<(u16, String)> {
        let port = self.ini.controller_port();
        let max = std::env::var("API_MAX_TIME").ok().and_then(|v| v.parse().ok()).unwrap_or(APPLY_PUT_SECS);
        let max = step_cap(Duration::from_secs(max), deadline_left(), reserve);
        clash(port, &self.tok, method, path, body, max)
    }
    /// N-3: how far `service apply` got (run/apply.phase, [`ApplyPhase`]), so a caller whose
    /// apply ran out of time can tell whether the running core was touched (NetProxy keeps the
    /// same in its transaction journal's phase, config_transaction.go:191 setPhase)
    fn phase(&self, ph: &str) {
        let _ = fs::write(self.run().join(APPLY_PHASE_FILE), format!("{ph}\n"));
    }
    /// R1 (r12): the core had to be killed while a profile change ran (util.rs "forced kill in a
    /// transaction"): phase cleanup_failed, so the API's runtime recovery starts nothing
    /// (api.rs RuntimeFix::Forced), and run/cleanup_failed with this boot's id, so `service start`
    /// is refused until the device reboots. NetProxy config_transaction.go:332-335
    /// markCleanupFailed
    fn mark_cleanup_failed(&mut self) {
        crate::util::mark_cleanup_failed(self.p);
        self.log("ERROR: core killed during a profile change, not started again until the device reboots");
    }

    // ------------------------------------------------------------------ profile
    /// run/profile.gen.yaml from the current profile; USE_GOOD starts from the last accepted one
    fn make_profile(&mut self) -> bool {
        let (gen, good) = (self.genf(), self.good());
        if self.use_good && nonempty(&good) {
            copy600(&good, &gen);
            return true;
        }
        if !self.gen(&gen) {
            let m = self.gen_first("ERROR");
            self.log(&format!("ERROR: {m}"));
            let _ = fs::write(self.errf(), format!("{m}\n"));
            return false;
        }
        for l in self.gen_err().lines().map(str::to_string).collect::<Vec<_>>() {
            if !l.is_empty() {
                self.log(&format!("profile: {l}"));
            }
        }
        chmod(&gen, 0o600);
        true
    }

    /// keep the last REV_KEEP profiles the core accepted (the panel can roll back to them)
    fn save_rev(&self, file: &Path, how: &str) {
        let revd = self.revd();
        let _ = fs::create_dir_all(&revd);
        chmod(&revd, 0o700);
        let list = |d: &Path| -> Vec<u64> {
            let mut v: Vec<u64> = fs::read_dir(d)
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(|e| {
                    e.file_name().to_str().and_then(|n| n.strip_suffix(".yaml")).and_then(|n| n.parse().ok())
                })
                .collect();
            v.sort_unstable();
            v
        };
        let cur = self.run().join("rev.cur");
        if let Some(n) = list(&revd).last() {
            if fs::read(file).ok().is_some_and(|a| fs::read(revd.join(format!("{n}.yaml"))).ok() == Some(a)) {
                let _ = fs::write(&cur, format!("{n}\n"));
                return;
            }
        }
        let mut ts = now_secs();
        if revd.join(format!("{ts}.yaml")).exists() {
            ts += 1;
        }
        copy600(file, &revd.join(format!("{ts}.yaml")));
        let _ = fs::write(&cur, format!("{ts}\n"));
        let c = cat(&self.p.prof.join("current"));
        let n = if c.is_empty() {
            String::new()
        } else {
            kv_get(&read_text(&self.p.profile_file(&c, "meta")).unwrap_or_default(), "name").unwrap_or_default()
        };
        let meta = revd.join(format!("{ts}.meta"));
        let _ = fs::write(&meta, format!("how={how}\nprofile={n}\n"));
        chmod(&meta, 0o600);
        let keep: usize = self.svd("REV_KEEP", "10").parse().unwrap_or(10);
        let all = list(&revd);
        for o in all.iter().take(all.len().saturating_sub(keep)) {
            let _ = fs::remove_file(revd.join(format!("{o}.yaml")));
            let _ = fs::remove_file(revd.join(format!("{o}.meta")));
        }
    }

    // ------------------------------------------------------------------ core
    fn start_core(&mut self) -> bool {
        if self.is_running() {
            let m = format!("core already running (pid {})", cat(&self.pidf()));
            self.log(&m);
            return true;
        }
        if !self.make_profile() {
            return false;
        }
        // kill stale cores (e.g. started twice) that would hold the ports, each given its own
        // teardown as a stop gives it (NetProxy terminateService, supervisor::terminate): the old
        // 500 ms after SIGTERM let the new core start beside a core still taking its eBPF inbound
        // down. A stale core that had to be killed fails the start, as a forced stop fails
        // NetProxy's StopService (its inbounds and routes may still be there)
        let pat = format!("{} run", self.p.bin("concord").display());
        let me = std::process::id();
        for pid in procs_matching(&pat) {
            if pid == me {
                continue;
            }
            if let crate::supervisor::Stopped::Forced { gone } =
                crate::supervisor::terminate(pid, crate::supervisor::stop_timeout())
            {
                let why = crate::supervisor::forced_message(gone);
                self.log(&format!("ERROR: stale core (pid {pid}) did not exit after SIGTERM, killed: {why}"));
                let _ = fs::write(self.errf(), format!("{why}\n"));
                return false;
            }
        }
        std::thread::sleep(Duration::from_millis(500));
        // schema 6: the core has no tproxy-port (the eBPF inbound makes its own listeners, TPROXY_PORT
        // is retired); it is ready when its controller answers (NetProxy waitForServiceReady)
        let (dns, ctl) = (self.port("DNS_PORT", 1153), self.ini.controller_port() as u64);
        for prt in [dns, ctl] {
            if port_listening(prt) || udp_bound(prt) {
                self.log(&format!("ERROR: port {prt} already in use by another app (FlClash/other VPN?). Close it or change the port in settings.ini and profile.yaml"));
                // B3: this start's own reason (NetProxy failServiceStart records each stage's)
                let _ = fs::write(
                    self.errf(),
                    format!("端口 {prt} 已被其他应用占用（FlClash/其他 VPN？），请关闭它或在 settings.ini 与 profile.yaml 中改端口\n"),
                );
                return false;
            }
        }
        unsafe {
            let r = libc::rlimit { rlim_cur: 65535, rlim_max: 65535 };
            libc::setrlimit(libc::RLIMIT_NOFILE, &r);
        }
        let logf = self.logf();
        let _ = fs::write(&logf, "");
        // Run with gid 3005 (bin/gidrun: setgroups+setresgid, keeps uid 0) so the rules can exempt
        // every socket of the core, including DNS and downloads.
        let gidrun_bin = self.p.bin("gidrun");
        let gid_ok = Command::new(&gidrun_bin)
            .arg("/system/bin/true")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        let gidrun = if gid_ok {
            gidrun_bin.display().to_string()
        } else {
            self.log("WARNING: gidrun failed; exempting core by routing-mark and DNS_UPSTREAMS only");
            String::new()
        };
        let _ = fs::write(self.run().join("gid_ok"), if gid_ok { "1\n" } else { "0\n" });
        let _ = fs::remove_file(self.pidf());
        // concordd always owns the core (WATCHDOG retired in schema 6: there is no restart to switch
        // off; NetProxy's netproxyd owns sing-box the same way). CONCORD_NO_SUPERVISE (tests only, as
        // for `concordd serve`): the core runs directly
        let p = self.p;
        let supervise = std::env::var_os("CONCORD_NO_SUPERVISE").is_none();
        if supervise
            && web::ensure(p, &|m| {
                // (the daemon's start error, logged like concord.sh did)
                let l = format!("[{}] {m}", local_time());
                println!("{l}");
                if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&p.svc) {
                    let _ = writeln!(f, "{l}");
                }
            })
        {
            // concordd supervises the core (its child; a thread blocks in wait(), no polling)
            let r = match web::ctl(self.p, &format!("core-start {gidrun}")) {
                Ok(a) => a,
                Err(e) => format!("ERROR {e}"),
            };
            if !r.starts_with("OK") {
                self.log(&format!("ERROR: supervisor did not start the core: {r}"));
                let _ = fs::write(self.errf(), format!("核心启动失败：{}\n", redact(&r, &self.tok)));
                return false;
            }
            if !nonempty(&self.pidf()) {
                self.log("ERROR: supervisor did not start the core");
                let _ = fs::write(self.errf(), "核心启动失败：监管进程没有给出核心进程号\n");
                return false;
            }
        } else {
            if supervise {
                self.log("WARNING: the core runs without supervision (concordd not available)");
            }
            // the static core, directly (no musl loader)
            let mut c = self.p.core_cmd(&gidrun);
            let out = fs::OpenOptions::new().create(true).append(true).open(&logf);
            c.arg("run").arg("-c").arg(self.genf()).arg("-d").arg(self.run()).stdin(Stdio::null());
            if let Ok(f) = out {
                if let Ok(g) = f.try_clone() {
                    c.stdout(f).stderr(g);
                }
            }
            // nohup: the core keeps running when the terminal goes away
            unsafe {
                c.pre_exec(|| {
                    libc::signal(libc::SIGHUP, libc::SIG_IGN);
                    Ok(())
                });
            }
            match c.spawn() {
                Ok(ch) => {
                    let _ = crate::util::write_pid(&self.pidf(), ch.id());
                    protect_pid(ch.id());
                }
                Err(_) => {
                    let _ = fs::write(self.pidf(), "\n");
                }
            }
        }
        // A7: the start's deadline for `[INFO] started` runs from here, as NetProxy's
        // serviceReadyTimeout runs from the spawned sing-box (lifecycle.go:248)
        let spawned = Instant::now();
        let rejected = |t: &str| t.contains("config apply failed") || t.contains("invalid_params");
        let mut i = 0;
        while i < 40 {
            let lt = read_text(&logf).unwrap_or_default();
            // fix15: a profile the core refuses makes it exit at once ("invalid_params"); treat it
            // like "config apply failed" so the built-in DNS / last good profile fallbacks still run
            // (a second look: right after the start the core may be between two execs, gidrun ->
            // core, when its command line reads empty)
            let gone = !self.is_running() && {
                std::thread::sleep(Duration::from_millis(100));
                !self.is_running()
            };
            if gone && !lt.lines().any(rejected) {
                self.log(&format!("ERROR: core exited, see {}", logf.display()));
                let t = tail_lines(&lt, 20);
                if !t.is_empty() {
                    self.say(&t);
                }
                // B2: the reason, not the supervisor's generic "exited unexpectedly"
                self.note_exit_before_ready(&lt);
                return false;
            }
            if port_listening(ctl) {
                break;
            }
            if let Some(l) = lt.lines().find(|l| rejected(l)) {
                self.log("ERROR: core rejected the profile:");
                let l = redact(l, &self.tok);
                self.tee(&l);
                let _ = fs::write(self.errf(), format!("{l}\n"));
                if let Err(e) = self.core_kill() {
                    // the refused core had to be killed: no retry beside what it may have left
                    let _ = fs::write(self.errf(), format!("{e}\n"));
                    self.log(&format!("ERROR: core stop failed: {e}"));
                    return false;
                }
                if self.sv("SUB_DNS") == "1" && !self.no_sub_dns && !self.use_good {
                    self.log("retrying with the built-in DNS");
                    self.no_sub_dns = true;
                    return self.start_core();
                }
                if !self.use_good && nonempty(&self.good()) {
                    self.log("starting with the last profile the core accepted");
                    self.use_good = true;
                    return self.start_core();
                }
                return false;
            }
            std::thread::sleep(Duration::from_millis(if i < 10 { 100 } else { 500 }));
            i += 1;
        }
        if !port_listening(ctl) {
            self.log(&format!("ERROR: controller port {ctl} not listening"));
            let _ = fs::write(self.errf(), format!("等待核心就绪超时：控制器端口 {ctl} 没有监听\n"));
            return false;
        }
        // Q-G ④: a listener the core could not start fails the start, as it fails sing-box's
        // (NetProxy dfa0788 lifecycle.go:247-251: the core exits before it is ready, startCore
        // fails with the log evidence and failServiceStart stops it). concord keeps running and
        // only logs the fault, so read the log (cleared above) once the core has started
        if let Some(why) = self.start_listener_faults(spawned) {
            self.log(&format!("ERROR: the core started but its listeners did not: {why}"));
            let _ = fs::write(self.errf(), format!("监听器没有启动：{why}\n"));
            return false;
        }
        // B1: a core that exited after its controller answered (before or without its listener
        // faults) did not start: fail with its log, and keep it out of the last good profile
        // (NetProxy dfa0788 lifecycle_process.go:104/:122 service.core_exit "sing-box 进程在就绪前
        // 退出", with the log evidence, lifecycle.go:248-249)
        let gone = !self.is_running() && {
            std::thread::sleep(Duration::from_millis(100));
            !self.is_running()
        };
        if gone {
            let lt = read_text(&logf).unwrap_or_default();
            self.log(&format!("ERROR: core exited before it was ready, see {}", logf.display()));
            self.note_exit_before_ready(&lt);
            return false;
        }
        let m = format!("core started (pid {})", cat(&self.pidf()));
        self.log(&m);
        // remember what the core accepted; a later bad profile falls back to it
        if !self.use_good {
            copy600(&self.genf(), &self.good());
            let _ = fs::remove_file(self.errf());
        }
        self.save_rev(&self.genf(), "start");
        true
    }

    /// the core down: through its supervisor when concordd runs it, by pid otherwise, each with
    /// NetProxy terminateService's SIGTERM, timeout, SIGKILL (supervisor::terminate). Err: it had
    /// to be killed (ErrForcedTermination) or the supervisor said why it could not stop it.
    fn core_kill(&mut self) -> Result<(), String> {
        let mut r = Ok(());
        if web::running(self.p).is_some() {
            if let Ok(a) = web::ctl(self.p, "core-stop") {
                if let Some(e) = a.strip_prefix("ERROR ") {
                    r = Err(e.to_string());
                }
            }
        }
        if self.is_running() {
            let pid: u32 = cat(&self.pidf()).trim().parse().unwrap_or(0);
            if let crate::supervisor::Stopped::Forced { gone } =
                crate::supervisor::terminate(pid, crate::supervisor::stop_timeout())
            {
                r = Err(crate::supervisor::forced_message(gone));
            }
        }
        let _ = fs::remove_file(self.pidf());
        r
    }

    /// NetProxy lifecycle.go:285-317 StopService: a core that had to be killed is a failed stop
    /// (service.stop_failed: the reason in the log and the state, status 1), which
    /// customize.sh's "a failed stop updates nothing" and `restart` read.
    fn stop_core(&mut self) -> bool {
        match self.core_kill() {
            Ok(()) => {
                self.log("core stopped");
                true
            }
            Err(e) => {
                let _ = fs::write(self.errf(), format!("{e}\n"));
                self.log(&format!("ERROR: core stop failed: {e}"));
                false
            }
        }
    }

    fn start(&mut self) -> i32 {
        // the panel and the supervisor are one daemon (concordd); start_core needs it unless the
        // core runs unsupervised (CONCORD_NO_SUPERVISE, tests only)
        if self.svd("WEB_AUTO_START", "1") == "1" || std::env::var_os("CONCORD_NO_SUPERVISE").is_none() {
            let p = self.p;
            web::ensure(p, &|m| {
                let l = format!("[{}] {m}", local_time());
                println!("{l}");
                if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&p.svc) {
                    let _ = writeln!(f, "{l}");
                }
            });
        }
        trim_log(&self.p.svc, 524288);
        // B3: this start's outcome replaces the last one's error (NetProxy lifecycle.go:242-243
        // writes the "starting" state with an empty error before it waits; each failure path
        // then writes its own reason). A running core is left alone, and with it its error.
        if !self.is_running() {
            let _ = fs::remove_file(self.errf());
            // R1 (r12): a core killed during a profile change is not started again in this boot
            // (NetProxy lifecycle.go:118 startService → recoverConfigApply → ErrForcedTermination)
            if crate::util::start_blocked(self.p) {
                let m = crate::supervisor::CLEANUP_PAUSED;
                let _ = fs::write(self.errf(), format!("{m}\n"));
                self.log(&format!("ERROR: start refused: {m}"));
                return 1;
            }
        }
        // no capability preflight before the start (NetProxy probes only on request, host/ebpf.go
        // ProbeEBPF = ?a=ebpf_diag): a kernel that cannot run the data plane makes the core's
        // listener fail, and that error is what service.log and run/last_error show
        if !self.start_core() {
            self.stop_core();
            return 1;
        }
        // the profile was generated for the actual mode (dns-mode off in direct): only the core's
        // mode is brought to it, no second reload (docs/ebpf-config.md §12.3)
        crate::mode::calibrate(self.p);
        // auto update timers: re-planned by concordd
        if web::running(self.p).is_some() {
            let _ = web::ctl(self.p, "replan");
        }
        let port = web::port_of(&self.ini);
        self.log(&format!("running. Panel: http://127.0.0.1:{port}/"));
        0
    }

    fn stop(&mut self) -> i32 {
        // (core_kill asks the supervisor first, as this did twice before)
        if self.stop_core() {
            // r14 A1-5: a stop that succeeded leaves no error behind: what an earlier apply /
            // reload / exit wrote is not why the core is down now. NetProxy host/lifecycle.go:305
            // StopService: writeServiceState(…, "stopped", 0, 0, 0, "") (error cleared). A forced
            // kill is a failed stop (stop_core writes it) and keeps its text; a start after one
            // is still refused by util::start_blocked, which reads its own marker.
            let _ = fs::remove_file(self.errf());
            0
        } else {
            1
        }
    }

    // ------------------------------------------------------------------ apply / reload / rollback
    /// Apply the current profile / overrides: hot reload (PUT /configs?force=true), restart when
    /// the controller does not answer, keep the running profile when the core rejects the new one.
    /// One line: OK ... | SAVED ... | REJECTED <reason> | ERROR <reason>
    fn apply(&mut self) -> i32 {
        let next = self.run().join("profile.next.yaml");
        self.phase("prepared");
        if !self.gen(&next) {
            let m = self.gen_first("ERROR");
            let _ = fs::write(self.errf(), format!("{m}\n"));
            self.say(&format!("ERROR {}", m.strip_prefix("ERROR: ").unwrap_or(&m)));
            return 1;
        }
        let warn: Vec<String> = self
            .gen_err()
            .lines()
            .filter(|l| l.contains("WARN"))
            .map(|l| l.strip_prefix("WARN: ").unwrap_or(l).to_string())
            .collect();
        let warn = warn.join("；");
        let w = if warn.is_empty() { String::new() } else { format!("；{warn}") };
        if !self.is_running() {
            let _ = fs::rename(&next, self.genf());
            self.phase("saved");
            self.say(&format!("SAVED 核心未运行，启动时生效{w}"));
            return 0;
        }
        let mark = log_mark(&self.logf());
        self.phase("reload");
        // API-3: the reload leaves time for the put-back and a stop after it
        let reserve = Duration::from_secs(APPLY_PUT_SECS + APPLY_STOP_SECS + 2);
        let res = self.api_r("PUT", "/configs?force=true", &reload_body(&next), reserve);
        match res {
            Some((200 | 204, _)) => {
                if let Some(why) = self.listener_faults_since(&mark) {
                    // the core took the profile but not its listeners (Q-G): the apply failed and
                    // the running profile goes back (NetProxy config.go:323-325 rollbackConfigApply,
                    // config_transaction.go:337-359)
                    let _ = fs::remove_file(&next);
                    let (back, still) = self.put_back_checked();
                    let _ = fs::write(self.errf(), format!("监听器没有启动：{why}\n"));
                    self.log(&format!("core took the profile but did not start its listeners ({why}), {back}"));
                    // N-2: the running core is back on its profile only when the put-back was
                    // taken and started its listeners
                    self.phase(if back == PUT_BACK_OK && still.is_none() { "untouched" } else { "affected" });
                    let tail = self.stop_if_still_faulty(still, "应用");
                    self.say(&format!("REJECTED 核心已接受配置，但监听器没有启动：{why}（{}{tail}）", back_zh(&back)));
                    return 2;
                }
                // the core runs the profile's own mode again: bring it to the actual mode (mode.rs)
                crate::mode::calibrate(self.p);
                let _ = fs::rename(&next, self.genf());
                copy600(&self.genf(), &self.good());
                let _ = fs::remove_file(self.errf());
                self.save_rev(&self.genf(), "apply");
                self.phase("committed");
                self.log("profile applied (hot reload)");
                self.say(&format!("OK 已热重载{w}"));
                0
            }
            Some((400, body)) => {
                let body = body.trim_end_matches('\n').to_string();
                let mut msg = redact(&message_of(&body), &self.tok);
                if msg.is_empty() {
                    msg = redact(&body, &self.tok);
                }
                let _ = fs::remove_file(&next);
                self.phase("untouched");
                let dnsish = ["dns", "DNS", "nameserver", "rule-set", "fake-ip"].iter().any(|k| msg.contains(k));
                if self.sv("SUB_DNS") == "1" && !self.no_sub_dns && dnsish {
                    self.log(&format!("core rejected the profile ({msg}), retrying with the built-in DNS"));
                    self.no_sub_dns = true;
                    let outer = self.cap.replace(Vec::new());
                    let rc = self.apply();
                    let lines = std::mem::replace(&mut self.cap, outer).unwrap_or_default();
                    for l in lines {
                        let l = match l.strip_prefix("OK ") {
                            Some(r) => format!("OK 订阅 DNS 被拒，已用内置 DNS；{r}"),
                            None => l,
                        };
                        self.say(&l);
                    }
                    // the second try's status (the old `apply | sed` pipeline always gave 0,
                    // which told a caller "applied" when the built-in DNS was rejected too)
                    return rc;
                }
                let _ = fs::write(self.errf(), format!("{msg}\n"));
                self.log(&format!("core rejected the profile, kept the running one: {msg}"));
                self.say(&format!("REJECTED {msg}"));
                2
            }
            Some((code, body)) if code != 401 => {
                // the controller answered but did not take it (404, 5xx ...): a restart would
                // start the core on a profile nobody checked; keep the running one
                let body = body.trim_end_matches('\n').to_string();
                let mut msg = redact(&message_of(&body), &self.tok);
                if msg.is_empty() {
                    msg = redact(&body, &self.tok).chars().take(300).collect();
                }
                let _ = fs::remove_file(&next);
                self.phase("untouched");
                let line = if msg.is_empty() { format!("HTTP {code}") } else { format!("HTTP {code} {msg}") };
                let _ = fs::write(self.errf(), format!("{line}\n"));
                self.log(&format!("controller did not take the profile ({line}), kept the running one"));
                self.say(&format!("REJECTED {line}"));
                2
            }
            other => {
                // no answer, or 401 (the token the core has is not ours): restart it
                let code = other.map(|(c, _)| c.to_string()).unwrap_or_else(|| "no answer".into());
                // API-3: a restart that cannot finish before the deadline is not begun (a restart
                // killed half way leaves the core stopped): the core is left as it is, state
                // unknown (NetProxy lifecycle.go:23-24, every step within its own timeout)
                let need = Duration::from_secs(APPLY_STOP_SECS + 1 + APPLY_GEN_SECS + APPLY_READY_SECS);
                if deadline_left().is_some_and(|l| l < need) {
                    let _ = fs::remove_file(&next);
                    // fix14 #5: the PUT went out unanswered and nothing follows it: whether the
                    // core took it is unknown. Its own phase (not left at "reload"), so the caller
                    // puts the files back without a second full apply under the lock
                    self.phase("unknown");
                    self.log(&format!(
                        "controller did not take the profile ({code}), no time left to restart the core"
                    ));
                    self.say(&format!("ERROR 核心控制器无应答（{code}），剩余时间不足以重启核心，核心保持原状"));
                    return 1;
                }
                self.log(&format!("controller did not take the profile ({code}), restarting the core"));
                let _ = fs::rename(&next, self.genf());
                self.phase("affected");
                if self.me(&["service", "restart"], true) == 0 {
                    if nonempty(&self.errf()) {
                        self.say(&format!("REJECTED {}（已回退到上一份可用配置）", cat(&self.errf())));
                        return 2;
                    }
                    self.phase("committed");
                    self.say(&format!("OK 已重启核心{w}"));
                    0
                } else {
                    // R1 (r12): the restart's stop had to kill the core (it then starts nothing,
                    // lifecycle.go:100-103): the transaction ends there, nothing starts it again
                    let e = cat(&self.errf());
                    if crate::supervisor::is_forced(&e) {
                        self.mark_cleanup_failed();
                    }
                    self.say(&format!("ERROR 重启失败：{e}"));
                    1
                }
            }
        }
    }

    fn rollback(&mut self, ts: &str) -> i32 {
        if ts.is_empty() || !ts.bytes().all(|b| b.is_ascii_digit()) {
            self.say("ERROR bad revision");
            return 1;
        }
        let rev = self.revd().join(format!("{ts}.yaml"));
        if !nonempty(&rev) {
            self.say("ERROR 修订不存在");
            return 1;
        }
        if !self.is_running() {
            self.say("ERROR 核心没有运行");
            return 1;
        }
        let next = self.run().join("profile.next.yaml");
        copy600(&rev, &next);
        let mark = log_mark(&self.logf());
        match self.api("PUT", "/configs?force=true", &reload_body(&next)) {
            Some((200 | 204, _)) => {
                if let Some(why) = self.listener_faults_since(&mark) {
                    // as apply: the revision's listeners did not start, the running profile goes back
                    let _ = fs::remove_file(&next);
                    let (back, still) = self.put_back_checked();
                    let _ = fs::write(self.errf(), format!("监听器没有启动：{why}\n"));
                    self.log(&format!("revision {ts} taken but its listeners did not start ({why}), {back}"));
                    let tail = self.stop_if_still_faulty(still, "回滚");
                    self.say(&format!(
                        "REJECTED 核心没有接受这份修订：监听器没有启动：{why}（{}{tail}）",
                        back_zh(&back)
                    ));
                    return 2;
                }
                // the core runs the profile's own mode again: bring it to the actual mode (mode.rs)
                crate::mode::calibrate(self.p);
                let _ = fs::rename(&next, self.genf());
                copy600(&self.genf(), &self.good());
                let _ = fs::remove_file(self.errf());
                let _ = fs::write(self.run().join("rev.cur"), format!("{ts}\n"));
                self.log(&format!("rolled back to revision {ts}"));
                let when = ts.parse::<i64>().ok().map(|t| strftime(t, "%m-%d %H:%M")).unwrap_or_else(|| ts.to_string());
                self.say(&format!("OK 已回滚到 {when}（下次应用或重启核心时会重新生成）"));
                0
            }
            _ => {
                let _ = fs::remove_file(&next);
                self.say("REJECTED 核心没有接受这份修订");
                2
            }
        }
    }

    /// re-read the running profile (and the geo databases) without regenerating it
    fn reload(&mut self) -> i32 {
        if !self.is_running() {
            return 0;
        }
        let gen = self.genf();
        let mark = log_mark(&self.logf());
        match self.api("PUT", "/configs?force=true", &reload_body(&gen)) {
            Some((200 | 204, _)) => {
                let faults = self.listener_faults_since(&mark);
                // the core runs the profile's own mode again: bring it to the actual mode (mode.rs)
                crate::mode::calibrate(self.p);
                if let Some(why) = faults {
                    // the reload failed (NetProxy lifecycle.go:360-390 reloadTransaction →
                    // rollbackConfigApply restores the same snapshot, a fresh start of the core
                    // because sing-box exited): the same profile is put back once more, and a
                    // core whose listeners still do not start is stopped (stop_if_still_faulty)
                    let (back, still) = self.put_back_checked();
                    let _ = fs::write(self.errf(), format!("监听器没有启动：{why}\n"));
                    self.log(&format!("profile reloaded but its listeners did not start ({why}), {back}"));
                    let tail = self.stop_if_still_faulty(still, "重载");
                    let tail = tail.strip_prefix("；").map(|t| format!("（{t}）")).unwrap_or_default();
                    self.say(&format!("ERROR reload：监听器没有启动：{why}{tail}"));
                    return 1;
                }
                self.say("OK");
                0
            }
            _ => {
                self.say("ERROR reload");
                1
            }
        }
    }

    /// The services faults the core logged since `mark` (Q-G), joined and redacted; None when
    /// there are none. The core logs them before it answers the reload, but prints its log on a
    /// task of its own, so a line may land just after the answer: read again for
    /// FAULT_SETTLE (NetProxy waits for the reloaded core the same way, lifecycle_process.go:80-130
    /// waitForServiceReady polling every 200 ms, then reads the log, lifecycle.go:455-457).
    fn listener_faults_since(&self, mark: &LogMark) -> Option<String> {
        let until = Instant::now() + FAULT_SETTLE;
        loop {
            let faults = listener_faults(&log_since(&self.logf(), mark));
            if !faults.is_empty() {
                return Some(redact(&faults.join("；"), &self.tok));
            }
            if Instant::now() >= until {
                return None;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// B1/B2: run/last_error for a core that exited during the start: "核心在就绪前退出：" and its
    /// failure line (NetProxy lifecycle_process.go:104 service.core_exit + lifecycle_diagnostics.go
    /// :127-156 the log's failure line). The supervisor writes its generic "核心意外退出" when it
    /// reaps the child (supervisor.rs on_exit, then it removes concord.pid): wait for that (at
    /// most 1 s) so this start's reason is the one that stays.
    fn note_exit_before_ready(&mut self, log: &str) {
        if std::env::var_os("CONCORD_NO_SUPERVISE").is_none() && web::running(self.p).is_some() {
            let until = Instant::now() + Duration::from_secs(1);
            while nonempty(&self.pidf()) && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        let why = redact(&exit_reason(log), &self.tok);
        let _ = fs::write(self.errf(), format!("核心在就绪前退出：{why}\n"));
    }

    /// Q-G ④: the services faults of a core just started (its log was cleared before the start).
    /// Its controller answers before the engine has started (bins/desktop standalone.rs run: the
    /// controller first, then start, which ends with `[INFO] started`), so wait for that line
    /// (until START_FAULT_WAIT after the core was spawned, start_fault_until; a core that exits
    /// meanwhile has nothing more to say), then read as after a reload (FAULT_SETTLE: the fault
    /// lines are printed on a task of their own).
    fn start_listener_faults(&self, spawned: Instant) -> Option<String> {
        let until = start_fault_until(spawned);
        while Instant::now() < until
            && self.is_running()
            && !read_text(&self.logf()).unwrap_or_default().lines().any(|l| l.trim() == "[INFO] started")
        {
            std::thread::sleep(Duration::from_millis(100));
        }
        self.listener_faults_since(&LogMark::default())
    }

    /// Put the running profile (run/profile.gen.yaml, not replaced yet) back into the core after a
    /// profile whose listeners did not start; what happened, for service.log.
    fn put_back(&mut self) -> String {
        let back = self.api("PUT", "/configs?force=true", &reload_body(&self.genf()));
        crate::mode::calibrate(self.p);
        match back {
            Some((200 | 204, _)) => PUT_BACK_OK.into(),
            Some((code, _)) => format!("could not put the running one back (HTTP {code})"),
            None => "could not put the running one back (no answer)".into(),
        }
    }

    /// [`Self::put_back`], then the services faults the put-back itself logged (None when it was
    /// not taken: there is nothing new to read, the core keeps what it had).
    fn put_back_checked(&mut self) -> (String, Option<String>) {
        let mark = log_mark(&self.logf());
        let back = self.put_back();
        let still = if back == PUT_BACK_OK { self.listener_faults_since(&mark) } else { None };
        (back, still)
    }

    /// Decision (fix/audit-listener-state): when the running profile put back after a failed
    /// apply / rollback / reload does not start its listeners either, the core is stopped and
    /// run/last_error names the put-back's faults; returns the `；…` the answer line gets ("" when
    /// the put-back started its listeners).
    /// Reference: NetProxy dfa0788 `host/config_transaction.go:337-359` rollbackConfigApply →
    /// `:361-` restoreConfigApply → `host/lifecycle.go` reloadConfigSnapshot (sing-box exited on
    /// the failed reload, sing-box e04d310 `cmd/sing-box/cmd_run.go:202-206`, so the snapshot is
    /// a fresh startCore) → startCore's `waitForServiceReady` failure → failServiceStart
    /// (`lifecycle.go:604-630`: the process terminated, state `failed`).
    /// Reason: concord keeps running when a listener fails (docs/open-questions.md Q-G), so
    /// without this the panel shows 运行中 and the eBPF chip on a core whose kite-ebpf listener is
    /// not started; NetProxy ends in 启动失败 with the core gone.
    ///
    /// N-5: run/last_error starts with `<what>失败，核心已停止：` (what: 应用 / 回滚 / 重载), so the
    /// panel names the stop after what caused it, not 启动失败 (dashboard.tsx errorTitle).
    fn stop_if_still_faulty(&mut self, still: Option<String>, what: &str) -> String {
        let Some(why) = still else { return String::new() };
        // a core that had to be killed keeps stop_core's forced-termination text (review §258)
        let forced = if self.stop_core() { String::new() } else { cat(&self.errf()).trim().to_string() };
        // R1 (r12): killed, not stopped: nothing starts it again in this boot
        if crate::supervisor::is_forced(&forced) {
            self.mark_cleanup_failed();
        }
        let _ = fs::write(self.errf(), stopped_error(what, &why, &forced));
        self.log(&format!("ERROR: the profile put back did not start its listeners either ({why}), core stopped"));
        if forced.is_empty() {
            format!("；回退后监听器仍没有启动，核心已停止：{why}")
        } else {
            format!("；回退后监听器仍没有启动：{why}；{forced}")
        }
    }

    // ------------------------------------------------------------------ status / diag
    fn status_line(&self) -> String {
        if self.is_running() {
            format!("running pid {}", cat(&self.pidf()))
        } else {
            "stopped".into()
        }
    }

    /// The diagnosis report: every probe has its own cap (the whole process group is killed at
    /// it), so the report always finishes within DIAG_PROBES_WORST_SECS. Written to CONCORD_DIAG_FILE (/sdcard/concord-diag.txt)
    /// and printed.
    fn diag(&mut self) -> i32 {
        let p = self.p;
        let g = p.bin("gidrun").display().to_string();
        let nq: Vec<&str> = {
            let o = cap(5, "toybox", &["nc", "--help"], None);
            if format!("{}{}", o.stdout, o.stderr).contains("-q") {
                vec!["-q", "2"]
            } else {
                vec![]
            }
        };
        let mut r: Vec<String> = Vec::new();
        let mut push = |s: &str| {
            if !s.is_empty() {
                r.push(s.trim_end_matches('\n').to_string());
            }
        };
        let date = cap(5, "date", &[], None).stdout.trim_end().to_string();
        let ver: Vec<String> = read_text(&p.module_prop)
            .unwrap_or_default()
            .lines()
            .filter(|l| l.starts_with("version="))
            .map(str::to_string)
            .collect();
        push(&format!("== {date} {}", ver.join("\n")));
        push(&self.status_line());
        let nc = |secs: u64, pre: &[&str], w: &str, host: &str, port: &str| -> String {
            let mut a: Vec<&str> = pre[1..].to_vec();
            a.push("nc");
            a.extend(nq.iter());
            a.extend(["-w", w, host, port]);
            let o = cap(secs, pre[0], &a, Some(b"\n"));
            format!("{}{}", o.stderr, if o.code == 0 { "OK" } else { "FAIL" })
        };
        let core_gid = self.sv("CORE_GID");
        push(&format!("-- 1 bypass core (gid {core_gid}) -> 223.5.5.5:443"));
        push(&nc(7, &[&g, "/system/bin/toybox"], "5", "223.5.5.5", "443"));
        push("-- 2 via core -> 223.6.6.6:443");
        push(&nc(7, &["toybox"], "5", "223.6.6.6", "443"));
        push("-- 3 via core -> www.baidu.com:443");
        push(&nc(7, &["toybox"], "5", "www.baidu.com", "443"));
        push("-- 4 via core -> www.google.com:443");
        push(&nc(10, &["toybox"], "8", "www.google.com", "443"));
        push("-- 5 system DNS (fresh names)");
        for h in ["www.qq.com", "www.bilibili.com", "www.youtube.com"] {
            let o = cap(5, "ping", &["-c", "1", "-W", "3", h], None);
            let all = format!("{}{}", o.stdout, o.stderr);
            push(all.lines().next().unwrap_or(""));
        }
        let q: &[u8] = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x05baidu\x03com\x00\x00\x01\x00\x01";
        let dns_port = self.port("DNS_PORT", 1153).to_string();
        let udp = |host: &str, port: &str| -> String {
            let mut a = vec!["nc", "-u"];
            a.extend(nq.iter());
            a.extend(["-w", "3", host, port]);
            let o = cap(5, "toybox", &a, Some(q));
            format!("{}{}", o.stderr, tail_lines(&od(o.stdout.as_bytes()), 2))
        };
        push(&format!("-- 6 raw query to core 127.0.0.1:{dns_port} (answer ends in c6 12 .. .. = 198.18.x.x)"));
        push(&udp("127.0.0.1", &dns_port));
        push("-- 7 raw query to 192.168.1.1:53 as root (goes through the DNS redirect)");
        push(&udp("192.168.1.1", "53"));
        // concordd runs no ip / iptables / tc (brief 三): the data plane is what the core's eBPF
        // preflight reports (ebpfdiag.rs, `concord tools ebpf status --json`)
        push(&format!(
            "-- ipv6 (EBPF_LOCAL_IPV6={}, EBPF_SHARED_IPV6={}, IPV6_FAKE={})",
            self.ini.get("EBPF_LOCAL_IPV6"),
            self.ini.get("EBPF_SHARED_IPV6"),
            self.ini.get("IPV6_FAKE")
        ));
        push("-- eBPF preflight (concord tools ebpf status)");
        match crate::ebpfdiag::run(p, &self.ini, "", false) {
            Ok(d) => push(&d.content),
            Err(e) => {
                push(&format!("ERROR: {}", e.message()));
                if let Some(c) = e.content() {
                    push(c);
                }
            }
        }
        push("-- panel");
        push(&web::status_line(p));
        push("-- profile");
        let curf = p.prof.join("current");
        if curf.is_file() {
            let c = cat(&curf);
            let mode = read_text(&p.profile_file(&c, "meta"))
                .unwrap_or_default()
                .lines()
                .filter_map(|l| l.split_once('=').filter(|(k, _)| *k == "mode").map(|(_, v)| v.to_string()))
                .collect::<Vec<_>>()
                .join("\n");
            push(&format!("current {c} mode {mode}"));
        } else {
            push("legacy (settings.ini SUB_URL)");
        }
        if nonempty(&self.errf()) {
            push(&format!("last error: {}", cat(&self.errf())));
        }
        push("-- log");
        push(&tail_lines(&read_text(&self.logf()).unwrap_or_default(), 30));
        let mut text = redact(&r.join("\n"), &self.tok);
        text.push('\n');
        let _ = fs::write(&p.diag_file, &text);
        print!("{text}");
        0
    }

    fn panel(&mut self) -> i32 {
        self.me(&["web", "start"], true);
        let port = web::port_of(&self.ini);
        let url = format!("http://127.0.0.1:{port}/#/?token={}", cat(&self.p.token));
        let opened = Command::new("am")
            .args(["start", "-a", "android.intent.action.VIEW", "-d", &url])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if opened {
            self.say(&format!("opened http://127.0.0.1:{port}/"));
        } else {
            self.say(&format!(
                "open http://127.0.0.1:{port}/ in a browser (password: /data/adb/concord/bin/concordd service token)"
            ));
        }
        0
    }

    /// The module manager's action button: start when stopped, stop when running, then the
    /// state of the core, the data plane and the panel.
    fn action(&mut self) -> i32 {
        if !self.take_lock() {
            self.say("Busy: another operation is running, try again in a moment");
            return 1;
        }
        if self.status_line() == "stopped" {
            self.say("Starting Concord...");
            self.me(&["service", "start"], false);
        } else {
            self.say("Stopping Concord...");
            self.me(&["service", "stop"], false);
        }
        let s = self.status_line();
        self.say(&s);
        let w = web::status_line(self.p);
        self.say(&w);
        let port = web::port_of(&self.ini);
        self.say(&format!("Panel: http://127.0.0.1:{port}/  (sign in: /data/adb/concord/bin/concordd service panel)"));
        0
    }
}

/// Who triggered a state change, one line in service.log only: CONCORD_CALLER (concordd
/// "api:<action>" / "watchdog" / "updater:<job>", action, service.sh boot, customize.sh) and the
/// two parent processes (pid, name, command line), which name anything that did not say who it
/// is (a terminal, another app or module).
/// r14 A3-5: the diagnosis' probes run one after another, each within its cap (`diag` below):
/// `nc --help` 5, `date` 5, four nc 7 + 7 + 7 + 10, three ping 5 each, two udp 5 each, the eBPF
/// preflight 20 (ebpfdiag.rs run) = 86 s. The report's own limit (util Limit::Diag) is above it.
pub const DIAG_PROBES_WORST_SECS: u64 = 5 + 5 + (7 + 7 + 7 + 10) + 3 * 5 + 2 * 5 + 20;

pub fn log_caller(p: &Paths, what: &str) {
    let p1 = unsafe { libc::getppid() } as u32;
    let p2 = ppid_of(p1);
    let who = std::env::var("CONCORD_CALLER").ok().filter(|v| !v.is_empty()).unwrap_or_else(|| "(not set)".into());
    let mut line = format!("[{}] {what}: by {who}; parents: {}", local_time(), proc_desc(p1));
    if let Some(p2) = p2 {
        line.push_str(&format!(" <- {}", proc_desc(p2)));
    }
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&p.svc) {
        let _ = writeln!(f, "{line}");
    }
}

fn proc_desc(pid: u32) -> String {
    if fs::metadata(format!("/proc/{pid}/stat")).is_err() {
        return format!("{pid} (gone)");
    }
    let comm = cat(Path::new(&format!("/proc/{pid}/comm")));
    let cl = cmdline_text(&fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default());
    if cl.is_empty() {
        format!("{pid} {comm}")
    } else {
        format!("{pid} {comm} [{cl}]")
    }
}

/// A /proc/PID/cmdline as one log line, at most 80 characters: NULs (argument separators),
/// newlines and other control characters become spaces (`sh -c` scripts span several lines).
fn cmdline_text(raw: &[u8]) -> String {
    let s: String =
        String::from_utf8_lossy(raw).chars().map(|c| if c.is_control() { ' ' } else { c }).take(80).collect();
    s.trim_end_matches(' ').to_string()
}

fn ppid_of(pid: u32) -> Option<u32> {
    let s = read_text(Path::new(&format!("/proc/{pid}/stat")))?;
    let rest = &s[s.rfind(") ")? + 2..];
    rest.split_whitespace().nth(1)?.parse().ok()
}

/// pids whose command line (arguments joined by spaces) contains `pat` (pgrep -f)
fn procs_matching(pat: &str) -> Vec<u32> {
    let mut v = Vec::new();
    for e in fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else { continue };
        let Ok(cl) = fs::read(e.path().join("cmdline")) else { continue };
        let cl = String::from_utf8_lossy(&cl).replace('\0', " ");
        if cl.contains(pat) {
            v.push(pid);
        }
    }
    v
}

/// The message of the controller's 400 answer, the way concord.sh read it:
/// sed -n 's/.*"message":"\(.*\)".*/\1/p' on each line.
fn message_of(body: &str) -> String {
    let mut out = Vec::new();
    for l in body.lines() {
        let Some(i) = l.rfind("\"message\":\"") else { continue };
        let rest = &l[i + 11..];
        if let Some(q) = rest.rfind('"') {
            out.push(rest[..q].to_string());
        }
    }
    out.join("\n")
}

/// `od -An -tx1`: 16 bytes a line, " xx" each; a line equal to the one before becomes "*"
fn od(b: &[u8]) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut prev: Option<&[u8]> = None;
    let mut star = false;
    for ch in b.chunks(16) {
        if ch.len() == 16 && prev == Some(ch) {
            if !star {
                out.push("*".into());
                star = true;
            }
            continue;
        }
        star = false;
        prev = Some(ch);
        out.push(ch.iter().map(|x| format!(" {x:02x}")).collect());
    }
    out.join("\n")
}

fn strftime(t: i64, fmt: &str) -> String {
    let tt = t as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    unsafe { libc::localtime_r(&tt, &mut tm) };
    let mut buf = [0u8; 64];
    let f = std::ffi::CString::new(fmt).unwrap_or_default();
    let n = unsafe { libc::strftime(buf.as_mut_ptr() as *mut libc::c_char, buf.len(), f.as_ptr(), &tm) };
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

/// run a probe with a cap (its whole process group is killed at the deadline)
fn cap(secs: u64, prog: &str, args: &[&str], stdin: Option<&[u8]>) -> crate::util::Out {
    let mut c = Command::new(prog);
    c.args(args);
    run_limited(c, stdin, Duration::from_secs(secs))
}

// ------------------------------------------------------------------ listener faults (Q-G)
/// How long after the core's answer a fault line may still arrive (listener_faults_since).
const FAULT_SETTLE: Duration = Duration::from_millis(300);

/// N-3: run/apply.phase, how far the last `service apply` got: prepared (generating; the core not
/// touched) → reload (PUT sent) → committed (taken) | untouched (refused, or put back with its
/// listeners running) | affected (put-back not taken, core stopped or restarted) | saved (core not
/// running) | unknown (PUT unanswered and no time left to restart: the core left as it is, whether
/// it took the profile is not known) | cleanup_failed (R1: the core had to be killed, stop timeout
/// then SIGKILL; it is not started again until the device reboots). NetProxy: the transaction journal's phase,
/// config_transaction.go:191 / :369.
pub const APPLY_PHASE_FILE: &str = "apply.phase";

/// N-5: run/last_error of a core stopped because the profile put back after a failed apply /
/// rollback / reload did not start its listeners either
fn stopped_error(what: &str, why: &str, forced: &str) -> String {
    format!("{what}失败，核心已停止：监听器没有启动：{why}\n{forced}").trim_end().to_string() + "\n"
}
/// How long after spawning the core `service start` waits for its `[INFO] started` before it
/// reads the faults (start_listener_faults); the core's readiness itself is its controller port,
/// as before. A7 decision: NetProxy's value, dfa0788 internal/host/lifecycle.go:23
/// serviceReadyTimeout = 30 * time.Second, the time waitForServiceReady
/// (lifecycle_process.go:80-130) gives a spawned sing-box to report it has started, counted from
/// the spawn (lifecycle.go:248). The old 10 s failed nothing but read the faults too early on a
/// slow phone: a listener whose fault came after 10 s passed the start.
const START_FAULT_WAIT: Duration = Duration::from_secs(30);

/// The deadline of start_listener_faults: START_FAULT_WAIT after the core was spawned, the way
/// NetProxy's probe context (lifecycle_process.go:97 context.WithTimeout(ctx, timeout)) starts
/// when the core has been spawned, not when its controller first answers.
fn start_fault_until(spawned: Instant) -> Instant {
    spawned + START_FAULT_WAIT
}
/// At most this much of the log is read after the mark (NetProxy dfa0788
/// internal/host/lifecycle_diagnostics.go:19 lifecycleEvidenceLimit = 16 << 10).
const FAULT_EVIDENCE: u64 = 16 << 10;

/// Where run/concord.log stood before a `PUT /configs`: its size and last bytes, so that a log
/// trimmed (util::trim_log) or cleared meanwhile is not read from the wrong place (NetProxy
/// lifecycle_diagnostics.go:105-125 coreLogCheckpoint). A log that does not exist yet marks 0.
#[derive(Clone, Debug, Default, PartialEq)]
struct LogMark {
    len: u64,
    anchor: Vec<u8>,
}

fn log_mark(p: &Path) -> LogMark {
    use std::io::{Seek, SeekFrom};
    let Ok(mut f) = fs::File::open(p) else { return LogMark::default() };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let n = len.min(64);
    let mut anchor = vec![0u8; n as usize];
    if f.seek(SeekFrom::Start(len - n)).is_err() || f.read_exact(&mut anchor).is_err() {
        return LogMark { len, anchor: Vec::new() };
    }
    LogMark { len, anchor }
}

/// The whole lines the log gained after `mark`; nothing when it shrank or its bytes before the
/// mark changed (NetProxy lifecycle_diagnostics.go:127-165 failure: same file, grown, anchor equal;
/// at most FAULT_EVIDENCE, a cut first line dropped, the unfinished last line left for later).
fn log_since(p: &Path, mark: &LogMark) -> String {
    use std::io::{Seek, SeekFrom};
    let Ok(mut f) = fs::File::open(p) else { return String::new() };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    if len <= mark.len {
        return String::new();
    }
    let a = mark.anchor.len() as u64;
    let mut anchor = vec![0u8; a as usize];
    if f.seek(SeekFrom::Start(mark.len - a)).is_err() || f.read_exact(&mut anchor).is_err() || anchor != mark.anchor {
        return String::new();
    }
    let from = mark.len.max(len - FAULT_EVIDENCE.min(len));
    let mut buf = Vec::new();
    if f.seek(SeekFrom::Start(from)).is_err() || f.take(len - from).read_to_end(&mut buf).is_err() {
        return String::new();
    }
    if from > mark.len || mark.anchor.last().is_some_and(|&c| c != b'\n') {
        match buf.iter().position(|&c| c == b'\n') {
            Some(i) => buf.drain(..=i),
            None => return String::new(),
        };
    }
    match buf.iter().rposition(|&c| c == b'\n') {
        Some(i) => buf.truncate(i + 1),
        None => return String::new(),
    }
    String::from_utf8_lossy(&buf).into_owned()
}

/// B1/B2: why a core exited during the start, from its log: the first fatal / panic / error
/// line (NetProxy lifecycle_diagnostics.go:158-178 coreFailureLine: FATAL, panic:, fatal
/// error:), without its level; else its last lines (at most 5, joined by " | "), else that it
/// logged nothing.
fn exit_reason(log: &str) -> String {
    // the fatal line first (what NetProxy takes), then the first error line
    let fatal = |l: &str| -> Option<String> {
        for p in ["[FATAL] ", "FATAL ", "Error: "] {
            if let Some(m) = l.strip_prefix(p).map(str::trim).filter(|m| !m.is_empty()) {
                return Some(m.to_string());
            }
        }
        (l.starts_with("panic: ") || l.starts_with("fatal")).then(|| l.to_string())
    };
    fn error(l: &str) -> Option<&str> {
        l.strip_prefix("[ERROR] ").or_else(|| l.strip_prefix("ERROR ")).map(str::trim)
    }
    if let Some(m) = log.lines().map(str::trim).find_map(fatal) {
        return m;
    }
    if let Some(m) = log.lines().map(str::trim).filter_map(error).find(|m| !m.is_empty()) {
        return m.to_string();
    }
    let t = tail_lines(log.trim_end(), 5);
    let t: Vec<&str> = t.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    if t.is_empty() {
        "核心没有输出日志".into()
    } else {
        t.join(" | ")
    }
}

/// The core's services faults in its log lines (`concord run` prints `[LEVEL] text`,
/// bins/desktop/src/standalone.rs print_logs), in order, each once: a built-in listener or the DNS
/// server that did not bind (`Start <label> server error: ...`, concord-inbound lib.rs ListenError,
/// engine/listeners.rs DnsListen::sync) and a listener not started (`listener <name> is not
/// started: ...`: an extension listener such as kite-ebpf whose factory failed, core-patches 0002
/// engine/ext.rs ExtensionListeners::reconcile, or one the profile could not build, inbounds.rs).
/// These are what the engine keeps as its service faults (engine/listeners.rs hand_over).
fn listener_faults(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for l in text.lines() {
        let l = l.trim();
        let Some(m) = l.strip_prefix("[ERROR] ").or_else(|| l.strip_prefix("[WARNING] ")) else { continue };
        let fault = (m.starts_with("Start ") && m.contains(" server error: "))
            || (m.starts_with("listener ") && m.contains(" is not started: "));
        if fault && !out.iter().any(|o| o == m) {
            out.push(m.to_string());
        }
    }
    out
}

/// put_back's answer when the core took the running profile back
const PUT_BACK_OK: &str = "put the running one back";

/// put_back's outcome in the REJECTED line
fn back_zh(back: &str) -> String {
    match back.strip_prefix("could not put the running one back ") {
        None => "已回退到上一份配置".into(),
        Some(why) => format!("回退失败 {why}"),
    }
}

/// The body of `PUT /configs` for a profile file: `{"path":"..."}` with the path JSON-escaped
/// (a CONCORD_DIR with a quote or backslash broke the request before)
fn reload_body(p: &Path) -> String {
    format!("{{\"path\":{}}}", crate::util::json_str(&p.display().to_string()))
}

/// One HTTP request to the core's controller on 127.0.0.1 (lib.sh api over curl): Bearer token,
/// JSON body, 5 s to connect and `max` for the whole request. (status, body) when it answered.
pub fn clash(port: u16, tok: &str, method: &str, path: &str, body: &str, max: Duration) -> Option<(u16, String)> {
    let deadline = Instant::now() + max;
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(5).min(max)).ok()?;
    let left = || deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(1));
    let _ = s.set_write_timeout(Some(left()));
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\n");
    if !tok.is_empty() {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req.push_str(&format!("Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()));
    s.write_all(req.as_bytes()).ok()?;
    let mut raw = Vec::new();
    let mut b = [0u8; 8192];
    loop {
        if Instant::now() >= deadline {
            return None;
        }
        let _ = s.set_read_timeout(Some(left()));
        match s.read(&mut b) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&b[..n]),
            Err(_) => return None,
        }
        if raw.len() > 16 << 20 {
            break;
        }
    }
    let he = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&raw[..he]).into_owned();
    let code: u16 = head.split_whitespace().nth(1)?.parse().ok()?;
    let mut bd = raw[he + 4..].to_vec();
    if head.lines().any(|l| {
        let l = l.to_ascii_lowercase();
        l.starts_with("transfer-encoding:") && l.contains("chunked")
    }) {
        bd = dechunk(&bd);
    }
    Some((code, String::from_utf8_lossy(&bd).into_owned()))
}

/// A chunked HTTP body joined (Transfer-Encoding: chunked; was exitip.rs); a cut body keeps what
/// arrived.
fn dechunk(b: &[u8]) -> Vec<u8> {
    let mut o = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let Some(e) = b[i..].windows(2).position(|w| w == b"\r\n") else { break };
        let line = String::from_utf8_lossy(&b[i..i + e]).to_string();
        let n = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16).unwrap_or(0);
        i += e + 2;
        if n == 0 || i + n > b.len() {
            if i + n > b.len() {
                o.extend_from_slice(&b[i.min(b.len())..]);
            }
            break;
        }
        o.extend_from_slice(&b[i..i + n]);
        i += n + 2;
    }
    o
}

/// d6: why `concord -t` refused a profile: its `{"error": ...}` line (check.rs prints it on
/// stdout), else the last line of stderr (argument errors), else the exit status
fn core_check_reason(stdout: &str, stderr: &str, code: i32) -> String {
    let from_json = stdout.lines().rev().find_map(|l| {
        let v = crate::json::parse(l.trim()).ok()?;
        v.get("error").and_then(crate::json::Value::as_str).map(str::to_string)
    });
    from_json
        .or_else(|| stderr.lines().rev().map(str::trim).find(|l| !l.is_empty()).map(str::to_string))
        .unwrap_or_else(|| format!("exit status {code}"))
}

pub fn main(p: &Paths, args: &[String]) -> i32 {
    // started from the panel: keep the request (token header, query) out of the core's environment
    for k in [
        "HTTP_X_TOKEN",
        "HTTP_COOKIE",
        "QUERY_STRING",
        "CONTENT_LENGTH",
        "CONTENT_TYPE",
        "REQUEST_METHOD",
        "HTTP_ORIGIN",
        "HTTP_REFERER",
    ] {
        std::env::remove_var(k);
    }
    let cmd = args.first().map(String::as_str).unwrap_or("");
    let arg = args.get(1).map(String::as_str).unwrap_or("");
    let mut s = Svc::new(p);
    // state-changing commands hold the state lock; a child of a lock holder (the API running
    // "restart", restart running stop + start) inherits it through CONCORD_LOCKED
    if matches!(cmd, "start" | "stop" | "restart" | "apply" | "reload" | "rollback") {
        if !s.take_lock() {
            let h = cat(&p.run.join("api.lock/pid"));
            s.log(&format!("{cmd}: busy (state lock held by pid {h})"));
            s.say("ERROR 正在执行其他操作，请稍后再试");
            return 1;
        }
        let what =
            if arg.is_empty() { format!("concordd service {cmd}") } else { format!("concordd service {cmd} {arg}") };
        log_caller(p, &what);
    }
    let code = match cmd {
        "start" => s.start(),
        "stop" => s.stop(),
        // NetProxy lifecycle.go:100-103: a failed stop (the core had to be killed) starts nothing
        "restart" => match s.me(&["service", "stop"], false) {
            0 => {
                std::thread::sleep(Duration::from_secs(1));
                s.me(&["service", "start"], false)
            }
            rc => rc,
        },
        "apply" => s.apply(),
        "check-settings" => s.check_settings(arg, args.get(2).map(String::as_str).unwrap_or("")),
        "reload" => s.reload(),
        "rollback" => s.rollback(arg),
        "revisions" => {
            print!("{}", crate::api::revisions_json(p));
            0
        }
        "token" => match fs::read(&p.token) {
            Ok(b) => {
                let _ = std::io::stdout().write_all(&b);
                0
            }
            Err(e) => {
                eprintln!("concordd service token: {}: {e}", p.token.display());
                1
            }
        },
        "panel" => s.panel(),
        "web" => web::main(p, &args[1..]),
        "diag" => s.diag(),
        "status" => {
            let l = s.status_line();
            s.say(&l);
            0
        }
        "action" => s.action(),
        // internal: the helper netfilter rules around the core's eBPF data plane
        _ => {
            println!("{USAGE}");
            1
        }
    };
    s.drop_lock();
    code
}

#[cfg(test)]
mod tests {
    // N-5: a stop caused by a failed apply is named after it (the panel's error card title), with
    // the listener fault and a forced-termination text kept
    #[test]
    fn stopped_error_names_the_cause() {
        assert_eq!(super::stopped_error("应用", "x", ""), "应用失败，核心已停止：监听器没有启动：x\n");
        assert_eq!(
            super::stopped_error("回滚", "x", "强制终止"),
            "回滚失败，核心已停止：监听器没有启动：x\n强制终止\n"
        );
    }
    /// Q-G: the fault lines the real core prints (tests/core_listener.rs checks the first against
    /// the packed core); other errors, info lines and repeats are not faults
    #[test]
    fn listener_faults_are_the_cores_service_faults() {
        let log = concat!(
            "[INFO] Mixed(http+socks) proxy listening at: 127.0.0.1:7890\n",
            "[ERROR] Start Mixed(http+socks) server error: listen 127.0.0.1:7891: Address in use (os error 98)\n",
            "[ERROR] dial tcp 1.2.3.4:443: timeout\n",
            "[ERROR] listener kite-ebpf is not started: load tc program: Operation not permitted\n",
            "[WARNING] listener bad is not started: unsupport proxy type: x\n",
            "[ERROR] Start DNS server error: listen udp 127.0.0.1:1053: Address in use (os error 98)\n",
            "[ERROR] Start Mixed(http+socks) server error: listen 127.0.0.1:7891: Address in use (os error 98)\n",
            "[INFO] listener kite-ebpf is not started: quoted in an info line\n",
        );
        assert_eq!(
            super::listener_faults(log),
            vec![
                "Start Mixed(http+socks) server error: listen 127.0.0.1:7891: Address in use (os error 98)",
                "listener kite-ebpf is not started: load tc program: Operation not permitted",
                "listener bad is not started: unsupport proxy type: x",
                "Start DNS server error: listen udp 127.0.0.1:1053: Address in use (os error 98)",
            ]
        );
        assert!(super::listener_faults("[ERROR] config apply failed: x\n[INFO] started\n").is_empty());
    }

    /// Q-G: only the whole lines written after the mark, and nothing from a log that was trimmed,
    /// cleared or rewritten meanwhile (NetProxy lifecycle_diagnostics.go:127-165)
    #[test]
    fn log_since_reads_what_came_after_the_mark() {
        use super::{log_mark, log_since, LogMark};
        let d = std::env::temp_dir().join(format!("concordd-logmark-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&d);
        let f = d.join("concord.log");
        let _ = std::fs::remove_file(&f);
        // no log yet: everything it will hold counts
        let m0 = log_mark(&f);
        assert_eq!(m0, LogMark::default());
        std::fs::write(&f, "[INFO] started\n").unwrap();
        assert_eq!(log_since(&f, &m0), "[INFO] started\n");
        let m1 = log_mark(&f);
        assert_eq!(log_since(&f, &m1), "");
        // a new line and an unfinished one: the unfinished one waits
        std::fs::write(&f, "[INFO] started\n[ERROR] a\n[ERROR] b").unwrap();
        assert_eq!(log_since(&f, &m1), "[ERROR] a\n");
        // the mark fell inside a line: its rest is not a line of its own
        let m2 = log_mark(&f);
        std::fs::write(&f, "[INFO] started\n[ERROR] a\n[ERROR] b tail\n[ERROR] c\n").unwrap();
        assert_eq!(log_since(&f, &m2), "[ERROR] c\n");
        // trimmed / cleared and written again (shorter, or as long with other bytes): nothing
        std::fs::write(&f, "x\n").unwrap();
        assert_eq!(log_since(&f, &m1), "");
        std::fs::write(&f, "[INFO] other!!\n[ERROR] a\n").unwrap();
        assert_eq!(log_since(&f, &m1), "");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A7: `service start` gives the core NetProxy's 30 s to report `[INFO] started`
    /// (NetProxy dfa0788 src/netproxyd/internal/host/lifecycle.go:23 serviceReadyTimeout =
    /// 30 * time.Second), counted from the spawn (lifecycle.go:248 waitForServiceReady right
    /// after the start; lifecycle_process.go:97 the probe context starts there)
    #[test]
    fn start_fault_wait_is_netproxys_service_ready_timeout() {
        use std::time::{Duration, Instant};
        assert_eq!(super::START_FAULT_WAIT, Duration::from_secs(30));
        let spawned = Instant::now();
        assert_eq!(super::start_fault_until(spawned) - spawned, Duration::from_secs(30));
    }

    #[test]
    fn dechunk_joins_chunks() {
        // (was exitip.rs `fields`) the core's controller answers chunked
        assert_eq!(super::dechunk(b"3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"), b"abcde");
        assert_eq!(super::dechunk(b"5\r\nab"), b"ab");
    }

    #[test]
    fn reload_body_is_json() {
        assert_eq!(super::reload_body(std::path::Path::new("/data/run/p.yaml")), r#"{"path":"/data/run/p.yaml"}"#);
        assert_eq!(super::reload_body(std::path::Path::new("/d\"q\\x")), r#"{"path":"/d\"q\\x"}"#);
    }

    #[test]
    fn cmdline_text_is_one_line() {
        assert_eq!(super::cmdline_text(b"sh\0-c\0a=1\nb='x'\r\tc\0"), "sh -c a=1 b='x'  c");
        assert_eq!(super::cmdline_text(&[b'x'; 100]).len(), 80);
        assert_eq!(super::cmdline_text(b""), "");
    }

    use super::*;

    /// B1/B2: the reason a core that exited during the start leaves in run/last_error: its
    /// failure line as NetProxy takes it (dfa0788 lifecycle_diagnostics.go:158-178
    /// coreFailureLine: FATAL / panic: / fatal error:, for service.core_exit
    /// lifecycle_process.go:104/:122), else the first [ERROR] line, else the log's tail
    #[test]
    fn b1_exit_reason_takes_the_failure_line() {
        let log = "[INFO] controller listening at 127.0.0.1:9090\n[ERROR] dial tcp 1.2.3.4:443: timeout\n[FATAL] ebpf inbound: attach cgroup SO_MARK probe: Operation not permitted\n";
        assert_eq!(exit_reason(log), "ebpf inbound: attach cgroup SO_MARK probe: Operation not permitted");
        assert_eq!(exit_reason("x\npanic: index out of range\n"), "panic: index out of range");
        assert_eq!(exit_reason("fatal: boom\n"), "fatal: boom");
        assert_eq!(exit_reason("Error: bind 127.0.0.1:1153: Address in use\n"), "bind 127.0.0.1:1153: Address in use");
        assert_eq!(exit_reason("[INFO] a\n[ERROR] load tc program: EPERM\n[ERROR] second\n"), "load tc program: EPERM");
        assert_eq!(exit_reason("1\n2\n3\n4\n5\n6\n\n"), "2 | 3 | 4 | 5 | 6");
        assert_eq!(exit_reason(""), "核心没有输出日志");
        // an empty level line is not a reason
        assert_eq!(exit_reason("[ERROR] \nbye\n"), "[ERROR] | bye");
    }

    /// d6: the reason NetProxy runCoreCheck reports (lifecycle_process.go:42-55: the core's failure
    /// line, else the exit error); for concord -t that is check.rs's {"error": ...} line
    #[test]
    fn d6_core_check_reason_takes_the_error_line() {
        assert_eq!(core_check_reason("{\"error\":\"bad listener\"}\n", "", 1), "bad listener");
        assert_eq!(core_check_reason("", "[ERROR] -t needs -c <file>\n\nUsage\n", 1), "Usage");
        assert_eq!(core_check_reason("not json\n", "", 2), "exit status 2");
    }

    #[test]
    fn message_like_sed() {
        assert_eq!(message_of(r#"{"message":"proxy group G: unknown proxy X"}"#), "proxy group G: unknown proxy X");
        assert_eq!(message_of(r#"{"a":"b"}"#), "");
        // greedy like sed: the last "message":" and the last quote
        assert_eq!(message_of(r#"{"message":"x","message":"y"}"#), "y");
        assert_eq!(message_of("{\"message\":\"a\\\"b\"}"), "a\\\"b");
    }

    #[test]
    fn od_like_od() {
        assert_eq!(od(b"\x12\x34"), " 12 34");
        let z = [0u8; 48];
        assert_eq!(od(&z), format!("{}\n*", " 00".repeat(16)));
        assert_eq!(od(b""), "");
    }

    #[test]
    fn clash_request_and_answers() {
        use std::net::TcpListener;
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let h = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let mut buf = vec![0u8; 4096];
            let n = c.read(&mut buf).unwrap();
            c.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: 13\r\n\r\n{\"message\":1}")
                .unwrap();
            String::from_utf8_lossy(&buf[..n]).into_owned()
        });
        let r = clash(port, "tk", "PUT", "/configs?force=true", "{\"path\":\"/x\"}", Duration::from_secs(5));
        assert_eq!(r, Some((400, "{\"message\":1}".to_string())));
        let req = h.join().unwrap();
        assert!(req.starts_with("PUT /configs?force=true HTTP/1.1\r\n"));
        assert!(req.contains("Authorization: Bearer tk\r\n"));
        assert!(req.ends_with("\r\n\r\n{\"path\":\"/x\"}"));
        // nothing listening: no answer
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead = l.local_addr().unwrap().port();
        drop(l);
        assert_eq!(clash(dead, "", "GET", "/", "", Duration::from_secs(2)), None);
    }

    /// One answer per connection from a stand-in controller: the request it got.
    fn serve_once(answer: &'static [u8], delay: Duration) -> (u16, std::thread::JoinHandle<String>) {
        use std::net::TcpListener;
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let h = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let mut buf = vec![0u8; 4096];
            let n = c.read(&mut buf).unwrap();
            std::thread::sleep(delay);
            let _ = c.write_all(answer);
            String::from_utf8_lossy(&buf[..n]).into_owned()
        });
        (port, h)
    }

    // the cases the old tests/lock.sh checked on lib.sh api (the curl client concordd replaced)
    #[test]
    fn clash_like_the_old_api_client() {
        let z = Duration::ZERO;
        // 204: the code, no body; an empty POST still sends Content-Length: 0 (core_reset)
        let (port, h) = serve_once(b"HTTP/1.1 204 No Content\r\n\r\n", z);
        assert_eq!(
            clash(port, "tok-1", "POST", "/cache/dns/flush", "", Duration::from_secs(5)),
            Some((204, String::new()))
        );
        let req = h.join().unwrap();
        assert!(req.starts_with("POST /cache/dns/flush HTTP/1.1\r\n"));
        assert!(req.contains("Authorization: Bearer tok-1\r\n") && req.contains("Content-Length: 0\r\n"));
        assert!(req.ends_with("\r\n\r\n"));
        // a multi-line body is kept as it came; no token: no Authorization header
        let (port, h) = serve_once(b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n{\"a\":1}\n{\"b\":2}", z);
        assert_eq!(
            clash(port, "", "DELETE", "/connections", "", Duration::from_secs(5)),
            Some((200, "{\"a\":1}\n{\"b\":2}".into()))
        );
        assert!(!h.join().unwrap().contains("Authorization"));
        // chunked answers are decoded
        let (port, h) =
            serve_once(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n", z);
        assert_eq!(clash(port, "", "GET", "/version", "", Duration::from_secs(5)), Some((200, "abcde".into())));
        h.join().unwrap();
        // gives up after the time limit (API_MAX_TIME)
        let (port, h) = serve_once(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}", Duration::from_secs(3));
        let t = Instant::now();
        assert_eq!(clash(port, "", "GET", "/slow", "", Duration::from_secs(1)), None);
        assert!(t.elapsed() < Duration::from_secs(2));
        h.join().unwrap();
    }
}
